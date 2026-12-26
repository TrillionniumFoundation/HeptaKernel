#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four fixed CPUs independently switch three task stacks each under MTTCG."""
import argparse
import json
import lzma
import re
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_cooperative_guest import (
    COUNT, IDS, MAX, PRIMITIVE, QEMU, ROUNDS, SAVED, FLAGS, alias, check_binding,
    digest, require, run, selector, token, update,
)

FIXTURE = HERE / 'fixtures/x86_smp_cooperative'
CPUS = 4
CASES = ('normal', 'foreign-select', 'foreign-save', 'foreign-release', 'short')
CPU_WORDS = 8 + 64 + 320 + COUNT*43 + 3*1040 + 16
WORDS = 4608 + 8 + CPUS*CPU_WORDS
SIZE = WORDS*8
IMAGES = {
    'normal': '96b5f091097d13fe3799ef36a3435497d15ca826679cda5e392cc3f5cc090736',
    'foreign-select': 'ccc5e81fac74f769de2333c61066ccef35de0e28fd4b5f066e37bce30b981f4e',
    'foreign-save': '8dee58c673f455a1c118be75f41abc84cd9e5560bf353a318bc77b36ab5f79ae',
    'foreign-release': '9f9dca5ca04e1853917c05f423b1d9e592834eb45bf7029fa0b366e086ddb6d0',
    'short': '5a983e7e354ea9780793763f164a12529760f0989b389f2a3800da242fc9473e',
}


def composition(fixture, workers, ready):
    """Keep the existing worker admission f3/f4 and the ready-set bounded wait."""
    admission, cut, _ = workers.partition(b'fn f5(')
    require(cut and admission.count(b'fn ') == 2, 'worker startup boundary')
    start = ready.index(b'fn f8(')
    wait = ready[start:ready.index(b'fn f9(', start)].replace(b'fn f8(', b'fn f2(')
    require(wait.count(b'fn ') == 1, 'bounded wait boundary')
    header = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1)\n'
    continuation = b"""fn f5(base:u64,role:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)
block start(base:u64,role:u64)
  one:u64 = const() {"value":1}
  result:u64 = int.add.wrap(role,one)
  ret(result)
end
"""
    return header + fixture + wait + admission + continuation


SYNC = '46d153f321339ce557d0fb30a108fa7dcff9ded67602299016c61e6a4370fc99'


def text_bytes(path):
    dest = Path(str(path)+'.text')
    run('objcopy', '-O', 'binary', '-j', '.text', path, dest)
    return dest.read_bytes()


def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    modules = (
        ('ready', selector.READY_OBJECT, ('ready_create', 'ready_wake', 'ready_take', 'ready_finish')),
        ('selector', selector.SELECTOR_OBJECT, ('stack_choose', 'stack_inspect')),
        ('update', update.OBJECT, ('stack_init', 'stack_save')),
    )
    objects = []
    for source, (name, expected, symbols) in zip(sources[1:4], modules, strict=True):
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift ' + name)
        objects.append(alias(work, name, raw, expected, symbols))
    for source, file in zip(sources[4:7], ('start.S', 'start.ld', 'observe.c'), strict=True):
        (work/file).write_bytes(source)
    program = composition(*sources[7:])
    raw = run(compiler, input=program, env={'PATH': ''})
    require(raw == run(compiler, input=program, env={'PATH': ''}), 'sync compiler drift')
    sync = alias(work, 'sync', raw, SYNC, ('rendezvous', 'admit_cpu'))
    workers, frames = [], []
    for cpu in range(CPUS):
        name = f'worker{cpu}'
        run('gcc', *FLAGS, '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
            '-ffreestanding', '-fstack-usage', '-mno-red-zone', '-mgeneral-regs-only', f'-DCPU={cpu}',
            '-c', 'observe.c', '-o', name+'.o', cwd=work)
        workers.append(work/(name+'.o'))
        sizes = {}
        for line in (work/(name+'.su')).read_text().splitlines():
            label, size, kind = line.split('\t')
            require(kind == 'static', 'dynamic observation frame')
            sizes[label.split(':')[-1].removesuffix(f'_{cpu}')] = int(size)
        frames.append(sizes)
    require(all(s == dict(fences=64, measured_switch=64, yield_level=192,
                          task_body=128, guest=128) for s in frames), 'worker frame sizes')
    disassembly = run('objdump', '-d', '-M', 'intel', sync).decode()
    prologues = [int(x, 16) for x in re.findall(r'sub +rsp,0x([0-9a-f]+)', disassembly)]
    require(prologues == [0x520, 0x290, 0x360, 0x8f0, 0x380, 0x290, 0x70, 0x70] and
            disassembly.count('lock cmpxchg') == 7 and disassembly.count('rdmsr') == 1,
            'rendezvous and admission instructions')
    images = {}
    layout = []
    code = None
    for index, name in enumerate(CASES):
        run('as', '--64', '--defsym', f'variant={index}', 'start.S', '-o', 'start.o', cwd=work)
        exe = work/(name+'.elf')
        run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', *workers, *objects,
            sync, switch, '-o', exe, cwd=work)
        require(not run('nm', '-u', exe), 'unresolved guest symbols')
        symbols = {line[2]: int(line[0], 16) for line in
                   map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
        require(symbols['capture_bytes'] == SIZE and symbols['arena'] == 0x400000, 'observation layout')
        run('objcopy', '-O', 'elf32-i386', exe, work/name)
        text = text_bytes(exe)
        require(text_bytes(work/name) == text and (code is None or code == text), 'loaded text differs')
        images[name] = digest((work/name).read_bytes())
        if code is None:
            code = text
            for cpu in range(CPUS):
                # Temporarily remove one worker's name suffix to reuse the serial
                # instruction checker. Keep executable bytes and symbol addresses fixed.
                view = work/f'view{cpu}'
                labels = ('measured_switch', 'switch_input', 'switch_output')
                args = [opt for label in labels for opt in ('--redefine-sym', f'{label}_{cpu}={label}')]
                run('objcopy', *args, exe, view)
                require(text_bytes(view) == text, 'observer alias changed instructions')
                offset, lanes = check_binding(switch, view)
                layout.append(dict(pc=symbols[f'measured_switch_{cpu}'] + int(offset), lanes=lanes,
                                   stacks=symbols[f'stacks_{cpu}'], top=symbols['controllers_low'] + (cpu+1)*65536,
                                   frame_bytes=frames[cpu]))
        for cpu in range(CPUS):
            require(symbols[f'capture_{cpu}'] == 0x400000+(4616+cpu*CPU_WORDS)*8 and
                    symbols[f'stacks_{cpu}'] == layout[cpu]['stacks'], 'capture or task address drift')
    require(images == IMAGES, 'different SMP image')
    require(len({item['pc'] for item in layout}) == CPUS, 'shared switch observer')
    last = layout[-1]['top']
    for item in layout:
        start = item['stacks']
        require(start >= last and start % 4096 == 0, 'task stacks overlap')
        last = start + len(IDS)*(8192+selector.SIZE)
    require(last <= 0x600000, 'task stack mapping')
    return images, layout, digest(program)


def boot(qemu, image, board, target):
    cmd = [qemu, '-machine', board, '-accel', 'tcg,thread=multi', '-cpu', 'qemu64',
           '-smp', '4', '-m', '64M', '-nodefaults', '-no-reboot', '-display', 'none',
           '-serial', 'none', '-monitor', 'none', '-kernel', image,
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=4', '-debugcon', 'file:' + target.name]
    result = subprocess.run(cmd, cwd=target.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stdout and not result.stderr,
            f'guest {image.name} {board} exit {result.returncode}, {result.stderr[:160]!r}')


# Task frame plus the rendezvous wrapper, barrier and bounded wait. Each
# native HIA frame also has a return word and a saved frame pointer.
WATERMARK = 128 + 0x70 + 0x520 + 0x360 + 3*16


def cpu_model(name, cpu, layout):
    """Construct every byte from the requested case and the linked ABI, without trace input."""
    def values(owner, ticket):
        return [0xac31000000000000 ^ (owner << 48) ^ ticket ^ lane for lane in range(1, 7)]

    def frame(owner, ticket):
        registers = values(owner, ticket)
        return [registers[int(i)] for i in layout['lanes']] + [layout['pc']]

    sizes = layout['frame_bytes']
    # GCC .su includes the incoming return word. The switch itself keeps
    # another 56 bytes (return word plus six GPRs) on the suspended stack.
    switch = sizes['measured_switch'] + 56
    control = layout['top'] - sizes['guest'] - switch
    depths = [sizes['task_body'] + (i+1)*sizes['yield_level'] + switch for i in range(4)]
    require(layout['top']-65536+128 <= control <= layout['top']-56 and control % 16 == 8,
            'controller layout')
    require(all(112 < d <= selector.SIZE-128 and d % 16 == 8 for d in depths), 'task frame layout')
    ready = [0]*64
    table = [0]*320
    marker = {}
    for index, task in enumerate(IDS):
        first = layout['stacks'] + 4096 + index*(selector.SIZE+8192)
        last = first + selector.SIZE
        row = 4*(task-1)
        table[row:row+4] = [2, first, last, last-64]
        ready[task-1] = (1 << 24) | (task << 8)
        marker[task] = 0x123456789abcdef0 ^ task
    trace = []
    tested = argument = peak = 0
    for n in range(COUNT):
        turn, pos = divmod(n, len(IDS))
        task = IDS[pos]
        generation = turn+2
        ticket = token(task, cpu, generation)
        ready[task-1] = ticket
        if n == len(IDS) and name == 'foreign-select':
            tested, argument = ticket, cpu ^ 1
            break
        row = 4*(task-1)
        last, selected = table[row+2:row+4]
        peak = max(peak, last-selected)
        table[256+cpu] = peak
        level = (task+turn) % 4
        saved = last - depths[level]
        local = last - sizes['task_body'] + 16
        marker[task] = ((marker[task] ^ ticket)*0x100000001b3 + 0x9e3779b97f4a7c15) & MAX
        old, result, action, finished = selected, generation+1, 3, 1
        refuse = n == len(IDS) and name in ('foreign-save', 'foreign-release')
        if turn+1 == ROUNDS:
            old, result, action = 0, 0, 128
            ready[task-1] = (generation << 24) | (task << 8) | 128
        elif refuse:
            tested = ticket
            finished = 0
            if name == 'foreign-save':
                argument, result = cpu ^ 1, 0
            else:
                argument = token(task, cpu ^ 1, generation)
                table[row], table[row+3] = result, saved
        else:
            table[row], table[row+3] = result, saved
            ready[task-1] = (generation << 24) | (task << 8)
        trace.extend([ticket, selected, control, saved, local, marker[task], turn+1,
                      old, result, action, finished, ready[task-1], peak, level])
        trace.extend(frame(0, ticket))
        trace.extend(frame(task, ticket))
        trace.extend(values(0, ticket))
        # The task's previous call returns now. Pristine entries have no prior call.
        trace.extend(values(task, token(task, cpu, generation-1)) if turn else [0]*6)
        trace.extend([2*n+1, 2*n+2, WATERMARK])
        if refuse:
            break
    total = len(trace)//43
    status = 0x444f4e45 if name == 'normal' else 0x46555345
    record = [CASES.index(name), status, total, 0, tested, argument, 0, len(IDS)*(1+total)]
    record += ready + table + trace + [0]*(43*(COUNT-total))

    def fence(task, i):
        return 0x7eed19f00d000000 ^ (cpu << 48) ^ (task << 12) ^ i

    for task in IDS:
        below = [fence(task, i) for i in range(512)]
        record += below + [MAX ^ v for v in below] + [fence(task, i+512) for i in range(16)]
    record += [fence(0, i) for i in range(16)]
    require(len(record) == CPU_WORDS, 'CPU observation size')
    return record, total, peak


def expected(name, layout):
    words = [0]*4616
    rounds = peak = 0
    if name == 'short':
        words[4608] = (1 << 64)-19
        words += [0]*(CPU_WORDS*CPUS)
    else:
        for cpu, worker in enumerate(layout):
            record, rounds, peak = cpu_model(name, cpu, worker)
            words[136+cpu] = 1
            words[144+8*cpu] = 2*rounds
            words[4608+cpu] = cpu+1
            words.extend(record)
    returns = max(0, rounds-len(IDS))
    stats = dict(round_trips=CPUS*rounds, switches=2*CPUS*rounds, resumed_tasks=CPUS*returns,
                 returned_frames=CPUS*(rounds+returns), sampled_peak=peak, rendezvous_phases=2*rounds,
                 retirements=CPUS*len(IDS) if name == 'normal' else 0)
    return struct.pack(f'<{WORDS}Q', *words), stats


def verify(raw, model):
    require(raw == model, 'different raw CPU, task, table, rendezvous or guard observation')


def controls(raw, model):
    def reject(changed):
        try:
            verify(changed, model)
        except ValueError:
            return
        raise ValueError('modified SMP capture accepted')

    reject(raw[:-1])
    reject(raw+b'\0')
    altered = bytearray(raw)
    for offset in range(0, SIZE, 8):
        altered[offset] ^= 1
        reject(altered)
        altered[offset] ^= 1
    return WORDS+2


def campaign(compiler, switch_object, source_dir, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == selector.COMPILER, 'kernel compiler')
    require(digest(qemu.read_bytes()) == QEMU, 'QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = [switch_object, source_dir/'x86_ready_set_v1.hepta', selector.SOURCE, update.SOURCE,
             FIXTURE/'start.S', FIXTURE/'start.ld', FIXTURE/'observe.c', FIXTURE/'rendezvous.inc.hepta',
             source_dir/'x86_smp_workers_v1.inc.hepta', source_dir/'x86_smp_ready_v1.inc.hepta']
    sources = [path.read_bytes() for path in paths]
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    files = {'summary.json'}
    combined = bytearray()
    cases = [(name, board, i) for name in CASES for board in ('pc', 'q35')
             for i in range(repeats if name == 'normal' else 1)]
    if packed:
        require(not archive.is_symlink() and not pack, 'archive path')
        size = len(cases)*SIZE
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=size+1)
        require(len(data) == size and decoder.eof and not decoder.unused_data, 'archive size or tail')
        files.add(archive.name)
    observations = []
    negatives = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        images, layout, program = build(work, compiler, sources)
        for index, (name, board, i) in enumerate(cases):
            path = output/f'{name}-{board}-{i:02}.bin'
            if not replay:
                boot(qemu, work/name, board, path)
            if packed:
                start = index*SIZE
                raw = data[start:start+SIZE]
            else:
                require(not path.is_symlink() and path.is_file(), 'missing capture')
                files.add(path.name)
                raw = path.read_bytes()
            model, stats = expected(name, layout)
            verify(raw, model)
            if pack:
                combined.extend(raw)
            if not i and board == 'pc':
                negatives += controls(raw, model)
            observations.append(dict(case=name, board=board, file=path.name, sha256=digest(raw), **stats))
        require(all(digest((work/name).read_bytes()) == expected_hash
                    for name, expected_hash in images.items()), 'image changed')
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'input drift')
    totals = {metric: sum(item[metric] for item in observations)
              for metric in ('switches', 'round_trips', 'resumed_tasks', 'returned_frames', 'retirements')}
    summary = dict(schema='heptakernel.x86-smp-cooperative.v1', full_linux_acceptance='HOLD',
                   scope='four fixed CPUs, IF clear, twelve retained task stacks, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[440, 632, 824, 1016], observed_stack_bytes=WATERMARK,
                   rendezvous_object_sha256=SYNC, rendezvous_source_sha256=program,
                   capture_bytes=SIZE, modified_captures_refused=negatives,
                   boots=len(cases), observations=observations, **totals)
    encoded = (json.dumps(summary, sort_keys=True, indent=2)+'\n').encode()
    report = output/'summary.json'
    if replay:
        require(not report.is_symlink() and report.read_bytes() == encoded, 'summary drift')
    else:
        report.write_bytes(encoded)
    require({p.name for p in output.iterdir()} == files, 'observation inventory')
    if pack:
        pack.mkdir(parents=True, exist_ok=False)
        (pack/archive.name).write_bytes(lzma.compress(combined))
        (pack/report.name).write_bytes(encoded)
    print(json.dumps(dict(fresh_boots=0 if replay else len(cases), verified=len(cases),
                          full_linux_acceptance='HOLD', **totals), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--switch-object', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path, help='store verified raw bytes in a new directory')
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.switch_object, args.source_dir,
             args.qemu.resolve(strict=True), args.output.resolve(), args.repeats, args.replay, args.pack)
