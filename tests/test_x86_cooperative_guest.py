#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run and replay the single-CPU cooperative HIA context switch fixture on PC and Q35."""
import argparse
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_cooperative_switch import alias, check_binding, PRIMITIVE, FLAGS, SAVED, selector, update
from test_x86_task_stack_selector import MAX, require, run, token

FIXTURE = HERE / 'fixtures/x86_cooperative_guest'
QEMU = 'ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
CASES = ('normal', 'overlap', 'stale', 'foreign', 'old-sp', 'alignment')
IDS = (1, 7, 63)
ROUNDS = 16
COUNT = len(IDS)*ROUNDS
WORDS = 8 + 64 + 320 + COUNT*40
IMAGES = {
    'normal': '0040ddb6ba8f83081818eb013970295f051efb48818489e1e8c6d95325f1d310',
    'overlap': 'ea3d82e4fc0712af63977a53140e22b9263f30e71df5226a0ed7534a6f84239f',
    'stale': 'd54feb60d2d31f6f3f3dbd672bbacccf2a2ab061dd61f5f6e88a202452257190',
    'foreign': 'c5c927d2d3dec762d19aa64d06a91d813c1f97be677a54f08401438887d46c91',
    'old-sp': '68d3e9e25e8f75b82af46c970ca31fd43e7dd14e6c9c0f5f030b26cbcb47899b',
    'alignment': '5164d37b7553857490ecb853f5157bb73440839d55faeb7e9582e5634b60dee3',
}


def digest(data):
    return sha256(data).hexdigest()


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
    for source, file in zip(sources[4:], ('start.S', 'start.ld', 'observe.c'), strict=True):
        (work/file).write_bytes(source)
    run('gcc', *FLAGS, '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-ffreestanding',
        '-fstack-usage', '-mno-red-zone', '-mgeneral-regs-only', '-c', 'observe.c', '-o', 'observe.o', cwd=work)
    sizes = {}
    for line in (work/'observe.su').read_text().splitlines():
        label, size, kind = line.split('\t')
        require(kind == 'static', 'dynamic observation frame')
        sizes[label.split(':')[-1]] = int(size)
    require(sizes == dict(fences=48, guest=96, measured_switch=64, task_body=96, yield_level=192),
            'GCC fixture frame sizes')
    images = {}
    layout = None
    for index, name in enumerate(CASES):
        run('as', '--64', '--defsym', f'variant={index}', 'start.S', '-o', 'start.o', cwd=work)
        exe = work/(name+'.elf')
        run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', 'observe.o', *objects,
            switch, '-o', exe, cwd=work)
        offset, lanes = check_binding(switch, exe)
        require(not run('nm', '-u', exe), 'unresolved guest symbols')
        symbols = {line[2]: int(line[0], 16) for line in
                   map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
        require(symbols['capture_bytes'] == 8*WORDS, 'observation layout')
        linked = dict(pc=symbols['measured_switch'] + int(offset), lanes=lanes,
                      stacks=symbols['stacks'], bsp=symbols['bsp_stack'], top=symbols['bsp_top'],
                      frame_bytes=sizes)
        require(layout is None or layout == linked, 'variant layout drift')
        layout = linked
        run('objcopy', '-O', 'elf32-i386', exe, work/name)
        for path in (exe, work/name):
            run('objcopy', '-O', 'binary', '-j', '.text', path, str(path)+'.text')
        require((work/(name+'.elf.text')).read_bytes() == (work/(name+'.text')).read_bytes(),
                'loaded text differs')
        images[name] = digest((work/name).read_bytes())
    require(images == IMAGES, 'image drift')
    return images, layout


def boot(qemu, image, board, target):
    cmd = [qemu, '-machine', board, '-accel', 'tcg,thread=single', '-cpu', 'qemu64',
           '-smp', '1', '-m', '64M', '-nodefaults', '-no-reboot', '-display', 'none',
           '-serial', 'none', '-monitor', 'none', '-kernel', image,
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=4', '-debugcon', 'file:' + target.name]
    result = subprocess.run(cmd, cwd=target.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stdout and not result.stderr,
            f'guest {image.name} {board} exit {result.returncode}, {result.stderr[:160]!r}')

def expected(name, layout):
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
    require(layout['bsp']+128 <= control <= layout['top']-56 and control % 16 == 8 and
            layout['top'] <= layout['stacks'] and layout['stacks'] % 4096 == 0, 'BSP layout')
    require(all(96 < d <= selector.SIZE-128 and d % 16 == 8 for d in depths), 'task frame layout')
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
    if name == 'overlap':
        tested, argument = 64, table[1]+4096
    else:
        for n in range(COUNT):
            turn, pos = divmod(n, len(IDS))
            task = IDS[pos]
            generation = turn+2
            ticket = token(task, 0, generation)
            ready[task-1] = ticket
            if n == len(IDS) and name in ('stale', 'foreign'):
                tested = token(task, 0, generation-1) if name == 'stale' else ticket
                argument = int(name == 'foreign')
                break
            row = 4*(task-1)
            last, selected = table[row+2:row+4]
            peak = max(peak, last-selected)
            table[256] = peak
            level = (task+turn) % 4
            saved = last - depths[level]
            local = last - sizes['task_body']
            marker[task] = ((marker[task] ^ ticket)*0x100000001b3 + 0x9e3779b97f4a7c15) & MAX
            old, result, action, finished = selected, generation+1, 3, 1
            refuse = n == len(IDS) and name in ('old-sp', 'alignment')
            if refuse:
                tested, argument = ticket, saved - (8 if name == 'alignment' else 0)
                old -= 16 if name == 'old-sp' else 0
                result = finished = 0
            elif turn+1 == ROUNDS:
                old, result, action = 0, 0, 128
                ready[task-1] = (ticket ^ 65536) | 128
            else:
                table[row], table[row+3] = result, saved
                ready[task-1] = ticket ^ 65536
            trace.extend([ticket, selected, control, saved, local, marker[task], turn+1,
                          old, result, action, finished, ready[task-1], peak, level])
            trace.extend(frame(0, ticket))
            trace.extend(frame(task, ticket))
            trace.extend(values(0, ticket))
            # The task's previous call returns now. Pristine entries have no prior call.
            trace.extend(values(task, token(task, 0, generation-1)) if turn else [0]*6)
            if refuse:
                break
    total = len(trace)//40
    status = 0x444f4e45 if name == 'normal' else 0x46555345
    record = [CASES.index(name), status, total, 0, tested, argument, 0, len(IDS)*(1+total)]
    record += ready + table + trace + [0]*(40*(COUNT-total))
    resumed = max(0, total-len(IDS))
    stats = dict(round_trips=total, switches=total*2, resumed_tasks=resumed,
                 returned_frames=total+resumed, sampled_peak=peak,
                 retirements=len(IDS) if name == 'normal' else 0)
    return struct.pack(f'<{WORDS}Q', *record), stats, depths


def verify(raw, model):
    if raw != model:
        require(len(raw) == len(model), 'capture length')
        index = next(i for i, (a, b) in enumerate(zip(raw, model)) if a != b)
        raise ValueError(f'unexpected byte {index} in observation word {index//8}')


def controls(raw, model):
    def reject(changed):
        try:
            verify(changed, model)
        except ValueError:
            return
        raise ValueError('modified observation accepted')

    reject(raw[:-1])
    reject(raw+b'\0')
    for word in range(WORDS):
        changed = bytearray(raw)
        changed[8*word] ^= 1
        reject(changed)
    return WORDS+2


def campaign(compiler, switch_object, ready, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == selector.COMPILER, 'kernel compiler')
    require(digest(qemu.read_bytes()) == QEMU, 'QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = [switch_object, ready, selector.SOURCE, update.SOURCE,
             FIXTURE/'start.S', FIXTURE/'start.ld', FIXTURE/'observe.c']
    sources = [path.read_bytes() for path in paths]
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    files = {'summary.json'}
    combined = bytearray()
    cases = [(name, board, i) for name in CASES for board in ('pc', 'q35')
             for i in range(repeats if name == 'normal' else 1)]
    if packed:
        require(not archive.is_symlink() and not pack, 'archive path')
        size = len(cases)*WORDS*8
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=size+1)
        require(len(data) == size and decoder.eof and not decoder.unused_data, 'archive size or tail')
        files.add(archive.name)
    observations = []
    negatives = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        images, layout = build(work, compiler, sources)
        for index, (name, board, i) in enumerate(cases):
            path = output/f'{name}-{board}-{i:02}.bin'
            if not replay:
                boot(qemu, work/name, board, path)
            if packed:
                start = index*WORDS*8
                raw = data[start:start+WORDS*8]
            else:
                require(not path.is_symlink() and path.is_file(), 'missing capture')
                files.add(path.name)
                raw = path.read_bytes()
            model, stats, depths = expected(name, layout)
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
    summary = dict(schema='heptakernel.x86-cooperative-guest.v1', full_linux_acceptance='HOLD',
                   scope='single BSP, interrupts disabled, three retained task stacks, PC and Q35 TCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout, saved_depths=depths,
                   capture_bytes=WORDS*8, modified_captures_refused=negatives,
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
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path, help='store verified raw bytes in a new directory')
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.switch_object, args.ready_source,
             args.qemu.resolve(strict=True), args.output.resolve(), args.repeats, args.replay, args.pack)
