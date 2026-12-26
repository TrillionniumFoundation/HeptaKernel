#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run four competing CPU controllers on two generation-tagged task stack slots."""
import argparse
import json
import lzma
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_cooperative_guest import (
    MAX, PRIMITIVE, QEMU, SAVED, FLAGS, alias, check_binding,
    digest, require, run, selector, token, update,
)
from test_x86_smp_cooperative import FIXTURE, SYNC, boot, composition, text_bytes
import test_x86_stack_pool as stack_pool

OBSERVER = HERE/'fixtures/x86_smp_stack_pool/observe.c'
CPUS = 4
ROUNDS = 24
CASES = ('race', 'cancellation', 'exhausted', 'retained')
CPU_WORDS = 24 + ROUNDS*104
POOL_WORDS = 512 + 2*4096
WORDS = 4616 + CPUS*CPU_WORDS + POOL_WORDS + 2048
SIZE = WORDS*8
IMAGES = {
    'race': '0acecef95513efcb0b67a6cd0f628038963fba434d3c2346a66fd05f8953a36f',
    'cancellation': '8584b65b49952bab4bac2a7c49dece411f5acda38ae8725fc0422d7a5e71acf7',
    'exhausted': '5e269482f8ffc99983b430a2256c7e18d75c03fc805bd55cf496148be7e78e21',
    'retained': 'e1e380f12158bc1a79de66a4b0da7ca678afb8d3bca6bb33a35291116f583cfc',
}
RETAINED = '976fdcf20903182d06aacdb1cf33faf9967640cb9d5e665d7598114bbb4f6faf'


def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    modules = (
        ('ready', selector.READY_OBJECT, ('ready_create', 'ready_wake', 'ready_take', 'ready_finish')),
        ('selector', selector.SELECTOR_OBJECT, ('stack_choose', 'stack_inspect')),
        ('update', update.OBJECT, ('stack_init', 'stack_save')),
        ('pool', stack_pool.OBJECT, ('reserve', 'activate', 'owner_done', 'peer_done',
                                     'release_slot', 'cancel_slot')),
    )
    objects = []
    for source, (name, expected, symbols) in zip(sources[1:4]+sources[10:], modules, strict=True):
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift ' + name)
        objects.append(alias(work, name, raw, expected, symbols))
    for source, file in zip(sources[4:7], ('start.S', 'start.ld', 'observe.c'), strict=True):
        (work/file).write_bytes(source)
    program = composition(*sources[7:10])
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
    for cpu, frame in enumerate(frames):
        require(frame == dict(inspect_slot=16, measured_switch=64, execute=144,
                              yield_level=192, task_body=112, guest=160 if cpu == 1 else 144),
                'observer stack layout')
    run('gcc', *FLAGS, '-ffreestanding', '-mgeneral-regs-only', '-DFINAL_STATE',
        '-c', 'observe.c', '-o', 'final.o', cwd=work)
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
        run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', *workers, 'final.o', *objects,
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
                                   pool=symbols['pool'], top=symbols['controllers_low'] + (cpu+1)*65536,
                                   frame_bytes=frames[cpu]))
        for cpu in range(CPUS):
            require(symbols[f'capture_{cpu}'] == 0x400000+(4616+cpu*CPU_WORDS)*8 and
                    symbols['pool'] == layout[cpu]['pool'], 'capture or task address drift')
    require(images == IMAGES, 'guest image drift')
    require(symbols['final_state'] == 0x400000+(4616+CPUS*CPU_WORDS)*8, 'final snapshot')
    require(len({item['pc'] for item in layout}) == CPUS, 'shared switch observer')
    pool = layout[0]['pool']
    require(pool % 4096 == 0 and layout[-1]['top'] <= pool and
            pool+POOL_WORDS*8 <= 0x600000, 'task stack mapping')
    return images, layout, digest(program)


def fence(task, i):
    return 0x65193d0000000000 ^ (task << 24) ^ i


def slot_start(task):
    return 512+(task-1)*4096


def expected(raw, name, layout):
    """Only the identity of each winning CPU per available slot is nondeterministic."""
    require(len(raw) == SIZE, 'observation size')
    pool = [0]*POOL_WORDS
    pool[:2] = [layout[0]['top']-65536, CPUS]
    for task in (1, 2):
        start = slot_start(task)
        for i in (*range(512, 1024), *range(3072, 4096)):
            pool[start+i] = fence(task, i)
    if name == 'exhausted':
        pool[512] = pool[512+8] = stack_pool.stopped(1, stack_pool.MAX_GEN-1)

    words = [0]*4616
    records = []
    for cpu in range(CPUS):
        words[136+cpu] = 1
        words[144+8*cpu] = 4*ROUNDS
        words[4608+cpu] = cpu+1
        records.append([CASES.index(name), cpu, cpu+1, ROUNDS, 0, 0, 0, 1]
                       + [fence(64+cpu, i) for i in range(16)])
    retained = [0]*2048
    last = {task: (0, 0) for task in (1, 2)}
    totals = dict(reservations=0, cancellations=0, retirements=0, releases=0,
                  old_release_refusals=0, owner_changes=0, switches=0)
    for r in range(ROUNDS):
        free = {2} if name == 'exhausted' or (name == 'retained' and r) else {1, 2}
        workers = {}
        events = [[0]*104 for _ in range(CPUS)]
        for cpu, event in enumerate(events):
            event[16:20] = range(4*r+1, 4*r+5)
            event[20] = layout[cpu]['top']-72
            offset = 4616+cpu*CPU_WORDS+24+r*104
            observed, = struct.unpack_from('<Q', raw, 8*offset)
            if observed:
                task = (observed >> 8) & 255
                require(task in free and task not in workers, 'invalid or duplicate reservation')
                workers[task] = cpu
        require(workers.keys() == free, 'available slot was skipped')
        if name == 'retained' and not r:
            require(workers[1] == 0, 'missing retained control')
        for task, cpu in workers.items():
            start = slot_start(task)
            ready, row, peak = start+7+task, start+72+4*(task-1), start+328+cpu
            worker = layout[cpu]
            base = worker['pool'] + (start+1024)*8
            top = base + selector.SIZE
            prior, previous_end = last[task]
            generation = (pool[ready] >> 24)+1 if prior else 2
            lease = token(task, cpu, generation)
            event = events[cpu]
            peer = events[cpu ^ 1]
            event[:4] = [lease, prior, previous_end, lease | 1]
            event[21], event[23] = 1, pool[ready]
            peer[8] = lease
            records[cpu][5] += 1
            totals['reservations'] += 1
            if prior and (prior >> 16) & 255 != cpu+1:
                totals['owner_changes'] += 1
            if name == 'cancellation' and task == 1 and not r % 2:
                pool[start] = pool[ready] = stack_pool.stopped(task, generation)
                event[7] = base
                totals['cancellations'] += 1
                last[task] = lease, 0
                continue
            saved, terminal, final_frame, marker = dispatch(worker, cpu, event, task, r,
                                                             lease, top, generation, pool, peak)
            records[cpu][6] += 4
            totals['switches'] += 4
            totals['retirements'] += 1
            peer[9] = terminal
            retired = pool[ready] = stack_pool.stopped(task, generation+1)
            if name == 'retained' and task == 1:
                # Fixed CPU and first lease have reproducible inactive frame bytes.
                snapshot = raw[-16384:]
                require(digest(snapshot) == RETAINED, 'unacknowledged stack fingerprint')
                retained = list(struct.unpack('<2048Q', snapshot))
                require(retained[:16] == [fence(1, 1024+i) for i in range(16)], 'retained guard')
                require(retained[-14:-11] == [task, marker, 2], 'retained local witness')
                sp = (saved-base)//8
                require(retained[sp:sp+7] == final_frame, 'retained suspended task')
                pool[start:start+2] = [lease | 4, terminal]
                pool[row:row+4] = [generation+1, base, top, event[27]]
                pool[start+1024:start+3072] = retained
                peer[22] = 1
                continue
            pool[start] = retired
            peer[10:12] = [terminal, base]
            peer[22] = 3 + bool(previous_end)
            totals['old_release_refusals'] += bool(previous_end)
            totals['releases'] += 1
            last[task] = lease, terminal
        for record, event in zip(records, events, strict=True):
            record.extend(event)
    for record in records:
        require(len(record) == CPU_WORDS, 'worker report size')
        words.extend(record)
    words.extend(pool)
    words.extend(retained)
    totals['wins'] = [record[5] for record in records]
    totals['denials'] = ROUNDS*CPUS-totals['reservations']
    totals['retained_stacks'] = int(name == 'retained')
    return struct.pack(f'<{WORDS}Q', *words), totals


def dispatch(worker, cpu, event, task, r, lease, top, generation, pool, peak):
    """Reconstruct both visits, the incoming and outgoing frames and all live sentinels."""
    def values(owner, ticket):
        return [0xac31000000000000 ^ (owner << 48) ^ ticket ^ lane for lane in range(1, 7)]

    def frame(owner, ticket):
        registers = values(owner, ticket)
        return [registers[int(i)] for i in worker['lanes']] + [worker['pc']]

    sizes = worker['frame_bytes']
    switch = sizes['measured_switch'] + 56
    control = worker['top'] - sizes['guest'] - sizes['execute'] - switch
    require(worker['top']-65536+128 <= control <= worker['top']-56 and control % 16 == 8,
            'controller frame')
    local = top - sizes['task_body']
    marker = 0x123456789abcdef0 ^ lease
    selected = event[4] = top-64
    for turn in range(2):
        key = token(task, cpu, generation+turn)
        depth = (task+r+turn) % 4
        saved = local - (depth+1)*sizes['yield_level'] - switch
        require(top-selector.SIZE+128 <= saved <= top-56 and saved % 16 == 8,
                'inactive task frame')
        pool[peak] = max(pool[peak], top-selected)
        marker = ((marker ^ key)*0x100000001b3 + 0x9e3779b97f4a7c15) & MAX
        if turn:
            old, result, action = 0, 0, 128
            after = stack_pool.stopped(task, generation+1)
        else:
            old, result, action = selected, generation+1, 3
            after = (generation << 24) | (task << 8)
        item = [key, selected, control, saved, local, marker, turn+1,
                old, result, action, 1, after, pool[peak], depth]
        task_frame = frame(task, key)
        item += frame(0, key) + task_frame + values(0, key)
        item += values(task, lease) if turn else [0]*6
        event[24+40*turn:64+40*turn] = item
        event[21] += 1
        selected = saved
    event[5:7] = [key, key]
    return saved, key, task_frame, marker


def verify(raw, model):
    require(raw == model, 'different raw CPU, task, table, rendezvous or guard observation')


def controls(raw, model, name, layout):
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
    # Re-run winner decoding itself on a duplicate, a missing lease,
    # a wrong CPU tag, an impossible generation and a crossed slot.
    positions = [8*(4616+cpu*CPU_WORDS+24) for cpu in range(CPUS)]
    leases = [struct.unpack_from('<Q', raw, pos)[0] for pos in positions]
    first = next(i for i, lease in enumerate(leases) if lease)
    loser = leases.index(0)
    lease = leases[first]
    for who, changed in [(loser, lease), (first, 0), (first, lease ^ 65536),
                         (first, lease + (1 << 24)), (first, lease ^ 768)]:
        mutated = bytearray(raw)
        struct.pack_into('<Q', mutated, positions[who], changed)
        try:
            verify(mutated, expected(mutated, name, layout)[0])
        except ValueError:
            continue
        raise ValueError('changed lease accepted')
    return WORDS+7



def campaign(compiler, switch_object, source_dir, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == selector.COMPILER, 'kernel compiler')
    require(digest(qemu.read_bytes()) == QEMU, 'QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = [switch_object, source_dir/'x86_ready_set_v1.hepta', selector.SOURCE, update.SOURCE,
             FIXTURE/'start.S', FIXTURE/'start.ld', OBSERVER, FIXTURE/'rendezvous.inc.hepta',
             source_dir/'x86_smp_workers_v1.inc.hepta', source_dir/'x86_smp_ready_v1.inc.hepta',
             stack_pool.SOURCE]
    sources = [path.read_bytes() for path in paths]
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    files = {'summary.json'}
    combined = bytearray()
    cases = [(name, board, i) for name in CASES for board in ('pc', 'q35')
             for i in range(repeats if name == 'race' else 1)]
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
            model, stats = expected(raw, name, layout)
            verify(raw, model)
            if pack:
                combined.extend(raw)
            if not i and board == 'pc':
                negatives += controls(raw, model, name, layout)
            observations.append(dict(case=name, board=board, file=path.name, sha256=digest(raw), **stats))
        require(all(digest((work/name).read_bytes()) == expected_hash
                    for name, expected_hash in images.items()), 'image changed')
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'input drift')
    totals = {metric: sum(item[metric] for item in observations)
              for metric in ('switches', 'reservations', 'denials', 'cancellations', 'retirements',
                             'releases', 'old_release_refusals', 'owner_changes', 'retained_stacks')}
    summary = dict(schema='heptakernel.x86-smp-stack-pool.v1', full_linux_acceptance='HOLD',
                   scope='four fixed CPUs, IF clear, two competing pool slots, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[424, 616, 808, 1000], rounds=ROUNDS,
                   pool_object_sha256=stack_pool.OBJECT, retained_body_sha256=RETAINED,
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
