#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and run the four-CPU stack pool using HIA notifications delivered before task entry or after parking."""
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
import test_x86_pool_dispatch as dispatch
import test_x86_pool_notify as notification
import test_x86_smp_pool_wait as prior
import test_x86_smp_pool_dispatch as previous
from test_x86_smp_stack_pool import (
    CPUS, CPU_WORDS, POOL_WORDS, SIZE, ROUNDS, OBSERVER, FIXTURE, SYNC, PRIMITIVE, FLAGS,
    QEMU, SAVED, alias, check_binding, selector, update, stack_pool, digest, boot,
    composition, text_bytes, require, run, expected, verify, token,
)

NOTIFIER = HERE/'fixtures/x86_pool_notify/notify.inc.c'
ROUNDS_SOURCE = prior.ROUNDS_SOURCE
CASES = ('race',)
IMAGES = {'race': '3b9b57157e6ac8d1d249d460721efdb7f78995b9f2b48f9a7f63e37a1c0abb0e'}


def observer(original, dispatch_loop, notify_loop, rounds):
    """Subscribe before task entry and record the ready word from inside the task."""
    source = prior.observer(original, dispatch_loop, notify_loop, rounds)
    before = b'        CHECK(visit == n && slot(id)[7+id] == key && id_of(key) == id);'
    after = b"""        word active = slot(id)[7+id];
        if (!n)
            final_state.retained[16*(CPU*ROUNDS+current)+11] = active;
        CHECK(visit == n && (active & ~UINT64_C(255)) == key && id_of(key) == id);"""
    require(source.count(before) == 1, 'task observation')
    source = source.replace(before, after)
    before = b'        visit = n;'
    require(source.count(before) == 1, 'pre-switch subscription')
    source = source.replace(before, b'        if (!n) subscribe(e, key, witness);\n'+before)
    before = b'control_sp == row->control && p[7+id] == key'
    require(source.count(before) == 1, 'controller observation')
    return source.replace(before, b'control_sp == row->control && (p[7+id] & ~UINT64_C(255)) == key')


def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    joined = dispatch.compose(sources[11], sources[10], *sources[1:4])
    require(digest(joined) == dispatch.PROGRAM, 'dispatch program')
    events = notification.compose(sources[13], sources[11], sources[10], *sources[1:4])
    require(digest(events) == notification.PROGRAM, 'notification program')
    modules = (
        (sources[10], 'pool', stack_pool.OBJECT, ('reserve', 'activate', 'owner_done',
                                                  'peer_done', 'release_slot', 'cancel_slot')),
        (joined, 'dispatch', dispatch.OBJECT, ('dispatch', 'suspend', 'retire')),
        (events, 'notify', notification.OBJECT, ('subscribe_event', 'notify_event', 'park_task')),
    )
    objects = []
    for source, name, expected_hash, symbols in modules:
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift ' + name)
        objects.append(alias(work, name, raw, expected_hash, symbols))
    harness = observer(sources[6], sources[12], sources[14], sources[15])
    for source, file in zip(sources[4:6]+[harness], ('start.S', 'start.ld', 'observe.c'), strict=True):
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
        require(frame == dict(inspect_slot=16, signal_task=112, subscribe=64, wait_cycle=96,
                              measured_switch=64, execute=176, yield_level=192, task_body=112,
                              guest=144 if cpu == 1 else 160), 'observer stack layout')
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
        calls = run('objdump', '-d', '-M', 'intel', exe).decode()
        for operation in ('dispatch', 'retire', 'subscribe_event', 'notify_event', 'park_task'):
            require(len(re.findall(r'call +[0-9a-f]+ <'+operation+r'>', calls)) >= CPUS,
                    'controller dispatch calls')
        require(' <owner_done>' not in '\n'.join(line for line in calls.splitlines() if 'call ' in line),
                'controller bypassed dispatch retirement')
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


def notify_model(raw, layout):
    """Reconstruct each subscription and all valid peer notification observations."""
    model, stats = expected(raw, 'race', layout)
    # In this workload every second controller is a designated peer
    # and does not attempt to reserve. The zero lease is intentional.
    stats['peer_turns'] = stats.pop('denials')
    stats.update(before_entry=0, after_park=0, concurrent=0, racing_queued=0,
                 racing_delivered=0, crossed_transition=0)
    tail = [0]*2048
    for r in range(ROUNDS):
        for task in (1, 2):
            cpu = 2*(task-1)+(r & 1)
            peer = cpu ^ 1
            key = token(task, cpu, 2+2*r)
            pos = 4616+cpu*CPU_WORDS+24+104*r
            require(struct.unpack_from('<Q', raw, pos*8)[0] == key, 'paired reservation order')
            kind = 1+((r//2+task) & 1)
            order = (r+task) % 3
            incoming, = struct.unpack_from('<Q', model, (pos+25)*8)
            saved, = struct.unpack_from('<Q', model, (pos+27)*8)
            tag = key | (kind*4)
            future = key+(1 << 24)
            idle = key & ~0xff0000
            pending = tag | 16
            parked = (tag & ~0xff0000) | 32
            begin = 16*(cpu*ROUNDS+r)
            end = 16*(peer*ROUNDS+r)
            task_ready = pending if order == 0 else tag
            initial = parked if order == 1 else 0
            tail[begin:begin+16] = [1, kind, order, key, incoming, saved, tag, tag,
                                    future, task_ready, idle, task_ready, initial, 0, 0, 1]
            if order == 0:
                result, before, after = 1, tag, pending
                stats['before_entry'] += 1
            elif order == 1:
                result, before, after = 2, parked, idle
                stats['after_park'] += 1
            else:
                stats['concurrent'] += 1
                result, = struct.unpack_from('<Q', raw, SIZE-16384+(end+4)*8)
                before, after = struct.unpack_from('<QQ', raw, SIZE-16384+(end+8)*8)
                allowed = {(1, tag, pending), (1, tag, idle), (2, tag, idle), (2, parked, idle)}
                require((result, before, after) in allowed, 'impossible concurrent event ordering')
                stats['racing_queued' if result == 1 else 'racing_delivered'] += 1
                stats['crossed_transition'] += int(before == tag and after == idle)
            tail[end:end+16] = [2, kind, order, tag, result, 0, 0, 0,
                                before, after, 0, 0, 0, 0, 0, 1]
    return model[:-16384]+struct.pack('<2048Q', *tail), stats


def controls(raw, model, layout):
    def reject(changed, rebuild=False):
        try:
            verify(changed, notify_model(changed, layout)[0] if rebuild else model)
        except ValueError:
            return
        raise ValueError('modified event observation accepted')

    reject(raw[:-1])
    reject(raw+b'\0')
    changed = bytearray(raw)
    for offset in range(0, SIZE, 8):
        changed[offset] ^= 1
        reject(changed)
        changed[offset] ^= 1
    # CPU 3 signals CPU 2 concurrently in round zero. Challenge
    # impossible state sequences and mismatched delivery status.
    key = token(2, 2, 2)
    tag = key | 4
    parked = (tag & ~0xff0000) | 32
    idle = key & ~0xff0000
    offset = SIZE-16384 + 8*(16*3*ROUNDS)
    for result, before, after in ((1, parked, idle), (2, tag, tag | 16), (2, parked, tag),
                                  (1, tag ^ 12, idle), (0, tag, idle)):
        struct.pack_into('<Q', changed, offset+32, result)
        struct.pack_into('<QQ', changed, offset+64, before, after)
        reject(changed, True)
    return SIZE//8+7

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
             stack_pool.SOURCE, dispatch.SOURCE, previous.FRAGMENT, notification.SOURCE,
             NOTIFIER, ROUNDS_SOURCE]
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
            model, stats = notify_model(raw, layout)
            verify(raw, model)
            if pack:
                combined.extend(raw)
            if not i and board == 'pc':
                negatives += controls(raw, model, layout)
            observations.append(dict(case=name, board=board, file=path.name, sha256=digest(raw), **stats))
        require(all(digest((work/name).read_bytes()) == expected_hash
                    for name, expected_hash in images.items()), 'image changed')
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'input drift')
    totals = {metric: sum(item[metric] for item in observations)
              for metric in ('switches', 'reservations', 'peer_turns', 'retirements', 'releases',
                             'old_release_refusals', 'owner_changes', 'before_entry', 'after_park',
                             'concurrent', 'racing_queued', 'racing_delivered', 'crossed_transition')}
    summary = dict(schema='heptakernel.x86-smp-pool-notify.v1', full_linux_acceptance='HOLD',
                   scope='four alternating fixed controllers, IF clear, paired event and park, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[424, 616, 808, 1000], rounds=ROUNDS,
                   pool_object_sha256=stack_pool.OBJECT, dispatch_object_sha256=dispatch.OBJECT,
                   dispatch_program_sha256=dispatch.PROGRAM, notify_program_sha256=notification.PROGRAM,
                   notify_object_sha256=notification.OBJECT,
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
