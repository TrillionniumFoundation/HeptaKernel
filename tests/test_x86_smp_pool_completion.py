#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and run the four-CPU stack pool using counted completion versus PIT deadline arbitration on paired task slots."""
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
import test_x86_pool_deadline as deadline
import test_x86_pool_completion as arbiter
import test_x86_counted_completion as credits
import test_x86_pool_wait as waiting
import test_x86_smp_pool_wait as prior
import test_x86_smp_pool_dispatch as previous
from test_x86_smp_stack_pool import (
    CPUS, CPU_WORDS, POOL_WORDS, SIZE, ROUNDS, OBSERVER, FIXTURE, SYNC, PRIMITIVE, FLAGS,
    QEMU, SAVED, alias, check_binding, selector, update, stack_pool, digest, boot,
    composition, text_bytes, require, run, expected, verify, token,
)

TIMER = HERE/'fixtures/x86_pool_completion/complete.inc.c'
ROUNDS_SOURCE = prior.ROUNDS_SOURCE
CASES = ('race',)
MAX = (1 << 64)-1
IMAGES = {'race': '8d73bbc3ac654758b46192d59856295e87cbcb72b713f7fd19057a7e45208c86'}


def observer(original, dispatch_loop, timer_loop, rounds):
    """Keep CPU 1 as sole clock controller and start close to a 64-bit clock wrap."""
    require(rounds.count(b'(CPU & 1) == (r & 1)') == 1, 'paired role assignment')
    rounds = rounds.replace(b'(CPU & 1) == (r & 1)', b'(CPU & 1) == 0')
    source = prior.observer(original, dispatch_loop, timer_loop, rounds)
    require(source.count(b'word record[3];') == source.count(b'pool[1] = 4;') == 1,
            'controller record and header')
    source = source.replace(b'word record[3];', b'word record[4];')
    return source.replace(b'pool[1] = 4;', b'pool[1] = 4;\n        pool[2] = UINT64_MAX-2;')


def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    joined = dispatch.compose(sources[11], sources[10], *sources[1:4])
    require(digest(joined) == dispatch.PROGRAM, 'dispatch program')
    timer = deadline.compose(sources[13], sources[16], sources[17], sources[11],
                             sources[10], *sources[1:4])
    require(digest(timer) == deadline.PROGRAM, 'deadline program')
    combined = arbiter.compose(sources[18], sources[19], sources[13], sources[16], sources[17],
                               sources[11], sources[10], *sources[1:4])
    require(digest(combined) == arbiter.PROGRAM, 'completion timer arbiter')
    modules = (
        (sources[10], 'pool', stack_pool.OBJECT, ('reserve', 'activate', 'owner_done',
                                                  'peer_done', 'release_slot', 'cancel_slot')),
        (joined, 'dispatch', dispatch.OBJECT, ('dispatch', 'suspend', 'retire')),
        (timer, 'timer', deadline.OBJECT, ('deadline_arm', 'deadline_fire', 'pit_tick', 'deadline_wait')),
        (combined, 'arbiter', arbiter.OBJECT, ('completion_open', 'completion_arm',
                                               'completion_resolve', 'completion_post')),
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
        if cpu % 2 == 0:
            reference = dict(inspect_slot=16, wait_cycle=112, measured_switch=64, execute=176,
                             yield_level=192, task_body=112, guest=176 if cpu == 0 else 160)
        else:
            reference = dict(signal_task=96, measured_switch=64, guest=160 if cpu == 1 else 144)
        require(frame == reference, 'observer stack layout')
    instructions = run('objdump', '-d', '-M', 'intel', objects[-2]).decode()
    require(re.findall(r'\b(in|out) +(al,dx|dx,al)', instructions)
            == [('in', 'al,dx')]+[('out', 'dx,al')]*4+[('in', 'al,dx'), ('out', 'dx,al')],
            'PIT gate, programming, sample and restore instructions')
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
        for operation in ('dispatch', 'retire', 'completion_open', 'pit_tick',
                          'completion_arm', 'completion_post', 'completion_resolve'):
            require(len(re.findall(r'call +[0-9a-f]+ <'+operation+r'>', calls)) >= 1,
                    'controller dispatch calls')
        require(not re.search(r'call +[0-9a-f]+ <deadline_(arm|fire|wait)>', calls),
                'timer-only wake bypass')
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


def winner_model(raw, layout):
    """Require an exact correlation between credit, winner, arm generation and final count."""
    require(len(raw) == SIZE, 'observation size')
    for cpu in range(CPUS):
        for r in range(ROUNDS):
            index = 4616+cpu*CPU_WORDS+24+104*r
            lease = 0 if cpu % 2 else token(cpu//2+1, cpu, 2+2*r)
            require(struct.unpack_from('<Q', raw, index*8)[0] == lease, 'timer roles')
    model, stats = expected(raw, 'race', layout)
    stats['peer_turns'] = stats.pop('denials')
    tail = [0]*2048
    low_samples = []
    clock = MAX-2
    stats.update(credits=0, timeouts=0, races=0)
    result = bytearray(model)
    for r in range(ROUNDS):
        mode = r % 6
        due = (clock+1) & MAX
        pulse = mode in (1, 2, 5)
        final = due if pulse else clock
        for task, cpu in ((1, 0), (2, 2)):
            key = token(task, cpu, 2+2*r)
            future = key+(1 << 24)
            idle = key & ~0xff0000
            begin = 16*(cpu*ROUNDS+r)
            end = begin+16*ROUNDS
            initial = 2 if mode == 0 else credits.ALL if mode == 3 else 0
            posted = 0
            timeout = mode == 2
            if mode == 5:
                posted, = struct.unpack_from('<Q', raw, SIZE-16384+(begin+10)*8)
                require(posted in (key, 1), 'unknown concurrent post')
                timeout = posted == 1
                stats['races'] += 1
            status = key | (2 if timeout else 1)
            remaining = credits.ALL if mode == 3 else int(mode == 0 or timeout)
            stats['timeouts' if timeout else 'credits'] += 1
            tail[begin:begin+16] = [1, key, clock, mode, key >> 24, initial, future, key,
                                    due, idle | 1, posted, remaining, 0, key, final, 1]
            samples = 0
            if cpu == 0 and pulse:
                samples, = struct.unpack_from('<Q', raw, SIZE-16384+(end+7)*8)
                require(0 < samples < 262144, 'invalid PIT observation')
                low_samples.append(samples)
            signal = key if mode in (1, 4) else 0
            late = int(mode == 2)
            tail[end:end+16] = [2, key, clock, mode, key, due, 0, samples,
                                signal, late, status, final, idle, 0, 0, 1]
            cell = 4616+CPUS*CPU_WORDS+128+4*(task-1)
            struct.pack_into('<4Q', result, cell*8, key >> 24, remaining, 0, key)
        clock = final
    struct.pack_into('<Q', result, (4616+CPUS*CPU_WORDS+2)*8, clock)
    result[-16384:] = struct.pack('<2048Q', *tail)
    stats.update(pit_ticks=len(low_samples), minimum_samples=min(low_samples),
                 maximum_samples=max(low_samples), final_clock=clock)
    return bytes(result), stats


def controls(raw, model, layout):
    def reject(changed, rebuild=False):
        try:
            verify(changed, winner_model(changed, layout)[0] if rebuild else model)
        except ValueError:
            return
        raise ValueError('modified timer capture accepted')

    reject(raw[:-1])
    reject(raw+b'\0')
    changed = bytearray(raw)
    for offset in range(0, SIZE, 8):
        changed[offset] ^= 1
        reject(changed)
        changed[offset] ^= 1
    # A concurrent sender getting the pending ticket means the credit
    # won. A sender returning 1 requires a prior timeout withdrawal.
    for cpu, turn, field, bad in ((1, 1, 7, 0), (1, 1, 7, 262144),
                                  (0, 5, 10, MAX), (0, 5, 10, 0), (1, 5, 10, 0)):
        changed = bytearray(raw)
        offset = 16*(cpu*ROUNDS+turn)+field
        struct.pack_into('<Q', changed, SIZE-16384+8*offset, bad)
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
             stack_pool.SOURCE, dispatch.SOURCE, previous.FRAGMENT, deadline.SOURCE,
             TIMER, ROUNDS_SOURCE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             arbiter.SOURCE, credits.SOURCE]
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
            model, stats = winner_model(raw, layout)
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
                             'old_release_refusals', 'owner_changes', 'pit_ticks', 'credits',
                             'timeouts', 'races')}
    summary = dict(schema='heptakernel.x86-smp-pool-completion.v1', full_linux_acceptance='HOLD',
                   scope='four fixed controllers, IF clear, PIT channel 2 and counted completions, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[424, 616, 808, 1000], rounds=ROUNDS,
                   pool_object_sha256=stack_pool.OBJECT, dispatch_object_sha256=dispatch.OBJECT,
                   dispatch_program_sha256=dispatch.PROGRAM, deadline_program_sha256=deadline.PROGRAM,
                   deadline_object_sha256=deadline.OBJECT, arbiter_object_sha256=arbiter.OBJECT,
                   arbiter_program_sha256=arbiter.PROGRAM,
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
