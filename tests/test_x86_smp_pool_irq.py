#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and run the four-CPU stack pool using an IRQ0 callback on the BSP to wake an AP task."""
import argparse
import json
import lzma
from pathlib import Path
import re
import struct
import subprocess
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
    QEMU, SAVED, alias, check_binding, selector, update, stack_pool, digest,
    composition, text_bytes, require, run, expected, verify, token,
)

import compose_x86_pool_irq as irq
TIMER = HERE/'fixtures/x86_pool_irq/irq.inc.c'
PROGRAM = 'b92c3ea68a06a34820436a836611ec1b47f507a1f4a448e01b4ea0cf3a7806f6'
OBJECT = '7cdc243a870c92b3749f40454c9fe49fb76383e146f48294687e51704829483c'
GATE = '8f4f2df9e83a47f5d5dd3e072baeb5853b0c9445bb3a337637e3b5a7d38dc082'
ROUNDS_SOURCE = prior.ROUNDS_SOURCE
CASES = ('race',)
IMAGES = {'race': '8f27aef37310d1bf02974d57bd275c244f838a2e21e3f2be5a96543ac3f5bc35'}


def observer(original, dispatch_loop, timer_loop, rounds):
    """BSP and CPU 3 signal AP tasks 1 and 2, respectively."""
    require(rounds.count(b'(CPU & 1) == (r & 1)') == 1, 'paired role assignment')
    rounds = rounds.replace(b'(CPU & 1) == (r & 1)', b'CPU == 1 || CPU == 2')
    source = prior.observer(original, dispatch_loop, timer_loop, rounds)
    require(source.count(b'word record[3];') == 1, 'controller record')
    return source.replace(b'word record[3];', b'word record[4];')


def boot(qemu, image, board, target):
    cmd = [qemu, '-machine', board, '-accel', 'tcg,thread=multi', '-cpu', 'qemu64',
           '-smp', '4', '-m', '64M', '-nodefaults', '-no-reboot', '-display', 'none',
           '-serial', 'none', '-monitor', 'none', '-kernel', image,
           '-d', 'int', '-D', target.name+'.interrupts',
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=4', '-debugcon', 'file:' + target.name]
    result = subprocess.run(cmd, cwd=target.parent, capture_output=True, timeout=60)
    require(result.returncode == 33 and not result.stdout and not result.stderr,
            f'guest {image.name} {board} exit {result.returncode}, {result.stderr[:160]!r}')


def stack_bound(obj, frames):
    """Follow direct calls from the IRQ callback through all reachable HIA frames."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(irq_callback|irq_wait)>:', body, re.M)}
    stack, children = {}, {}
    for i, (offset, op) in enumerate(code):
        if op == 'push rbp':
            require(code[i+1][1] == 'mov rbp,rsp' and code[i+2][1].startswith('sub rsp,0x'),
                    'native frame shape')
            fn = offset
            stack[fn] = int(code[i+2][1].split(',')[1], 16)+16
            children[fn] = []
        if op.startswith('call '):
            children[fn].append(int(op.split()[1], 16))
    require(len(stack) == 47 and children[addresses['irq_wait']] == [0], 'HIA function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    saved = frames[0]['guest']+frames[0]['signal_task']+stack[addresses['irq_wait']]+stack[0]
    callback = depth(addresses['irq_callback'])
    bound = saved+160+callback
    require(saved % 16 == 0 and bound <= 65536-128, 'BSP IRQ stack headroom')
    return dict(interrupted_depth=saved, callback_bound=callback,
                combined_bound=bound, slack_above_canary=65536-128-bound)


def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    joined = dispatch.compose(sources[11], sources[10], *sources[1:4])
    require(digest(joined) == dispatch.PROGRAM, 'dispatch program')
    gate = alias(work, 'vector', sources[21], GATE, ('irq_enter',))
    require(digest(gate.read_bytes()) == 'ab70d50cb450915468d1395f074f7fa860caca9d51a6b754224c357f0a907c49',
            'clock gate alias')
    combined = irq.compose(sources[20], sources[18], sources[19], sources[13], sources[16],
                           sources[17], sources[11], sources[10], *sources[1:4])
    require(digest(combined) == PROGRAM, 'BSP clock and arbiter program')
    modules = (
        (sources[10], 'pool', stack_pool.OBJECT, ('reserve', 'activate', 'owner_done',
                                                  'peer_done', 'release_slot', 'cancel_slot')),
        (joined, 'dispatch', dispatch.OBJECT, ('dispatch', 'suspend', 'retire')),
        (combined, 'irq', OBJECT, ('irq_wait', 'irq_callback', 'completion_open', 'completion_arm',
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
        if cpu in (1, 2):
            reference = dict(inspect_slot=16, wait_cycle=96, measured_switch=64, execute=176,
                             yield_level=192, task_body=112, guest=160)
        else:
            reference = dict(signal_task=112 if cpu == 0 else 96, measured_switch=64, guest=144)
        require(frame == reference, 'observer stack layout')
    bounds = stack_bound(objects[-1], frames)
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
            sync, gate, switch, '-o', exe, cwd=work)
        require(not run('nm', '-u', exe), 'unresolved guest symbols')
        calls = run('objdump', '-d', '-M', 'intel', exe).decode()
        for operation in ('dispatch', 'retire', 'completion_open', 'irq_wait',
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
    irq_locations = {k: symbols[k] for k in ('irq_enter', 'irq_callback', 'irq_wait')}
    instructions = [(int(addr, 16), op) for addr, op in re.findall(
        r'^ *([0-9a-f]+):\s+([^\n]+)', run('objdump', '-d', '-M', 'intel',
        '--no-show-raw-insn', work/'race.elf').decode(), re.M)]
    enabled, = [pc for pc, op in instructions if op == 'sti']
    disabled, = [pc for pc, op in instructions if pc > enabled and op == 'cli']
    sites = [pc for pc, _ in instructions if enabled < pc <= disabled]
    require(layout[0]['pool'] == 4681728 and layout[0]['top'] == 4481024, 'fixed IRQ geometry')
    irq_locations.update(sti=enabled, cli=disabled, **bounds)
    return images, layout, digest(program), irq_locations, sites


def deliveries(log, irq_locations, sites, stack_top):
    entries = log.split(b'Servicing hardware INT=0x20\n')
    require(len(entries) == ROUNDS+1 and log.count(b'v=') == ROUNDS
            and not any(x in log for x in (b'Triple fault', b'check_exception')),
            'unexpected delivery count or exception')
    expected_sp = stack_top-irq_locations['interrupted_depth']
    records = []
    for index, entry in enumerate(entries[1:]):
        event = re.match(rb' *([0-9]+): v=20 e=0000 i=0 cpl=0 IP=0018:([0-9a-f]{16}) '
                         rb'pc=([0-9a-f]{16}) SP=0010:([0-9a-f]{16}) ', entry)
        require(event and int(event[1]) == index and event[2] == event[3]
                and int(event[2], 16) in sites and int(event[4], 16) == expected_sp,
                'external IRQ outside the BSP idle loop or wrong stack')
        flags = re.findall(rb'\bRIP=([0-9a-f]+) RFL=([0-9a-f]+)', entry)
        require(len(flags) == 1 and flags[0][0] == event[2] and
                b'IDT=     0000000000400800 0000020f' in entry and
                b'GS =0010 0000000000400608' in entry and
                b'CR3=0000000000432000' in entry and
                entry.endswith(b'EFER=0000000000000500\n'), 'IRQ descriptor, paging or log tail')
        live = int(flags[0][1], 16)
        require(live & 0x202 == 0x202 and not live & ~0xad7, 'interrupted flags')
        records.append((expected_sp, int(event[2], 16), live))
    return records


def irq_model(raw, log, layout, irq_locations, sites):
    require(len(raw) == SIZE, 'observation size')
    events = deliveries(log, irq_locations, sites, layout[0]['top'])
    for cpu in range(CPUS):
        for r in range(ROUNDS):
            index = 4616+cpu*CPU_WORDS+24+104*r
            lease = token(cpu, cpu, 2+2*r) if cpu in (1, 2) else 0
            require(struct.unpack_from('<Q', raw, index*8)[0] == lease, 'IRQ ownership')
    model, stats = expected(raw, 'race', layout)
    stats['peer_turns'] = stats.pop('denials')
    result = bytearray(model)
    pool = 4616+CPUS*CPU_WORDS
    struct.pack_into('<Q', result, (pool+2)*8, ROUNDS)
    struct.pack_into('<3Q', result, 192*8, ROUNDS, irq_locations['irq_callback'], 0x400800020f)
    vector = irq_locations['irq_enter']
    gate = (vector & 0xffff) | ((vector & 0xffff0000) << 32) | 0x8e0000180000
    struct.pack_into('<Q', result, 320*8, gate)
    tail = [0]*2048
    rf = 0
    for r, (sp, pc, flags) in enumerate(events):
        for cpu in (1, 2):
            key = token(cpu, cpu, 2+2*r)
            peer = cpu ^ 1
            idle = key & ~0xff0000
            begin = 16*(cpu*ROUNDS+r)
            end = 16*(peer*ROUNDS+r)
            posted = int(cpu == 1 and not r % 2)
            status = key | (1 if posted else 2)
            tail[begin:begin+16] = [1, key, r, cpu, key >> 24, posted, key+(1 << 24), key,
                                    r+1, idle | 1, idle, 0, 0, key, r+1, 1]
            tail[end:end+16] = [2, key, r, peer, key, r+1, r+1 if not peer else 0,
                                key if not peer else 0, status, 0, r+1, idle, 0, 0, 0, 1]
            cell = pool+128+4*(cpu-1)
            struct.pack_into('<4Q', result, cell*8, key >> 24, 0, 0, key)
            if cpu == 1:
                offset = 512+8*r
                saved, = struct.unpack_from('<Q', raw, (offset+5)*8)
                # The existing gate admits RF on the saved hardware frame.
                require(saved in (flags, flags | 0x10000), 'saved flags differ from IRQ log')
                rf += int(saved != flags)
                struct.pack_into('<8Q', result, offset*8, key, status, sp-160, pc, sp,
                                 saved, 0xfee00900, 1)
    result[-16384:] = struct.pack('<2048Q', *tail)
    stats.update(irq0=len(events), bsp_wakes=ROUNDS, shared_clock_wakes=ROUNDS,
                 completion_wins=ROUNDS//2, timeout_wins=ROUNDS+ROUNDS//2, saved_rf=rf)
    return bytes(result), stats


def controls(raw, model, log, layout, symbols, sites):
    def reject(changed, event_log=None):
        try:
            wanted = model if event_log is None else irq_model(changed, event_log, layout, symbols, sites)[0]
            verify(changed, wanted)
        except ValueError:
            return
        raise ValueError('modified IRQ observation accepted')

    reject(raw[:-1])
    reject(raw+b'\0')
    altered = bytearray(raw)
    for pos in range(0, SIZE, 8):
        altered[pos] ^= 1
        reject(altered)
        altered[pos] ^= 1
    for source, replacement in (
            (b'INT=0x20', b'INT=0x21'), (b'v=20', b'v=21'), (b'i=0 cpl=0', b'i=1 cpl=0'),
            (b'IP=0018:', b'IP=001b:'), (b'SP=0010:', b'SP=0013:'),
            (b'0000000000400608', b'0000000000400610'),
            (b'0000000000400800', b'0000000000401000'),
            (b'CR3=0000000000432000', b'CR3=0000000000433000')):
        require(source in log, 'control target')
        reject(raw, log.replace(source, replacement, 1))
    reject(raw, log[:-1])
    reject(raw, log+b'!')
    return SIZE//8+12

def campaign(compiler, switch_object, gate, source_dir, qemu, output, repeats, replay, pack):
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
             arbiter.SOURCE, credits.SOURCE, irq.SOURCE, gate]
    sources = [path.read_bytes() for path in paths]
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    files = {'summary.json'}
    combined = bytearray()
    cases = [(name, board, i) for name in CASES for board in ('pc', 'q35')
             for i in range(repeats if name == 'race' else 1)]
    if packed:
        require(not archive.is_symlink() and not pack, 'archive path')
        size = len(cases)*(SIZE+4+(1 << 20))
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=size+1)
        require(len(data) <= size and decoder.eof and not decoder.unused_data, 'archive size or tail')
        files.add(archive.name)
    cursor = 0
    observations = []
    negatives = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        images, layout, program, symbols, sites = build(work, compiler, sources)
        for index, (name, board, i) in enumerate(cases):
            path = output/f'{name}-{board}-{i:02}.bin'
            if not replay:
                boot(qemu, work/name, board, path)
            logfile = output/(path.name+'.interrupts')
            if packed:
                require(cursor+4 <= len(data), 'missing IRQ record')
                length, = struct.unpack_from('<I', data, cursor)
                start = cursor+4
                cursor = start+SIZE+length
                require(length <= 1 << 20 and cursor <= len(data), 'IRQ record length')
                raw = data[start:start+SIZE]
                log = data[start+SIZE:cursor]
            else:
                for item in (path, logfile):
                    require(not item.is_symlink() and item.is_file(), 'missing observation')
                    files.add(item.name)
                raw, log = path.read_bytes(), logfile.read_bytes()
                require(len(log) <= 1 << 20, 'IRQ log bound')
            model, stats = irq_model(raw, log, layout, symbols, sites)
            verify(raw, model)
            if pack:
                combined.extend(struct.pack('<I', len(log))+raw+log)
            if not i:
                negatives += controls(raw, model, log, layout, symbols, sites)
            observations.append(dict(case=name, board=board, file=path.name, sha256=digest(raw),
                                     irq_log=logfile.name, irq_sha256=digest(log), **stats))
        require(not packed or cursor == len(data), 'trailing IRQ archive bytes')
        require(all(digest((work/name).read_bytes()) == expected_hash
                    for name, expected_hash in images.items()), 'image changed')
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'input drift')
    totals = {metric: sum(item[metric] for item in observations)
              for metric in ('switches', 'reservations', 'peer_turns', 'retirements', 'releases',
                             'old_release_refusals', 'irq0', 'bsp_wakes', 'shared_clock_wakes',
                             'completion_wins', 'timeout_wins', 'saved_rf')}
    summary = dict(schema='heptakernel.x86-smp-pool-irq.v1', full_linux_acceptance='HOLD',
                   scope='BSP IRQ0 and paired AP tasks, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[424, 616, 808, 1000], rounds=ROUNDS,
                   pool_object_sha256=stack_pool.OBJECT, dispatch_object_sha256=dispatch.OBJECT,
                   dispatch_program_sha256=dispatch.PROGRAM, irq_program_sha256=PROGRAM,
                   irq_object_sha256=OBJECT, gate_sha256=GATE, irq_layout=symbols,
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
    parser.add_argument('--gate', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path, help='store verified raw bytes in a new directory')
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.switch_object, args.gate, args.source_dir,
             args.qemu.resolve(strict=True), args.output.resolve(), args.repeats, args.replay, args.pack)
