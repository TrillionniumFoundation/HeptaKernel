#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and run the four-CPU stack pool with variable deadlines and repeated LAPIC shots."""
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
import test_x86_reschedule_mailbox as requests
from test_x86_smp_pool_ipi import boot
from test_x86_smp_pool_mailbox import observer
import test_x86_smp_pool_dispatch as previous
from test_x86_smp_stack_pool import (
    CPUS, CPU_WORDS, POOL_WORDS, SIZE, ROUNDS, OBSERVER, FIXTURE, SYNC, PRIMITIVE, FLAGS,
    QEMU, SAVED, alias, check_binding, selector, update, stack_pool, digest,
    composition, text_bytes, require, run, expected, verify, token,
)

import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
import compose_x86_pool_mailbox as mailbox
import compose_x86_pool_lapic as lapic
import compose_x86_pool_lapic_wait as rearm
import test_x86_pool_pair_clock as clocks
REQUESTS = HERE/'fixtures/x86_pool_mailbox/mailbox.inc.c'
TIMER = HERE/'fixtures/x86_pool_lapic_wait/timer.inc.c'
PROGRAM = '054cdc2a961bb98052e45265337fc8c844be534cca6ef60ff9263a4046292682'
OBJECT = 'ab42e123f9fd55d6eddc36c1847bae07d19670925ba38f8505df7bc0b2fccdfe'
GATE = '8f4f2df9e83a47f5d5dd3e072baeb5853b0c9445bb3a337637e3b5a7d38dc082'
ROUNDS_SOURCE = prior.ROUNDS_SOURCE
CASES = ('race',)
IMAGES = {'race': '7a98b416bce8e677ee8a1bc5987ff34bf298c393e222f41df038af553c65dfa7'}



def stack_bound(obj, frames, cpu):
    """Follow direct calls from the IRQ callback through all reachable HIA frames."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(ipi_wait|ipi_ap[0123])>:', body, re.M)}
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
    idle = addresses['ipi_wait']
    require(len(stack) == 63 and len(children[idle]) == 1,
            'HIA function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    owner = frames[cpu]
    caller = owner['signal_task'] if cpu in (0, 3) else owner['execute']+owner['wait_cycle']
    saved = owner['guest']+caller+stack[idle]+stack[children[idle][0]]
    callback = depth(addresses[f'ipi_ap{cpu}'])
    bound = saved+160+callback
    require(saved % 16 == 0 and bound <= 65536-128, 'interrupt stack headroom')
    return dict(interrupted_depth=saved, callback_bound=callback,
                combined_bound=bound, slack_above_canary=65536-128-bound)


def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    joined = dispatch.compose(sources[11], sources[10], *sources[1:4])
    require(digest(joined) == dispatch.PROGRAM, 'dispatch program')
    gate = alias(work, 'vector', sources[21], GATE, ('irq_enter',))
    require(digest(gate.read_bytes()) == 'ab70d50cb450915468d1395f074f7fa860caca9d51a6b754224c357f0a907c49',
            'clock gate alias')
    inputs = [sources[i] for i in (18, 19, 13, 16, 17, 11, 10, 1, 2, 3)]
    operations = rearm.operations(sources[30], *inputs)
    require(digest(operations) == clocks.PROGRAM, 'completion program')
    receivers = rearm.compose(*sources[30:33], *sources[28:30], *sources[24:27],
                              sources[22], sources[23], sources[20], *inputs)
    require(digest(receivers) == PROGRAM, 'per-CPU interrupt program')
    require(digest(sources[24]) == requests.PROGRAM, 'request table program')
    modules = (
        (sources[24], 'mailbox', requests.OBJECT, ('mail_post', 'mail_peek', 'mail_commit')),
        (sources[10], 'pool', stack_pool.OBJECT, ('reserve', 'activate', 'owner_done',
                                                  'peer_done', 'release_slot', 'cancel_slot')),
        (joined, 'dispatch', dispatch.OBJECT, ('dispatch', 'suspend', 'retire')),
        (operations, 'completion', clocks.OBJECT, ('completion_open', 'completion_arm',
                                                    'completion_resolve', 'completion_post')),
        (receivers, 'ipi', OBJECT, ('ipi_install', 'ipi_wait', 'ipi_ap1', 'ipi_ap2',
                                    'ipi_ap3', 'ipi_ap0')),
    )
    objects = []
    for source, name, expected_hash, symbols in modules:
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift ' + name)
        objects.append(alias(work, name, raw, expected_hash, symbols))
    harness = observer(sources[6], sources[12], sources[14], sources[15], sources[27])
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
            reference = dict(inspect_slot=16, wait_cycle=128, measured_switch=64, execute=176,
                             yield_level=192, task_body=112, guest=144 if cpu == 1 else 160)
        else:
            reference = dict(signal_task=112, measured_switch=64, guest=144)
        require(frame == reference, 'observer stack layout')
    bounds = [stack_bound(objects[-1], frames, cpu) for cpu in range(CPUS)]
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
        for operation in ('dispatch', 'retire', 'completion_open',
                          'completion_arm', 'completion_post', 'ipi_install', 'ipi_wait',
                          'mail_post', 'mail_commit'):
            require(len(re.findall(r'call +[0-9a-f]+ <'+operation+r'>', calls)) >= 1,
                    'controller dispatch calls')
        require(not re.search(r'call +[0-9a-f]+ <(mail_peek|completion_resolve|deadline_(arm|fire|wait))>', calls),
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
    irq_locations = {k: symbols[k] for k in (
        'irq_enter', 'ipi_ap0', 'ipi_install', 'ipi_wait', 'ipi_ap1', 'ipi_ap2', 'ipi_ap3')}
    instructions = [(int(addr, 16), op) for addr, op in re.findall(
        r'^ *([0-9a-f]+):\s+([^\n]+)', run('objdump', '-d', '-M', 'intel',
        '--no-show-raw-insn', work/'race.elf').decode(), re.M)]
    enabled = [pc for pc, op in instructions if op == 'sti']
    disabled = [pc for pc, op in instructions if pc > enabled[0] and op == 'cli']
    require(len(enabled) == len(disabled) == 1 and enabled[0] < disabled[0],
            'common interrupt window')
    sites = [pc for pc, _ in instructions if enabled[0] < pc <= disabled[0]]
    require(layout[0]['pool'] == 4681728 and layout[0]['top'] == 4481024, 'fixed IRQ geometry')
    irq_locations.update(sti=enabled, cli=disabled, bounds=bounds)
    return images, layout, digest(program), irq_locations, sites

def delay(cpu, r):
    return (3, 2, 1)[r % 3] if cpu < 2 else (1, 2, 3)[r % 3]


def shots(cpu, r):
    if cpu in (1, 2) or (cpu == 0 and r % 2 == 0):
        return 1
    return delay(cpu, r)


def deliveries(log, irq_locations, sites, layout):
    """Bind each external event, including vector order, to exactly one idle CPU."""
    schedule = [[shots(cpu, r) for cpu in range(CPUS)] for r in range(ROUNDS)]
    total = sum(sum(row) for row in schedule)
    marker = b'Servicing hardware INT=0x'
    first = re.search(marker+rb'3[0-3]\n', log)
    require(first and log.count(b'v=') == total and
            not any(x in log for x in (b'Triple fault', b'check_exception')),
            'unexpected delivery count or exception')
    entries = log[first.start():].split(marker)[1:]
    require(len(entries) == total, 'delivery marker count')
    records = [[[] for _ in range(ROUNDS)] for _ in range(CPUS)]
    r = 0
    remaining = sum(schedule[r])
    for index, entry in enumerate(entries):
        require(re.match(rb'3[0-3]\n', entry), 'unexpected vector')
        vector = int(entry[:2], 16)
        cpu = vector-0x30
        # A receiver may see its IPI only after its timer peer has delivered
        # the expected final shot. The other pair can interleave freely.
        require(r < ROUNDS and len(records[cpu][r]) < schedule[r][cpu], 'excess delivery')
        if cpu in (1, 2):
            require(len(records[cpu ^ 1][r]) == schedule[r][cpu ^ 1], 'premature IPI')
        expected_sp = layout[cpu]['top']-irq_locations['bounds'][cpu]['interrupted_depth']
        event = re.match(rb'([0-9a-f]{2})\n *([0-9]+): v=([0-9a-f]{2}) e=0000 i=0 cpl=0 '
                         rb'IP=0018:([0-9a-f]{16}) pc=([0-9a-f]{16}) SP=0010:([0-9a-f]{16}) ', entry)
        require(event and int(event[1], 16) == vector and event[1] == event[3] and
                int(event[2]) == index and event[4] == event[5] and
                int(event[4], 16) in sites and int(event[6], 16) == expected_sp,
                'interrupt outside its idle loop, delivery order or CPU stack')
        flags = re.findall(rb'\bRIP=([0-9a-f]+) RFL=([0-9a-f]+)', entry)
        region = 0x400000+8192*cpu
        idt = f'IDT=     {region+2048:016x} 000003ff\n'.encode()
        gs = f'GS =0000 {region+1544:016x} '.encode() if cpu else b'GS =0010 0000000000400608 '
        require(len(flags) == 1 and flags[0][0] == event[4] and entry.count(idt) == 1 and
                entry.count(gs) == 1 and b'CR3=0000000000432000' in entry and
                entry.endswith(b'EFER=0000000000000500\n'), 'interrupt descriptor, paging or log tail')
        live = int(flags[0][1], 16)
        require(live & 0x202 == 0x202 and not live & ~0xad7, 'interrupted flags')
        records[cpu][r].append((expected_sp, int(event[4], 16), live))
        remaining -= 1
        if remaining == 0:
            r += 1
            if r < ROUNDS:
                remaining = sum(schedule[r])
    require(r == ROUNDS, 'incomplete final interrupt group')
    return records


def irq_model(raw, log, layout, irq_locations, sites):
    require(len(raw) == SIZE, 'observation size')
    events = deliveries(log, irq_locations, sites, layout)
    for cpu in range(CPUS):
        for r in range(ROUNDS):
            index = 4616+cpu*CPU_WORDS+24+104*r
            task = (3-cpu) if r % 2 else cpu
            lease = token(task, cpu, 2+2*r) if cpu in (1, 2) else 0
            require(struct.unpack_from('<Q', raw, index*8)[0] == lease, 'IPI ownership')
    model, stats = expected(raw, 'race', layout)
    stats['peer_turns'] = stats.pop('denials')
    result = bytearray(model)
    pool = 4616+CPUS*CPU_WORDS
    vector = irq_locations['irq_enter']
    gate = (vector & 0xffff) | ((vector & 0xffff0000) << 32) | 0x8e0000180000
    for cpu in range(CPUS):
        region = 1024*cpu
        operand = ((0x400800+8*region) << 16) | 1023
        struct.pack_into('<3Q', result, (region+192)*8, ROUNDS, irq_locations[f'ipi_ap{cpu}'], operand)
        struct.pack_into('<Q', result, (region+256+2*(48+cpu))*8, gate)
    tail = [0]*2048
    rf = 0
    clocks_by_pair = [0, 0]
    early_completions = 0
    for r in range(ROUNDS):
        for cpu in (1, 2):
            task = (3-cpu) if r % 2 else cpu
            key = token(task, cpu, 2+2*r)
            future = key+(1 << 24)
            peer = cpu ^ 1
            idle = key & ~0xff0000
            begin = 16*(cpu*ROUNDS+r)
            end = 16*(peer*ROUNDS+r)
            posted = int(cpu == 1 and not r % 2)
            status = key | (1 if posted else 2)
            pair = cpu//2
            start_time = clocks_by_pair[pair]
            deadline_time = start_time+delay(cpu, r)
            actual_time = start_time+shots(peer, r)
            clocks_by_pair[pair] = actual_time
            early_completions += int(actual_time < deadline_time)
            tail[begin:begin+16] = [1, key, start_time, cpu, key >> 24, posted, future, key,
                                    deadline_time, idle | 1, future, 0, 0, key, actual_time, key | 4]
            tail[end:end+16] = [2, key, start_time, peer, key, deadline_time, r+1, key, status, 0,
                                actual_time, key, 0, 0, key | 1, 1]
            number = 48+peer
            initial = 62500 if r & 2 else 25000 if (peer ^ r) & 1 == 0 else 100000
            for index, (sp, pc, live) in enumerate(events[peer][r], start_time):
                event = 4096+256*pair+4*index
                timer = 1024*peer+768+4*index
                saved, = struct.unpack_from('<Q', raw, (event+3)*8)
                require(saved in (live, live | 0x10000), 'timer flags')
                final = index+1 == actual_time
                rf += int(saved != live)
                struct.pack_into('<4Q', result, timer*8, index+1, initial, number, number | 65536)
                struct.pack_into('<4Q', result, event*8, status if final else 0, sp-160, pc, saved)
            struct.pack_into('<Q', result, (447+task)*8, key | 4)
            cell = pool+128+4*(task-1)
            struct.pack_into('<4Q', result, cell*8, key >> 24, 0, 0, key)
            index = 4616+cpu*CPU_WORDS+24+104*r
            # By the time wait_cycle returns the AP's IRQ callback already
            # holds generation g+1. Independently reconstruct the inactive SP.
            struct.pack_into('<Q', result, (index+35)*8, future)
            selected, = struct.unpack_from('<Q', model, (index+27)*8)
            for actor in (peer, cpu):
                sp, pc, flags = events[actor][r][-1]
                offset = 1024*actor+512+10*r
                saved, = struct.unpack_from('<Q', raw, (offset+5)*8)
                require(saved in (flags, flags | 0x10000), 'saved flags differ from interrupt log')
                if actor == peer:
                    require(saved == struct.unpack_from('<Q', raw, (event+3)*8)[0], 'final timer flags')
                else:
                    rf += int(saved != flags)
                outcome = selected if actor == cpu else status
                struct.pack_into('<10Q', result, offset*8, key, outcome, sp-160, pc, sp,
                                 saved, 65536 << actor, actor << 24, actual_time, 0x400600+8192*actor)
    for pair, count in enumerate(clocks_by_pair):
        struct.pack_into('<Q', result, (pool+2+pair)*8, count)
        struct.pack_into('<Q', result, (1024*3*pair+195)*8, count)
    result[-16384:] = struct.pack('<2048Q', *tail)
    require(stats['owner_changes'] == 2*(ROUNDS-1), 'slot rotation')
    stats.update(mailbox_acks=2*ROUNDS, local_timers=sum(clocks_by_pair),
                 ipis=2*ROUNDS, ipi_dispatches=2*ROUNDS, early_completions=early_completions,
                 rearms=sum(clocks_by_pair)-2*ROUNDS, bsp_shots=clocks_by_pair[0],
                 ap3_shots=clocks_by_pair[1],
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
            (b'INT=0x30', b'INT=0x21'), (b'v=30', b'v=21'), (b'i=0 cpl=0', b'i=1 cpl=0'),
            (b'IP=0018:', b'IP=001b:'), (b'SP=0010:', b'SP=0013:'),
            (b'0000000000400608', b'0000000000400610'),
            (b'0000000000400800', b'0000000000401000'),
            (b'INT=0x31', b'INT=0x32'), (b'v=32', b'v=33'), (b'v=33', b'v=31'),
            (b'0000000000402608', b'0000000000404608'),
            (b'0000000000404800', b'0000000000406800'),
            (b'0000000000406608', b'0000000000402608'),
            (b'CR3=0000000000432000', b'CR3=0000000000433000')):
        require(source in log, 'control target')
        reject(raw, log.replace(source, replacement, 1))
    reject(raw, log[:-1])
    reject(raw, log+b'!')
    for index in (768, 769, 770, 771, 772, 773, 3844, 4100, 4103, 4352, 4356, 4359):
        mutated = bytearray(raw)
        mutated[index*8] ^= 1
        reject(mutated, log)
    # Reorder two real events while keeping their sequence numbers valid.
    marker = b'Servicing hardware INT=0x'
    first = re.search(marker+rb'3[03]\n', log).start()
    parts = log[first:].split(marker)[1:]
    receiver = next(i for i in range(4) if parts[i][:2] in (b'31', b'32'))
    parts[0], parts[receiver] = parts[receiver], parts[0]
    for i in (0, receiver):
        parts[i] = re.sub(rb'\d+: v=', str(i).encode()+b': v=', parts[i], count=1)
    reject(raw, log[:first]+marker+marker.join(parts))
    return SIZE//8+31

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
             arbiter.SOURCE, credits.SOURCE, irq.SOURCE, gate, ipi.SOURCE, ipi.SEND,
             mailbox.SOURCE, mailbox.BSP, mailbox.AP, REQUESTS, lapic.SOURCE, lapic.ENTRY,
             rearm.SOURCE, rearm.ENTRY, rearm.TIMER]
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
                             'owner_changes', 'mailbox_acks', 'old_release_refusals',
                             'local_timers', 'ipis', 'ipi_dispatches',
                             'rearms', 'early_completions', 'bsp_shots', 'ap3_shots',
                             'completion_wins', 'timeout_wins', 'saved_rf')}
    summary = dict(schema='heptakernel.x86-smp-pool-lapic-wait.v1', full_linux_acceptance='HOLD',
                   scope='Rearmed local APIC timers, pair-local deadlines and IPIs, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[424, 616, 808, 1000], rounds=ROUNDS,
                   pool_object_sha256=stack_pool.OBJECT, dispatch_object_sha256=dispatch.OBJECT,
                   dispatch_program_sha256=dispatch.PROGRAM, irq_program_sha256=PROGRAM,
                   irq_object_sha256=OBJECT, gate_sha256=GATE, irq_layout=symbols,
                   mailbox_program_sha256=requests.PROGRAM, mailbox_object_sha256=requests.OBJECT,
                   completion_program_sha256=clocks.PROGRAM, completion_object_sha256=clocks.OBJECT,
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
