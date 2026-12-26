#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and run the four-CPU stack pool with early timer shots on two simultaneous HIA queues."""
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
import test_x86_smp_pool_queue as single
import test_x86_smp_pool_dual_queue as paired
import compose_x86_pool_queue_rearm as early
from test_x86_smp_pool_dual_queue import assignments, lifetime_model, submission_bound
import compose_x86_pool_dual_queue as dual
import test_x86_pool_dispatch as dispatch
import test_x86_pool_deadline as deadline
import test_x86_pool_completion as arbiter
import test_x86_counted_completion as credits
import test_x86_pool_wait as waiting
import test_x86_reschedule_mailbox as requests
from test_x86_smp_pool_ipi import boot
import test_x86_smp_pool_dispatch as previous
from test_x86_smp_stack_pool import (
    CPUS, CPU_WORDS, ROUNDS, OBSERVER, FIXTURE, SYNC, PRIMITIVE, FLAGS,
    QEMU, SAVED, alias, check_binding, selector, update, stack_pool, digest,
    composition, text_bytes, require, run, fence, verify, token,
)

import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
import compose_x86_pool_mailbox as mailbox
import compose_x86_pool_lapic as lapic
import compose_x86_pool_lapic_wait as rearm
import test_x86_pool_wait_queue as submit_proof
import compose_x86_pool_wait_queue as queue
import compose_x86_pool_submit as owner
import compose_x86_pool_resubmit as repeat
TIMER = single.TIMER
REQUESTS = single.REQUESTS
ROUNDS_FILE = HERE/'fixtures/x86_smp_pool_dual/rounds.inc.c'
PROGRAM = 'f66e1ffd4aaa3a256d13c3a38c3bf0fab8e315b401078da11193d0968e1f0058'
OBJECT = 'd6bf22b7fd9c0cb5f1ff76ca44b9bdbb1f29478505c4f3bb7c0c8cda6b25e372'
GATE = single.GATE
CASES = ('race',)
IMAGES = {'race': '1a36e5c3fd8e2956fc142af73d5ba8658860aa50431be2a8a7d085c2bcc8ba2b'}
POOL_WORDS = dual.LENGTH//8
SIZE = single.SIZE+dual.EXTRA


def observer(*inputs):
    source = paired.observer(*inputs)
    source = rearm.splice(source,
                          b'1+((kind == 0 && !(current & 1)) || (kind == 2 && (current & 1)));',
                          b'3-((kind == 0 && (current & 1)) || (kind == 2 && !(current & 1)));')
    return rearm.splice(source, b'trace[5] == round);', b'trace[5] >= round && trace[5] < 64);')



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
    require(len(stack) == 68 and len(children[idle]) == 1,
            'HIA function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded callback')
        # Every native prologue includes the return address and saved
        # frame pointer. Allow a transient pushfq in each function.
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    owner = frames[cpu]
    saved = owner['guest']+stack[idle]+stack[children[idle][0]]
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
    operations = queue.operations(sources[15], sources[33], sources[34], sources[24], sources[30], *inputs)
    require(digest(operations) == submit_proof.PROGRAM, 'completion program')
    receivers = early.compose(sources[40], sources[41], sources[38], sources[36], sources[37], sources[35], *sources[30:33], *sources[28:30], *sources[24:27],
                              sources[22], sources[23], sources[20], *inputs)
    require(digest(receivers) == PROGRAM, 'per-CPU interrupt program')
    require(digest(sources[24]) == requests.PROGRAM, 'request table program')
    modules = (
        (sources[10], 'pool', stack_pool.OBJECT, ('reserve', 'activate', 'owner_done',
                                                  'peer_done', 'release_slot', 'cancel_slot')),
        (joined, 'dispatch', dispatch.OBJECT, ('dispatch', 'suspend', 'retire')),
        (operations, 'completion', submit_proof.OBJECT, ('completion_open', 'owner_submit',
                                                    'completion_resolve', 'completion_post')),
        (receivers, 'ipi', OBJECT, ('ipi_install', 'ipi_wait', 'ipi_ap1', 'ipi_ap2',
                                    'ipi_ap3', 'ipi_ap0')),
    )
    objects = []
    for source, name, expected_hash, symbols in modules:
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift ' + name)
        objects.append(alias(work, name, raw, expected_hash, symbols))
    harness = observer(sources[6], sources[12], sources[14], sources[27], sources[39])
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
    timer = dict(collect_peer=112, measured_switch=64, guest=176)
    worker = dict(inspect_slot=16, measured_switch=64, execute=176,
                  yield_level=192, task_body=112, guest=160)
    require(frames == [timer, worker, worker, timer], 'observer stack layout')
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
        require(not re.search(rb' (mail_post|mail_peek|mail_commit|completion_arm)$',
                              run('nm', exe), re.M), 'standalone publication linked')
        calls = run('objdump', '-d', '-M', 'intel', exe).decode()
        for operation in ('dispatch', 'retire', 'completion_open',
                          'owner_submit', 'completion_post', 'ipi_install', 'ipi_wait'):
            require(len(re.findall(r'call +[0-9a-f]+ <'+operation+r'>', calls)) >= 1,
                    'controller dispatch calls')
        require(not re.search(r'call +[0-9a-f]+ <(completion_resolve|deadline_(arm|fire|wait))>', calls),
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
    require(layout[0]['pool'] == dual.POOL and layout[0]['top'] == dual.STACK+65536, 'fixed IRQ geometry')
    irq_locations.update(sti=enabled, cli=disabled, bounds=bounds,
                         submit=submission_bound(objects[-2], frames))
    return images, layout, digest(program), irq_locations, sites


def shots(cpu, r):
    if cpu in (1, 2):
        return 1
    kind = (r//2+cpu//2) % 4
    return ((2, 1), (1, 2), (2, 1), (3, 1))[kind][r % 2]


def architectural_state(entry):
    # Compare complete dumps across an immediate re-delivery, omitting
    # only the global log sequence, RF (checked against the prior actual
    # saved frame) and QEMU's internal lazy condition-code operands.
    state = re.sub(rb'\n *\d+: v=', b'\n: v=', entry, count=1)
    state = re.sub(rb'RFL=[0-9a-f]+ ', b'RFL=checked ', state, count=1)
    state, count = re.subn(rb'^CCS=[0-9a-f]+ CCD=[0-9a-f]+ CCO=[A-Za-z0-9_]+\n',
                           b'', state, flags=re.M)
    regs = re.findall(rb'\b(R(?:[ABCD]X|[SD]I|[BS]P|[89] |1[0-5]))=[0-9a-f]{16}\b', state)
    require(count == 1 and len(set(regs)) == len(regs) == 16, 'incomplete CPU dump')
    return state


def deliveries(raw, log, irq_locations, sites, layout):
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
    prior = {}
    ticks = [0]*CPUS
    immediate = 0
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
                entry.count(gs) == 1 and b'CR3=0000000000442000' in entry and
                entry.endswith(b'EFER=0000000000000500\n'), 'interrupt descriptor, paging or log tail')
        live = int(flags[0][1], 16)
        require(live & 0x202 == 0x202 and not live & ~0x10ad7, 'interrupted flags')
        if live & 0x10000:
            require(cpu in (0, 3) and records[cpu][r], 'RF outside a timer rearm')
            frame = 4096+256*(cpu//2)+4*(ticks[cpu]-1)
            saved, = struct.unpack_from('<Q', raw, (frame+3)*8)
            require(live == saved and architectural_state(entry) == architectural_state(prior[cpu]),
                    're-delivery changed state or previous saved flags')
            immediate += 1
        prior[cpu] = entry
        ticks[cpu] += 1
        records[cpu][r].append((expected_sp, int(event[4], 16), live))
        remaining -= 1
        if remaining == 0:
            r += 1
            if r < ROUNDS:
                remaining = sum(schedule[r])
    require(r == ROUNDS, 'incomplete final interrupt group')
    return records, immediate



def irq_model(raw, log, layout, irq_locations, sites):
    require(len(raw) == SIZE, 'observation size')
    events, immediate = deliveries(raw, log, irq_locations, sites, layout)
    winners, interleaved = assignments(raw)
    model, stats = lifetime_model(layout, winners)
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
    rf = tied = credits_won = skipped = foreign = 0
    clocks = [0, 0]
    early = early_ties = 0
    cursors = [0, 0]
    for lifetime in range(ROUNDS//2):
        base = 2*lifetime
        generation = 2+base
        for pair, cpu in enumerate((1, 2)):
            peer = cpu ^ 1
            a, b = winners[base, cpu]
            keys = {task: token(task, cpu, generation) for task in (a, b)}
            kind = (lifetime+pair) % 4
            delays = dict(zip((a, b), ((3, 2), (3, 3), (2, 3), (3, 3))[kind], strict=True))
            posted = {a} if kind == 1 else set()
            pending = {a, b}
            started = clocks[pair]
            for r in (base, base+1):
                def history(t):
                    return keys[t] | (1 if t in pending else 4)

                def ready(t):
                    return ((keys[t] & ~0xff0000) | 1 if t in pending else
                            stack_pool.stopped(t, generation+1))

                cursor = cursors[pair]
                before = 32*ROUNDS+8*(r+pair*ROUNDS)
                tail[before:before+8] = [history(a), history(b),
                                         keys[a] if a in pending else 0, keys[b] if b in pending else 0,
                                         cursor, clocks[pair], ready(a), ready(b)]
                initial = 62500 if r & 2 else 100000 if (r ^ peer) & 1 else 25000
                number = 48+peer
                for index, (sp, pc, flags) in enumerate(events[peer][r]):
                    tick = clocks[pair]
                    clocks[pair] += 1
                    now = clocks[pair]
                    due = {t for t in pending if t in posted or started+delays[t] <= now}
                    timer = 1024*peer+768+4*tick
                    struct.pack_into('<4Q', result, timer*8, now, initial, number, number | 65536)
                    frame = 4096+256*pair+4*tick
                    if index+1 < shots(peer, r):
                        require(not due, 'rearmed with eligible work')
                        earliest = min(pending, key=lambda t: (delays[t], t))
                        early += 1
                        early_ties += int(len(pending) == 2 and delays[a] == delays[b])
                        saved, = struct.unpack_from('<Q', raw, (frame+3)*8)
                        require(saved in (flags, flags | 0x10000), 'early frame flags')
                        rf += int(saved != flags)
                        struct.pack_into('<4Q', result, frame*8, keys[earliest] | 8, sp-160, pc, saved)
                require(due, 'IPI before due task')
                order = [(cursor+i) % dual.SLOTS+1 for i in range(dual.SLOTS)]
                index = next(i for i, t in enumerate(order) if t in due)
                task = order[index]
                tied += int(len(due) == 2)
                skipped += sum(t in pending for t in order[:index])
                foreign += sum(t not in keys for t in order[:index])
                pending.remove(task)
                cursors[pair] = task
                key = keys[task]
                credit = int(task in posted)
                credits_won += credit
                status = key | (1 if credit else 2)
                row = base+int(task == b)
                position = 4616+cpu*CPU_WORDS+24+104*row
                selected, = struct.unpack_from('<Q', model, (position+27)*8)
                start = 16*(row+pair*ROUNDS)
                future = key+(1 << 24)
                tail[start:start+16] = [key, started, generation, credit, delays[task],
                                        future, key | 1, key, started+delays[task],
                                        (key & ~0xff0000) | 1, r+1, task, key | 4, future, key, selected]
                struct.pack_into('<Q', result, (pool+447+task)*8, key | 4)
                cell = pool+128+4*(task-1)
                struct.pack_into('<4Q', result, cell*8, generation, 0, 0, key)
                for actor in (peer, cpu):
                    sp, pc, flags = events[actor][r][-1]
                    offset = 1024*actor+512+10*r
                    saved, = struct.unpack_from('<Q', raw, (offset+5)*8)
                    require(saved in (flags, flags | 0x10000), 'saved flags differ from interrupt log')
                    rf += int(saved != flags)
                    if actor == peer:
                        struct.pack_into('<4Q', result, frame*8, status, sp-160, pc, saved)
                    outcome = selected if actor == cpu else status
                    struct.pack_into('<10Q', result, offset*8, key, outcome, sp-160, pc, sp,
                                     saved, 65536 << actor, actor << 24, now, 0x400600+8192*actor)
            require(not pending, 'incomplete queue')
    for pair, cpu in enumerate((1, 2)):
        struct.pack_into('<Q', result, (pool+2+pair)*8, clocks[pair])
        struct.pack_into('<Q', result, (pool+64+cpu)*8, cursors[pair])
        struct.pack_into('<Q', result, (1024*(cpu ^ 1)+195)*8, clocks[pair])
    result[-16384:] = struct.pack('<2048Q', *tail)
    stats.update(mailbox_acks=2*ROUNDS, local_timers=sum(clocks), ipis=2*ROUNDS, ipi_dispatches=2*ROUNDS,
                 rearms=early, early_ties=early_ties,
                 four_parked=ROUNDS//2, interleaved_allocations=interleaved, both_eligible=tied,
                 pending_skipped=skipped, foreign_positions=foreign, completion_wins=credits_won,
                 timeout_wins=2*ROUNDS-credits_won, saved_rf=rf, immediate_rf=immediate)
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
            (b'CR3=0000000000442000', b'CR3=0000000000443000')):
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
    # Reconstruct the admissible reservations from the changed observation
    # as well. Duplicating, swapping or clearing one lease cannot authorize it.
    for cpu in (1, 2):
        begin = 8*(4616+cpu*CPU_WORDS+24)
        next_row = begin+8*104
        peer = 8*(4616+(3-cpu)*CPU_WORDS+24)
        for first, second in ((0, next_row), (begin, begin), (next_row, begin), (peer, next_row)):
            mutated = bytearray(raw)
            mutated[begin:begin+8] = raw[first:first+8] if first else bytes(8)
            mutated[next_row:next_row+8] = raw[second:second+8]
            reject(mutated, log)
    # First and third BSP patterns require a real rearm before dispatch.
    # Substituting the other pending ticket or a success tag must fail
    # even after rebuilding the references from the altered capture.
    for mask in (1, 2, 8, 1 << 8, 1 << 16, 1 << 24):
        mutated = bytearray(raw)
        offset = 4096*8
        ticket, = struct.unpack_from('<Q', mutated, offset)
        struct.pack_into('<Q', mutated, offset, ticket ^ mask)
        reject(mutated, log)
    return SIZE//8+45


def regression(layout, symbols, sites):
    """Preserve a PC boot originally refused for RF on the second BSP shot."""
    path = HERE/'fixtures/x86_pool_early_queue/rearm-rf.bin.xz'
    data = path.read_bytes()
    require(digest(data) == 'd3e84ddda82d59ab0bdac0cce5821b7ddbbcacf25b11474687a3ceaf92470ceb',
            'RF sample digest')
    sample = lzma.decompress(data, memlimit=64 << 20)
    raw, log = sample[:SIZE], sample[SIZE:]
    expected, stats = irq_model(raw, log, layout, symbols, sites)
    verify(raw, expected)
    require(stats['immediate_rf'] == 1, 'lost back-to-back delivery')

    def reject(changed, event_log):
        try:
            deliveries(changed, event_log, symbols, sites, layout)
        except ValueError:
            return
        raise ValueError('accepted non-identical immediate re-delivery')

    marker = b'Servicing hardware INT=0x30\n'
    head, first, second = log.split(marker, 2)
    require(b'RFL=00000202' in first and b'RFL=00010202' in second, 'expected RF boundary')
    reject(raw, head+marker+first.replace(b'RFL=00000202', b'RFL=00010202', 1)+marker+second)
    for field in (b'RAX', b'R15', b'RFL', b'RBX'):
        item = re.search(rb'\b'+field+rb'=([0-9a-f]+)', second)
        changed = bytearray(second)
        changed[item.end(1)-1] ^= 1
        reject(raw, head+marker+first+marker+changed)
    modified = bytearray(raw)
    modified[8*4099+2] ^= 1
    reject(modified, log)
    return dict(sha256=digest(raw), irq_sha256=digest(log), archive_sha256=digest(data),
                immediate_rf=1, modified_inputs_refused=6)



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
             TIMER, queue.ENQUEUE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             arbiter.SOURCE, credits.SOURCE, irq.SOURCE, gate, ipi.SOURCE, ipi.SEND,
             mailbox.SOURCE, mailbox.BSP, mailbox.AP, REQUESTS, lapic.SOURCE, lapic.ENTRY,
             rearm.SOURCE, rearm.ENTRY, rearm.TIMER, repeat.SOURCE, owner.SLOT,
             repeat.ACTIVE, queue.SOURCE, queue.ENTRY, dual.SOURCE, ROUNDS_FILE, early.SOURCE, early.ENTRY]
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
        rf_sample = regression(layout, symbols, sites)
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
                             'submissions', 'invalid_delay_refusals', 'duplicate_refusals',
                             'mailbox_acks', 'old_release_refusals', 'local_timers', 'ipis',
                             'ipi_dispatches', 'four_parked', 'both_eligible', 'pending_skipped',
                             'interleaved_allocations', 'owner_changes', 'foreign_positions',
                             'rearms', 'early_ties', 'immediate_rf',
                             'completion_wins', 'timeout_wins', 'saved_rf')}
    summary = dict(schema='heptakernel.x86-smp-pool-queue-rearm.v1', full_linux_acceptance='HOLD',
                   scope='Future-only timer rearm on two concurrent cyclic queues, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[424, 616, 808, 1000], rounds=ROUNDS,
                   pool_object_sha256=stack_pool.OBJECT, dispatch_object_sha256=dispatch.OBJECT,
                   dispatch_program_sha256=dispatch.PROGRAM, irq_program_sha256=PROGRAM,
                   irq_object_sha256=OBJECT, gate_sha256=GATE, irq_layout=symbols,
                   mailbox_helper_source_sha256=requests.PROGRAM,
                   submission_program_sha256=submit_proof.PROGRAM,
                   submission_object_sha256=submit_proof.OBJECT,
                   rendezvous_object_sha256=SYNC, rendezvous_source_sha256=program,
                   capture_bytes=SIZE, modified_captures_refused=negatives, rf_sample=rf_sample,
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
