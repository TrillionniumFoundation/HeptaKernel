#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and run the four-CPU stack pool with repeated HIA returns on concurrent wait queues."""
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
import test_x86_smp_pool_return_claim as predecessor
import test_x86_pool_return_owner as owner_proof
import compose_x86_pool_return_owner as recovery
import test_x86_pool_return_claim as proof
import compose_x86_pool_return_claim as claim
import compose_x86_pool_queue_rearm as early
from test_x86_smp_pool_dual_queue import submission_bound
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
WAITS = HERE/'fixtures/x86_pool_return_owner/observe.inc.c'
CLAIM = HERE/'fixtures/x86_pool_claim_return/claim.inc.c'
PROGRAM = 'ca46328e54648fc1d15fcdc9afa249a15c87e8a32d7532592982742c2a3fbca8'
OBJECT = '338b52d58a93a9bde45863c9c68f9ebbdd6d2fca2b7395947d3c41669f6ce5dc'
GATE = single.GATE
CASES = ('race',)
IMAGES = {'race': '10e57b432fc77121d427ff1ea42caa27995f507ec9a252d4d58b2a2bfddeca7f'}
POOL_WORDS = dual.LENGTH//8
SIZE = single.SIZE+dual.EXTRA


def observer(waits, *inputs):
    source = predecessor.observer(*inputs)
    begin = source.index(b'    if (!n) {\n        word kind =')
    end = source.index(b'    } else {\n        e->owner_ticket', begin)
    source = source[:begin]+waits+source[end:]
    changes = (
        (b'static word return_sp;', b'extern word claim_owner(word, word, word, word, word);\n'
         b'static word return_sp, return_owner;', 1),
        (b'#define CHECK(test)', b'extern word first_failure(word, word, word);\n#define CHECK(test)', 1),
        (b'mine.error = __LINE__; report();',
         b'mine.error = __LINE__; if (first_failure(ROOT+4612*8, CPU, __LINE__)) report(); for (;;) {}', 1),
        (b'    CHECK(retire(POOL, key, key+(1<<24), witness) == 0);',
         b'''    return_owner = claim_owner(POOL, key, witness);
    CHECK(return_owner && !claim_owner(POOL, key-(1<<24), witness));
    CHECK(!retire(POOL, return_owner, key+(1<<24), witness));''', 1),
        (b'    return key;', b'''    CHECK(!claim_owner(POOL, key, witness));
    final_state.retained[64*ROUNDS+(CPU/2)*ROUNDS+r] = return_owner;
    return key;''', 1),
        (b'for (word n = 0; n < 2; ++n)', b'for (word n = 0; n < 3; ++n)', 1),
        (b'&event->steps[n]', b'&event[2*(n/2)].steps[n & 1]', 1),
        (b'&e->steps[n]', b'&e[2*(n/2)].steps[n & 1]', 1),
        (b'mine.events[current].steps[visit].task_live',
         b'mine.events[current+2*(visit/2)].steps[visit & 1].task_live', 1),
        (b'!n && self[1] == row->marker && self[2] == 1',
         b'n < 2 && self[1] == row->marker && self[2] == n+1', 1),
        (b'n ? 128 : 3', b'n == 2 ? 128 : 3', 2),
        (b'task_sp == e->steps[0].saved', b'task_sp == e->steps[n-1].saved', 1),
        (b'        trace[10] = r+1;', b'''        word previous = key-(1<<24);
        if (n == 2) trace += 32;
        trace[10] = r+1;''', 1),
        (b'ap_log(CPU, r)[0] == e->lease', b'ap_log(CPU, r)[0] == previous', 1),
        (b'trace[12] == (e->lease | 4) && trace[14] == e->lease',
         b'trace[12] == (previous | 4) && trace[14] == previous', 1),
        (b'r < ROUNDS; r += 2)', b'r < ROUNDS; r += 4)', 1),
        (b'e[0].witness = e[1].witness = witness;',
         b'e[0].witness = e[1].witness = e[2].witness = e[3].witness = witness;', 1),
        (b'''        for (word i = 0; i < 2; ++i) {
            word round = r+i;''', b'''        for (word i = 0; i < 4; ++i) {
            word round = r+i;
            word last = i == 3;
            if (i && !last) barrier(e+i, round, 0);''', 1),
        (b'round, 1-i);', b'round, 1-last);', 1),
        (b'round, 2-i);', b'round, 2-last);', 1),
        (b'round, 3-i);', b'round, 3-last);', 1),
        (b'CHECK((word)(trace[2] != 0)+(trace[3] != 0) == 2-i);',
         b'CHECK((trace[2] || trace[3]) && (i || (trace[2] && trace[3])));', 1),
        (b'word index = key == e[0].lease ? 0 : 1;', b'word index = return_owner == e[0].lease ? 0 : 1;', 1),
        (b'CHECK(key == e[index].lease &&', b'CHECK(return_owner == e[index].lease &&', 1),
        (b'execute(e+index, witness, 1, round);', b'''CHECK(key == return_owner || key == return_owner+(1<<24));
                execute(e+index, witness, key == return_owner ? 1 : 2, round);''', 1),
        (b'barrier(e+1, r+1, 3);', b'barrier(e+3, r+3, 3);', 1))
    for old, new, count in changes:
        require(source.count(old) == count, 'observer change '+repr(old))
        source = source.replace(old, new)
    return source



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
    require(len(stack) == 73 and len(children[idle]) == 1,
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


def return_bound(obj, frames, retire=False):
    """Track controller calls to the query, claim and early retirement probe."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(pending_ticket|claim_return|claim_owner|retire)>:', body, re.M)}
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
    expected = {'retire'} if retire else {'pending_ticket', 'claim_return', 'claim_owner'}
    require(len(stack) == (46 if retire else 37) and set(addresses) == expected,
            'controller function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded controller')
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    bound = max(depth(address) for address in addresses.values())
    result = []
    for cpu in (1, 2):
        combined = frames[cpu]['guest']+frames[cpu]['claim_selection']+bound
        require(combined <= 65536-128, 'return claim stack headroom')
        result.append(dict(cpu=cpu, native_bound=bound, combined_bound=combined,
                           slack_above_canary=65536-128-combined))
    return result




def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    joined = dispatch.compose(sources[11], sources[10], *sources[1:4])
    require(digest(joined) == dispatch.PROGRAM, 'dispatch program')
    pool = claim.protected_pool(sources[45], sources[10])
    joined = claim.protected_dispatch(sources[45], joined)
    require(digest(pool) == proof.POOL and digest(joined) == proof.DISPATCH,
            'delivery guards')
    gate = alias(work, 'vector', sources[21], GATE, ('irq_enter',))
    require(digest(gate.read_bytes()) == 'ab70d50cb450915468d1395f074f7fa860caca9d51a6b754224c357f0a907c49',
            'clock gate alias')
    inputs = [sources[i] for i in (18, 19, 13, 16, 17, 11, 10, 1, 2, 3)]
    operations = queue.operations(sources[15], sources[33], sources[34], sources[24], sources[30], *inputs)
    require(digest(operations) == submit_proof.PROGRAM, 'completion program')
    receivers = claim.compose(sources[42], sources[43], sources[40], sources[41], sources[38], sources[36], sources[37], sources[35], *sources[30:33], *sources[28:30], *sources[24:27],
                              sources[22], sources[23], sources[20], *inputs)
    controller = recovery.controller(sources[46], receivers)
    receivers = recovery.interrupts(receivers, sources[48])
    require(digest(receivers) == PROGRAM, 'per-CPU interrupt program')
    require(digest(sources[24]) == requests.PROGRAM, 'request table program')
    require(digest(controller) == owner_proof.CONTROLLER, 'controller program')
    modules = (
        (controller, 'return', owner_proof.CONTROLLER_OBJECT, ('pending_ticket', 'claim_return', 'claim_owner')),
        (pool, 'pool', proof.POOL_OBJECT, ('reserve', 'activate', 'owner_done',
                                                  'peer_done', 'release_slot', 'cancel_slot')),
        (joined, 'dispatch', proof.DISPATCH_OBJECT, ('dispatch', 'suspend', 'retire')),
        (sources[49], 'failure', owner_proof.REPORT_OBJECT, ('first_failure',)),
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
    harness = observer(sources[47], sources[44], sources[6], sources[12], sources[14], sources[27], sources[39])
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
    timer = dict(barrier=32, check_low=16, collect_peer=112, measured_switch=64, guest=128)
    worker = dict(inspect_slot=16, barrier=32, live=16, frame=16, check_low=16, claim_selection=96,
                  measured_switch=64, execute=176, yield_level=176, task_body=144, guest=128)
    worker['id_of.part.0'] = 16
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
                          'owner_submit', 'completion_post', 'ipi_install', 'ipi_wait',
                          'pending_ticket', 'claim_return', 'claim_owner'):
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
                         submit=submission_bound(objects[-2], frames),
                         consume=return_bound(objects[0], frames),
                         early_retire=return_bound(objects[2], frames, retire=True))
    return images, layout, digest(program), irq_locations, sites


def shots(cpu, r):
    if cpu in (1, 2):
        return 1
    kind = (r//4+cpu//2) % 4
    return ((1, 1, 1, 3), (1, 1, 1, 3), (2, 1, 1, 1), (1, 2, 1, 1))[kind][r % 4]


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



def visits(worker, owner, task, lifetime, top, peak, current):
    """Reconstruct all three visits and both sets of restored task registers."""
    def values(role, ticket):
        return [0xac31000000000000 ^ (role << 48) ^ ticket ^ lane for lane in range(1, 7)]

    def frame(role, ticket):
        registers = values(role, ticket)
        return [registers[int(i)] for i in worker['lanes']] + [worker['pc']]

    sizes = worker['frame_bytes']
    switch = sizes['measured_switch']+56
    control = worker['top']-sizes['guest']-sizes['execute']-switch
    first = 2+3*lifetime
    marker = 0x123456789abcdef0 ^ token(task, owner, first)
    incoming = top-64
    for turn in range(3):
        key = token(task, owner, first+turn)
        depth = (task+current+turn) % 4
        task_sp = top-sizes['task_body']
        local = task_sp+32
        saved = task_sp-(depth+1)*sizes['yield_level']-switch
        require(saved % 16 == control % 16 == 8 and saved >= top-16384+128, 'stack bounds')
        peak = max(peak, top-incoming)
        marker = ((marker ^ key)*0x100000001b3 + 0x9e3779b97f4a7c15) & ((1 << 64)-1)
        if turn == 2:
            old, result, action, state = 0, 0, 128, stack_pool.stopped(task, first+turn)
        else:
            old, result, action, state = incoming, first+turn+1, 3, (key & ~0xff0000) | 1
        words = [key, incoming, control, saved, local, marker, turn+1, old, result,
                 action, 1, state, peak, depth]
        words += frame(0, key) + frame(task, key) + values(0, key)
        words += values(task, key-(1 << 24)) if turn else [0]*6
        yield words
        incoming = saved



def assignments(raw):
    """Only the winner of each pool reservation may vary across boots."""
    winners = {}
    interleaved = 0
    for base in range(0, ROUNDS, 4):
        allocated = set()
        for cpu in (1, 2):
            start = 4616+cpu*CPU_WORDS+24+104*base
            slots = tuple((struct.unpack_from('<Q', raw, (start+104*i)*8)[0] >> 8) & 255
                          for i in range(2))
            require(1 <= slots[0] < slots[1] <= dual.SLOTS, 'invalid reservation order')
            require(not allocated.intersection(slots), 'duplicate lease')
            allocated.update(slots)
            winners[base, cpu] = slots
        require(allocated == {1, 2, 3, 4}, 'missing slot')
        interleaved += int(winners[base, 1] not in ((1, 2), (3, 4)))
    return winners, interleaved


def lifetime_model(layout, winners):
    pool = [0]*POOL_WORDS
    pool[:2] = [layout[0]['top']-65536, CPUS]
    old = {}
    owner_changes = 0
    for task in range(1, dual.SLOTS+1):
        start = 512+4096*(task-1)
        for i in (*range(512, 1024), *range(3072, 4096)):
            pool[start+i] = fence(task, i)
        old[task] = (0, 0, None)
    words = [0]*4616
    records = []
    for cpu in range(CPUS):
        words[136+cpu] = 1
        words[144+8*cpu] = 4*ROUNDS
        words[4608+cpu] = cpu+1
        active = cpu in (1, 2)
        records.append([0, cpu, cpu+1, ROUNDS, 0, ROUNDS//2 if active else 0,
                        3*ROUNDS if active else 0, 1]+[fence(64+cpu, i) for i in range(16)])
    pending_rows = {}
    for r in range(ROUNDS):
        events = [[0]*104 for _ in range(CPUS)]
        for cpu, event in enumerate(events):
            event[16:20] = range(4*r+1, 4*r+5)
            event[20] = layout[cpu]['top']-72
        for cpu in (1, 2):
            if r % 4 >= 2:
                events[cpu][24:64] = pending_rows.pop((cpu, r))
                continue
            task = winners[r & ~3, cpu][r % 2]
            slot = 512+(task-1)*4096
            base = layout[cpu]['pool']+(slot+1024)*8
            generation = 2+3*(r//4)
            lease = token(task, cpu, generation)
            terminal = token(task, cpu, generation+2)
            previous_lease, end, prior_cpu = old[task]
            owner_changes += int(prior_cpu is not None and prior_cpu != cpu)
            event, peer = events[cpu], events[cpu ^ 1]
            event[0:7] = [lease, previous_lease, end, lease | 1, base+16384-64, terminal, terminal]
            event[21], event[23] = 4, pool[slot+7+task]
            peer[8:12] = [lease, terminal, terminal, base]
            peer[22] = 3+int(bool(end))
            peak_word = slot+328+cpu
            sequence = visits(layout[cpu], cpu, task, r//4, base+16384, pool[peak_word], r)
            for turn, row in enumerate(sequence):
                pool[peak_word] = row[12]
                if turn == 2:
                    pending_rows[cpu, r+2] = row
                    continue
                start = 24+40*turn
                event[start:start+40] = row
            old[task] = lease, terminal, cpu
            pool[slot] = pool[slot+7+task] = stack_pool.stopped(task, generation+2)
        for record, event in zip(records, events, strict=True):
            record.extend(event)
    for record in records:
        require(len(record) == CPU_WORDS, 'worker report size')
        words.extend(record)
    words.extend(pool)
    words.extend([0]*2048)
    stats = dict(reservations=ROUNDS, retirements=ROUNDS, releases=ROUNDS, switches=6*ROUNDS,
                 peer_turns=ROUNDS, old_release_refusals=ROUNDS-4, submissions=2*ROUNDS,
                 owner_changes=owner_changes, invalid_delay_refusals=2*ROUNDS, duplicate_refusals=2*ROUNDS)
    return struct.pack(f'<{SIZE//8}Q', *words), stats



def irq_model(raw, log, layout, irq_locations, sites):
    require(len(raw) == SIZE, 'observation size')
    reason, = struct.unpack_from('<Q', raw, 4612*8)
    require(reason == 0, f'guest check failed CPU {(reason >> 16)-1} line {reason & 65535}')
    events, immediate = deliveries(raw, log, irq_locations, sites, layout)
    winners, interleaved = assignments(raw)
    model, stats = lifetime_model(layout, winners)
    result = bytearray(model)
    pool = 4616+CPUS*CPU_WORDS
    vector = irq_locations['irq_enter']
    gate = (vector & 0xffff) | ((vector & 0xffff0000) << 32) | 0x8e0000180000
    windows = []
    for cpu in range(CPUS):
        region = 1024*cpu
        operand = ((0x400800+8*region) << 16) | 1023
        struct.pack_into('<3Q', result, (region+192)*8, ROUNDS, irq_locations[f'ipi_ap{cpu}'], operand)
        struct.pack_into('<Q', result, (region+256+2*(48+cpu))*8, gate)
        for r in range(ROUNDS):
            pos = region+196+2*r
            elapsed, check = struct.unpack_from('<2Q', raw, pos*8)
            require(1 <= elapsed <= 9 and check == 16*(r+1)-elapsed, 'idle budget records')
            windows.append(elapsed-1)
            struct.pack_into('<2Q', result, pos*8, elapsed, 16*(r+1)-elapsed)
    tail = [0]*2048
    rf = tied = credits_won = skipped = foreign = 0
    clocks = [0, 0]
    early = early_ties = 0
    cursors = [0, 0]
    repeated = 0
    for lifetime in range(ROUNDS//4):
        base = 4*lifetime
        generation = 2+3*lifetime
        for pair, cpu in enumerate((1, 2)):
            peer = cpu ^ 1
            a, b = winners[base, cpu]
            owners = {task: token(task, cpu, generation) for task in (a, b)}
            keys = dict(owners)
            kind = (lifetime+pair) % 4
            periods = (((3, 3), (1, 1)), ((1, 3), (3, 3)),
                       ((2, 2), (2, 2)), ((3, 2), (3, 2)))[kind]
            pending = {a, b}
            turns = {a: 0, b: 0}
            started = {a: clocks[pair], b: clocks[pair]}
            prior_winner = 0
            for r in range(base, base+4):
                delays = {t: periods[int(t == b)][turns[t]] for t in pending}
                deadlines = {t: started[t]+delays[t] for t in pending}
                posted = {a} if a in pending and (kind, turns[a]) in ((1, 1), (3, 0)) else set()
                def history(t):
                    return keys[t] | (1 if t in pending else 4)

                def ready(t):
                    return ((keys[t] & ~0xff0000) | 1 if t in pending else
                            stack_pool.stopped(t, generation+2))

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
                    due = {t for t in pending if t in posted or deadlines[t] <= now}
                    timer = 1024*peer+768+4*tick
                    struct.pack_into('<4Q', result, timer*8, now, initial, number, number | 65536)
                    frame = 4096+256*pair+4*tick
                    if index+1 < shots(peer, r):
                        require(not due, 'rearmed with eligible work')
                        earliest = min(pending, key=lambda t: (deadlines[t], t))
                        early += 1
                        early_ties += int(len(pending) == 2 and deadlines[a] == deadlines[b])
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
                repeated += int(task == prior_winner)
                prior_winner = task
                cursors[pair] = task
                key = keys[task]
                credit = int(task in posted)
                credits_won += credit
                status = key | (1 if credit else 2)
                row = base+int(task == b)
                position = 4616+cpu*CPU_WORDS+24+104*row
                turn = turns[task]
                selected, = struct.unpack_from('<Q', model, (position+27+40*turn)*8)
                start = 16*(row+2*turn+pair*ROUNDS)
                future = key+(1 << 24)
                tail[start:start+16] = [key, started[task], generation, credit, delays[task],
                                        future, key | 1, key, deadlines[task],
                                        (key & ~0xff0000) | 1, r+1, task, key | 4, future, key, selected]
                receipt = 48*ROUNDS+8*(pair*ROUNDS+r)
                tail[receipt:receipt+8] = [key, key | 2, key | 1, key | 2, selected, selected, key | 4, future]
                tail[64*ROUNDS+pair*ROUNDS+r] = owners[task]
                if turn:
                    pending.remove(task)
                else:
                    starts_next = clocks[pair]
                    started[task] = starts_next
                    turns[task] = 1
                    keys[task] = future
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
                 four_parked=ROUNDS//4, interleaved_allocations=interleaved, both_eligible=tied,
                 pending_skipped=skipped, foreign_positions=foreign, completion_wins=credits_won,
                 timeout_wins=2*ROUNDS-credits_won, saved_rf=rf, immediate_rf=immediate)
    stats.update(early_retirement_refusals=2*ROUNDS, return_claims=2*ROUNDS,
                 stale_return_refusals=2*ROUNDS, future_return_refusals=2*ROUNDS,
                 invalid_stack_refusals=2*ROUNDS, duplicate_return_refusals=2*ROUNDS,
                 owner_recoveries=2*ROUNDS, resubmissions=ROUNDS, consecutive_wins=repeated,
                 idle_windows=sum(windows), extended_waits=sum(n > 1 for n in windows))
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
    # The fourth BSP tick is an early delivery for the remaining waiter.
    # Substituting the other pending ticket or a success tag must fail
    # even after rebuilding the references from the altered capture.
    for mask in (1, 2, 8, 1 << 8, 1 << 16, 1 << 24):
        mutated = bytearray(raw)
        offset = (4096+4*3)*8
        ticket, = struct.unpack_from('<Q', mutated, offset)
        struct.pack_into('<Q', mutated, offset, ticket ^ mask)
        reject(mutated, log)
    # Even if the IRQ result, receipt and claimed SP are changed together,
    # the selected SP must agree with the original suspended frame.
    for pair, cpu in enumerate((1, 2)):
        for mask in (8, 16, 1 << 15):
            mutated = bytearray(raw)
            receipt = SIZE//8-2048+48*ROUNDS+8*(pair*ROUNDS)
            for offset in (1024*cpu+513, receipt+4, receipt+5):
                address, = struct.unpack_from('<Q', mutated, offset*8)
                struct.pack_into('<Q', mutated, offset*8, address ^ mask)
            reject(mutated, log)
    for cpu in range(CPUS):
        for count in (0, 10):
            mutated = bytearray(raw)
            struct.pack_into('<2Q', mutated, 8*(cpu*1024+196), count, 16-count)
            reject(mutated, log)
    for pos in (4612, SIZE//8-2048+64*ROUNDS, SIZE//8-2048+65*ROUNDS):
        mutated = bytearray(raw)
        mutated[pos*8] ^= 1
        reject(mutated, log)
    return SIZE//8+62


def inputs(switch_object, gate, source_dir):
    return [switch_object, source_dir/'x86_ready_set_v1.hepta', selector.SOURCE, update.SOURCE,
             FIXTURE/'start.S', FIXTURE/'start.ld', OBSERVER, FIXTURE/'rendezvous.inc.hepta',
             source_dir/'x86_smp_workers_v1.inc.hepta', source_dir/'x86_smp_ready_v1.inc.hepta',
             stack_pool.SOURCE, dispatch.SOURCE, previous.FRAGMENT, deadline.SOURCE,
             TIMER, queue.ENQUEUE, source_dir/'x86_pit_timeout_v1.inc.hepta', waiting.SOURCE,
             arbiter.SOURCE, credits.SOURCE, irq.SOURCE, gate, ipi.SOURCE, ipi.SEND,
             mailbox.SOURCE, mailbox.BSP, mailbox.AP, REQUESTS, lapic.SOURCE, lapic.ENTRY,
             rearm.SOURCE, rearm.ENTRY, rearm.TIMER, repeat.SOURCE, owner.SLOT,
             repeat.ACTIVE, queue.SOURCE, queue.ENTRY, dual.SOURCE, ROUNDS_FILE, early.SOURCE, early.ENTRY,
             claim.SOURCE, claim.ENTRY, CLAIM, claim.GUARD, recovery.SOURCE, WAITS, recovery.IDLE, recovery.REPORT]


def campaign(compiler, switch_object, gate, source_dir, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == selector.COMPILER, 'kernel compiler')
    require(digest(qemu.read_bytes()) == QEMU, 'QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = inputs(switch_object, gate, source_dir)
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
                             'submissions', 'invalid_delay_refusals', 'duplicate_refusals',
                             'mailbox_acks', 'old_release_refusals', 'local_timers', 'ipis',
                             'ipi_dispatches', 'four_parked', 'both_eligible', 'pending_skipped',
                             'interleaved_allocations', 'owner_changes', 'foreign_positions',
                             'rearms', 'early_ties', 'immediate_rf', 'return_claims',
                             'early_retirement_refusals', 'stale_return_refusals', 'future_return_refusals',
                             'invalid_stack_refusals', 'duplicate_return_refusals',
                             'owner_recoveries', 'resubmissions', 'consecutive_wins', 'idle_windows',
                             'extended_waits', 'completion_wins', 'timeout_wins', 'saved_rf')}
    summary = dict(schema='heptakernel.x86-smp-pool-return-owner.v1', full_linux_acceptance='HOLD',
                   scope='Repeated HIA return claims with bounded idle retries, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={(p.parent.name+'/'+p.name if p in (WAITS, REQUESTS) else p.name): digest(raw)
                                  for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[440, 616, 792, 968], rounds=ROUNDS,
                   pool_object_sha256=proof.POOL_OBJECT, pool_program_sha256=proof.POOL,
                   dispatch_object_sha256=proof.DISPATCH_OBJECT,
                   dispatch_program_sha256=proof.DISPATCH, irq_program_sha256=PROGRAM,
                   irq_object_sha256=OBJECT, gate_sha256=GATE, irq_layout=symbols,
                   mailbox_helper_source_sha256=requests.PROGRAM,
                   controller_program_sha256=owner_proof.CONTROLLER, controller_object_sha256=owner_proof.CONTROLLER_OBJECT,
                   failure_object_sha256=owner_proof.REPORT_OBJECT,
                   submission_program_sha256=submit_proof.PROGRAM,
                   submission_object_sha256=submit_proof.OBJECT,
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
