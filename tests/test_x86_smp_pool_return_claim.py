#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and run the four-CPU stack pool with one-shot HIA return claims after real IPI delivery."""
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
import test_x86_smp_pool_queue_rearm as predecessor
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
CLAIM = HERE/'fixtures/x86_pool_claim_return/claim.inc.c'
PROGRAM = '0ff3388cb8a342efdf967fa42e3a3dd48e2276c4cc5cf5ded4a8458f9f9609ba'
OBJECT = '8b91c0576d0af019ad25db799b3cc6858c288458f394933047c852ba980c00cd'
GATE = single.GATE
CASES = ('race',)
IMAGES = {'race': '7310b075dc654f41629f46c29b95efbc328ece5997020ddce3035ba0e15e13dd'}
POOL_WORDS = dual.LENGTH//8
SIZE = single.SIZE+dual.EXTRA


def observer(fragment, *inputs):
    source = predecessor.observer(*inputs)
    position = source.index(b'__attribute__((noipa)) static void execute(')
    source = source[:position]+fragment+b'\n'+source[position:]
    source = rearm.splice(source, b'word key = ap_log(CPU, round)[0];',
                          b'word key = claim_selection(round, witness);')
    source = rearm.splice(source, b'task_sp = e->steps[0].saved;',
                          b'task_sp = return_sp;\n        CHECK(task_sp == e->steps[0].saved);')
    return rearm.splice(source, b'row->selected = ap_log(CPU, r)[1];',
                        b'row->selected = return_sp;\n        CHECK(row->selected == ap_log(CPU, r)[1]);')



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
        r'^([0-9a-f]+) <(pending_ticket|claim_return|retire)>:', body, re.M)}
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
    expected = {'retire'} if retire else {'pending_ticket', 'claim_return'}
    require(len(stack) == (46 if retire else 35) and set(addresses) == expected,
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
    require(digest(receivers) == PROGRAM, 'per-CPU interrupt program')
    require(digest(sources[24]) == requests.PROGRAM, 'request table program')
    controller = claim.operations(receivers)
    require(digest(controller) == proof.CONTROLLER, 'controller program')
    modules = (
        (controller, 'return', proof.CONTROLLER_OBJECT, ('pending_ticket', 'claim_return')),
        (pool, 'pool', proof.POOL_OBJECT, ('reserve', 'activate', 'owner_done',
                                                  'peer_done', 'release_slot', 'cancel_slot')),
        (joined, 'dispatch', proof.DISPATCH_OBJECT, ('dispatch', 'suspend', 'retire')),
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
    harness = observer(sources[44], sources[6], sources[12], sources[14], sources[27], sources[39])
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
    worker = dict(inspect_slot=16, claim_selection=80, measured_switch=64, execute=176,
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
                          'owner_submit', 'completion_post', 'ipi_install', 'ipi_wait',
                          'pending_ticket', 'claim_return'):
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


def irq_model(raw, log, layout, irq_locations, sites):
    model, stats = predecessor.irq_model(raw, log, layout, irq_locations, sites)
    result = bytearray(model)
    for pair, cpu in enumerate((1, 2)):
        for r in range(ROUNDS):
            offset = 1024*cpu+512+10*r
            key, sp = struct.unpack_from('<2Q', model, offset*8)
            receipt = SIZE//8-2048+48*ROUNDS+8*(pair*ROUNDS+r)
            struct.pack_into('<8Q', result, receipt*8, key, key | 2, key | 1, key | 2,
                             sp, sp, key | 4, key+(1 << 24))
    stats.update(early_retirement_refusals=2*ROUNDS, return_claims=2*ROUNDS, stale_return_refusals=2*ROUNDS,
                 future_return_refusals=2*ROUNDS, invalid_stack_refusals=2*ROUNDS,
                 duplicate_return_refusals=2*ROUNDS)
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
    return SIZE//8+51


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
             repeat.ACTIVE, queue.SOURCE, queue.ENTRY, dual.SOURCE, ROUNDS_FILE, early.SOURCE, early.ENTRY,
             claim.SOURCE, claim.ENTRY, CLAIM, claim.GUARD]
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
                             'completion_wins', 'timeout_wins', 'saved_rf')}
    summary = dict(schema='heptakernel.x86-smp-pool-return-claim.v1', full_linux_acceptance='HOLD',
                   scope='One-shot post-IRQ HIA return claims on two concurrent queues, PC and Q35 MTTCG',
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[424, 616, 808, 1000], rounds=ROUNDS,
                   pool_object_sha256=proof.POOL_OBJECT, pool_program_sha256=proof.POOL,
                   dispatch_object_sha256=proof.DISPATCH_OBJECT,
                   dispatch_program_sha256=proof.DISPATCH, irq_program_sha256=PROGRAM,
                   irq_object_sha256=OBJECT, gate_sha256=GATE, irq_layout=symbols,
                   mailbox_helper_source_sha256=requests.PROGRAM,
                   controller_program_sha256=proof.CONTROLLER, controller_object_sha256=proof.CONTROLLER_OBJECT,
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
