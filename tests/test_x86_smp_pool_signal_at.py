#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inject HIA completion from a real LAPIC callback before its waiting-task scan."""
import argparse
import json
import lzma
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_smp_pool_return_owner as guest
from test_x86_smp_pool_return_owner import (
    CPUS, SIZE, FLAGS, check_binding, QEMU, ROUNDS, alias, digest, require, run, text_bytes, verify,
)

import test_x86_smp_pool_signal_waiter as paired
import compose_x86_pool_signal_at as timed
import compose_x86_pool_signal_waiter as sender

PROGRAM = '46219285043204f0876dd757cfe158b1527545141ac83d58a73480a9f69dc851'
OBJECT = '126bf3f5d3d868c0bb4cb63510823c15309f2d45e1edb9e5beb6541886820ff4'
IMAGE = '4c62206b7beedcca1705fa9261604f26aeb2bd57be0f297b4d374d06e6a5c3cc'


def program(sources):
    inputs = [sources[i] for i in (18, 19, 13, 16, 17, 11, 10, 1, 2, 3)]
    code = guest.claim.compose(sources[42], sources[43], sources[40], sources[41], sources[38],
                               sources[36], sources[37], sources[35], *sources[30:33],
                               *sources[28:30], *sources[24:27], sources[22], sources[23],
                               sources[20], *inputs)
    result = timed.compose(code, sources[48], *sources[-3:])
    require(digest(result) == PROGRAM, 'signal program')
    return result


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
    require(len(stack) == 76 and len(children[idle]) == 1,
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
    parents, layout, sync, symbols, _ = guest.build(work, compiler, sources[:-3])
    code = program(sources)
    raw = run(compiler, input=code, env={'PATH': ''})
    require(raw == run(compiler, input=code, env={'PATH': ''}), 'compiler drift')
    obj = alias(work, 'timer', raw, OBJECT, ('ipi_install', 'ipi_wait', 'ipi_ap1', 'ipi_ap2',
                                            'ipi_ap3', 'ipi_ap0'))
    harness = paired.observer((work/'observe.c').read_bytes(), b'')
    marker = b'                inject_signal(round, trace[2], witness);\n'
    require(harness.count(marker) == 1, 'controller stimulus call')
    harness = harness.replace(marker, b'')
    (work/'inject.c').write_bytes(harness)
    workers, frames = [], []
    for cpu in range(CPUS):
        name = f'peer{cpu}'
        run('gcc', *FLAGS, '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
            '-ffreestanding', '-fstack-usage', '-mno-red-zone', '-mgeneral-regs-only', f'-DCPU={cpu}',
            '-c', 'inject.c', '-o', name+'.o', cwd=work)
        workers.append(work/(name+'.o'))
        sizes = {}
        for line in (work/(name+'.su')).read_text().splitlines():
            label, size, kind = line.split('\t')
            require(kind == 'static', 'dynamic observation frame')
            sizes[label.split(':')[-1].removesuffix(f'_{cpu}')] = int(size)
        frames.append(sizes)
    for cpu, item in enumerate(layout):
        expected = item['frame_bytes'].copy()
        require(frames[cpu] == expected, 'controller observation frames')
    exe = work/'peer.elf'
    run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', *workers, 'final.o',
        'return.o', 'pool.o', 'dispatch.o', 'failure.o', 'completion.o', obj, 'sync.o',
        'vector.o', 'switch.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved guest symbols')
    run('objcopy', '-O', 'elf32-i386', exe, work/'peer')
    text = text_bytes(exe)
    require(text == text_bytes(work/'peer'), 'loaded text differs')
    require(digest((work/'peer').read_bytes()) == IMAGE, 'interrupt stimulus image')
    calls = run('objdump', '-d', '-M', 'intel', exe).decode()
    require(not re.search(r'call +[0-9a-f]+ <(signal_waiter|inject_signal|completion_post)>', calls),
            'controller prepost or signal call')
    bounds = [stack_bound(obj, frames, cpu) for cpu in range(CPUS)]
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    require(addresses['pool'] == guest.dual.POOL and addresses['controllers_low'] == guest.dual.STACK and
            addresses['arena'] == 0x400000 and addresses['capture_bytes'] == SIZE, 'memory layout')
    for cpu in range(CPUS):
        view = work/f'peer_view{cpu}'
        labels = ('measured_switch', 'switch_input', 'switch_output')
        args = [option for label in labels for option in ('--redefine-sym', f'{label}_{cpu}={label}')]
        run('objcopy', *args, exe, view)
        require(text_bytes(view) == text, 'observer alias changed instructions')
        offset, lanes = check_binding(work/'switch.o', view)
        layout[cpu].update(pc=addresses[f'measured_switch_{cpu}'] + int(offset),
                           lanes=lanes, frame_bytes=frames[cpu])
    for name in ('irq_enter', 'ipi_install', 'ipi_wait', 'ipi_ap0', 'ipi_ap1', 'ipi_ap2', 'ipi_ap3'):
        symbols[name] = addresses[name]
    instructions = [(int(addr, 16), op) for addr, op in re.findall(
        r'^ *([0-9a-f]+):\s+([^\n]+)', run('objdump', '-d', '-M', 'intel',
        '--no-show-raw-insn', exe).decode(), re.M)]
    enabled = [pc for pc, op in instructions if op == 'sti']
    disabled = [pc for pc, op in instructions if pc > enabled[0] and op == 'cli']
    require(len(enabled) == len(disabled) == 1 and enabled[0] < disabled[0],
            'common interrupt window')
    sites = [pc for pc, _ in instructions if enabled[0] < pc <= disabled[0]]
    require(not any(op.startswith('call') and pc in sites for pc, op in instructions),
            'call inside interruptible window')
    symbols.update(sti=enabled, cli=disabled, bounds=bounds)
    return parents, layout, sync, symbols, sites


def model_credits(model, stats):
    start = SIZE//8-2048
    expected = bytearray(model)
    modified = list(range(3, 32*ROUNDS, 16)) + list(range(66*ROUNDS, 82*ROUNDS))
    held = equal = issued = 0

    def read(index):
        return struct.unpack_from('<Q', model, 8*index)[0]

    for pair, cpu in enumerate((1, 2)):
        timer = cpu ^ 1
        for base in range(0, ROUNDS, 4):
            phase = (base//4+pair) % 4
            if phase == 0:
                continue
            turn = int(phase == 1)
            r = base+turn
            row = start+16*(base+2*turn+pair*ROUNDS)
            key, _, _, credit = struct.unpack_from('<4Q', model, 8*row)
            require(credit == int(phase != 2) and (key >> 16) & 255 == cpu+1, 'signal reference')
            struct.pack_into('<Q', expected, 8*(row+3), 0)
            snapshot = start+32*ROUNDS+8*(r+ROUNDS*pair)
            require(read(snapshot+2) == key, 'first pending task')
            wait = 2 if phase == 2 else 1
            target = read(snapshot+5)+wait
            deadline = read(row+8)
            require((target == deadline) if phase == 2 else target < deadline, 'stimulus tick')
            frame = 4096+256*pair+4*(target-1)
            first = (target-1, read(frame-3)) if wait == 2 else (0, 0)
            if wait == 2:
                require(read(frame-4) & 8, 'missing early timer')
            issued += 1
            receipt = start+66*ROUNDS+8*(r+ROUNDS*pair)
            struct.pack_into('<8Q', expected, 8*receipt, key, target, read(frame+1), deadline,
                             timer+1, key | 1, *first)

            # An equal-deadline peer can win the cyclic scan first. The
            # original interrupt frame remains the source of the credit.
            for n in range(r, base+4):
                event = timer*1024+512+10*n
                if read(event) == key:
                    break
            else:
                raise ValueError('signal never selected')
            selected_tick = read(event+8)
            require(n <= r+1 and selected_tick == target+n-r, 'late signal')
            held += int(n != r)
            if phase == 2:
                equal += 1
                result = 4096+256*pair+4*(selected_tick-1)
                for index in (event+1, result):
                    require(read(index) == key | 2, 'deadline baseline')
                    struct.pack_into('<Q', expected, index*8, key | 1)
                    modified.append(index-start)
            else:
                require(read(event+1) == key | 1 and n == r, 'first-tick completion')
    require(issued-equal == stats['completion_wins'] and equal == 3, 'signal cadence')
    stats['completion_wins'] = issued
    stats['timeout_wins'] -= equal
    stats.update(equal_tick_grants=equal, held_credits=held, early_tick_refusals=equal,
                 duplicate_credit_refusals=issued)
    return bytes(expected), modified


def validate(raw, log, layout, symbols, sites, negative=False):
    baseline, stats = guest.irq_model(raw, log, layout, symbols, sites)
    expected, modified = model_credits(baseline, stats)
    verify(raw, expected)
    require(stats['completion_wins'] == 9, 'peer signal count')
    if not negative:
        return stats, 0
    # Replay the previous controls on the common records. Normalize
    # only fields already checked against the peer delivery model.
    common = bytearray(raw)
    for index in modified:
        at = SIZE-16384+index*8
        common[at:at+8] = baseline[at:at+8]
    verify(bytes(common), baseline)
    refused = guest.controls(bytes(common), baseline, log, layout, symbols, sites)
    for index in modified:
        changed = bytearray(raw)
        changed[SIZE-16384+index*8] ^= 1
        try:
            verify(bytes(changed), expected)
        except ValueError:
            refused += 1
        else:
            raise ValueError('peer stimulus mutation accepted')
    return stats, refused

def campaign(compiler, switch_object, gate, source_dir, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == guest.selector.COMPILER and
            digest(qemu.read_bytes()) == QEMU, 'compiler or QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = guest.inputs(switch_object, gate, source_dir)+[sender.SOURCE, timed.SOURCE, timed.STIMULUS]
    sources = [path.read_bytes() for path in paths]
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    inventory = {'summary.json'}
    observations = []
    combined = bytearray()
    negatives = 0
    cursor = 0
    if packed:
        require(not archive.is_symlink() and not pack, 'archive path')
        limit = 2*repeats*(SIZE+4+(1 << 20))
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=limit+1)
        require(len(data) <= limit and decoder.eof and not decoder.unused_data, 'archive size or tail')
        inventory.add(archive.name)
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        parents, layout, sync, symbols, sites = build(work, compiler, sources)
        for board in ('pc', 'q35'):
            for i in range(repeats):
                path = output/f'peer-{board}-{i:02}.bin'
                logfile = path.with_suffix('.bin.interrupts')
                if not replay:
                    guest.boot(qemu, work/'peer', board, path)
                if packed:
                    require(cursor+4 <= len(data), 'missing IRQ record')
                    length, = struct.unpack_from('<I', data, cursor)
                    start = cursor+4
                    cursor = start+SIZE+length
                    require(length <= 1 << 20 and cursor <= len(data), 'IRQ record length')
                    raw, log = data[start:start+SIZE], data[start+SIZE:cursor]
                else:
                    for item in (path, logfile):
                        require(not item.is_symlink() and item.is_file(), 'missing observation')
                        inventory.add(item.name)
                    raw, log = path.read_bytes(), logfile.read_bytes()
                    require(len(log) <= 1 << 20, 'IRQ log bound')
                stats, refused = validate(raw, log, layout, symbols, sites, i == 0)
                negatives += refused
                if pack:
                    combined.extend(struct.pack('<I', len(log))+raw+log)
                observations.append(dict(board=board, file=path.name, sha256=digest(raw),
                                         irq_log=logfile.name, irq_sha256=digest(log), **stats))
        require(not packed or cursor == len(data), 'trailing IRQ archive bytes')
        require(digest((work/'peer').read_bytes()) == IMAGE, 'image changed')
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == guest.selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'input drift')
    totals = {metric: sum(item[metric] for item in observations)
              for metric in ('switches', 'reservations', 'retirements', 'releases', 'submissions',
                             'mailbox_acks', 'local_timers', 'ipis', 'ipi_dispatches', 'rearms',
                             'immediate_rf', 'return_claims', 'owner_recoveries', 'resubmissions',
                             'extended_waits', 'completion_wins', 'timeout_wins', 'saved_rf', 'equal_tick_grants',
                             'early_tick_refusals', 'duplicate_credit_refusals', 'held_credits')}
    require(totals['completion_wins'] == len(observations)*9, 'paired completion totals')
    summary = dict(schema='heptakernel.x86-smp-pool-signal-at.v1', full_linux_acceptance='HOLD',
                   scope='LAPIC callback signals parked peer jobs at the requested tick before cyclic selection',
                   image_sha256=IMAGE, baseline_images=parents, switch_object_sha256=guest.PRIMITIVE,
                   compiler_sha256=guest.selector.COMPILER, qemu_sha256=QEMU,
                   irq_program_sha256=PROGRAM, irq_object_sha256=OBJECT, gate_sha256=guest.GATE,
                   signal_source_sha256=digest(sources[-3]), stimulus_sha256=digest(sources[-1]),
                   tick_source_sha256=digest(sources[-2]), baseline_program_sha256=guest.PROGRAM,
                   rendezvous_source_sha256=sync, layout=layout, irq_layout=symbols,
                   capture_bytes=SIZE, modified_captures_refused=negatives, rounds=ROUNDS,
                   boots=len(observations), observations=observations, **totals)
    encoded = (json.dumps(summary, sort_keys=True, indent=2)+'\n').encode()
    report = output/'summary.json'
    if replay:
        require(not report.is_symlink() and report.read_bytes() == encoded, 'summary drift')
    else:
        report.write_bytes(encoded)
    require({p.name for p in output.iterdir()} == inventory, 'observation inventory')
    if pack:
        pack.mkdir(parents=True, exist_ok=False)
        (pack/archive.name).write_bytes(lzma.compress(combined))
        (pack/report.name).write_bytes(encoded)
    print(json.dumps(dict(fresh_boots=0 if replay else len(observations), verified=len(observations),
                          changed=negatives, full_linux_acceptance='HOLD', **totals), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--switch-object', type=Path, required=True)
    parser.add_argument('--gate', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=guest.selector.READY.parent)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path, help='store verified raw bytes in a new directory')
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.switch_object, args.gate, args.source_dir,
             args.qemu.resolve(strict=True), args.output.resolve(), args.repeats, args.replay, args.pack)
