#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Race HIA roster reservations and reuse each selected lease under timer pressure."""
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

import test_x86_smp_pool_signal_at as previous
import test_x86_pool_claim_choice as proof
import compose_x86_pool_claim_choice as choice
import compose_x86_pool_signal_at as timed
import compose_x86_pool_signal_waiter as sender

import compose_x86_pool_reserve_roster as roster
import test_x86_pool_reserve_roster as batch
import test_x86_smp_pool_claim_choice as pickup

IMAGE = '5d4e54a070732cef9b691b744be2c34be16584e3d1029c8f1922e4c927c6ec75'

HELPER = b"""
extern word reserve_roster(word, word, word, word, word, word);

__attribute__((noipa)) static void acquire_pair(struct event *pair, word r, word witness)
{
    word leases[2] = {0, 7};
    word list = (word)(uintptr_t)leases;
    CHECK(!reserve_roster(POOL, list, 2, witness));
    CHECK(!leases[0] && leases[1] == 7);
    leases[1] = 0;
    CHECK(!reserve_roster(POOL, list, 0, witness));
    CHECK(!reserve_roster(POOL, list+1, 2, witness));
    CHECK(!reserve_roster(POOL, list, 2, witness+1));
    CHECK(!leases[0] && !leases[1]);
    CHECK(reserve_roster(POOL, list, 2, witness) == 2);
    CHECK(!reserve_roster(POOL, list, 2, witness));
    word *record = final_state.retained+84*ROUNDS+2*(r/4+CPU/2*(ROUNDS/4));
    for (word i = 0; i < 2; ++i) {
        CHECK(slot(id_of(leases[i]))[0] == (leases[i] | 1));
        pair[i].lease = record[i] = leases[i];
    }
}
"""


def observer(base):
    begin = base.index(b'        if (scenario == RETAINED) {')
    end = base.index(b'\n        }', begin)+len(b'\n        }')
    base = base[:begin]+b'        CHECK(scenario == 0);'+base[end:]
    marker = b'word guest(void) {'
    old = b'''            for (word i = 0; i < 2; ++i) {
                current = r+i;
                e[i].lease = reserve(POOL, 1, witness);'''
    new = b'''            acquire_pair(e, r, witness);
            for (word i = 0; i < 2; ++i) {
                current = r+i;'''
    require(base.count(marker) == 1 and base.count(old) == 1, 'reservation sites')
    return base.replace(marker, HELPER+marker).replace(old, new)


def reservation_bound(obj, frames):
    """Follow the worker controller through roster reservation."""
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', obj).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    addresses = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(reserve_roster)>:', body, re.M)}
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
    expected = {'reserve_roster'}
    require(len(stack) == 18 and set(addresses) == expected,
            'controller function inventory')

    def depth(fn, seen=()):
        require(fn in stack and fn not in seen, 'unbounded controller')
        return stack[fn]+max([8]+[depth(child, seen+(fn,)) for child in children[fn]])

    bound = max(depth(address) for address in addresses.values())
    result = []
    for cpu in (1, 2):
        combined = frames[cpu]['guest']+frames[cpu]['acquire_pair']+bound
        require(combined <= 65536-128, 'roster stack headroom')
        result.append(dict(cpu=cpu, native_bound=bound, combined_bound=combined,
                           slack_above_canary=65536-128-combined))
    return result


def build(work, compiler, sources):
    parents, layout, sync, symbols, _ = guest.build(work, compiler, sources[:-6])
    code = previous.program(sources[:-3])
    raw = run(compiler, input=code, env={'PATH': ''})
    require(raw == run(compiler, input=code, env={'PATH': ''}), 'compiler drift')
    obj = alias(work, 'timer', raw, previous.OBJECT, ('ipi_install', 'ipi_wait', 'ipi_ap1', 'ipi_ap2',
                                            'ipi_ap3', 'ipi_ap0'))
    signal = pickup.program(sources[:-1])
    compiled = run(compiler, input=signal, env={'PATH': ''})
    require(compiled == run(compiler, input=signal, env={'PATH': ''}), 'choice compiler drift')
    controller = alias(work, 'choice', compiled, proof.OBJECT, ('claim_choice',))
    allocation = roster.compose(sources[-1], sources[10])
    require(digest(allocation) == batch.PROGRAM, 'reservation program')
    native = run(compiler, input=allocation, env={'PATH': ''})
    require(native == run(compiler, input=allocation, env={'PATH': ''}), 'reservation compiler drift')
    reserve = alias(work, 'roster', native, batch.OBJECT, ('reserve_roster',))
    harness = previous.paired.observer((work/'observe.c').read_bytes(), b'')
    marker = b'                inject_signal(round, trace[2], witness);\n'
    require(harness.count(marker) == 1, 'controller stimulus call')
    harness = observer(pickup.observer(harness.replace(marker, b''), sources[-2]))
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
        if cpu in (1, 2):
            expected['claim_selection'] = 112
            expected['acquire_pair'] = 64
        require(frames[cpu] == expected, 'worker frame inventory')
    exe = work/'peer.elf'
    run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', *workers, 'final.o',
        controller, 'pool.o', 'dispatch.o', 'failure.o', 'completion.o', obj, reserve, 'sync.o',
        'vector.o', 'switch.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved guest symbols')
    run('objcopy', '-O', 'elf32-i386', exe, work/'peer')
    text = text_bytes(exe)
    require(text == text_bytes(work/'peer'), 'loaded text differs')
    require(digest((work/'peer').read_bytes()) == IMAGE, 'roster reservation image')
    calls = run('objdump', '-d', '-M', 'intel', exe).decode()
    forbidden = 'signal_waiter|inject_signal|completion_post|claim_owner|pending_ticket|claim_return|reserve'
    require(not re.search(r'call +[0-9a-f]+ <('+forbidden+r')>', calls) and
            len(re.findall(r'call +[0-9a-f]+ <claim_choice>', calls)) == 16 and
            len(re.findall(r'call +[0-9a-f]+ <reserve_roster>', calls)) == 12, 'controller calls')
    bounds = [previous.stack_bound(obj, frames, cpu) for cpu in range(CPUS)]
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
    symbols.update(sti=enabled, cli=disabled, bounds=bounds, consume=pickup.choice_bound(controller, frames),
                   reserve=reservation_bound(reserve, frames),
                   early_retire=guest.return_bound(work/'dispatch.o', frames, retire=True))
    return parents, layout, sync, symbols, sites


def model_choices(baseline, stats, layout):
    model, modified = pickup.model_choices(baseline, stats, layout)
    expected = bytearray(model)
    for pair, cpu in enumerate((1, 2)):
        for base in range(0, ROUNDS, 4):
            event = 4616+cpu*guest.CPU_WORDS+24+104*base
            position = 84*ROUNDS+2*(base//4+pair*(ROUNDS//4))
            for i in range(2):
                lease, = struct.unpack_from('<Q', model, 8*(event+104*i))
                struct.pack_into('<Q', expected, SIZE-16384+8*(position+i), lease)
                modified.append(position+i)
    stats.update(roster_batches=ROUNDS//2, reservation_refusals=5*ROUNDS//2)
    return bytes(expected), modified


def validate(raw, log, layout, symbols, sites, negative=False):
    baseline, stats = guest.irq_model(raw, log, layout, symbols, sites)
    expected, modified = model_choices(baseline, stats, layout)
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
            raise ValueError('roster capture mutation accepted')
    return stats, refused

def campaign(compiler, switch_object, gate, source_dir, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == guest.selector.COMPILER and
            digest(qemu.read_bytes()) == QEMU, 'compiler or QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = guest.inputs(switch_object, gate, source_dir)+[sender.SOURCE, timed.SOURCE, timed.STIMULUS, choice.SOURCE, pickup.CHOICE, roster.SOURCE]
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
                             'early_tick_refusals', 'duplicate_credit_refusals', 'held_credits',
                             'roster_choices', 'duplicate_lease_refusals', 'list_alignment_refusals',
                             'empty_list_refusals', 'roster_batches', 'reservation_refusals')}
    require(totals['completion_wins'] == len(observations)*9, 'paired completion totals')
    summary = dict(schema='heptakernel.x86-smp-pool-reserve-roster.v1', full_linux_acceptance='HOLD',
                   scope='HIA roster reservation and one-shot selection after directed IPIs',
                   image_sha256=IMAGE, baseline_images=parents, switch_object_sha256=guest.PRIMITIVE,
                   compiler_sha256=guest.selector.COMPILER, qemu_sha256=QEMU,
                   irq_program_sha256=previous.PROGRAM, irq_object_sha256=previous.OBJECT, gate_sha256=guest.GATE,
                   signal_source_sha256=digest(sources[-6]), stimulus_sha256=digest(sources[-4]),
                   tick_source_sha256=digest(sources[-5]), observer_sha256=digest(sources[-2]),
                   choice_source_sha256=digest(sources[-3]), choice_program_sha256=proof.PROGRAM,
                   choice_object_sha256=proof.OBJECT, reservation_program_sha256=batch.PROGRAM,
                   reservation_object_sha256=batch.OBJECT, reservation_source_sha256=digest(sources[-1]),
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
