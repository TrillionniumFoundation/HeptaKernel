#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Defer first LAPIC starts until both workers have exercised bounded HIA idle retries."""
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
    CPUS, SIZE, QEMU, ROUNDS, alias, digest, require, run, text_bytes, verify,
)

WAIT = guest.recovery.IDLE.parent/'x86_pool_delayed_ipi_v1.inc.hepta'
PROGRAM = 'f351590caf460d54bf380eaed210277f7629f908f74ace3dc0ca584a3b8663f7'
OBJECT = '1e117e3129fd13d94c9d71147346e1d4cc67043ddf86a563b696e4d41ba64f5c'
IMAGE = '38f69709b810cb2645275b36db6517e1ffce2bb7af12589c8fa61134e58984a7'


def interrupts(sources):
    inputs = [sources[i] for i in (18, 19, 13, 16, 17, 11, 10, 1, 2, 3)]
    code = guest.claim.compose(sources[42], sources[43], sources[40], sources[41], sources[38],
                               sources[36], sources[37], sources[35], *sources[30:33],
                               *sources[28:30], *sources[24:27], sources[22], sources[23],
                               sources[20], *inputs)
    code = guest.recovery.interrupts(code, sources[48])
    require(digest(code) == guest.PROGRAM, 'baseline interrupt program')
    code = code[:code.index(b'fn f1(')] + sources[-1] + code[code.index(b'fn f2('):]
    require(digest(code) == PROGRAM, 'delayed interrupt program')
    return code


def build(work, compiler, sources):
    """Relink the pinned base guest with only ipi_wait changed."""
    images, layout, sync, symbols, _ = guest.build(work, compiler, sources[:-1])
    code = interrupts(sources)
    raw = run(compiler, input=code, env={'PATH': ''})
    require(raw == run(compiler, input=code, env={'PATH': ''}), 'compiler drift')
    obj = alias(work, 'held', raw, OBJECT, ('ipi_install', 'ipi_wait', 'ipi_ap1', 'ipi_ap2',
                                           'ipi_ap3', 'ipi_ap0'))
    workers = [f'worker{cpu}.o' for cpu in range(CPUS)]
    exe = work/'held.elf'
    run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', *workers, 'final.o',
        'return.o', 'pool.o', 'dispatch.o', 'failure.o', 'completion.o', obj, 'sync.o',
        'vector.o', 'switch.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved guest symbols')
    run('objcopy', '-O', 'elf32-i386', exe, work/'held')
    require(text_bytes(exe) == text_bytes(work/'held'), 'loaded text differs')
    require(digest((work/'held').read_bytes()) == IMAGE, 'delayed image')
    frames = [item['frame_bytes'] for item in layout]
    bounds = [guest.stack_bound(obj, frames, cpu) for cpu in range(CPUS)]

    def symbols_of(path):
        return {line[2]: int(line[0], 16) for line in
                map(str.split, run('nm', path).decode().splitlines()) if len(line) == 3}

    original, addresses = symbols_of(work/'race.elf'), symbols_of(exe)
    fixed = ['pool', 'controllers_low', 'arena', 'final_state', 'capture_bytes']
    fixed += [f'{name}_{cpu}' for cpu in range(CPUS) for name in
              ('capture', 'switch_input', 'switch_output', 'measured_switch')]
    require(all(addresses[k] == original[k] for k in fixed), 'observer address drift')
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
    return images, layout, sync, symbols, sites


def validate(raw, log, layout, symbols, sites, negative=False):
    model, stats = guest.irq_model(raw, log, layout, symbols, sites)
    expected = bytearray(model)
    periods = []
    for cpu in (1, 2):
        marker = 8*(1024*cpu+244)
        sender = 0x400000 + 8*(1024*(cpu ^ 1)+192)
        struct.pack_into('<Q', expected, marker, sender)
        elapsed, = struct.unpack_from('<Q', raw, 8*(1024*cpu+196))
        require(cpu+2 <= elapsed <= 9, 'IPI before expected retry')
        periods.append(elapsed-1)
    verify(raw, bytes(expected))
    stats['first_worker_windows'] = periods
    if not negative:
        return stats, 0

    # The previous verifier uses zero-reserved marker words. Run all of
    # its controls after the new words have themselves been validated.
    baseline = bytearray(raw)
    for cpu in (1, 2):
        struct.pack_into('<Q', baseline, 8*(1024*cpu+244), 0)
    verify(bytes(baseline), model)
    refused = guest.controls(bytes(baseline), model, log, layout, symbols, sites)

    def reject(changed):
        try:
            validate(changed, log, layout, symbols, sites)
        except ValueError:
            return
        raise ValueError('delayed delivery control accepted')

    for cpu in (1, 2):
        for stamp in (0, cpu, 0x400000 + 8*(1024*(3 if cpu == 1 else 0)+192)):
            changed = bytearray(raw)
            struct.pack_into('<Q', changed, 8*(1024*cpu+244), stamp)
            reject(bytes(changed))
            refused += 1
        # Lower the observed window count and repair its complement.
        changed = bytearray(raw)
        struct.pack_into('<2Q', changed, 8*(1024*cpu+196), cpu+1, 15-cpu)
        reject(bytes(changed))
        refused += 1
    return stats, refused


def campaign(compiler, switch_object, gate, source_dir, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == guest.selector.COMPILER and
            digest(qemu.read_bytes()) == QEMU, 'compiler or QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = guest.inputs(switch_object, gate, source_dir)+[WAIT]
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
                path = output/f'held-{board}-{i:02}.bin'
                logfile = path.with_suffix('.bin.interrupts')
                if not replay:
                    guest.boot(qemu, work/'held', board, path)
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
        require(digest((work/'held').read_bytes()) == IMAGE, 'image changed')
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == guest.selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'input drift')
    totals = {metric: sum(item[metric] for item in observations)
              for metric in ('switches', 'reservations', 'retirements', 'releases', 'submissions',
                             'mailbox_acks', 'local_timers', 'ipis', 'ipi_dispatches', 'rearms',
                             'immediate_rf', 'return_claims', 'owner_recoveries', 'resubmissions',
                             'extended_waits', 'completion_wins', 'timeout_wins', 'saved_rf')}
    require(totals['extended_waits'] >= len(observations)*2, 'extended waits')
    summary = dict(schema='heptakernel.x86-smp-pool-delayed-ipi.v1', full_linux_acceptance='HOLD',
                   scope='Defer initial timer arms until AP1 and AP2 report one and two idle retries',
                   image_sha256=IMAGE, baseline_images=parents, switch_object_sha256=guest.PRIMITIVE,
                   compiler_sha256=guest.selector.COMPILER, qemu_sha256=QEMU,
                   irq_program_sha256=PROGRAM, irq_object_sha256=OBJECT, gate_sha256=guest.GATE,
                   wait_source_sha256=digest(sources[-1]), baseline_program_sha256=guest.PROGRAM,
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
