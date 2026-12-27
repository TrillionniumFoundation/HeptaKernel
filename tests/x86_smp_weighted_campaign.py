# SPDX-License-Identifier: GPL-2.0-only
"""Weighted AP campaign with separate counts for deliveries and owner changes."""
import argparse
import json
import lzma
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import test_x86_smp_user_exit as retired
import test_x86_smp_user_roots as roots
import test_x86_smp_user_handoff as handoff
from test_x86_smp_stack_pool import QEMU, digest, require, selector


def campaign(profile, compiler, qemu, switch, clock, gate, entry, root, output, repeats, replay, pack):
    require(1 <= repeats <= 32 and (replay or not pack), 'repeats or --pack without --replay')
    require(digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'compiler or QEMU wrapper')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = profile.inputs(root, switch, clock, gate, entry)
    sources = [p.read_bytes() for p in paths]
    inventory = {'summary.json'}
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    cases = [(board, i) for board in ('pc', 'q35') for i in range(repeats)]
    size = profile.START+profile.EXTRA
    metrics = []
    expected = roots.expected_tables()
    if packed:
        require(not pack and not archive.is_symlink(), 'archive path')
        limit = len(cases)*(size+4+(1 << 20))
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=limit+1)
        require(len(data) <= limit and decoder.eof and not decoder.unused_data, 'archive bounds')
        inventory.add(archive.name)
    combined = bytearray()
    rows = []
    cursor = words = logs = changed_kernel = changed_tables = changed_exit = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        layout, symbols, sites, meta = profile.build(work, compiler, sources)
        for board, i in cases:
            path = output/f'{profile.NAME}-{board}-{i:02}.bin'
            logfile = path.with_suffix('.bin.interrupts')
            if not replay:
                handoff.user.boot(qemu, work/profile.NAME, board, path)
            if packed:
                require(cursor+4 <= len(data), 'record absent')
                length, = struct.unpack_from('<I', data, cursor)
                begin = cursor+4
                cursor = begin+size+length
                require(length <= 1 << 20 and cursor <= len(data), 'trace length')
                raw, log = data[begin:begin+size], data[begin+size:cursor]
            else:
                for item in (path, logfile):
                    require(item.is_file() and not item.is_symlink(), 'missing observation')
                    inventory.add(item.name)
                raw, log = path.read_bytes(), logfile.read_bytes()
                require(len(log) <= 1 << 20 and len(raw) == size, 'capture bounds')
            tasks, apps, altered, changed, traces = profile.TRACE.validate(
                retired.before_exit(raw[:retired.START+retired.EXTRA]), log, layout, symbols, sites, i == 0)
            roots.compare_tables(raw[roots.START:retired.START], expected)
            if i == 0:
                changed_tables += roots.controls(raw[roots.START:retired.START], expected)
                changed_exit += retired.exit_controls(raw[:retired.START+retired.EXTRA])
            metrics.append(profile.check(raw, i == 0))
            if pack:
                combined.extend(struct.pack('<I', len(log))+raw+log)
            changed_kernel += altered
            words += changed
            logs += traces
            rows.append(dict(board=board, file=path.name, sha256=digest(raw),
                             log_sha256=digest(log), kernel=tasks, user=apps))
        require(not packed or cursor == len(data), 'trailing capture bytes')
        require(digest((work/profile.NAME).read_bytes()) == profile.IMAGE, 'image drift')
    require(sources == [p.read_bytes() for p in paths] and digest(qemu.read_bytes()) == QEMU and
            digest(compiler.read_bytes()) == selector.COMPILER, 'inputs changed')
    names = ('switches', 'reservations', 'retirements', 'releases', 'local_timers', 'ipis',
             'roster_choices', 'completion_wins', 'timeout_wins', 'equal_tick_grants')
    counts = {name: sum(item['kernel'][name] for item in rows) for name in names}
    boots = len(cases)
    totals = dict(boots=boots, address_spaces=4*boots, first_cr3_loads=2*boots,
                  activation_refusals=12*boots, changed_tables_refused=changed_tables,
                  user_interrupts=profile.TRACE.interrupts*boots, user_cr3_switches=128*boots,
                  terminal_mutations_refused=changed_exit, user_retirements=4*boots,
                  kernel_root_returns=2*boots, rejected_exits=10*boots, user_exits=2*boots,
                  handoffs=4*boots, rejected_handoffs=12*boots,
                  kernel_corruptions_refused=changed_kernel, altered_user_words_refused=words,
                  altered_logs_refused=logs, **counts)
    require(all(row.keys() == metrics[0].keys() for row in metrics), 'profile metrics')
    require(not totals.keys() & metrics[0].keys(), 'ambiguous metrics')
    totals.update({k: sum(row[k] for row in metrics) for k in metrics[0]})
    identities = [dict(name=p.name, sha256=digest(s)) for p, s in zip(paths, sources, strict=True)]
    summary = dict(schema=f'heptakernel.x86-smp-user-{profile.NAME}.v1', full_linux_acceptance='HOLD',
                   scope=profile.SCOPE, previous_image=profile.BASELINE, image_sha256=profile.IMAGE,
                   program_sha256=profile.PROGRAM, object_sha256=profile.OBJECT,
                   handoff_image=handoff.IMAGE, user_gate=handoff.user.GATE, user_entry=handoff.user.ENTRY,
                   compiler_sha256=selector.COMPILER, qemu_sha256=QEMU,
                   capture_bytes=size, sources=identities, observations=rows, **meta, **totals)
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
    print(json.dumps(dict(fresh_boots=0 if replay else len(cases), full_linux_acceptance='HOLD',
                          **totals), sort_keys=True))


def main(profile):
    parser = argparse.ArgumentParser(description=profile.__doc__)
    for name in ('compiler', 'qemu', 'switch-object', 'clock-gate', 'gate', 'entry', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--root', type=Path, default=profile.HERE.parent)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    args = parser.parse_args()
    campaign(profile, args.compiler.resolve(strict=True), args.qemu.resolve(strict=True), args.switch_object,
             args.clock_gate, args.gate, args.entry,
             args.root, args.output.resolve(), args.repeats, args.replay, args.pack)
