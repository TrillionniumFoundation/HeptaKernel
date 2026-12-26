#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify context recovery from the hardware GS base and raw IRQ frame."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_irq_gs as gs
import test_x86_owner_irq_dispatch_qemu as irq
from test_x86_owner_irq_dispatch_qemu import command, fresh, require, retired, stack, strict_json

WRAPPER = 0x218cb
BEFORE = ('gs-check', 'gs-accepted', 'gs-callback', 'gs-msr', 'gs-dispatch')
AFTER = ('gs-return',)
CALLS = {
    'gs-accepted': (0x210dd, 0x21452), 'gs-callback': (0x2120d, 0x10e8),
    'gs-msr': (0x213a7, 0x10e8), 'gs-return': (0x21400, 0),
}


def bind(output, mode='normal', *, provider=gs, profile='gs', providers=stack.GS_PROVIDERS,
         text=None, wrapper_offset=WRAPPER):
    driver, built = irq.bind(output, mode, provider=provider, profile=profile, providers=providers,
                             text=text or stack.GS_IMAGES[mode], wrapper_offset=wrapper_offset)
    data = built['binding']
    names, points = data['symbols'], data['points']
    start = names['hia_owner_irq_dispatch'] - wrapper_offset
    rows = driver.decoded_rows(output / 'guest.elf', {'objdump': {'path': shutil.which('objdump')}})
    seen = {ip-start for ip, (_, op, _) in rows.items()
            if start+0x2103f <= ip < start+0x21452 and op in ('call', 'callq')}
    require(seen == {offset for offset, _ in CALLS.values()}, 'GS private call inventory')
    for role, (offset, target) in CALLS.items():
        ip = start + offset
        require(rows[ip][0] == b'\xe8' + struct.pack('<i', target-offset-5) and
                rows[ip+5][0] == bytes.fromhex('488b85c0fdffff'), 'GS target or return load')
        points[role] = ip+5
    points.update({'gs-dispatch': start, 'gs-check': start+0x21452})
    driver.evidence.POINT_NAMES.update((*BEFORE, *AFTER))
    driver.evidence.filter_spec(points)
    return driver, built


def wrapper(names, rows, current, chosen, *, supplied=None):
    fresh.check_arguments(rows['dispatch-enter'], (current if supplied is None else supplied,))
    for key in ('gs-check', 'gs-dispatch'):
        state = rows[key]
        require((state['rsp'], state['rbp'], state['rdi'], state['rsi']) ==
                (current-1240, current-144, current-1232, current-720), 'GS private slots')
    require(rows['gs-check']['rax'] & 1538 == 2 and
            rows['gs-dispatch']['rax'] == names['owner_frame_contracts'], 'GS flags or table')
    for key, value in (('gs-accepted', names['task0_frame']), ('gs-callback', names['irq_dispatch']),
                       ('gs-msr', 0xfee00900), ('gs-return', chosen)):
        state = rows[key]
        require((state['rsp'], state['rbp'], state['rdx'], state['rax']) ==
                (current-1232, current-144, current-720, value), 'GS return ' + key)
    return current-1248


def cycles(reader, text, points, names, halted, n):
    require(n >= 9, 'too few completed GS dispatches')
    return irq.checked_prefix(reader, text, points, names, halted, n, before=BEFORE,
                              suffix=AFTER, wrapper=wrapper)


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    return irq.jobs(driver, built, raw, n, cpu, msr, ticks, word, read, cycles=cycles)


def campaign(output, qemu, compiler, core, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        gs.build(compiler, core, output)
    driver, built = bind(output)
    result = {'clock': 'icount-shift-4', 'original_stack_reclamation': False,
              'image_sha256': built['image']['sha256'], 'boards': []}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=command, finish_phase=10)
        observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=command, jobs=jobs)
        n = observed['irq_publications']
        observed.update(hia_dispatches=n, gs_contexts=n, private_returns=22*n, deferred_observations=n-1,
                        frame_checks=n, accepted_eois=n, lease_closures=3, temporary_stack_releases=2,
                        successful_page_releases=4)
        result['boards'].append(observed)
    path = output / 'gs-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved GS summary differs')
    else:
        driver.write_json(path, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--core', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    print(json.dumps(campaign(args.output, args.qemu, args.compiler, args.core, args.verify), indent=2))
