#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind all HIA IRQ transitions and every closure to actual RF guest traces."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_lease_transition as transition
import test_x86_owner_reuse_qemu as fresh
import test_x86_owner_terminal_retire_qemu as retired
from runtime103_qmp_binding import require, strict_json

TEXT = 'd77cf607145a9d26f083a9fb0e8ca08c9e22dfb21102821d5799c9127340d10c'
PAIRS = {
    'route': ('hia_owner_irq_route', 'owner_irq_routed', 'irq-capture-flags'),
    'enter': ('hia_owner_irq_enter', 'owner_irq_entered', None),
    'capture': ('hia_owner_capture_commit', 'owner_capture_committed', 'current-return'),
    'complete': ('hia_owner_irq_return', 'owner_irq_returned', 'eoi-return'),
}


def bind(output, *, extra=(), text=TEXT, image_binding=None):
    driver, built = retired.bind(output, extra=('reuse', 'transition', *extra), expected_text=text,
                                 image_binding=image_binding)
    data = built['binding']
    names = data['symbols']
    transition.layout(names)
    reader = driver.evidence
    for role, (start, end, previous) in PAIRS.items():
        pair = (role + '-entry', role + '-exit')
        for key in ('FIRST_CHAIN', 'CYCLE_CHAIN'):
            chain = getattr(reader, key)
            predecessor = previous or ('acquire-return' if key == 'FIRST_CHAIN' else 'observe-return')
            at = chain.index(predecessor) + 1
            setattr(reader, key, (*chain[:at], *pair, *chain[at:]))
        reader.POINT_NAMES = reader.POINT_NAMES.union(pair)
        data['points'].update(zip(pair, (names[start], names[end])))
    reader.filter_spec(data['points'])
    return driver, built


def command(driver, built, qemu, board, folder, fd):
    args = fresh.command(driver, built, qemu, board, folder, fd)
    names = built['binding']['symbols']
    keys = ('hia_owner_release_close', 'owner_terminal_closed', 'owner_reuse_closed')
    args[args.index('-dfilter') + 1] += ''.join(f',{names[key]:#x}+1' for key in keys)
    return args


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read, *, work=None):
    trace = fresh.jobs(driver, built, raw, n, cpu, msr, ticks, word, read, close=True, work=work)
    names = built['binding']['symbols']
    slots = names['task0_frame']
    for cycle in trace['cycles']:
        at = cycle['index']
        current, selected = cycle['current_frame'], cycle['selected_frame']
        rows = {row['boundary']: row['cpu'] for row in cycle['boundaries']}
        for role, args, expected in (
            ('route', (slots, msr), 3 if at else 1),
            ('enter', (slots, names['interrupt_count'], 1 if at else 3), at + 1),
            ('capture', (slots, 1), slots + 8 * cycle['selected_task']),
            ('complete', (slots, 0, msr, selected), selected),
        ):
            before = rows[role + '-entry']
            after = rows[role + '-exit']
            fresh.check_arguments(before, args)
            require((before['rsp'], before['rbp'], before['r12']) ==
                    (current - 40, current, 0xfee00000), 'transition entry stack or APIC base')
            require((after['rsp'], after['rax']) == (current - 32, expected), 'transition return')
            require(all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                    'transition changed a callee-saved register')
    return trace


def campaign(output, qemu, compiler, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None, '--compiler required for fresh builds')
        transition.build(compiler, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        transition.checked(output / name, digest)
    transition.checked(output / 'raw.o', transition.RAW)
    require((output / 'caller.S').read_text() == transition.caller(), 'transition caller differs')
    driver, built = bind(output)
    result = {'image_sha256': built['image']['sha256'], 'boards': [], 'stack_reclamation': False}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=command, finish_phase=10)
        observed = retired.verify_machine(driver, built, qemu, board, folder, command_fn=command, jobs=jobs)
        observed.update(irq_transitions=4*observed['irq_publications'], lease_closures=3)
        result['boards'].append(observed)
    path = output / 'transition-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved transition summary differs')
    else:
        driver.write_json(path, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    options = parser.parse_args()
    print(json.dumps(campaign(options.output, options.qemu, options.compiler, options.verify), indent=2))
