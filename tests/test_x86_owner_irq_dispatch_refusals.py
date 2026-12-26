#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require fail-stop on actual dispatch, terminal and retained-job stacks."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_owner_irq_dispatch_qemu as irq
from test_x86_owner_irq_dispatch_qemu import dispatch, fresh, refused, retired, require, strict_json

# Quarantine tag, old phase, epoch, accepted EOIs and hardware IRQ count.
EXPECTED = {
    'msr': (2, 1, 2, 0, 1),
    'frame': (2, 2, 3, 0, 1),
    'table': (2, 2, 3, 0, 1),
    'recapture': (3, 3, 3, 1, 2),
    **{name: refused.EXPECTED[name] for name in dispatch.LATE_FAULTS},
}


def partial_begin(driver, built, mode, raw, halted, read, *, scenarios=EXPECTED, confirmed=irq.checked_prefix):
    reader = driver.evidence
    names = built['binding']['symbols']
    points = built['binding']['points']
    text = raw.decode()
    first = reader.TRACE.search(text)
    require(first and not re.search(r'(?mi)^[ \t]*(Trace|Stopped)\b', text[:first.start()]),
            'unexpected execution prefix')
    events = list(reader.EVENT.finditer(text, first.start()))
    require(len(events) == scenarios[mode][-1], 'wrong partial IRQ count')
    event = events[-1]
    task = len(events)-1
    prefix = text[:event.start()]
    if task:
        earlier = confirmed(reader, prefix, points, names, halted, 1)
        require(read(names['task0_stack_top']-160, 160).hex() == earlier['hardware'][0]['frame_hex'],
                'first saved frame differs before refused recapture')
    else:
        boot = refused.ordered(reader, prefix[first.start():], [points[k] for k in reader.BOOT_CHAIN], halted, names)
        fresh.check_arguments(boot[0], (names['owner_registration'], names['owner_epoch'], names['task0_frame'],
                                       names['task0_stack_top'], names['task1_stack_top']))
        require(boot[1]['rax'] == 2 and boot[2]['rdi'] == names['task0_stack_top']-160,
                'first restore before refusal')

    row = reader.TRACE.search(text, event.end())
    require(row and tuple(int(event[k], 16) for k in (2, 3, 4, 5, 6, 9)) ==
            (0x51, 0, 0, 0, 24, 16), 'timer IRQ source')
    block = text[event.end():row.start()]
    require(not re.search(r'(?mi)^[ \t]*(Trace|Stopped)\b', block), 'unexpected IRQ trace')
    hardware = reader.cpu_state(block)
    reader.task_cpu(hardware, names, task)
    require((int(event[7], 16), int(event[8], 16), int(event[10], 16)) ==
            (hardware['rip'], hardware['rip'], hardware['rsp']) and
            all(hardware[k] == halted[k] for k in reader.CONTROL_FIELDS), 'hardware event coordinates')
    current = names[f'task{task}_stack_top']-160
    return reader, names, points, text[row.start():], hardware, current, task


def partial(driver, built, mode, raw, halted, read):
    reader, names, points, trace, hardware, current, task = partial_begin(driver, built, mode, raw, halted, read)
    supplied = current + {'frame': 8, 'recapture': 16}.get(mode, 0)
    table = names['owner_frame_contracts'] + (8 if mode == 'table' else 0)
    msr = 0 if mode == 'msr' else 0xfee00900
    calls = {'route': (msr, 1 if mode != 'msr' else 0)}
    if task:
        calls.update(route=(msr, 3), observe=(current, 0))
    elif mode != 'msr':
        calls.update(acquire=(None, 3), enter=(3, 1), contract=(1, table if mode == 'table' else 0))
        if mode == 'table':
            calls.update(top=(None, names['task0_loop']), begin=(None, names['task0_end']), end=(None, 0),
                         task=(None, names['task1_stack_top']), check=(None, 0))
    chain = ['irq-enter', 'irq-capture-flags', 'dispatch-enter']
    for role, (argument, _) in calls.items():
        if argument is not None:
            chain.append(role+'-call')
        chain.append(role+'-result')
    chain.append('dispatch-return')
    addresses = [points[key] for key in chain] + [names[key] for key in refused.HALT]
    states = refused.ordered(reader, trace, addresses, halted, names)
    rows = dict(zip(chain, states[:-3], strict=True))
    reader.task_cpu(rows['irq-enter'], names, task, hardware_entry=True)
    capture = rows['irq-capture-flags']
    require(all(rows['irq-enter'][k] == hardware[k] for k in reader.GPRS) and
            (capture['rax'], capture['rsp']) == (current, current) and
            read(current, 160) == reader.frame_bytes(hardware, capture['rdx']), 'authentic RF capture')
    start, end = rows['dispatch-enter'], rows['dispatch-return']
    fresh.check_arguments(start, (names['task0_frame'], supplied, msr, table))
    for role, (argument, expected) in calls.items():
        if argument is not None:
            before = rows[role+'-call']
            require((before['rsp'], before['rbp'], before['rdi'], before['rsi'], before['rax']) ==
                    (current-2680, current-192, current-2672, current-2160, argument), 'private ' + role)
        after = rows[role+'-result']
        require((after['rsp'], after['rbp'], after['rdx'], after['rax']) ==
                (current-2672, current-192, current-2160, expected), 'private return ' + role)
    require((start['rsp'], end['rsp'], end['rax'], end['rdx']) ==
            (current-40, current-32, 0, current-112), 'refusal stack or return')
    require(all(start[k] == end[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
            'dispatch callee-save')
    return states[-3:]


def physical(driver, built, mode, snapshot, raw):
    return refused.physical(driver, built, mode, snapshot, raw, scenarios=EXPECTED,
                            partial=partial, check_cycles=irq.check_cycles)


def campaign(output, qemu, compiler, core, verify, *, provider=dispatch, binding=irq.bind,
             scenarios=EXPECTED, checker=physical, summary='dispatch-refusals.json', command=irq.command):
    output, qemu = output.resolve(), qemu.resolve()
    result = {'clock': 'icount-shift-4', 'images': {}, 'original_stack_reclamation': False}
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        provider.build(compiler, core, output)
    normal, base = binding(output)
    result['reference_image'] = base['image']['sha256']
    for mode in scenarios:
        image = output / mode
        if not verify:
            image.mkdir()
            provider.link(compiler.resolve(), output / 'quarantine', image, mode)
        driver, built = binding(image, mode)
        observations = []
        for board in ('pc', 'q35'):
            folder = image / board
            if not verify:
                retired.launch(driver, built, qemu, board, folder, command_fn=command, finish_phase=4)
            observations.append(refused.verify_negative(driver, built, qemu, board, folder, mode,
                                                       command_fn=command, check=checker))
        result['images'][mode] = {'image_sha256': built['image']['sha256'], 'boards': observations}
    path = output / summary
    if verify:
        require(strict_json(path.read_bytes()) == result, 'dispatch refusal summary differs')
    else:
        normal.write_json(path, result)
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
