#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refuse malformed and wrong-task pointers on the real GS dispatch path."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_owner_irq_dispatch_refusals as negative
import test_x86_owner_irq_gs_qemu as live
from test_x86_owner_irq_dispatch_qemu import fresh, require, refused

# Tag, previous phase, epoch, EOIs and hardware IRQ count.
EXPECTED = {
    'misaligned': (2, 1, 2, 0, 1),
    'peer': (2, 2, 3, 0, 1),
    'second': (3, 3, 3, 1, 2),
}


def confirmed(reader, text, points, names, halted, n):
    return live.irq.checked_prefix(reader, text, points, names, halted, n,
                                   before=live.BEFORE, suffix=live.AFTER, wrapper=live.wrapper)


def partial(driver, built, mode, raw, halted, read):
    reader, names, points, trace, hardware, current, task = negative.partial_begin(
        driver, built, mode, raw, halted, read, scenarios=EXPECTED, confirmed=confirmed)
    supplied = current + {'misaligned': 8, 'peer': 16400, 'second': 16}[mode]
    chain = ['irq-enter', 'irq-capture-flags', 'dispatch-enter', 'gs-check', 'gs-accepted']
    if mode == 'peer':
        chain.extend(('gs-callback', 'gs-msr', 'gs-dispatch', 'route-call', 'route-result',
                      'acquire-result', 'enter-call', 'enter-result', 'contract-call',
                      'contract-result', 'gs-return'))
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
    fresh.check_arguments(start, (supplied,))
    if mode == 'peer':
        require(supplied == names['task1_stack_top']-160, 'unexpected substitute frame')
        live.wrapper(names, rows, current, 0, supplied=supplied)
        for role, argument in (('route', 0xfee00900), ('enter', 3), ('contract', 1)):
            entry = rows[role+'-call']
            require((entry['rsp'], entry['rbp'], entry['rdi'], entry['rsi'], entry['rax']) ==
                    (current-3736, current-1248, current-3728, current-3216, argument), 'peer argument')
        for role, result in (('route', 1), ('acquire', 3), ('enter', 1), ('contract', 0)):
            state = rows[role+'-result']
            require((state['rsp'], state['rbp'], state['rdx'], state['rax']) ==
                    (current-3728, current-1248, current-3216, result), 'peer refusal ' + role)
    else:
        check, result = rows['gs-check'], rows['gs-accepted']
        require((check['rsp'], check['rbp'], check['rdi'], check['rsi'], check['rax'] & 1538) ==
                (current-1240, current-144, current-1232, current-720, 2), 'GS gate entry')
        require((result['rsp'], result['rbp'], result['rdx'], result['rax']) ==
                (current-1232, current-144, current-720, 0), 'GS gate rejection')
    require((start['rsp'], end['rsp'], end['rax'], end['rdx']) ==
            (current-40, current-32, 0, current-112), 'refused GS context')
    require(all(start[k] == end[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
            'GS rejection callee-save')
    return states[-3:]


def physical(driver, built, mode, snapshot, raw):
    return refused.physical(driver, built, mode, snapshot, raw, scenarios=EXPECTED, partial=partial)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--core', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = negative.campaign(args.output, args.qemu, args.compiler, args.core, args.verify,
                               provider=live.gs, binding=live.bind, scenarios=EXPECTED, checker=physical,
                               summary='gs-refusals.json')
    print(json.dumps(result, indent=2))
