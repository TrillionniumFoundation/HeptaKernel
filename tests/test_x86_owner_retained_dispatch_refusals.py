#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check stale free epochs, wrong prior IP and refused IRET job arguments."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_x86_owner_retained_dispatch_qemu as run
import test_x86_owner_irq_dispatch_refusals as earlier
from test_x86_owner_retained_dispatch_qemu import fresh, irq, live, require, retired, retained

# Tag, previous phase, observed epoch, completed EOIs, received IRQs.
EXPECTED = {
    'epoch4': (1, 6, 4, 9, 9),
    'epoch6': (1, 8, 6, 9, 9),
    'epoch8': (1, 10, 8, 9, 9),
    'oldip': (1, 6, 5, 9, 9),
    'job0': (4, 7, 5, 9, 9),
    'job1': (5, 9, 7, 9, 9),
}
COMPLETED = {'epoch4': 0, 'epoch6': 1, 'epoch8': 2, 'oldip': 0, 'job0': 0, 'job1': 1}


def refused_next(names, rows, mode, free):
    sp = names['stack64_top']
    requested = {'epoch4': 6, 'epoch6': 4, 'epoch8': 0, 'oldip': 4}[mode]
    slots = names['task0_frame']
    args = (slots, requested, names['task_done'] + int(mode == 'oldip'), names['owner_reuse_job'])
    run.public_call(rows['hia_owner_retained_next'], rows['owner_reuse_prepared'], args, sp, 0)
    gs = rows['gs-check']
    require((gs['rsp'], gs['rbp'], gs['rdi'], gs['rsi'], gs['rax'] & 1538) ==
            (sp-3544, sp-1536, sp-3536, sp-3024, 2), 'refused GS context')
    run.private(rows['retained-gs'], 'retained-gs', sp-1536, 2000, slots)
    if mode != 'epoch8':
        stage = 2*(free-4)
        expected = (0, 0, 1, 1, 0, free, 0, free+2, 0, stage, stage, stage, 0, 0)
        for key, value in zip(run.CHECKS, expected, strict=True):
            run.private(rows[key], key, sp-1536, 2000, value)
    run.private(rows['ready'], 'ready', sp-160, 1360, free if mode == 'oldip' else 0)
    if mode == 'oldip':
        run.private(rows['acquired'], 'acquired', sp-160, 1360, 5)
        run.private(rows['prepared'], 'prepared', sp-160, 1360, 0)


def refused_enter(names, reader, rows, mode, task):
    token = 5+2*task
    run.ready(names, rows, token-1)
    sp, slots = names[f'task{task}_stack_top']-160, names['task0_frame']
    fresh.check_arguments(rows['hia_restore_frame'], (names['resume_frame'],))
    start = rows['owner_reuse_job']
    require((rows['hia_restore_frame']['rsp'], start['rsp'], start['rfl']) ==
            (names['stack64_top']-8, sp, 2) and
            all(start[reg] == {'rdi': slots, 'rsi': token}.get(reg, 0) for reg in reader.GPRS),
            'refused job IRET context')
    run.public_call(rows['hia_owner_retained_enter'], rows['owner_reuse_accounted'],
                    (slots, 5, sp+8 if mode == 'job0' else sp), sp, 0)
    run.private(rows['job-contract'], 'job-contract', sp-144, 960, 0)


def later(driver, built, mode, raw, cpu, word, read, *, check_cycles):
    reader = driver.evidence
    data = built['binding']
    names, points = data['symbols'], data['points']
    text = raw.decode()
    split = next(row.start() for row in reader.TRACE.finditer(text)
                 if int(row[3], 16) == names['owner_reuse_begin'])
    retired.terminal_trace(driver, built, text[:split].encode(), 9, cpu, 0xfee00900,
                           word('expected_count') & 0xffffffff, close=True, check_cycles=check_cycles)
    count = COMPLETED[mode]
    work = irq.refused.idt.temporary
    chain = list(fresh.STALE)
    for i in range(count):
        if i == 0:
            chain.extend((*run.HEAD, *work.previous.EARLY, *work.WORK, *run.TAIL))
        else:
            chain.extend((*run.HEAD, *work.WORK, *run.TAIL))
    if mode.startswith('job'):
        last = (*run.HEAD[:run.HEAD.index('job-contract')+1], 'owner_reuse_accounted')
    elif mode == 'oldip':
        last = run.HEAD[:run.HEAD.index('owner_reuse_prepared')+1]
    elif mode == 'epoch8':
        last = (*run.READY[:3], 'ready', 'owner_reuse_prepared')
    else:
        last = run.IDLE
    chain.extend((*last, *irq.refused.HALT))
    addresses = [points[key] if key in points else names[key] for key in chain]
    states = irq.refused.ordered(reader, text[split:], addresses, cpu, names)
    at = run.completed(names, reader, states, (work.WORK, work.check_work, work.previous.EARLY),
                       0xfee00900, word, read, count)
    rows = dict(zip(last, states[at:-3], strict=True))
    if mode.startswith('job'):
        refused_enter(names, reader, rows, mode, count)
    else:
        refused_next(names, rows, mode, 4+2*count)
    require(read('owner_pmm_reserved', 12288) == bytes(12288), 'dirty page after refusal')
    return states[-3:]


def physical(driver, built, mode, snapshot, raw):
    held = EXPECTED[mode][2] if mode.startswith('job') else 0
    return irq.refused.physical(driver, built, mode, snapshot, raw, scenarios=EXPECTED,
                                check_cycles=live.cycles, later=later, expected_held=held,
                                expected_work=4*COMPLETED[mode])


def campaign(output, qemu, compiler, core, verify):
    return earlier.campaign(output, qemu, compiler, core, verify, provider=retained, binding=run.bind,
                            scenarios=EXPECTED, checker=physical, summary='retained-refusals.json',
                            command=run.command)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path)
    parser.add_argument('--core', type=Path)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    print(json.dumps(campaign(args.output, args.qemu, args.compiler, args.core, args.verify), indent=2))
