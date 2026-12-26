#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot and replay HIA decisions across two retained jobs and the final idle state."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_retained_dispatch as retained
import test_x86_owner_irq_gs_qemu as live
from test_x86_owner_irq_gs_qemu import irq, fresh, require, retired, stack, strict_json

WRAPPER = 0x255fa
CHECKS = ('cell0', 'cell1', 'left0', 'left1', 'callback', 'free', 'held', 'phase',
          'failure', 'pmm', 'regs', 'stack', 'refusal-sp', 'refusal-source')
PRIVATE = {
    'retained-gs': (0x24b92, 0x21452, 0x5d0),
    **{name: (0x24ddb + 126*i, 0x1b815, 0x5d0) for i, name in enumerate(CHECKS)},
    'ready': (0x2411d, 0x24a9f, 0x350), 'acquired': (0x24348, 0x10fb8, 0x350),
    'prepared': (0x24679, 0x21740, 0x350),
    'job-contract': (0x247a2, 0x1fb49, 0x1c0),
    **{name: (0x248d6 + 61*i, 0x10e8, 0x1c0)
       for i, name in enumerate(('job-top', 'job-begin', 'job-end', 'job-task'))},
    'job-check': (0x249f4, 0x16874, 0x1c0), 'accounted': (0x24a4d, 0x22d83, 0x1c0),
}
READY = ('hia_owner_retained_next', 'gs-check', 'retained-gs', *CHECKS, 'ready')
HEAD = (*READY, 'acquired', 'prepared', 'owner_reuse_prepared', 'hia_restore_frame', 'owner_reuse_job',
        'hia_owner_retained_enter', 'job-contract', 'job-top', 'job-begin', 'job-end', 'job-task',
        'job-check', 'accounted', 'owner_reuse_accounted')
TAIL = ('owner_reuse_control', 'hia_owner_terminal_quiet', 'owner_reuse_quiet', *fresh.STEP,
        'owner_reuse_released', 'hia_owner_release_close', 'owner_reuse_closed')
IDLE = (*READY, 'owner_reuse_prepared')


def bind(output, mode='normal'):
    driver, built = live.bind(output, mode, provider=retained, profile='retained',
                              providers=stack.RETAINED_PROVIDERS, text=stack.RETAINED_IMAGES[mode],
                              wrapper_offset=WRAPPER)
    data = built['binding']
    start = data['symbols']['hia_owner_irq_dispatch'] - WRAPPER
    rows = driver.decoded_rows(output / 'guest.elf', {'objdump': {'path': shutil.which('objdump')}})
    seen = {ip-start for ip, (_, op, _) in rows.items()
            if start+0x24047 <= ip < start+0x25517 and op in ('call', 'callq')}
    require(seen == {offset for offset, _, _ in PRIVATE.values()}, 'retained private call inventory')
    points = data['points']
    for key, (offset, target, result) in PRIVATE.items():
        ip = start + offset
        require(rows[ip][0] == b'\xe8' + struct.pack('<i', target-offset-5) and
                rows[ip+5][0] == b'\x48\x8b\x85' + struct.pack('<i', -result) and
                key not in points, 'retained private call or result')
        points[key] = ip+5
    driver.evidence.POINT_NAMES.update(PRIVATE)
    driver.evidence.filter_spec(points)
    return driver, built


def command(driver, built, qemu, board, folder, fd):
    data = built['binding']
    names, points = data['symbols'], data['points']
    args = driver.command(board, built['image']['path'], str(qemu), folder, points, fd)
    pre = irq.refused
    work = pre.idt.temporary
    keys = (*pre.apic.SETUP, *pre.idt.SETUP, *pre.boot.EXTRA, *retired.SEQUENCE, 'owner_terminal_closed',
            *fresh.STALE, *HEAD, *work.previous.EARLY, *work.WORK, *TAIL,
            'hia_owner_quarantine', 'owner_lease_quarantine_halt')
    extra = {names[k] for k in keys if k not in points} - set(points.values())
    args[args.index('-dfilter')+1] += ''.join(f',{ip:#x}+1' for ip in sorted(extra))
    return [*args, '-icount', 'shift=4,align=off,sleep=off']


def public_call(before, after, args, sp, value):
    fresh.check_arguments(before, args)
    require((before['rsp'], after['rsp'], after['rdx'], after['rax']) == (sp-8, sp, sp-80, value),
            'retained public result')
    require(all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
            'retained callee-save registers changed')


def private(state, key, bp, frame, expected):
    require((state['rsp'], state['rbp'], state['rdx'], state['rax']) ==
            (bp-frame, bp, bp-PRIVATE[key][2], expected), 'retained result ' + key)


def ready(names, states, free):
    sp = names['stack64_top']
    slots = names['task0_frame']
    args = (slots, free, names['task_done'], names['owner_reuse_job'])
    public_call(states['hia_owner_retained_next'], states['owner_reuse_prepared'], args,
                sp, 8 if free == 8 else names['resume_frame'])
    gs = states['gs-check']
    require((gs['rsp'], gs['rbp'], gs['rdi'], gs['rsi'], gs['rax'] & 1538) ==
            (sp-3544, sp-1536, sp-3536, sp-3024, 2), 'retained GS context')
    private(states['retained-gs'], 'retained-gs', sp-1536, 2000, slots)
    stage = 2*(free-4)
    expected = (0, 0, 1, 1, 0, free, 0, free+2, 0, stage, stage, stage, 0, 0)
    for key, value in zip(CHECKS, expected, strict=True):
        private(states[key], key, sp-1536, 2000, value)
    private(states['ready'], 'ready', sp-160, 1360, free)
    if free != 8:
        private(states['acquired'], 'acquired', sp-160, 1360, free+1)
        private(states['prepared'], 'prepared', sp-160, 1360, names['resume_frame'])


def completed(names, reader, states, work, msr, word, read, count):
    extension, check_work, discovery = work
    control = names['stack64_top']
    registration = names['owner_registration']
    slots = names['task0_frame']
    stacks = [names[f'task{i}_stack_top']-160 for i in (0, 1)]
    require([s['rsp'] for s in states[:4]] == [control, control-8, control-8, control] and
            states[0]['rax'] == 4 and states[3]['rax'] == 0, 'stale release did not refuse')
    for state in states[1:3]:
        fresh.check_arguments(state, (registration, 3, 1))
    at = len(fresh.STALE)
    for i, token in enumerate((5, 7)[:count]):
        sp = stacks[i]
        end = at + len(HEAD) + (len(discovery) if i == 0 else 0) + len(extension) + len(TAIL)
        job = dict(zip(HEAD, states[at:at+len(HEAD)], strict=True))
        ready(names, job, token-1)
        restore = job['hia_restore_frame']
        fresh.check_arguments(restore, (names['resume_frame'],))
        start = job['owner_reuse_job']
        require((restore['rsp'], start['rsp'], start['rfl']) == (control-8, sp, 2) and
                all(start[reg] == {'rdi': slots, 'rsi': token}.get(reg, 0) for reg in reader.GPRS),
                'retained IRET context')
        progress = word(f'task{i}_progress')
        require(progress != 0 and progress == word(f'task{i}_last_progress'), 'job progress')
        public_call(job['hia_owner_retained_enter'], job['owner_reuse_accounted'],
                    (slots, token, sp), sp, progress)
        values = (names['owner_frame_contracts']+i*32, sp+160, names[f'task{i}_loop'],
                  names[f'task{i}_end'], i, 1, progress)
        for key, value in zip(HEAD[-8:-1], values, strict=True):
            private(job[key], key, sp-144, 960, value)
        check_work(states[at+len(HEAD):end-len(TAIL)], names, token, sp, word, read)
        tail = states[end-len(TAIL):end]
        require([s['rsp'] for s in tail] ==
                [control, control-8, control, control-8, control-8, control, control-8, control] and
                [tail[j]['rax'] for j in (0, 2, 5, 7)] == [progress, 1, token+1, token+1],
                'off-stack release and closure')
        fresh.check_arguments(tail[1], (msr,))
        for state in tail[3:5]:
            fresh.check_arguments(state, (registration, token, 1))
        fresh.check_arguments(tail[6], (slots, token, token+1))
        at = end
    return at


def retained_jobs(driver, built, raw, n, cpu, msr, ticks, word, read, *, close, work, check_cycles):
    reader = driver.evidence
    names, points = built['binding']['symbols'], built['binding']['points']
    text = raw.decode()
    split = next((row.start() for row in reader.TRACE.finditer(text)
                  if int(row[3], 16) == names['owner_reuse_begin']), None)
    require(close and split is not None, 'missing closed work entry')
    trace = retired.terminal_trace(driver, built, text[:split].encode(), n, cpu, msr, ticks,
                                   close=True, check_cycles=check_cycles)
    extension, _, discovery = work
    first = (*HEAD, *discovery, *extension, *TAIL)
    second = (*HEAD, *extension, *TAIL)
    chain = (*fresh.STALE, *first, *second, *IDLE)
    addresses = [points[key] if key in points else names[key] for key in chain]
    states = irq.refused.ordered(reader, text[split:], addresses, cpu, names)
    at = completed(names, reader, states, work, msr, word, read, 2)
    slots = names['task0_frame']
    stacks = [names[f'task{i}_stack_top']-160 for i in (0, 1)]
    ready(names, dict(zip(IDLE, states[at:], strict=True)), 8)
    expected = [0] * 20
    expected[9:11] = [slots, 7]
    expected[15:] = [names['owner_reuse_job'], 24, 2, stacks[1], 16]
    require(read('resume_frame', 160) == struct.pack('<20Q', *expected), 'launch record differs')
    return trace


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read):
    return irq.jobs(driver, built, raw, n, cpu, msr, ticks, word, read, cycles=live.cycles,
                    run_fresh=retained_jobs)


def campaign(output, qemu, compiler, core, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None and core is not None, '--compiler and --core required')
        retained.build(compiler, core, output)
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
                        successful_page_releases=4, retained_private_returns=66,
                        retained_decisions=[4, 6, 8], retained_entries=[5, 7])
        result['boards'].append(observed)
    path = output / 'retained-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved retained summary differs')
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
