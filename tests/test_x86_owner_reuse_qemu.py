#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Trace two fresh HIA jobs on the previously retired, permanently allocated stacks."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_reuse as reuse
import test_x86_owner_terminal_retire_qemu as retired
from runtime103_qmp_binding import require, strict_json

TEXT = 'ccd7d4a722f82980a887eec3db1a4c581df7366a10af4daca9fed4c492265089'
STEP = ('owner_terminal_release', 'hia_owner_lease_step')
STALE = ('owner_reuse_begin', *STEP, 'owner_reuse_stale')
JOB = (*STEP, 'owner_reuse_acquired', 'hia_owner_reuse_prepare', 'owner_reuse_prepared',
       'hia_restore_frame', 'owner_reuse_job', 'hia_owner_current_frame', 'owner_reuse_checked',
       'hia_owner_reuse_account', 'owner_reuse_accounted', 'owner_reuse_control',
       'hia_owner_terminal_quiet', 'owner_reuse_quiet', *STEP, 'owner_reuse_released')


def bind(output):
    driver, built = retired.bind(output, extra=('reuse',), expected_text=TEXT)
    reuse.layout(built['binding']['symbols'])
    return driver, built


def command(driver, built, qemu, board, folder, fd):
    args = retired.command(driver, built, qemu, board, folder, fd)
    data = built['binding']
    names = data['symbols']
    known = set(data['points'].values()) | {names[k] for k in retired.SEQUENCE}
    extra = {names[k] for k in STALE + JOB} - known
    args[args.index('-dfilter') + 1] += ''.join(f',{ip:#x}+1' for ip in sorted(extra))
    return args


def check_arguments(state, values):
    registers = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
    require(tuple(state[r] for r in registers[:len(values)]) == values, 'fresh job ABI mismatch')


def jobs(driver, built, raw, n, cpu, msr, ticks, word, read, *, close=False, work=None, check_cycles=None):
    reader = driver.evidence
    names = built['binding']['symbols']
    text = raw.decode()
    split = next((row.start() for row in reader.TRACE.finditer(text)
                  if int(row[3], 16) == names['owner_reuse_begin']), None)
    require(split is not None, 'missing fresh work entry')
    trace = retired.terminal_trace(driver, built, text[:split].encode(), n, cpu, msr, ticks, close=close,
                                   check_cycles=check_cycles)
    tail = text[split:]
    rows = retired.completed_rows(reader, tail)
    extension = () if work is None else work[0]
    select = ('hia_owner_job_contract', 'owner_job_contract_selected') if 'hia_owner_job_contract' in names else ()
    head = (*JOB[:7], *select, *JOB[7:11])
    sequence = (*head, *extension, *JOB[11:]) + (('hia_owner_release_close', 'owner_reuse_closed') if close else ())
    discovery = work[2] if work is not None and len(work) == 3 else ()
    initial = (*head, *discovery, *sequence[len(head):])
    chain = STALE + initial + sequence
    require(len(rows) == len(chain), 'fresh-job trace boundary count')
    states = []
    for key, (row, block) in zip(chain, rows, strict=True):
        state = reader.cpu_state(block)
        require(row[1] == '0' and int(row[3], 16) == names[key] == state['rip'] and
                all(state[k] == cpu[k] for k in reader.CONTROL_FIELDS), 'fresh job CPU identity')
        reader.kernel_cpu(state, names, interrupts=False)
        states.append(state)
    control = names['stack64_top']
    registration = names['owner_registration']
    slots = names['task0_frame']
    jobip = names['owner_reuse_job']
    stacks = [names[f'task{i}_stack_top'] - 160 for i in (0, 1)]
    require([s['rsp'] for s in states[:4]] == [control, control-8, control-8, control] and
            states[0]['rax'] == 4 and states[3]['rax'] == 0, 'stale release did not refuse')
    for state in states[1:3]:
        check_arguments(state, (registration, 3, 1))
    for i, token in enumerate((5, 7)):
        at = len(STALE) + i * len(initial)
        job = states[at:at+len(initial if i == 0 else sequence)]
        sp = stacks[i]
        if select:
            before, after = job[7:9]
            table = names['owner_frame_contracts']
            check_arguments(before, (slots, sp, table, token))
            require((before['rsp'], after['rsp'], after['rax']) == (sp-8, sp, table+i*32) and
                    (before['r12'], before['r13']) == (token, slots), 'job frame selection')
            require(all(before[k] == after[k] for k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15')),
                    'job frame contract callee-save')
            job = job[:7] + job[9:]
        if work is not None:
            end = 11 + len(extension) + (len(discovery) if i == 0 else 0)
            work[1](job[11:end], names, token, sp, word, read)
            job = job[:11] + job[end:]
        require([s['rsp'] for s in job] ==
                [control-8, control-8, control, control-8, control, control-8, sp, sp-8,
                 sp, sp-8, sp, control, control-8, control, control-8, control-8, control] +
                ([control-8, control] if close else []),
                'fresh work did not run on its own reserved stack or left it late')
        for state in job[:2]:
            check_arguments(state, (registration, token-1, 0))
        oldip, oldsp = (names['task_done'], control) if i == 0 else (jobip, stacks[0])
        check_arguments(job[3], (slots, token, oldip, oldsp, jobip, sp))
        check_arguments(job[5], (names['resume_frame'],))
        require(job[2]['rax'] == token and job[4]['rax'] == names['resume_frame'], 'job launch')
        require(all(job[6][reg] == {'rdi': slots, 'rsi': token}.get(reg, 0)
                    for reg in reader.GPRS) and job[6]['rfl'] == 2, 'fresh IRET context')
        check_arguments(job[7], (sp, sp + 160, names[f'task{i}_loop'], names[f'task{i}_end'], i))
        check_arguments(job[9], (slots, token, sp, 1))
        progress = word(f'task{i}_progress')
        require(job[8]['rax'] == 1 and job[10]['rax'] == progress == word(f'task{i}_last_progress')
                and progress != 0 and job[11]['rax'] == progress, 'accounting result')
        check_arguments(job[12], (msr,))
        require(job[13]['rax'] == 1 and job[16]['rax'] == token + 1, 'job release')
        for state in job[14:16]:
            check_arguments(state, (registration, token, 1))
        if close:
            check_arguments(job[17], (slots, token, token + 1))
            require(job[18]['rax'] == token + 1, 'job lease closure')
    expected = [0] * 20
    expected[9:11] = [slots, 7]
    expected[15:] = [jobip, 24, 2, stacks[1], 16]
    require(read('resume_frame', 160) == struct.pack('<20Q', *expected), 'launch record differs')
    return trace


def campaign(output, qemu, compiler, verify):
    output, qemu = output.resolve(), qemu.resolve()
    if not verify:
        require(compiler is not None, '--compiler required for fresh builds')
        reuse.build(compiler, output)
    report = strict_json((output / 'build.json').read_bytes())
    for name, digest in report['sha256'].items():
        require(Path(name).name == name, 'invalid build filename')
        reuse.checked(output / name, digest)
    reuse.checked(output / 'raw.o', reuse.RAW)
    require((output / 'caller.S').read_text() == reuse.caller(), 'reuse caller differs')
    driver, built = bind(output)
    result = {'image_sha256': built['image']['sha256'], 'boards': [], 'stack_reclamation': False}
    for board in ('pc', 'q35'):
        folder = output / board
        if not verify:
            retired.launch(driver, built, qemu, board, folder, command_fn=command, finish_phase=10)
        result['boards'].append(retired.verify_machine(driver, built, qemu, board, folder, command_fn=command, jobs=jobs))
    path = output / 'reuse-summary.json'
    if verify:
        require(strict_json(path.read_bytes()) == result, 'saved reuse summary differs')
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
