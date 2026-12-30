#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual raw Linux wait4 observations for one ordinary fork child per call."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from task_wait4_plan_v2_cases import MASK, OPTIONS, ledger, predict, raw_request, word

ASSEMBLY = '''.text
.globl wait4_options_raw
.type wait4_options_raw,@function
wait4_options_raw:
    mov $61,%eax
    xor %r10d,%r10d
    syscall
    ret
.size wait4_options_raw,.-wait4_options_raw
.section .note.GNU-stack,"",@progbits
'''
SENTINEL = 0x6D2E4A39


def identity(path):
    raw = Path(path).read_bytes()
    return dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def run(output):
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise RuntimeError('The actual raw syscall oracle requires Linux x86-64')
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source, library = output / 'wait4_options_raw.S', output / 'wait4_options_raw.so'
    source.write_text(ASSEMBLY)
    command = ['cc', '-shared', '-nostdlib', '-fPIC', str(source), '-o', str(library)]
    subprocess.run(command, check=True, capture_output=True)
    native = ctypes.CDLL(str(library)).wait4_options_raw
    native.argtypes = [ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
    native.restype = ctypes.c_int64
    records = []
    cleanup_calls = 0
    fork_count = 0
    observation_count = 0
    saved_handler = signal.getsignal(signal.SIGALRM)

    def alarm(_signum, _frame):
        raise TimeoutError('Raw wait4 oracle exceeded its per-case deadline')

    signal.signal(signal.SIGALRM, alarm)
    try:
        for state in ('waitable', 'live'):
            for options in OPTIONS:
                # A LIVE blocking request is represented by PENDING in HIA.
                # This oracle never pretends that an unissued wait4 returned.
                if state == 'live' and not options & 1:
                    continue
                for selection in ('any', 'exact', 'unmatched'):
                    for high in (0, 0xFFFFFFFF00000000):
                        reader, writer = os.pipe()
                        child = os.fork()
                        if child == 0:
                            os.close(writer)
                            try:
                                os.read(reader, 1)
                            finally:
                                os.close(reader)
                            os._exit(0x5A)
                        fork_count += 1
                        os.close(reader)
                        reaped = False
                        try:
                            signal.setitimer(signal.ITIMER_REAL, 5)
                            if state == 'waitable':
                                os.write(writer, b'x')
                                observed = os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
                                observation_count += 1
                                if observed.si_pid != child or observed.si_code != os.CLD_EXITED or observed.si_status != 0x5A:
                                    raise AssertionError(('waitid observation', observed))
                            parent = os.getpid()
                            pid = 0xFFFFFFFF if selection == 'any' else child if selection == 'exact' else parent
                            raw_pid, raw_options = high | pid, high | options
                            status = ctypes.c_uint32(SENTINEL)
                            actual = int(native(raw_pid, ctypes.byref(status), raw_options))
                            reaped = actual == child
                            current = ledger(2 if state == 'waitable' else 1, parent=parent, child=child)
                            raw = raw_request(current, pid=raw_pid, options=raw_options)
                            component, after = predict((raw, current, bytes([0xA5]) * 352))
                            if component:
                                raise AssertionError(('model refusal on valid syscall', component))
                            plan = after[2][64:]
                            if word(plan, 264) != 1:
                                raise AssertionError('No Linux result was planned for the issued syscall')
                            expected_word = word(plan, 48)
                            expected = expected_word if expected_word < 1 << 63 else expected_word - (1 << 64)
                            expected_status = word(plan, 56) if word(plan, 272) else SENTINEL
                            if (actual, status.value) != (expected, expected_status):
                                raise AssertionError((state, options, selection, high, actual, expected,
                                                      status.value, expected_status))
                            records.append(dict(state=state, selection=selection, options=options,
                                raw_pid=raw_pid, raw_options=raw_options, parent_pid=parent, child_pid=child,
                                result=actual, status_before=SENTINEL, status_after=status.value,
                                raw_hex=raw.hex(), ledger_hex=current.hex(), planned_workspace_hex=after[2].hex(),
                                normal_child_created_by_fork=True,
                                child_observed_waitable_without_consumption=state == 'waitable'))
                        finally:
                            signal.setitimer(signal.ITIMER_REAL, 0)
                            os.close(writer)
                            if not reaped:
                                # Only the child created for this exact row can be cleaned up.
                                waited, wait_status = os.waitpid(child, 0)
                                cleanup_calls += 1
                                if waited != child or not os.WIFEXITED(wait_status) or os.WEXITSTATUS(wait_status) != 0x5A:
                                    raise AssertionError(('child cleanup', waited, wait_status))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, saved_handler)
    result = dict(schema='heptakernel.task-wait4-options-linux.v2', status='PASS',
                  host=dict(system=platform.system(), machine=platform.machine(), release=platform.release()),
                  source=identity(source), library=identity(library), compile_command=command,
                  actual_forks=fork_count, actual_wait4_subject_calls=len(records),
                  actual_waitid_observations=observation_count, actual_waitpid_cleanup_calls=cleanup_calls,
                  legal_option_combinations=len(OPTIONS), HIA_executions=0,
                  guest_executions=0, pinned_linux_guest_comparison=False, rows=records)
    report = output / 'linux-report.json'
    report.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = run(args.output)
    print(json.dumps({key: result[key] for key in ('status', 'actual_forks', 'actual_wait4_subject_calls',
        'actual_waitid_observations', 'actual_waitpid_cleanup_calls', 'legal_option_combinations')}, sort_keys=True))


if __name__ == '__main__':
    main()
