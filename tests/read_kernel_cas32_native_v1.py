#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the fixed CAS32 observer's persisted records without calling a subject.

The provider separately binds compiler, object, observer source and executable.
This module validates only the complete recorded data protocol. It neither
loads an executable/library nor creates a subprocess.
"""
from __future__ import annotations
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('CAS32 observer readback requires unoptimized Python')
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

OBSERVER_SOURCE_SHA256 = 'd54e481d5dcbe7cd74f59cd965f89b8f13b5c9ffbf72683edc79378ae2eb5fb5'
U32 = (1 << 32) - 1
THREADS = 4
SUCCESSES = 1024
ATTEMPT_CAP = 65536
VALUES = (0, 1, 0x7fffffff, 0x80000000, 0xfffffffe, U32)
BASES = (0x7ffff800, 0xfffff800)
CONTROLS = ('missing-zero-extension', 'missing-alignment-guard')
HEX64 = re.compile(r'[0-9a-f]{16}\Z')
SUMMARY_KEYS = {
    'schema', 'status', 'failure', 'page_bytes', 'sequential_cases',
    'sequential_native_returns', 'misaligned_cases', 'unexpected_child_returns',
    'parallel_phases', 'parallel_native_returns', 'native_returns',
    'native_return_count_known', 'threads_per_phase',
    'successful_increments_per_thread', 'attempt_cap_per_thread',
    'raw_call_record_bytes', 'raw_call_record_words', 'raw_byte_order',
    'guest_executions', 'runtime_integrated', 'full_linux_acceptance',
}
COUNT_FIELDS = {
    'page_bytes', 'sequential_cases', 'sequential_native_returns',
    'misaligned_cases', 'unexpected_child_returns', 'parallel_phases',
    'parallel_native_returns', 'native_returns', 'threads_per_phase',
    'successful_increments_per_thread', 'attempt_cap_per_thread',
    'raw_call_record_bytes', 'guest_executions',
}


class ReadbackError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ReadbackError(message)


def integer(value, minimum, maximum, label):
    require(type(value) is int and minimum <= value <= maximum, label)
    return value


def keys(row, expected, label):
    require(type(row) is dict and set(row) == set(expected), label)


def wire(value, label):
    require(type(value) is str and HEX64.fullmatch(value) is not None, label)
    return int(value, 16)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON member: ' + key)
        result[key] = value
    return result


def reject_constant(value):
    raise ReadbackError('Non-finite JSON number: ' + value)


def parse_json(raw, label):
    try:
        value = json.loads(raw.decode('ascii'), object_pairs_hook=unique_object,
                           parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReadbackError(label + ': invalid ASCII JSON') from error
    require(type(value) is dict, label + ': expected object')
    return value


def lines(raw, count, label):
    require(raw.endswith(b'\n') and b'\r' not in raw, label + ': missing canonical line endings')
    rows = raw.splitlines()
    require(len(rows) == count and all(rows), label + ': exact record count')
    return [parse_json(row, label) for row in rows]


def state(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def capture(path, maximum):
    path = Path(path)
    require(path.is_absolute(), 'Artifact paths must be absolute')
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            'Expected one ordinary non-symlink file: ' + str(path))
    require(0 <= before.st_size <= maximum, 'File extent exceeds protocol: ' + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        require(state(opened) == state(before), 'File changed before read: ' + str(path))
        pieces = []
        left = opened.st_size
        while left:
            block = os.read(fd, min(left, 1024 * 1024))
            require(bool(block), 'Short artifact read: ' + str(path))
            pieces.append(block)
            left -= len(block)
        require(os.read(fd, 1) == b'', 'Artifact grew during read: ' + str(path))
        after = os.fstat(fd)
    finally:
        os.close(fd)
    require(state(after) == state(before) == state(path.lstat()),
            'Artifact identity changed during read: ' + str(path))
    raw = b''.join(pieces)
    return raw, dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                     mode=oct(stat.S_IMODE(before.st_mode))), state(before)


def pattern(page_bytes, salt):
    return bytes((0xa7 ^ (i * 37) ^ salt) & 255 for i in range(page_bytes))


def replace32(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into('<I', result, offset, value)
    return bytes(result)


def sequential_plan(page_bytes):
    plan = []
    for initial in VALUES:
        for desired in VALUES:
            for match in (False, True):
                for high in range(4):
                    plan.append((64 + 4 * (high & 1), initial, desired, match, high))
    for i, initial in enumerate(VALUES):
        for match in (False, True):
            for high in range(4):
                plan.append((page_bytes - 4, initial, VALUES[5 - i], match, high))
    return plan


def expected_names(sequential_count, misaligned_count, phases):
    names = {'summary.json', 'sequential.jsonl'}
    for number in range(sequential_count):
        for ending in ('before.bin', 'after.bin'):
            names.add('sequential-%04d.%s' % (number, ending))
    if misaligned_count:
        names.add('misaligned.jsonl')
        for offset in range(1, misaligned_count + 1):
            for ending in ('before.bin', 'after.bin'):
                names.add('misaligned-%d.%s' % (offset, ending))
    if phases:
        names.add('parallel.jsonl')
        for phase in range(phases):
            for ending in ('before.bin', 'after.bin'):
                names.add('parallel-%d.%s' % (phase, ending))
            for thread in range(THREADS):
                names.add('parallel-%d-thread-%d.calls.bin' % (phase, thread))
    return names


def verify(artifact_dir, stdout_path, stderr_path, returncode):
    return _verify(artifact_dir, stdout_path, stderr_path, returncode, None)


def verify_control(artifact_dir, stdout_path, stderr_path, returncode, control_name):
    require(control_name in CONTROLS, 'Unknown expected control')
    return _verify(artifact_dir, stdout_path, stderr_path, returncode, control_name)


def _verify(artifact_dir, stdout_path, stderr_path, returncode, control_name):
    artifact_dir, stdout_path, stderr_path = map(Path, (artifact_dir, stdout_path, stderr_path))
    require(all(path.is_absolute() for path in (artifact_dir, stdout_path, stderr_path)),
            'All observer paths must be absolute')
    require(not artifact_dir.is_symlink() and artifact_dir.is_dir(), 'Observer directory required')
    artifact_dir = artifact_dir.resolve(strict=True)
    require(not stdout_path.is_relative_to(artifact_dir) and
            not stderr_path.is_relative_to(artifact_dir) and stdout_path != stderr_path,
            'Raw process streams must be distinct files outside the observer directory')
    require(type(returncode) is int and returncode == (0 if control_name is None else 1),
            'Observer process exit does not match the requested functional outcome')
    directory_before = artifact_dir.stat()
    inventory, captured_states = [], {}

    def take(name, maximum):
        raw, identity, version = capture(artifact_dir / name, maximum)
        identity['relative'] = name
        inventory.append(identity)
        captured_states[name] = version
        return raw

    summary_raw = take('summary.json', 2047)
    require(summary_raw.endswith(b'\n') and summary_raw.count(b'\n') == 1,
            'Observer summary must be one terminated line')
    summary = parse_json(summary_raw, 'summary')
    keys(summary, SUMMARY_KEYS, 'Observer summary schema members')
    require(summary['schema'] == 'heptakernel.kernel-cas32-native-observer.v1',
            'Observer summary schema')
    for field in COUNT_FIELDS:
        integer(summary[field], 0, (1 << 64) - 1, 'Summary integer: ' + field)
    require(summary['native_return_count_known'] is True and
            summary['runtime_integrated'] is False and
            summary['guest_executions'] == 0 and summary['full_linux_acceptance'] == 'HOLD',
            'Observer scope or count-known declaration')
    require(summary['threads_per_phase'] == THREADS and
            summary['successful_increments_per_thread'] == SUCCESSES and
            summary['attempt_cap_per_thread'] == ATTEMPT_CAP and
            summary['raw_call_record_bytes'] == 40 and
            summary['raw_call_record_words'] ==
            ['index', 'expected_wire', 'desired_wire', 'observed', 'success'] and
            summary['raw_byte_order'] == 'little', 'Fixed parallel record protocol')
    stdout, stdout_identity, stdout_version = capture(stdout_path, 2047)
    stderr, stderr_identity, stderr_version = capture(stderr_path, 1024 * 1024)
    require(stdout == summary_raw, 'Raw stdout differs byte-for-byte from summary.json')
    require(stderr == b'', 'Observer stderr is not empty')
    require(stdout_version[:2] != captured_states['summary.json'][:2] and
            stdout_version[:2] != stderr_version[:2], 'Process stream files alias one another')

    seq_count = 6 if control_name == 'missing-zero-extension' else 336
    mis_count = 0 if control_name == 'missing-zero-extension' else \
                1 if control_name == 'missing-alignment-guard' else 3
    phases = 2 if control_name is None else 0
    names = expected_names(seq_count, mis_count, phases)
    children = list(artifact_dir.iterdir())
    require({p.name for p in children} == names and all(not p.is_symlink() and p.is_file() for p in children),
            'Missing, extra or non-regular observer artifact')
    require(len(names) == (694 if control_name is None else 14 if seq_count == 6 else 677),
            'Internal protocol inventory geometry')

    first_before = take('sequential-0000.before.bin', 65536)
    page_bytes = len(first_before)
    require(4096 <= page_bytes <= 65536 and page_bytes % 8 == 0,
            'Page extent from actual first before-file')
    require(summary['page_bytes'] == page_bytes, 'Summary page extent differs from actual data')
    plan = sequential_plan(page_bytes)
    require(len(plan) == 336, 'Internal sequential plan geometry')
    sequential_rows = lines(take('sequential.jsonl', 336 * 512), seq_count, 'sequential')
    first_difference = None
    for number, row in enumerate(sequential_rows):
        keys(row, {'id', 'offset', 'initial', 'expected_wire', 'desired_wire',
                   'observed', 'match', 'memory_equal'}, 'Sequential record members')
        offset, initial, desired, match, high = plan[number]
        require(type(row['id']) is int and row['id'] == number and
                type(row['offset']) is int and row['offset'] == offset and
                type(row['initial']) is int and row['initial'] == initial and
                type(row['match']) is bool and row['match'] is match,
                'Sequential record differs from the fixed loop matrix')
        expected_low = initial if match else initial ^ 1
        expected_wire = expected_low | (0xa5a5f00d00000000 if high & 1 else 0)
        desired_wire = desired | (0xc3c35aa500000000 if high & 2 else 0)
        require(wire(row['expected_wire'], 'Sequential expected wire') == expected_wire and
                wire(row['desired_wire'], 'Sequential desired wire') == desired_wire,
                'Sequential high/low wire values differ')
        observed = wire(row['observed'], 'Sequential observed wire')
        before = first_before if number == 0 else take('sequential-%04d.before.bin' % number, page_bytes)
        after = take('sequential-%04d.after.bin' % number, page_bytes)
        wanted_before = replace32(pattern(page_bytes, number), offset, initial)
        wanted_after = replace32(wanted_before, offset, desired) if match else wanted_before
        require(before == wanted_before and after == wanted_after,
                'Sequential complete page, neighboring bytes or page-end write differs')
        require(row['memory_equal'] is True, 'Sequential memory-equal flag differs')
        if control_name == 'missing-zero-extension' and number == 5:
            require(match and high == 1 and initial == desired == 0 and
                    observed == expected_wire and observed > U32,
                    'Zero-extension control lacks its precise first changed return')
            first_difference = dict(kind='sequential-old-value-or-zero-extension',
                                    sequential_id=number, observed=row['observed'],
                                    expected_old='%016x' % initial)
        else:
            require(observed == initial and observed <= U32,
                    'Sequential old value is not the zero-extended original u32')

    child_returns = 0
    misaligned_receipts = []
    if mis_count:
        mis_rows = lines(take('misaligned.jsonl', 3 * 512), mis_count, 'misaligned')
        for number, row in enumerate(mis_rows, 1):
            keys(row, {'offset', 'wait_status', 'signal', 'returned', 'observed', 'unchanged'},
                 'Misaligned record members')
            require(type(row['offset']) is int and row['offset'] == 64 + number,
                    'Misaligned offset sequence')
            wait_status = integer(row['wait_status'], 0, 65535, 'Child wait status')
            signal_number = integer(row['signal'], 0, 127, 'Child signal')
            returned = integer(row['returned'], 0, 1, 'Child returned marker')
            observed = wire(row['observed'], 'Child observed wire')
            before = take('misaligned-%d.before.bin' % number, page_bytes)
            after = take('misaligned-%d.after.bin' % number, page_bytes)
            wanted_before = replace32(pattern(page_bytes, 0x200 + number), 64 + number, 0xfedcba98)
            require(before == wanted_before, 'Misaligned complete before-page differs')
            if control_name == 'missing-alignment-guard':
                require(number == 1 and wait_status == signal_number == 0 and returned == 1 and
                        observed == 0xfedcba98 and row['unchanged'] is False and
                        after == replace32(wanted_before, 65, 1),
                        'Alignment control lacks its precise returned call and four-byte mutation')
                first_difference = dict(kind='misalignment-not-rejected-before-memory-change',
                                        offset=65, returned=1, observed=row['observed'])
            else:
                require(wait_status in (4, 132) and signal_number == 4 and returned == 0 and
                        observed == 0 and row['unchanged'] is True and after == before,
                        'Misaligned call did not trap with SIGILL before return or memory change')
            child_returns += returned
            misaligned_receipts.append(dict(offset=row['offset'], wait_status=wait_status,
                                             signal=signal_number, native_returns=returned,
                                             complete_page_checked=True))

    parallel_returns = 0
    parallel_receipts = []
    if phases:
        parallel_rows = lines(take('parallel.jsonl', 8 * 512), 8, 'parallel')
        for phase, base in enumerate(BASES):
            before = take('parallel-%d.before.bin' % phase, page_bytes)
            after = take('parallel-%d.after.bin' % phase, page_bytes)
            wanted_before = replace32(pattern(page_bytes, 0x400 + phase), 68, base)
            final = (base + THREADS * SUCCESSES) & U32
            require(before == wanted_before and after == replace32(wanted_before, 68, final),
                    'Parallel complete page, four-byte target or final value differs')
            seen = bytearray(THREADS * SUCCESSES)
            thread_receipts = []
            phase_returns = 0
            for thread in range(THREADS):
                declared = parallel_rows[phase * THREADS + thread]
                keys(declared, {'phase', 'thread', 'base', 'returns', 'successes', 'failures', 'error'},
                     'Parallel declaration members')
                for field in declared:
                    integer(declared[field], 0, (1 << 64) - 1, 'Parallel integer: ' + field)
                require(declared['phase'] == phase and declared['thread'] == thread and
                        declared['base'] == base and declared['error'] == 0,
                        'Parallel declaration identity or error')
                raw = take('parallel-%d-thread-%d.calls.bin' % (phase, thread), ATTEMPT_CAP * 40)
                require(len(raw) % 40 == 0, 'Truncated five-word native return record')
                returns = len(raw) // 40
                require(SUCCESSES <= returns <= ATTEMPT_CAP, 'Actual thread return extent')
                successes = 0
                next_expected = None
                first_expected = None
                last_observed = None
                for serial, (index, expected_wire, desired_wire, observed, success) in enumerate(
                        struct.iter_unpack('<QQQQQ', raw)):
                    require(index == serial, 'Actual per-thread return index is discontinuous')
                    require(expected_wire >> 32 == (0xb6b60000 | thread) and
                            desired_wire >> 32 == (0xd4d40000 | thread),
                            'Actual per-thread wire high bits differ')
                    expected = expected_wire & U32
                    desired = desired_wire & U32
                    require(desired == (expected + 1) & U32, 'Actual desired u32 is not expected+1 modulo32')
                    expected_ordinal = (expected - base) & U32
                    require(expected_ordinal < THREADS * SUCCESSES, 'Expected value left the phase domain')
                    if next_expected is None:
                        require(expected_ordinal <= (THREADS - 1) * SUCCESSES,
                                'Initial expected value exceeds other threads total progress')
                        first_expected = expected
                    else:
                        require(expected == next_expected, 'Per-thread retry expected chain differs')
                    require(observed <= U32, 'Observed old value was not zero-extended')
                    ordinal = (observed - base) & U32
                    require(success in (0, 1) and success == int(observed == expected),
                            'Raw success marker differs from a strong CAS result')
                    require(successes <= ordinal <= (THREADS - 1) * SUCCESSES + successes and
                            ordinal < THREADS * SUCCESSES,
                            'Observed old value left the phase or caller progress domain')
                    if success:
                        require(seen[ordinal] == 0, 'A successful old value was returned twice')
                        seen[ordinal] = 1
                        successes += 1
                        next_expected = (expected + 1) & U32
                    else:
                        require(ordinal > expected_ordinal, 'Failed CAS old value did not advance')
                        next_expected = observed
                    require(successes <= SUCCESSES, 'Thread continued after its success budget')
                    require(successes != SUCCESSES or serial == returns - 1,
                            'Thread has extra calls after its final successful increment')
                    last_observed = observed
                require(successes == SUCCESSES and declared['returns'] == returns and
                        declared['successes'] == successes and declared['failures'] == returns - successes,
                        'Parallel declared counts differ from actual five-word records')
                phase_returns += returns
                thread_receipts.append(dict(thread=thread, native_returns=returns,
                    successes=successes, failures=returns - successes,
                    first_expected_u32=first_expected, last_observed_u32=last_observed,
                    complete_expected_chain_checked=True, zero_extension_checked=True))
            require(all(seen) and sum(seen) == THREADS * SUCCESSES,
                    'Successful old values are not the unique complete modulo32 interval')
            parallel_returns += phase_returns
            parallel_receipts.append(dict(phase=phase, base=base, final=final,
                native_returns=phase_returns, successful_old_values=THREADS * SUCCESSES,
                complete_page_checked=True, threads=thread_receipts))

    expected_failure = 'none' if control_name is None else \
        'sequential-old-value-or-zero-extension' if control_name == 'missing-zero-extension' else \
        'misalignment-not-rejected-before-memory-change'
    native_returns = len(sequential_rows) + child_returns + parallel_returns
    require(summary['status'] == ('PASS' if control_name is None else 'FAIL') and
            summary['failure'] == expected_failure, 'Original observer functional status differs')
    require(summary['sequential_cases'] == summary['sequential_native_returns'] == len(sequential_rows) and
            summary['misaligned_cases'] == len(misaligned_receipts) and
            summary['unexpected_child_returns'] == child_returns and
            summary['parallel_phases'] == len(parallel_receipts) and
            summary['parallel_native_returns'] == parallel_returns and
            summary['native_returns'] == native_returns,
            'Summary counters differ from independently read actual return records')
    require((first_difference is None) == (control_name is None), 'Expected first difference not verified')
    require(set(captured_states) == names and len(inventory) == len(names),
            'Not every observer file was read exactly once')
    require({p.name for p in artifact_dir.iterdir()} == names, 'Observer directory changed during readback')
    require(state(artifact_dir.stat()) == state(directory_before), 'Observer directory identity changed')
    for name, version in captured_states.items():
        require(state((artifact_dir / name).lstat()) == version, 'Observer file changed after read: ' + name)
    require(state(stdout_path.lstat()) == stdout_version and state(stderr_path.lstat()) == stderr_version,
            'Raw process streams changed during readback')
    return dict(schema='heptakernel.kernel-cas32-native-readback.v1',
        status='PASS' if control_name is None else 'CONTROL_REJECTED_PASS',
        observed_status=summary['status'], expected_control=control_name,
        observer_protocol_source_sha256=OBSERVER_SOURCE_SHA256,
        observer_source_and_executable_binding_is_provider_responsibility=True,
        native_qualified=control_name is None, page_bytes=page_bytes,
        sequential_native_returns=len(sequential_rows), misaligned_native_returns=child_returns,
        parallel_native_returns=parallel_returns, native_returns=native_returns,
        native_return_count_known=True, first_difference=first_difference,
        misaligned=misaligned_receipts, parallel=parallel_receipts,
        summary_counters_independently_recomputed=True, complete_page_comparisons=True,
        stdout=stdout_identity, stderr=stderr_identity,
        artifacts=sorted(inventory, key=lambda row: row['relative']),
        new_subject_calls=0, new_subprocesses=0, guest_executions=0,
        runtime_integrated=False, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--stdout', type=Path, required=True)
    parser.add_argument('--stderr', type=Path, required=True)
    parser.add_argument('--returncode', type=int, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expected-control', choices=CONTROLS)
    args = parser.parse_args()
    require(args.output.is_absolute(), 'Reader output must be absolute')
    output = args.output
    require(not output.exists() and not output.is_symlink(), 'Reader output must be new')
    require(not output.resolve().is_relative_to(args.artifacts.resolve()),
            'Reader output must stay outside the observer artifact directory')
    result = dict(schema='heptakernel.kernel-cas32-native-readback.v1', status='FAIL',
                  expected_control=args.expected_control, native_returns=None,
                  native_return_count_known=False, new_subject_calls=0,
                  new_subprocesses=0, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        if args.expected_control:
            result = verify_control(args.artifacts, args.stdout, args.stderr,
                                    args.returncode, args.expected_control)
        else:
            result = verify(args.artifacts, args.stdout, args.stderr, args.returncode)
    except (OSError, ValueError, TypeError, KeyError, struct.error) as error:
        result['error'] = type(error).__name__ + ': ' + str(error)
    output.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    print(json.dumps({key: result[key] for key in
        ('status', 'native_returns', 'native_return_count_known',
         'new_subject_calls', 'new_subprocesses', 'guest_executions')}, sort_keys=True))
    return 0 if result['status'] in ('PASS', 'CONTROL_REJECTED_PASS') else 1


if __name__ == '__main__':
    raise SystemExit(main())
