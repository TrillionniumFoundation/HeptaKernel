"""Offline contracts by default; --live-reference opts into one owned-buffer worker."""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
SCHEMA = 'heptakernel.getcwd-linux-functional-reference.v1'
SYS_GETCWD = 79
MASK64 = (1 << 64) - 1
USER_BYTES = 4096
CANARY_BYTES = 32
ALLOCATION_BYTES = USER_BYTES + 2 * CANARY_BYTES
OFFSETS = (0, 17, 4094)
SIZES = (0, 1, 2, 3, 4095, 4096, 4097, (1 << 32) - 1, 1 << 32,
         (1 << 32) + 1, (1 << 32) + 2, (1 << 63) - 1, 1 << 63,
         (1 << 63) + 1, MASK64 - 1, MASK64)
HIGH_WORDS = (1, 0x12345678, 0xffffffff)
NUMBERS = (SYS_GETCWD,) + tuple((high << 32) | SYS_GETCWD for high in HIGH_WORDS)
MAX_REFERENCE_CALLS = 60
BETWEEN_CALL_SECONDS = 10
WORKER_TIMEOUT_SECONDS = 20


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def byte_identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def seal_report(report):
    encoded = canonical_bytes(report)
    return dict(report=json.loads(encoded), report_identity=dict(
        encoding='ASCII JSON, sorted keys, compact separators; report value only',
        **byte_identity(encoded)))


def source_identities():
    paths = (Path(__file__).resolve(), TESTS / 'test_getcwd_linux_reference_contract.py')
    return {str(path): byte_identity(path.read_bytes()) for path in paths}


def host_identity():
    information = os.uname() if hasattr(os, 'uname') else None
    return dict(system=information.sysname if information else sys.platform,
                architecture=information.machine if information else None,
                kernel_release=information.release if information else None,
                kernel_version=information.version if information else None,
                byteorder=sys.byteorder, python_version=sys.version,
                python_implementation=sys.implementation.name,
                python_executable=sys.executable)


def abi_description():
    return dict(pointer_bytes=ctypes.sizeof(ctypes.c_void_p),
                long_bytes=ctypes.sizeof(ctypes.c_long),
                unsigned_long_bytes=ctypes.sizeof(ctypes.c_ulong),
                size_t_bytes=ctypes.sizeof(ctypes.c_size_t), int_bytes=ctypes.sizeof(ctypes.c_int))


def supported_host(host, layout):
    return (host.get('system') == 'Linux' and host.get('architecture') == 'x86_64'
            and host.get('byteorder') == 'little'
            and layout == dict(pointer_bytes=8, long_bytes=8, unsigned_long_bytes=8,
                               size_t_bytes=8, int_bytes=4))


def reference_scope():
    return dict(
        evidence_class='CURRENT_HOST_LINUX_FUNCTIONAL_REFERENCE_ONLY',
        interface='ctypes.CDLL(None, use_errno=True).syscall',
        libc_symbol_scope='current process; trusted libc syscall symbol required',
        syscall_name='getcwd', syscall_number=79, abi='Linux x86_64 little-endian LP64',
        result_semantics='success return 2 is observed directly; negative errno is reconstructed from libc -1/errno',
        raw_error_register_observed=False, reference_calls_use_libc_getcwd_or_strlen=False,
        counter_unit='explicit libc.syscall invocations with syscall-number low32 equal to 79',
        kernel_dispatch_independently_traced=False, incidental_process_syscalls_counted=False,
        size_semantics='full unsigned long; no low32 truncation',
        pointers='only internally allocated buffers; no address input accepted',
        expected_cwd='/', expected_success_payload_hex='2f00', expected_success_return=2,
        cwd_check_api='os.getcwdb before and after; counted separately from reference calls',
        compiled_helpers=0, compiler_invocations=0, hia_python_model_calls=0,
        hia_native_calls=0, hia_guest_calls=0, hia_guest_boots=0,
        hia_runtime_qualified=False, pinned_linux_7_3_4_evidence=False,
        host_source_commit_verified=False, full_linux_acceptance='HOLD',
        limits=dict(planned_calls=MAX_REFERENCE_CALLS, allocation_bytes=ALLOCATION_BYTES,
                    payload_bytes=USER_BYTES, canary_bytes_each=CANARY_BYTES,
                    between_call_seconds=BETWEEN_CALL_SECONDS, worker_timeout_seconds=WORKER_TIMEOUT_SECONDS,
                    retries=0, worker_cwd='/', parent_changes_cwd=False, worker_body_calls_chdir=False,
                    worker_cwd_setup='subprocess cwd before interpreter exec',
                    files_created=0, network_access=False,
                    excluded=['invalid or external addresses', 'EFAULT probing', 'other low syscall numbers',
                              'arbitrary sizes or offsets', 'cwd mutation', 'directory traversal',
                              'HIA compilation or execution', 'guest or runtime qualification']))


def make_plan():
    cases = []
    for size in SIZES:
        for offset in OFFSETS:
            cases.append(dict(label=f'size-{size}-offset-{offset}', group='unsigned_sizes',
                              number=SYS_GETCWD, size=size, offset=offset,
                              expected_errno=errno.ERANGE if size < 2 else 0))
    for high in HIGH_WORDS:
        for size in (0, 1, 2, MASK64):
            cases.append(dict(label=f'number-high-{high}-size-{size}', group='syscall_high_words',
                              number=(high << 32) | SYS_GETCWD, size=size, offset=0,
                              expected_errno=errno.ERANGE if size < 2 else 0))
    if len(cases) != MAX_REFERENCE_CALLS:
        raise RuntimeError('Fixed reference plan exceeds its declared budget')
    return cases


def initial_allocation():
    return bytes(range(CANARY_BYTES)) + b'\xa5' * USER_BYTES + bytes(range(224, 256))


def expected_allocation(case):
    before = initial_allocation()
    if case['expected_errno']:
        return before
    start = CANARY_BYTES + case['offset']
    return before[:start] + b'/\0' + before[start + 2:]


def case_record(case):
    return dict(case, number_low32=case['number'] & 0xffffffff,
                pointer_kind='INTERNALLY_OWNED_BUFFER', allocation_bytes=ALLOCATION_BYTES,
                expected_libc_return=-1 if case['expected_errno'] else 2,
                expected_kernel_style_result=-case['expected_errno'] if case['expected_errno'] else 2)


class RawGetcwd:
    def __init__(self, operation=None):
        self.library = None
        if operation is None:
            if not supported_host(host_identity(), abi_description()):
                raise RuntimeError('Linux x86_64 little-endian LP64 required')
            self.library = ctypes.CDLL(None, use_errno=True)
            operation = self.library.syscall
        operation.restype = ctypes.c_long
        operation.argtypes = [ctypes.c_long, ctypes.c_void_p, ctypes.c_ulong]
        self.operation = operation
        self.attempts = 0
        self.completed = 0

    def call(self, number, size, offset):
        if (type(number) is not int or number not in NUMBERS
                or type(size) is not int or size not in SIZES
                or type(offset) is not int or offset not in OFFSETS):
            raise ValueError('Only the finite syscall/size/owned-offset plan is accepted')
        if self.attempts >= MAX_REFERENCE_CALLS:
            raise RuntimeError('Reference syscall budget exhausted')
        storage = ctypes.create_string_buffer(initial_allocation(), ALLOCATION_BYTES)
        pointer = ctypes.cast(ctypes.byref(storage, CANARY_BYTES + offset), ctypes.c_void_p)
        signed_number = number if number < 1 << 63 else number - (1 << 64)
        arguments = (ctypes.c_long(signed_number), pointer, ctypes.c_ulong(size))
        ctypes.set_errno(0)
        self.attempts += 1
        returned = self.operation(*arguments)
        observed_errno = ctypes.get_errno()
        self.completed += 1
        return dict(return_value=int(returned), observed_errno=int(observed_errno),
                    allocation_hex=bytes(storage).hex())


def observe_case(case, native):
    record = dict(case_record(case), comparison='FAIL', outcome='PYTHON_ERROR')
    try:
        observed = native.call(case['number'], case['size'], case['offset'])
        returned, observed_errno = observed['return_value'], observed['observed_errno']
        record.update(return_value=returned, observed_errno=observed_errno, kernel_style_result=None)
        if returned == 2 and observed_errno == 0:
            record.update(outcome='SUCCESS', kernel_style_result=2)
        elif returned == -1 and type(observed_errno) is int and 0 < observed_errno <= 4095:
            record.update(outcome='ERRNO', kernel_style_result=-observed_errno,
                          observed_errno_name=errno.errorcode.get(observed_errno, 'UNKNOWN'))
        else:
            record['outcome'] = 'INVALID_RETURN'
        allocation = bytes.fromhex(observed['allocation_hex'])
        if len(allocation) != ALLOCATION_BYTES:
            raise ValueError('Invalid observed allocation length')
        before = initial_allocation()
        expected = expected_allocation(case)
        start = CANARY_BYTES + case['offset']
        memory = dict(allocation_identity=byte_identity(allocation),
                      output_hex=allocation[start:start + 2].hex(),
                      prefix_canary_unchanged=allocation[:CANARY_BYTES] == before[:CANARY_BYTES],
                      suffix_canary_unchanged=allocation[-CANARY_BYTES:] == before[-CANARY_BYTES:],
                      outside_output_unchanged=allocation[:start] == before[:start]
                      and allocation[start + 2:] == before[start + 2:],
                      entire_allocation_unchanged=allocation == before,
                      complete_allocation_matches=allocation == expected)
        record['memory'] = memory
        if allocation != expected:
            record['unexpected_allocation_hex'] = allocation.hex()
        if (type(returned) is int and type(observed_errno) is int
                and returned == record['expected_libc_return']
                and observed_errno == case['expected_errno']
                and record['kernel_style_result'] == record['expected_kernel_style_result']
                and allocation == expected):
            record['comparison'] = 'PASS'
    except Exception as error:
        record['error'] = dict(type=type(error).__name__, message=str(error))
    return record


def summarize(observations, cwd_attempts=0, cwd_completed=0, native_attempts=0, native_completed=0):
    return dict(planned_cases=MAX_REFERENCE_CALLS, observed_cases=len(observations),
                libc_syscall_attempts=native_attempts, libc_syscall_returns_completed=native_completed,
                python_getcwdb_check_attempts=cwd_attempts, python_getcwdb_checks_completed=cwd_completed,
                successes=sum(row['outcome'] == 'SUCCESS' for row in observations),
                errno_returns=sum(row['outcome'] == 'ERRNO' for row in observations),
                passed_cases=sum(row['comparison'] == 'PASS' for row in observations),
                failed_cases=sum(row['comparison'] == 'FAIL' for row in observations),
                not_run_cases=MAX_REFERENCE_CALLS - len(observations),
                independently_traced_kernel_getcwd_calls=None, total_process_syscalls=None,
                offline_contract_tests=0, compiler_invocations=0, hia_python_model_calls=0,
                hia_native_calls=0, hia_guest_calls=0, hia_guest_boots=0)


def campaign_status(observations):
    return ('PASS' if [row['label'] for row in observations] == [case['label'] for case in make_plan()]
            and all(row['comparison'] == 'PASS' for row in observations) else 'FAIL')


def empty_report():
    return dict(schema=SCHEMA, status='FAIL', scope=reference_scope(), observations=[],
                counts=summarize([]), cwd_stable_at_root=False, source_inputs_unchanged=False)


def run_worker_reference():
    started = time.monotonic()
    report = empty_report()
    report['started_at_unix_ns'] = time.time_ns()
    native = None
    cwd_attempts = cwd_completed = 0
    try:
        report.update(host=host_identity(), abi=abi_description(), source_inputs_before=source_identities())
        if not supported_host(report['host'], report['abi']):
            report.update(status='UNSUPPORTED', reason='Linux x86_64 little-endian LP64 required')
            return report
        cwd_attempts += 1
        cwd = os.getcwdb()
        cwd_completed += 1
        report['cwd_before_hex'] = cwd.hex()
        if cwd != b'/':
            raise RuntimeError('Worker must start with cwd exactly /; no chdir is performed')
        cases = make_plan()
        report['input_plan_identity'] = byte_identity(canonical_bytes(list(map(case_record, cases))))
        report['initial_allocation_identity'] = byte_identity(initial_allocation())
        native = RawGetcwd()
        for case in cases:
            if time.monotonic() - started >= BETWEEN_CALL_SECONDS:
                raise TimeoutError('Between-call reference budget exhausted')
            report['observations'].append(observe_case(case, native))
        cwd_attempts += 1
        report['cwd_after_hex'] = os.getcwdb().hex()
        cwd_completed += 1
        report['cwd_stable_at_root'] = report['cwd_before_hex'] == report['cwd_after_hex'] == '2f'
        report['source_inputs_after'] = source_identities()
        report['source_inputs_unchanged'] = report['source_inputs_before'] == report['source_inputs_after']
        if not report['cwd_stable_at_root'] or not report['source_inputs_unchanged']:
            raise RuntimeError('Worker cwd or reference sources changed during the run; no retry')
        report['status'] = campaign_status(report['observations'])
    except Exception as error:
        report.update(status='FAIL', error=dict(type=type(error).__name__, message=str(error)))
    finally:
        report['counts'] = summarize(report['observations'], cwd_attempts, cwd_completed,
                                     native.attempts if native else 0, native.completed if native else 0)
        report['elapsed_seconds'] = round(time.monotonic() - started, 6)
    return report


def exit_code(report):
    return 0 if report['status'] == 'PASS' else 2 if report['status'] == 'UNSUPPORTED' else 1


def validate_worker_report(report):
    if (report['schema'] != SCHEMA or report['scope'] != reference_scope()
            or report['status'] not in ('PASS', 'FAIL', 'UNSUPPORTED')):
        raise ValueError('Invalid worker schema, scope or status')
    rows, counts = report['observations'], report['counts']
    values = [counts[field] for field in ('python_getcwdb_check_attempts', 'python_getcwdb_checks_completed',
              'libc_syscall_attempts', 'libc_syscall_returns_completed')]
    if (any(type(value) is not int or value < 0 for value in values)
            or not 0 <= values[1] <= values[0] <= 2
            or not 0 <= values[3] <= values[2] <= len(rows) <= MAX_REFERENCE_CALLS
            or counts != summarize(rows, *values)):
        raise ValueError('Inconsistent worker counts')
    plan = list(map(case_record, make_plan()))
    for row, planned in zip(rows, plan):
        if any(row.get(field) != value for field, value in planned.items()):
            raise ValueError('Worker observations differ from the ordered bounded plan')
    if report['status'] == 'UNSUPPORTED' and (rows or any(values)):
        raise ValueError('Unsupported worker executed reference operations')
    if report['status'] != 'PASS':
        return
    if (campaign_status(rows) != 'PASS' or values != [2, 2, MAX_REFERENCE_CALLS, MAX_REFERENCE_CALLS]
            or not supported_host(report['host'], report['abi'])
            or report['cwd_stable_at_root'] is not True
            or report['cwd_before_hex'] != '2f' or report['cwd_after_hex'] != '2f'
            or report['source_inputs_unchanged'] is not True
            or not report['source_inputs_before']
            or report['source_inputs_before'] != report['source_inputs_after']
            or report['input_plan_identity'] != byte_identity(canonical_bytes(plan))
            or report['initial_allocation_identity'] != byte_identity(initial_allocation())):
        raise ValueError('Incomplete successful worker report')
    for row, case in zip(rows, make_plan()):
        expected = expected_allocation(case)
        start = CANARY_BYTES + case['offset']
        memory = dict(allocation_identity=byte_identity(expected), output_hex=expected[start:start + 2].hex(),
                      prefix_canary_unchanged=True, suffix_canary_unchanged=True, outside_output_unchanged=True,
                      entire_allocation_unchanged=bool(case['expected_errno']), complete_allocation_matches=True)
        if (type(row['return_value']) is not int or type(row['observed_errno']) is not int
                or row['return_value'] != row['expected_libc_return']
                or row['observed_errno'] != case['expected_errno']
                or row['kernel_style_result'] != row['expected_kernel_style_result']
                or row['outcome'] != ('ERRNO' if case['expected_errno'] else 'SUCCESS')
                or row['memory'] != memory or 'error' in row or 'unexpected_allocation_hex' in row
                or (case['expected_errno'] and row.get('observed_errno_name') != 'ERANGE')):
            raise ValueError('Return value or complete owned-buffer evidence differs from the fixed contract')


def stream_record(raw):
    raw = raw or b''
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    return dict(text=raw.decode('utf-8', errors='replace'), hex=raw.hex(), **byte_identity(raw))


def transport_failure(error, boundary):
    report = empty_report()
    known = {'planned_cases', 'observed_cases', 'offline_contract_tests', 'compiler_invocations',
             'hia_python_model_calls', 'hia_native_calls', 'hia_guest_calls', 'hia_guest_boots'}
    report['counts'] = {name: value if name in known else None for name, value in report['counts'].items()}
    report.update(error=dict(type=type(error).__name__, message=str(error)),
                  execution_boundary=boundary, counts_complete=False, cwd_stable_at_root=None,
                  source_inputs_unchanged=None)
    return report


def launch_reference():
    command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--live-reference', '--worker']
    boundary = dict(command=command, cwd='/', timeout_seconds=WORKER_TIMEOUT_SECONDS,
                    parent_changes_cwd=False, worker_processes_started=0)
    try:
        sources = source_identities()
        result = subprocess.run(command, cwd='/', stdin=subprocess.DEVNULL, capture_output=True,
                                check=False, timeout=WORKER_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        boundary.update(worker_processes_started=1, timed_out=True,
                        stdout=stream_record(error.stdout), stderr=stream_record(error.stderr))
        return transport_failure(error, boundary)
    except OSError as error:
        boundary['worker_processes_started'] = None
        return transport_failure(error, boundary)
    boundary.update(worker_processes_started=1, returncode=result.returncode,
                    stdout_identity=byte_identity(result.stdout), stderr=stream_record(result.stderr))
    try:
        envelope = json.loads(result.stdout)
        report = envelope['report']
        if envelope != seal_report(report):
            raise ValueError('Invalid worker report identity')
        validate_worker_report(report)
        if result.returncode != exit_code(report):
            raise ValueError('Worker return code disagrees with its report')
        if source_identities() != sources or report.get('source_inputs_before') != sources:
            raise ValueError('Parent and worker source identities differ')
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as error:
        boundary['stdout'] = stream_record(result.stdout)
        return transport_failure(error, boundary)
    if exit_code(report) != 0:
        boundary['stdout'] = stream_record(result.stdout)
    report.update(execution_boundary=boundary, counts_complete=True)
    return report


def run_offline_tests(verbose=False):
    suite = unittest.defaultTestLoader.loadTestsFromName('test_getcwd_linux_reference_contract')
    result = unittest.TextTestRunner(verbosity=2 if verbose else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-reference', action='store_true', help='launch one bounded Linux worker in /')
    parser.add_argument('-v', '--verbose', action='store_true', help='verbose offline contracts')
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    options = parser.parse_args(arguments)
    if not options.live_reference:
        if options.worker:
            parser.error('--worker requires --live-reference')
        return run_offline_tests(options.verbose)
    report = run_worker_reference() if options.worker else launch_reference()
    print(json.dumps(seal_report(report), sort_keys=True, separators=(',', ':')))
    return exit_code(report)


if __name__ == '__main__':
    sys.modules['test_getcwd_linux_reference'] = sys.modules[__name__]
    raise SystemExit(main())
