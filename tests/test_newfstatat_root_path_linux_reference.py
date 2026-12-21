#!/usr/bin/env python3
"""Offline contracts by default; --live-reference observes bounded Linux root calls."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import ctypes
import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
import test_newfstatat_empty_path_linux_reference as empty_path
import test_newfstatat_linux_reference as shared

SCHEMA = 'heptakernel.newfstatat-root-path-linux-reference.v1'
AT_FDCWD = -100
SYS_NEWFSTATAT = 262
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
HIGH = 0x1234567800000000
ALLOWED_FLAGS = (0, 0x100, 0x800, 0x900, 0x1000, 0x1100, 0x1800, 0x1900)
INVALID_FLAGS = (1, 0x400, 0x80000000)
MAX_REFERENCE_CALLS = 240
BETWEEN_CALL_SECONDS = 10
WORKER_TIMEOUT_SECONDS = 20
FIXTURE_CONTENT = b'owned regular dirfd for absolute root reference\n'
LinuxX8664Stat = empty_path.LinuxX8664Stat
METADATA_FIELDS = empty_path.METADATA_FIELDS
abi_description = empty_path.abi_description
native_metadata = empty_path.native_metadata
python_metadata = empty_path.python_metadata


def host_identity():
    return dict(shared.host_identity(), byteorder=sys.byteorder,
                python_executable=sys.executable, cloexec_supported=hasattr(os, 'O_CLOEXEC'))


def supported_host(host, layout):
    offsets = dict(st_dev=0, st_ino=8, st_nlink=16, st_mode=24, st_uid=28, st_gid=32,
                   padding=36, st_rdev=40, st_size=48, st_blksize=56, st_blocks=64,
                   st_atime=72, st_atime_nsec=80, st_mtime=88, st_mtime_nsec=96,
                   st_ctime=104, st_ctime_nsec=112, reserved=120)
    return (host.get('system') == 'Linux' and host.get('architecture') == 'x86_64'
            and host.get('process_pointer_bits') == 64 and host.get('byteorder') == 'little'
            and host.get('directory_open_supported') is True
            and host.get('cloexec_supported') is True
            and layout == dict(bytes=144, alignment=8, long_bytes=8, int_bytes=4,
                               pointer_bytes=8, offsets=offsets))


def source_identities():
    paths = (Path(__file__).resolve(), Path(empty_path.__file__).resolve(),
             Path(shared.__file__).resolve())
    return {str(path): shared.byte_identity(path.read_bytes()) for path in paths}


def reference_scope():
    return dict(
        evidence_class='CURRENT_HOST_LINUX_NATIVE_INTERFACE_REFERENCE_ONLY',
        interface='ctypes.CDLL(None, use_errno=True).syscall',
        libc_symbol_scope='current process; trusted libc syscall symbol required',
        syscall_name='newfstatat', syscall_number=SYS_NEWFSTATAT,
        abi='Linux x86_64 LP64 little-endian struct stat, 144 bytes',
        counter_unit='explicit libc.syscall invocations with syscall-number low32 equal to 262',
        kernel_dispatch_independently_traced=False, incidental_process_syscalls_counted=False,
        baseline='os.fstat on independently opened /; regular-file fstat is setup only',
        root_stability='all decoded fields must match the baseline and final root fstat; no retries',
        compiled_helpers=0, compiler_invocations=0, offline_contract_tests=0,
        hia_native_calls=0, hia_guest_calls=0, hia_guest_boots=0, hia_python_model_calls=0,
        hia_runtime_qualified=False, pinned_linux_7_3_4_evidence=False,
        host_source_commit_verified=False, full_linux_acceptance='HOLD',
        hia_comparison=dict(
            kind='DECLARED_SUPPORT_BOUNDARY_ONLY_NO_HIA_EXECUTION',
            accepted_path='absolute pathname containing only 1..63 slash bytes',
            root_inode=3, root_immutable=True, dirfd='ignored signed low32',
            syscall_number='low32', flags='low32', pointers='full64 owned buffers',
            linux_metadata_expected_to_equal_hia=False, host_filesystem_attributes_modeled=False),
        limits=dict(planned_calls=MAX_REFERENCE_CALLS, between_call_seconds=BETWEEN_CALL_SECONDS,
                    worker_timeout_seconds=WORKER_TIMEOUT_SECONDS, retries=0,
                    fixture_parent='/tmp', parent_changes_cwd=False, worker_changes_cwd=False,
                    accepted_flag_bits=[0x100, 0x800, 0x1000],
                    excluded=['NULL or arbitrary pointers', 'output faults', 'relative paths',
                              'symlinks', 'mount changes', 'statx synchronization flag claims',
                              'HIA compilation', 'guest boot', 'network access']))


def make_plan():
    cases = []

    def append(label, group, length, role, flags=0, expected_errno=0,
               high_fd=False, high_number=False):
        cases.append(dict(label=label, group=group, pathname=b'/' * length,
                          descriptor_role=role, flags=flags, expected_errno=expected_errno,
                          high_fd=high_fd, syscall_number=SYS_NEWFSTATAT | (HIGH if high_number else 0)))

    roles = ('cwd', 'invalid', 'regular')
    for length in range(1, 64):
        for role in roles:
            append(f'length-{length}-{role}', 'slash_lengths', length, role)
    for flags in ALLOWED_FLAGS[1:]:
        for role in roles:
            append(f'flags-{flags:x}-{role}', 'accepted_flags', 63, role, flags)
    for variant in ('dirfd', 'syscall', 'flags', 'combined'):
        for role in roles:
            append(f'high-{variant}-{role}', 'high_register_bits', 2, role,
                   0x1900 | (HIGH if variant in ('flags', 'combined') else 0),
                   high_fd=variant in ('dirfd', 'combined'),
                   high_number=variant in ('syscall', 'combined'))
    for flags in INVALID_FLAGS:
        for high in (0, HIGH):
            for role in roles:
                append(f'invalid-flags-{flags:x}-{bool(high)}-{role}', 'invalid_flags',
                       63, role, flags | high, errno.EINVAL)
    if len(cases) != MAX_REFERENCE_CALLS:
        raise RuntimeError('The bounded reference plan changed')
    return cases


def signed_low32(value):
    low = value & MASK32
    return low - (1 << 32) if low & (1 << 31) else low


def case_record(case, descriptors):
    record = {key: value for key, value in case.items() if key != 'pathname'}
    descriptor = descriptors[case['descriptor_role']]
    raw_fd = (HIGH | (descriptor & MASK32)) if case['high_fd'] else descriptor & MASK64
    pathname = case['pathname']
    record.update(dirfd=raw_fd, dirfd_signed_low32=signed_low32(raw_fd),
                  flags_low32=case['flags'] & MASK32,
                  syscall_number_low32=case['syscall_number'] & MASK32,
                  input=dict(pointer_kind='OWNED_NUL_TERMINATED_BUFFER',
                             pathname_hex=pathname.hex(), slash_bytes=len(pathname),
                             buffer_bytes=len(pathname) + 1,
                             buffer_bytes_hex=(pathname + b'\0').hex()))
    return record


class NativeNewfstatat:
    def __init__(self, operation=None):
        self.library = None
        if operation is None:
            if not supported_host(host_identity(), abi_description()):
                raise RuntimeError('Linux x86_64 LP64 stat ABI required')
            self.library = ctypes.CDLL(None, use_errno=True)
            operation = self.library.syscall
        operation.restype = ctypes.c_long
        operation.argtypes = [ctypes.c_long, ctypes.c_uint64, ctypes.c_void_p,
                              ctypes.c_void_p, ctypes.c_uint64]
        self.operation = operation
        self.attempts = 0
        self.completed = 0

    def call(self, number, descriptor, pathname, flags):
        if (not isinstance(pathname, bytes) or not 1 <= len(pathname) <= 63
                or pathname != b'/' * len(pathname)):
            raise ValueError('Only owned all-slash pathname bytes of length 1..63 are accepted')
        if any(type(value) is not int or not 0 <= value <= MASK64
               for value in (number, descriptor, flags)) or number & MASK32 != SYS_NEWFSTATAT:
            raise ValueError('Expected 64-bit register words and syscall-number low32 262')
        if self.attempts >= MAX_REFERENCE_CALLS:
            raise RuntimeError('Reference syscall budget exhausted')
        storage = ctypes.create_string_buffer(pathname)
        pointer = ctypes.cast(storage, ctypes.c_void_p)
        output = LinuxX8664Stat()
        arguments = (ctypes.c_long(number), ctypes.c_uint64(descriptor), pointer,
                     ctypes.byref(output), ctypes.c_uint64(flags))
        ctypes.set_errno(0)
        self.attempts += 1
        returned = self.operation(*arguments)
        observed_errno = ctypes.get_errno()
        self.completed += 1
        return dict(return_value=int(returned), observed_errno=int(observed_errno),
                    stat_bytes_hex=bytes(output).hex())


def observe_case(case, descriptors, root_baseline, native):
    record = case_record(case, descriptors)
    record.update(comparison='FAIL', outcome='PYTHON_ERROR')
    try:
        observed = native.call(case['syscall_number'], record['dirfd'], case['pathname'], case['flags'])
        record.update(observed)
        if observed['return_value'] == 0:
            record['outcome'] = 'SUCCESS'
            metadata = native_metadata(bytes.fromhex(observed['stat_bytes_hex']))
            matched = metadata == root_baseline
            record.update(metadata=metadata, metadata_matches=matched)
            if case['expected_errno'] == 0 and matched:
                record['comparison'] = 'PASS'
        elif observed['return_value'] == -1 and observed['observed_errno'] > 0:
            record.update(outcome='ERRNO', observed_errno_name=errno.errorcode.get(
                observed['observed_errno'], 'UNKNOWN'))
            if observed['observed_errno'] == case['expected_errno']:
                record['comparison'] = 'PASS'
        else:
            record['outcome'] = 'INVALID_RETURN'
    except Exception as error:
        record['error'] = dict(type=type(error).__name__, message=str(error))
    return record


def summarize(observations, setup_attempts=0, setup_completed=0,
              validation_attempts=0, validation_completed=0, native_attempts=0, native_completed=0):
    histogram = {}
    for row in observations:
        if row['outcome'] == 'ERRNO':
            name = row['observed_errno_name']
            histogram[name] = histogram.get(name, 0) + 1
    return dict(
        planned_cases=MAX_REFERENCE_CALLS, observed_cases=len(observations),
        python_case_api_attempts=len(observations), python_os_stat_reference_calls=0,
        python_os_fstat_setup_attempts=setup_attempts, python_os_fstat_setup_completed=setup_completed,
        python_os_fstat_validation_attempts=validation_attempts,
        python_os_fstat_validation_completed=validation_completed,
        libc_syscall_attempts=native_attempts, native_newfstatat_reference_calls_completed=native_completed,
        independently_traced_kernel_newfstatat_calls=None, total_process_syscalls=None,
        successes=sum(row['outcome'] == 'SUCCESS' for row in observations),
        errno_returns=sum(row['outcome'] == 'ERRNO' for row in observations),
        other_errors=sum(row['outcome'] in ('PYTHON_ERROR', 'INVALID_RETURN') for row in observations),
        passed_cases=sum(row['comparison'] == 'PASS' for row in observations),
        failed_cases=sum(row['comparison'] == 'FAIL' for row in observations),
        not_run_cases=MAX_REFERENCE_CALLS - len(observations), errno_counts=histogram,
        offline_contract_tests=0, compiler_invocations=0, hia_python_model_calls=0,
        hia_native_calls=0, hia_guest_calls=0, hia_guest_boots=0)


def campaign_status(observations):
    return ('PASS' if [row['label'] for row in observations] == [case['label'] for case in make_plan()]
            and all(row['comparison'] == 'PASS' for row in observations) else 'FAIL')


def empty_report():
    return dict(schema=SCHEMA, status='FAIL', scope=reference_scope(), observations=[],
                counts=summarize([]), fixture_cleanup_complete=False, root_baseline_unchanged=False)


def run_worker_reference():
    started = time.monotonic()
    report = empty_report()
    report['started_at_unix_ns'] = time.time_ns()
    setup_attempts = setup_completed = validation_attempts = validation_completed = 0
    native = None
    try:
        report.update(host=host_identity(), abi=abi_description(), source_inputs_before=source_identities())
        if not supported_host(report['host'], report['abi']):
            report.update(status='UNSUPPORTED', reason='Linux x86_64 LP64 stat ABI required')
            return report
        native = NativeNewfstatat()
        temporary = tempfile.TemporaryDirectory(prefix='nfat-root-', dir='/tmp')
        report['owned_temporary_directory'] = temporary.name
        try:
            with ExitStack() as resources:
                root_fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                resources.callback(os.close, root_fd)
                regular = resources.enter_context(open(Path(temporary.name) / 'descriptor', 'x+b'))
                if regular.write(FIXTURE_CONTENT) != len(FIXTURE_CONTENT):
                    raise OSError('Incomplete owned fixture write')
                regular.flush()
                baselines = {}
                for role, descriptor in (('root', root_fd), ('regular', regular.fileno())):
                    setup_attempts += 1
                    observed = os.fstat(descriptor)
                    setup_completed += 1
                    baselines[role] = python_metadata(observed)
                    if role == 'root':
                        if not stat.S_ISDIR(observed.st_mode):
                            raise RuntimeError('Opened root is not a directory')
                    elif not stat.S_ISREG(observed.st_mode) or observed.st_size != len(FIXTURE_CONTENT):
                        raise RuntimeError('Unexpected owned regular file identity')
                descriptors = dict(cwd=AT_FDCWD, invalid=-1, regular=regular.fileno())
                report['fixtures'] = dict(baselines=baselines, descriptors=descriptors,
                                          root_baseline_api='os.fstat(os.open("/", directory flags))',
                                          written_content_identity=shared.byte_identity(FIXTURE_CONTENT))
                cases = make_plan()
                report['input_plan_identity'] = shared.byte_identity(shared.canonical_bytes(
                    [case_record(case, descriptors) for case in cases]))
                for case in cases:
                    if time.monotonic() - started >= BETWEEN_CALL_SECONDS:
                        raise TimeoutError('Between-call reference budget exhausted')
                    report['observations'].append(observe_case(case, descriptors, baselines['root'], native))
                validation_attempts += 1
                final_root = os.fstat(root_fd)
                validation_completed += 1
                report['root_baseline_after'] = python_metadata(final_root)
                report['root_baseline_unchanged'] = report['root_baseline_after'] == baselines['root']
        finally:
            temporary.cleanup()
            report['fixture_cleanup_complete'] = True
        report['source_inputs_after'] = source_identities()
        report['source_inputs_unchanged'] = report['source_inputs_before'] == report['source_inputs_after']
        if not report['source_inputs_unchanged']:
            raise RuntimeError('Reference source changed during the run')
        if not report['root_baseline_unchanged']:
            raise RuntimeError('Host root metadata changed during the run; no retry performed')
        report['status'] = campaign_status(report['observations'])
    except Exception as error:
        report.update(status='FAIL', error=dict(type=type(error).__name__, message=str(error)))
    finally:
        report['counts'] = summarize(report['observations'], setup_attempts, setup_completed,
                                     validation_attempts, validation_completed,
                                     native.attempts if native else 0, native.completed if native else 0)
        report['elapsed_seconds'] = round(time.monotonic() - started, 6)
    return report


def exit_code(report):
    return 0 if report['status'] == 'PASS' else 2 if report['status'] == 'UNSUPPORTED' else 1


def validate_worker_report(report):
    if (report['schema'] != SCHEMA or report['scope'] != reference_scope()
            or report['status'] not in ('PASS', 'FAIL', 'UNSUPPORTED')):
        raise ValueError('Invalid worker report schema, scope or status')
    rows, counts = report['observations'], report['counts']
    values = [counts[name] for name in (
        'python_os_fstat_setup_attempts', 'python_os_fstat_setup_completed',
        'python_os_fstat_validation_attempts', 'python_os_fstat_validation_completed',
        'libc_syscall_attempts', 'native_newfstatat_reference_calls_completed')]
    if (any(type(value) is not int or value < 0 for value in values)
            or not 0 <= values[1] <= values[0] <= 2
            or not 0 <= values[3] <= values[2] <= 1
            or not 0 <= values[5] <= values[4] <= len(rows) <= MAX_REFERENCE_CALLS
            or counts != summarize(rows, *values)):
        raise ValueError('Inconsistent worker report counts')
    if report['status'] == 'UNSUPPORTED' and (rows or any(values)):
        raise ValueError('Unsupported worker must not execute cases or setup calls')
    if report['status'] != 'PASS':
        return
    if (campaign_status(rows) != 'PASS' or values != [2, 2, 1, 1, MAX_REFERENCE_CALLS, MAX_REFERENCE_CALLS]
            or not supported_host(report['host'], report['abi'])
            or report['fixture_cleanup_complete'] is not True
            or report['root_baseline_unchanged'] is not True
            or report['source_inputs_unchanged'] is not True
            or not report['source_inputs_before']
            or report['source_inputs_before'] != report['source_inputs_after']):
        raise ValueError('Incomplete successful worker report')
    descriptors = report['fixtures']['descriptors']
    baseline = report['fixtures']['baselines']['root']
    regular = report['fixtures']['baselines']['regular']
    if (descriptors['cwd'] != AT_FDCWD or descriptors['invalid'] != -1
            or type(descriptors['regular']) is not int or not 0 <= descriptors['regular'] < 1 << 31
            or set(baseline) != set(METADATA_FIELDS) or not stat.S_ISDIR(baseline['st_mode'])
            or not stat.S_ISREG(regular['st_mode']) or regular['st_size'] != len(FIXTURE_CONTENT)
            or report['root_baseline_after'] != baseline):
        raise ValueError('Invalid independent root or regular-file baseline')
    plan = [case_record(case, descriptors) for case in make_plan()]
    if report['input_plan_identity'] != shared.byte_identity(shared.canonical_bytes(plan)):
        raise ValueError('Invalid input plan identity')
    for row, expected in zip(rows, plan):
        if any(row.get(key) != value for key, value in expected.items()):
            raise ValueError('Observation does not match the bounded input plan')
        raw = bytes.fromhex(row['stat_bytes_hex'])
        if len(raw) != 144 or 'error' in row:
            raise ValueError('Invalid successful campaign output')
        if expected['expected_errno'] == 0:
            if (row['return_value'] != 0 or row['outcome'] != 'SUCCESS'
                    or native_metadata(raw) != baseline or row['metadata'] != baseline
                    or row['metadata_matches'] is not True):
                raise ValueError('Root result differs from its independent baseline')
        elif (row['return_value'] != -1 or row['outcome'] != 'ERRNO'
              or row['observed_errno'] != errno.EINVAL or row['observed_errno_name'] != 'EINVAL'):
            raise ValueError('Unexpected flag error in successful report')


def transport_failure(error, boundary):
    report = empty_report()
    known = {'planned_cases', 'observed_cases', 'offline_contract_tests', 'compiler_invocations',
             'hia_python_model_calls', 'hia_native_calls', 'hia_guest_calls', 'hia_guest_boots'}
    report['counts'] = {name: value if name in known else None for name, value in report['counts'].items()}
    report.update(error=dict(type=type(error).__name__, message=str(error)),
                  execution_boundary=boundary, counts_complete=False,
                  fixture_cleanup_complete=None, root_baseline_unchanged=None)
    return report


def launch_reference():
    command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
               '--live-reference', '--worker']
    boundary = dict(command=command, timeout_seconds=WORKER_TIMEOUT_SECONDS,
                    parent_changes_cwd=False, worker_processes_started=0)
    try:
        result = subprocess.run(command, capture_output=True, check=False, timeout=WORKER_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        boundary.update(worker_processes_started=1, timed_out=True,
                        stdout=empty_path.stream_record(error.stdout), stderr=empty_path.stream_record(error.stderr))
        return transport_failure(error, boundary)
    except OSError as error:
        boundary['worker_processes_started'] = None
        return transport_failure(error, boundary)
    boundary.update(worker_processes_started=1, returncode=result.returncode,
                    stdout_identity=shared.byte_identity(result.stdout), stderr=empty_path.stream_record(result.stderr))
    try:
        envelope = json.loads(result.stdout)
        report = envelope['report']
        if envelope != shared.seal_report(report):
            raise ValueError('Invalid worker report identity')
        validate_worker_report(report)
        if result.returncode != exit_code(report):
            raise ValueError('Worker return code disagrees with its report')
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        boundary['stdout'] = empty_path.stream_record(result.stdout)
        return transport_failure(error, boundary)
    if exit_code(report) != 0:
        boundary['stdout'] = empty_path.stream_record(result.stdout)
    report.update(execution_boundary=boundary, counts_complete=True)
    return report


def run_offline_tests(verbose=False):
    suite = unittest.defaultTestLoader.loadTestsFromName('test_newfstatat_root_path_linux_reference_contract')
    result = unittest.TextTestRunner(verbosity=2 if verbose else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-reference', action='store_true', help='explicitly launch the bounded Linux worker')
    parser.add_argument('-v', '--verbose', action='store_true', help='verbose offline tests')
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    options = parser.parse_args(arguments)
    if not options.live_reference:
        if options.worker:
            parser.error('--worker requires --live-reference')
        return run_offline_tests(options.verbose)
    report = run_worker_reference() if options.worker else launch_reference()
    print(json.dumps(shared.seal_report(report), indent=None if options.worker else 2, sort_keys=True))
    return exit_code(report)


if __name__ == '__main__':
    sys.modules['test_newfstatat_root_path_linux_reference'] = sys.modules[__name__]
    raise SystemExit(main())
