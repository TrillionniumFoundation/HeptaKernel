#!/usr/bin/env python3
"""Offline contracts by default; opt into a bounded Linux newfstatat worker."""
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
import test_newfstatat_linux_reference as shared

SCHEMA = 'heptakernel.newfstatat-empty-path-linux-reference.v1'
AT_FDCWD = -100
AT_EMPTY_PATH = 0x1000
SYS_NEWFSTATAT = 262
MAX_REFERENCE_CALLS = 22
BETWEEN_CALL_SECONDS = 10
WORKER_TIMEOUT_SECONDS = 20
STAT_BYTES = 144
METADATA_FIELDS = ('st_dev', 'st_ino', 'st_nlink', 'st_mode', 'st_uid', 'st_gid',
                   'st_rdev', 'st_size', 'st_blksize', 'st_blocks',
                   'st_atime_ns', 'st_mtime_ns', 'st_ctime_ns')
FIXTURE_CONTENTS = dict(target=b'owned pathname target\n',
                        descriptor=b'distinct owned descriptor file\n')
MANPAGE_COMMIT = 'de7fe14556e77eb0252ea20c88f698edc5fce11c'


class LinuxX8664Stat(ctypes.Structure):
    _fields_ = [
        ('st_dev', ctypes.c_uint64), ('st_ino', ctypes.c_uint64),
        ('st_nlink', ctypes.c_uint64), ('st_mode', ctypes.c_uint32),
        ('st_uid', ctypes.c_uint32), ('st_gid', ctypes.c_uint32),
        ('padding', ctypes.c_uint32), ('st_rdev', ctypes.c_uint64),
        ('st_size', ctypes.c_int64), ('st_blksize', ctypes.c_int64),
        ('st_blocks', ctypes.c_int64), ('st_atime', ctypes.c_uint64),
        ('st_atime_nsec', ctypes.c_uint64), ('st_mtime', ctypes.c_uint64),
        ('st_mtime_nsec', ctypes.c_uint64), ('st_ctime', ctypes.c_uint64),
        ('st_ctime_nsec', ctypes.c_uint64), ('reserved', ctypes.c_int64 * 3),
    ]


def abi_description():
    return dict(bytes=ctypes.sizeof(LinuxX8664Stat),
                alignment=ctypes.alignment(LinuxX8664Stat),
                long_bytes=ctypes.sizeof(ctypes.c_long),
                int_bytes=ctypes.sizeof(ctypes.c_int),
                pointer_bytes=ctypes.sizeof(ctypes.c_void_p),
                offsets={name: getattr(LinuxX8664Stat, name).offset
                         for name, field_type in LinuxX8664Stat._fields_})


def supported_host(host, layout):
    expected_offsets = dict(st_dev=0, st_ino=8, st_nlink=16, st_mode=24,
                            st_uid=28, st_gid=32, padding=36, st_rdev=40,
                            st_size=48, st_blksize=56, st_blocks=64,
                            st_atime=72, st_atime_nsec=80, st_mtime=88,
                            st_mtime_nsec=96, st_ctime=104, st_ctime_nsec=112,
                            reserved=120)
    return (host['system'] == 'Linux' and host['architecture'] == 'x86_64'
            and host['process_pointer_bits'] == 64 and host['byteorder'] == 'little'
            and host['directory_open_supported'] and host['fchdir_supported']
            and layout == dict(bytes=144, alignment=8, long_bytes=8, int_bytes=4,
                               pointer_bytes=8, offsets=expected_offsets))


def host_identity():
    information = shared.host_identity()
    information.update(byteorder=sys.byteorder, python_executable=sys.executable,
                       fchdir_supported=hasattr(os, 'fchdir'))
    return information


def source_identities():
    paths = (Path(__file__).resolve(), Path(shared.__file__).resolve())
    return {str(path): shared.byte_identity(path.read_bytes()) for path in paths}


def reference_scope():
    return dict(
        evidence_class='CURRENT_HOST_LINUX_NATIVE_INTERFACE_REFERENCE_ONLY',
        interface='ctypes.CDLL(None, use_errno=True).syscall',
        libc_symbol_scope='current process; trusted libc syscall symbol required',
        syscall_name='newfstatat', syscall_number=SYS_NEWFSTATAT,
        abi='Linux x86_64 LP64 little-endian struct stat, 144 bytes',
        counter_unit='explicit libc.syscall(262, ...) invocations in the case loop',
        kernel_dispatch_independently_traced=False,
        incidental_process_syscalls_counted=False,
        compiled_helpers=0, hia_native_calls=0, hia_guest_calls=0, hia_guest_boots=0,
        hia_python_model_calls=0, hia_runtime_qualified=False,
        pinned_linux_7_3_4_evidence=False, full_linux_acceptance='HOLD',
        upstream=dict(
            empty_path_since_linux='2.6.39', null_path_since_linux='6.11',
            version_kind='documented feature introduction, not host kernel identity',
            documentation_url='https://man7.org/linux/man-pages/man2/stat.2.html',
            documentation_commit=MANPAGE_COMMIT,
            documentation_commit_url='https://kernel.googlesource.com/pub/scm/docs/'
            'man-pages/man-pages/+/' + MANPAGE_COMMIT,
            host_source_commit_verified=False),
        hia_comparison=dict(
            kind='DECLARED_SUPPORT_BOUNDARY_ONLY_NO_HIA_EXECUTION',
            cwd_binding='permanently bound immutable resident root',
            accepted_cwd_shape='AT_FDCWD + AT_EMPTY_PATH + NULL or empty captured path',
            metadata=dict(st_dev=1, st_ino=3, st_nlink=2, st_mode=0o040755,
                          st_uid=0, st_gid=0, st_rdev=0, st_size=96,
                          st_blksize=4096, st_blocks=0),
            linux_metadata_expected_to_equal_hia=False,
            mutable_cwd=False, mount_model=False, general_directory_fds=False),
        limits=dict(planned_calls=MAX_REFERENCE_CALLS,
                    between_call_seconds=BETWEEN_CALL_SECONDS,
                    worker_timeout_seconds=WORKER_TIMEOUT_SECONDS,
                    retries=0, fixture_parent='/tmp',
                    null_policy='observe success or EFAULT; never infer support from uname',
                    excluded=['arbitrary pointers', 'output faults', 'symlinks',
                              'mounts', 'HIA compilation', 'guest boot', 'network access']))


def make_plan(root):
    if (not isinstance(root, bytes) or not root.startswith(b'/') or b'\0' in root
            or any(part in (b'', b'.', b'..') for part in root.split(b'/')[1:])):
        raise ValueError('Expected the canonical absolute owned fixture directory')
    cases = []

    def append(label, role, pathname, flags, expected_errno=0, target=None):
        if pathname is None or pathname.split(b'\0', 1)[0] == b'':
            comparison = ('FIXED_CWD_SHAPE_ONLY' if role == 'cwd' and flags == AT_EMPTY_PATH
                          else 'REGULAR_FD_SHAPE_ONLY'
                          if role == 'regular' and flags == AT_EMPTY_PATH
                          else 'LINUX_CONTROL_ONLY')
        else:
            comparison = 'LINUX_CONTROL_ONLY'
        cases.append(dict(label=label, descriptor_role=role, pathname=pathname,
                          flags=flags, expected_errno=expected_errno, target=target,
                          optional_null=pathname is None, hia_scope=comparison))

    for role, target in (('cwd', 'directory'), ('regular', 'descriptor')):
        append(f'{role}-empty', role, b'', AT_EMPTY_PATH, target=target)
        append(f'{role}-leading-nul', role, b'\0ignored', AT_EMPTY_PATH, target=target)
        append(f'{role}-null', role, None, AT_EMPTY_PATH, target=target)
    append('directory-empty', 'directory', b'', AT_EMPTY_PATH, target='directory')
    append('closed-empty', 'closed', b'', AT_EMPTY_PATH, errno.EBADF)
    for role in ('cwd', 'regular', 'closed'):
        append(f'{role}-empty-without-flag', role, b'', 0, errno.ENOENT)
    append('cwd-relative-target', 'cwd', b'target', 0, target='target')
    append('cwd-relative-missing', 'cwd', b'missing', 0, errno.ENOENT)
    append('directory-relative-target', 'directory', b'target', 0, target='target')
    append('regular-relative-target', 'regular', b'target', 0, errno.ENOTDIR)
    append('closed-relative-target', 'closed', b'target', 0, errno.EBADF)
    for role in ('regular', 'closed'):
        append(f'absolute-target-{role}', role, root + b'/target', 0, target='target')
    append('absolute-missing-closed', 'closed', root + b'/missing', 0, errno.ENOENT)
    append('cwd-relative-with-flag', 'cwd', b'target', AT_EMPTY_PATH, target='target')
    append('regular-relative-with-flag', 'regular', b'target', AT_EMPTY_PATH, errno.ENOTDIR)
    append('closed-relative-with-flag', 'closed', b'target', AT_EMPTY_PATH, errno.EBADF)
    if len(cases) != MAX_REFERENCE_CALLS:
        raise RuntimeError('The bounded reference plan changed')
    return cases


def case_record(case, descriptors):
    record = {key: value for key, value in case.items() if key != 'pathname'}
    pathname = case['pathname']
    record['dirfd'] = descriptors[case['descriptor_role']]
    record['input'] = dict(
        pointer_kind='NULL' if pathname is None else 'OWNED_NUL_TERMINATED_BUFFER',
        supplied_bytes_hex=None if pathname is None else pathname.hex(),
        buffer_bytes_hex=None if pathname is None else (pathname + b'\0').hex(),
        buffer_bytes=0 if pathname is None else len(pathname) + 1,
        c_string_hex=None if pathname is None else pathname.split(b'\0', 1)[0].hex())
    return record


def python_metadata(result):
    return {field: int(getattr(result, field)) for field in METADATA_FIELDS}


def native_metadata(raw):
    if len(raw) != STAT_BYTES:
        raise ValueError('Unexpected native struct stat size')
    result = LinuxX8664Stat.from_buffer_copy(raw)
    metadata = {field: int(getattr(result, field)) for field in METADATA_FIELDS[:-3]}
    for timestamp in ('atime', 'mtime', 'ctime'):
        nanoseconds = int(getattr(result, f'st_{timestamp}_nsec'))
        if not 0 <= nanoseconds < 1_000_000_000:
            raise ValueError('Invalid native timestamp nanoseconds')
        metadata[f'st_{timestamp}_ns'] = (
            int(getattr(result, f'st_{timestamp}')) * 1_000_000_000 + nanoseconds)
    return metadata


class NativeNewfstatat:
    def __init__(self, operation=None):
        self.library = None
        if operation is None:
            self.library = ctypes.CDLL(None, use_errno=True)
            operation = self.library.syscall
        operation.restype = ctypes.c_long
        operation.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p,
                              ctypes.c_void_p, ctypes.c_int]
        self.operation = operation
        self.attempts = 0
        self.completed = 0

    def call(self, descriptor, pathname, flags):
        if pathname is not None and not isinstance(pathname, bytes):
            raise TypeError('Only owned bytes or NULL are accepted')
        storage = None if pathname is None else ctypes.create_string_buffer(pathname)
        pointer = ctypes.c_void_p() if storage is None else ctypes.cast(storage, ctypes.c_void_p)
        output = LinuxX8664Stat()
        arguments = (ctypes.c_long(SYS_NEWFSTATAT), ctypes.c_int(descriptor),
                     pointer, ctypes.byref(output), ctypes.c_int(flags))
        ctypes.set_errno(0)
        self.attempts += 1
        returned = self.operation(*arguments)
        observed_errno = ctypes.get_errno()
        self.completed += 1
        return dict(return_value=int(returned), observed_errno=int(observed_errno),
                    stat_bytes_hex=bytes(output).hex())


def observe_case(case, descriptors, baselines, native):
    record = case_record(case, descriptors)
    record.update(comparison='FAIL', outcome='PYTHON_ERROR')
    try:
        observed = native.call(record['dirfd'], case['pathname'], case['flags'])
        record.update(observed)
        returned, observed_errno = observed['return_value'], observed['observed_errno']
        if returned == 0:
            record['outcome'] = 'SUCCESS'
            metadata = native_metadata(bytes.fromhex(observed['stat_bytes_hex']))
            expected = baselines.get(case['target'])
            matched = metadata == expected
            record.update(metadata=metadata, metadata_matches=matched)
            if case['expected_errno'] == 0 and matched:
                record['comparison'] = 'PASS'
        elif returned == -1 and observed_errno > 0:
            record.update(outcome='ERRNO',
                          observed_errno_name=errno.errorcode.get(observed_errno, 'UNKNOWN'))
            if case['optional_null'] and observed_errno == errno.EFAULT:
                record['comparison'] = 'NULL_UNSUPPORTED'
            elif observed_errno == case['expected_errno']:
                record['comparison'] = 'PASS'
        else:
            record['outcome'] = 'INVALID_RETURN'
    except Exception as error:
        record['error'] = dict(type=type(error).__name__, message=str(error))
    return record


def null_support(observations):
    selected = [row for row in observations if row['optional_null']]
    if len(selected) != 2:
        return 'NOT_FULLY_OBSERVED'
    if all(row['outcome'] == 'SUCCESS' and row['comparison'] == 'PASS' for row in selected):
        return 'SUPPORTED'
    if all(row['comparison'] == 'NULL_UNSUPPORTED' for row in selected):
        return 'UNSUPPORTED_EFAULT'
    return 'INCONSISTENT_OR_FAILED'


def summarize(observations, setup_attempts=0, setup_completed=0,
              native_attempts=0, native_completed=0):
    histogram = {}
    for row in observations:
        if row['outcome'] == 'ERRNO':
            name = row['observed_errno_name']
            histogram[name] = histogram.get(name, 0) + 1
    return dict(
        planned_cases=MAX_REFERENCE_CALLS, observed_cases=len(observations),
        python_case_api_attempts=len(observations), python_os_stat_reference_calls=0,
        python_os_fstat_setup_attempts=setup_attempts,
        python_os_fstat_setup_completed=setup_completed,
        libc_syscall_attempts=native_attempts,
        native_newfstatat_reference_calls_completed=native_completed,
        independently_traced_kernel_newfstatat_calls=None,
        total_process_syscalls=None,
        successes=sum(row['outcome'] == 'SUCCESS' for row in observations),
        errno_returns=sum(row['outcome'] == 'ERRNO' for row in observations),
        other_errors=sum(row['outcome'] in ('PYTHON_ERROR', 'INVALID_RETURN') for row in observations),
        passed_cases=sum(row['comparison'] == 'PASS' for row in observations),
        failed_cases=sum(row['comparison'] == 'FAIL' for row in observations),
        null_unsupported_cases=sum(row['comparison'] == 'NULL_UNSUPPORTED' for row in observations),
        not_run_cases=MAX_REFERENCE_CALLS - len(observations), errno_counts=histogram,
        compiler_invocations=0, hia_python_model_calls=0, hia_native_calls=0,
        hia_guest_calls=0, hia_guest_boots=0)


def campaign_status(observations):
    if (len(observations) != MAX_REFERENCE_CALLS
            or any(row['comparison'] == 'FAIL' for row in observations)):
        return 'FAIL'
    feature = null_support(observations)
    return {'SUPPORTED': 'PASS', 'UNSUPPORTED_EFAULT': 'PASS_WITH_NULL_UNSUPPORTED'}.get(
        feature, 'FAIL')


def empty_report():
    return dict(schema=SCHEMA, status='FAIL', scope=reference_scope(), observations=[],
                counts=summarize([]), null_path_support='NOT_FULLY_OBSERVED',
                fixture_cleanup_complete=False, cwd_restored=False)


def run_worker_reference():
    started = time.monotonic()
    report = empty_report()
    report['started_at_unix_ns'] = time.time_ns()
    setup_attempts = 0
    setup_completed = 0
    native = None
    try:
        report['host'] = host_identity()
        report['abi'] = abi_description()
        report['source_inputs_before'] = source_identities()
        if not supported_host(report['host'], report['abi']):
            report.update(status='UNSUPPORTED', reason='Linux x86_64 LP64 stat ABI required')
            return report
        native = NativeNewfstatat()
        temporary = tempfile.TemporaryDirectory(prefix='nfat-empty-', dir='/tmp')
        report['owned_temporary_directory'] = temporary.name
        try:
            root = os.fsencode(temporary.name)
            with ExitStack() as resources:
                open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                previous = os.open('.', open_flags)
                resources.callback(os.close, previous)
                directory = os.open(root, open_flags)
                resources.callback(os.close, directory)
                descriptors = dict(cwd=AT_FDCWD, directory=directory)
                for name, content in FIXTURE_CONTENTS.items():
                    with open(root + b'/' + name.encode('ascii'), 'xb') as handle:
                        if handle.write(content) != len(content):
                            raise OSError('Incomplete owned fixture write')
                    descriptor = os.open(root + b'/' + name.encode('ascii'),
                                         os.O_RDONLY | os.O_CLOEXEC)
                    resources.callback(os.close, descriptor)
                    descriptors['regular' if name == 'descriptor' else name] = descriptor
                baselines = {}
                for name, role in (('directory', 'directory'), ('target', 'target'),
                                   ('descriptor', 'regular')):
                    setup_attempts += 1
                    observed = os.fstat(descriptors[role])
                    setup_completed += 1
                    baselines[name] = python_metadata(observed)
                    if name == 'directory':
                        if not stat.S_ISDIR(observed.st_mode):
                            raise RuntimeError('Owned cwd is not a directory')
                    elif (not stat.S_ISREG(observed.st_mode)
                          or observed.st_size != len(FIXTURE_CONTENTS[name])):
                        raise RuntimeError('Unexpected owned regular file identity')
                if ((baselines['target']['st_dev'], baselines['target']['st_ino'])
                        == (baselines['descriptor']['st_dev'], baselines['descriptor']['st_ino'])):
                    raise RuntimeError('Pathname and descriptor fixtures must be distinct')
                report['fixtures'] = dict(
                    baselines=baselines,
                    written_content_identities={name: shared.byte_identity(content)
                                                for name, content in FIXTURE_CONTENTS.items()},
                    absent_basename='missing', descriptors=descriptors)
                cases = make_plan(root)
                os.fchdir(directory)
                try:
                    closed = os.dup(descriptors['regular'])
                    os.close(closed)
                    descriptors['closed'] = closed
                    report['input_plan_identity'] = shared.byte_identity(shared.canonical_bytes(
                        [case_record(case, descriptors) for case in cases]))
                    for case in cases:
                        if time.monotonic() - started >= BETWEEN_CALL_SECONDS:
                            raise TimeoutError('Between-call reference budget exhausted')
                        report['observations'].append(observe_case(case, descriptors, baselines, native))
                finally:
                    os.fchdir(previous)
                    report['cwd_restored'] = True
        finally:
            temporary.cleanup()
            report['fixture_cleanup_complete'] = True
        report['source_inputs_after'] = source_identities()
        report['source_inputs_unchanged'] = (
            report['source_inputs_before'] == report['source_inputs_after'])
        if not report['source_inputs_unchanged']:
            raise RuntimeError('Reference source changed during the run')
        report['status'] = campaign_status(report['observations'])
    except Exception as error:
        report.update(status='FAIL', error=dict(type=type(error).__name__, message=str(error)))
    finally:
        report['counts'] = summarize(report['observations'], setup_attempts, setup_completed,
                                     native.attempts if native else 0,
                                     native.completed if native else 0)
        report['null_path_support'] = null_support(report['observations'])
        report['elapsed_seconds'] = round(time.monotonic() - started, 6)
    return report


def exit_code(report):
    return 0 if report['status'] in ('PASS', 'PASS_WITH_NULL_UNSUPPORTED') else (
        2 if report['status'] == 'UNSUPPORTED' else 1)


def stream_record(raw):
    raw = raw or b''
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    return dict(text=raw.decode('utf-8', errors='replace'), hex=raw.hex(),
                **shared.byte_identity(raw))


def transport_failure(error, boundary, unknown_execution):
    report = empty_report()
    report.update(error=dict(type=type(error).__name__, message=str(error)),
                  execution_boundary=boundary)
    if unknown_execution:
        known = {'planned_cases', 'observed_cases', 'compiler_invocations',
                 'hia_python_model_calls', 'hia_native_calls', 'hia_guest_calls', 'hia_guest_boots'}
        report['counts'] = {name: value if name in known else None
                            for name, value in report['counts'].items()}
        report['fixture_cleanup_complete'] = None
        report['cwd_restored'] = None
    report['counts_complete'] = not unknown_execution
    return report


def launch_reference():
    command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()),
               '--live-reference', '--worker']
    boundary = dict(command=command, timeout_seconds=WORKER_TIMEOUT_SECONDS,
                    parent_changes_cwd=False, worker_processes_started=0)
    try:
        result = subprocess.run(command, capture_output=True, check=False,
                                timeout=WORKER_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        boundary.update(worker_processes_started=1, timed_out=True,
                        stdout=stream_record(error.stdout), stderr=stream_record(error.stderr))
        return transport_failure(error, boundary, True)
    except OSError as error:
        boundary['worker_processes_started'] = None
        return transport_failure(error, boundary, True)
    boundary.update(worker_processes_started=1, returncode=result.returncode,
                    stdout_identity=shared.byte_identity(result.stdout),
                    stderr=stream_record(result.stderr))
    try:
        envelope = json.loads(result.stdout)
        report = envelope['report']
        if envelope != shared.seal_report(report) or report['schema'] != SCHEMA:
            raise ValueError('Invalid worker report identity or schema')
        if result.returncode != exit_code(report):
            raise ValueError('Worker return code disagrees with its report')
    except (ValueError, KeyError, TypeError) as error:
        boundary['stdout'] = stream_record(result.stdout)
        return transport_failure(error, boundary, True)
    if exit_code(report) != 0:
        boundary['stdout'] = stream_record(result.stdout)
    report.update(execution_boundary=boundary, counts_complete=True)
    return report


def run_offline_tests(verbose=False):
    suite = unittest.defaultTestLoader.loadTestsFromName(
        'test_newfstatat_empty_path_linux_reference_contract')
    result = unittest.TextTestRunner(verbosity=2 if verbose else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-reference', action='store_true',
                        help='explicitly launch the private Linux metadata worker')
    parser.add_argument('--report', type=Path,
                        help='optional create-only JSON file; parent directory must exist')
    parser.add_argument('-v', '--verbose', action='store_true', help='verbose offline tests')
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    options = parser.parse_args(arguments)
    if not options.live_reference:
        if options.report is not None or options.worker:
            parser.error('--report and --worker require --live-reference')
        return run_offline_tests(options.verbose)
    if options.worker:
        if options.report is not None:
            parser.error('the internal worker writes only to stdout')
        report = run_worker_reference()
        print(json.dumps(shared.seal_report(report), sort_keys=True))
        return exit_code(report)
    with ExitStack() as resources:
        try:
            handle = (resources.enter_context(options.report.open('x', encoding='ascii'))
                      if options.report is not None else None)
        except OSError as error:
            report = transport_failure(error, dict(worker_processes_started=0), False)
            report['report_destination'] = dict(path=str(options.report), policy='CREATE_ONLY')
            print(json.dumps(shared.seal_report(report), indent=2, sort_keys=True))
            return 1
        report = launch_reference()
        if options.report is not None:
            report['report_destination'] = dict(path=str(options.report), policy='CREATE_ONLY')
        encoded = json.dumps(shared.seal_report(report), indent=2, sort_keys=True)
        if handle is not None:
            try:
                handle.write(encoded + '\n')
                handle.flush()
                handle.close()
            except OSError as error:
                report.update(status='FAIL', output_error=dict(
                    type=type(error).__name__, message=str(error)))
                encoded = json.dumps(shared.seal_report(report), indent=2, sort_keys=True)
        print(encoded)
        return exit_code(report)


if __name__ == '__main__':
    sys.modules['test_newfstatat_empty_path_linux_reference'] = sys.modules[__name__]
    raise SystemExit(main())
