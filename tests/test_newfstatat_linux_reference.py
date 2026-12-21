"""Offline checks by default; explicitly opt into an owned-file Linux oracle."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCHEMA = 'heptakernel.newfstatat-linux-functional-reference.v1'
MAX_STAT_CALLS = 36
HIA_CAPTURE_BYTES = 64
DEADLINE_SECONDS = 10
LEADING_SLASH_COUNTS = (1, 2, 3, 32, 64)
STAT_FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
               'st_size', 'st_mtime_ns', 'st_ctime_ns')


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def byte_identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def capture_length_only(pathname):
    if not isinstance(pathname, bytes) or not pathname or b'\0' in pathname:
        raise ValueError('Only nonempty, NUL-free pathname bytes are in scope')
    return dict(pathname_bytes=len(pathname), nul_terminated_bytes=len(pathname) + 1,
                maximum_scan_bytes=HIA_CAPTURE_BYTES,
                fits_capture=len(pathname) < HIA_CAPTURE_BYTES,
                interpretation='LENGTH_ONLY_NOT_HIA_ACCEPTANCE')


def make_plan(root):
    if (not isinstance(root, bytes) or not root.startswith(b'/') or b'\0' in root
            or any(part in (b'', b'.', b'..') for part in root.split(b'/')[1:])):
        raise ValueError('The owned directory must have a canonical absolute path')
    cases = []
    names = ((b'x', 0), (b'missing', errno.ENOENT))
    roles = ('directory', 'regular_file')

    def append_case(label, group, pathname, role, expected_errno):
        cases.append(dict(label=label, group=group, pathname=pathname,
                          descriptor_role=role, expected_errno=expected_errno))

    for slash_count in LEADING_SLASH_COUNTS:
        for role in roles:
            for name, expected_errno in names:
                pathname = b'/' * slash_count + root[1:] + b'/' + name
                append_case(f'leading-{slash_count}-{role}-{name.decode("ascii")}',
                            'leading_slashes', pathname, role, expected_errno)
    for role in roles:
        for name, expected_errno in names:
            append_case(f'relative-{role}-{name.decode("ascii")}', 'relative_dirfd',
                        name, role, errno.ENOTDIR if role == 'regular_file'
                        else expected_errno)
    for path_bytes in (63, 64, 65):
        for role in roles:
            for name, expected_errno in names:
                suffix = root[1:] + b'/' + name
                slash_count = path_bytes - len(suffix)
                if slash_count < 2:
                    raise ValueError('Owned directory is too long for exact boundary cases')
                append_case(f'boundary-{path_bytes}-{role}-{name.decode("ascii")}',
                            'capture_length', b'/' * slash_count + suffix, role,
                            expected_errno)
    if len(cases) != MAX_STAT_CALLS:
        raise RuntimeError('Reference call budget changed')
    return cases


def case_record(case):
    record = {key: value for key, value in case.items() if key != 'pathname'}
    pathname = case['pathname']
    record.update(pathname_hex=pathname.hex(),
                  leading_slashes=len(pathname) - len(pathname.lstrip(b'/')),
                  hia_capture_length_only=capture_length_only(pathname))
    return record


def stat_identity(result):
    return {field: int(getattr(result, field)) for field in STAT_FIELDS}


def observe_case(case, descriptors, expected_file, stat_call):
    record = case_record(case)
    try:
        observed = stat_call(case['pathname'],
                             dir_fd=descriptors[case['descriptor_role']],
                             follow_symlinks=True)
    except OSError as error:
        record.update(outcome='OS_ERROR', observed_errno=error.errno,
                      observed_errno_name=errno.errorcode.get(error.errno, 'UNKNOWN'),
                      passed=case['expected_errno'] != 0
                      and error.errno == case['expected_errno'])
    except Exception as error:
        record.update(outcome='OTHER_ERROR', observed_errno=None, passed=False,
                      error=dict(type=type(error).__name__, message=str(error)))
    else:
        record.update(outcome='SUCCESS', observed_errno=0, passed=False)
        try:
            metadata = stat_identity(observed)
            matched = metadata == expected_file
            record.update(metadata=metadata, metadata_matches=matched,
                          passed=case['expected_errno'] == 0 and matched)
        except Exception as error:
            record['validation_error'] = dict(type=type(error).__name__, message=str(error))
    return record


def summarize(observations):
    histogram = {}
    for record in observations:
        if record['outcome'] == 'OS_ERROR':
            name = record['observed_errno_name']
            histogram[name] = histogram.get(name, 0) + 1
    return dict(planned_stat_calls=MAX_STAT_CALLS,
                actual_stat_calls=len(observations),
                stat_successes=sum(row['outcome'] == 'SUCCESS' for row in observations),
                stat_os_errors=sum(row['outcome'] == 'OS_ERROR' for row in observations),
                stat_other_errors=sum(row['outcome'] == 'OTHER_ERROR' for row in observations),
                passed_cases=sum(row['passed'] for row in observations),
                failed_cases=sum(not row['passed'] for row in observations),
                not_run_cases=MAX_STAT_CALLS - len(observations),
                matched_expected_errors=sum(row['outcome'] == 'OS_ERROR' and row['passed']
                                            for row in observations),
                errno_counts=histogram)


def reference_scope():
    return dict(evidence_class='CURRENT_HOST_LINUX_FUNCTIONAL_REFERENCE_ONLY',
                api='os.stat(pathname, dir_fd=owned_fd, follow_symlinks=True)',
                call_count_unit='completed Python os.stat API attempts, not traced syscalls',
                raw_kernel_syscall_count=None,
                raw_newfstatat_dispatch_verified=False,
                pinned_linux_7_3_4_evidence=False,
                hia_native_calls=0, hia_guest_boots=0, hia_runtime_qualified=False,
                full_linux_acceptance='HOLD',
                hia_comparison='64-byte capture arithmetic only, not namespace acceptance',
                excludes=['NULL pathnames', 'AT_EMPTY_PATH', 'invalid pointers',
                          'symlinks', 'dot components', 'internal or trailing slash semantics',
                          'raw stat ABI layout', 'other flags', 'full POSIX or HIA coverage'])


def host_identity():
    information = os.uname() if hasattr(os, 'uname') else None
    return dict(system=information.sysname if information else sys.platform,
                kernel_release=information.release if information else None,
                kernel_version=information.version if information else None,
                architecture=information.machine if information else None,
                python_implementation=sys.implementation.name,
                python_version=sys.version,
                process_pointer_bits=struct.calcsize('P') * 8,
                stat_dir_fd_supported=os.stat in getattr(os, 'supports_dir_fd', ()),
                directory_open_supported=hasattr(os, 'O_DIRECTORY'))


def source_identity():
    source = Path(__file__).resolve()
    return dict(path=str(source), **byte_identity(source.read_bytes()))


def run_reference():
    started = time.monotonic()
    report = dict(schema=SCHEMA, status='FAIL', scope=reference_scope(),
                  started_at_unix_ns=time.time_ns(), observations=[], setup_fstat_calls=0,
                  between_call_deadline_seconds=DEADLINE_SECONDS,
                  fixture_cleanup_complete=False)
    try:
        report['host'] = host_identity()
        host = report['host']
        if (host['system'] != 'Linux' or not host['stat_dir_fd_supported']
                or not host['directory_open_supported']):
            report.update(status='UNSUPPORTED', reason='Linux and os.stat dir_fd support required')
            return report
        report['runner_source_before'] = source_identity()
        with tempfile.TemporaryDirectory(prefix='nfat-', dir='/tmp') as temporary:
            root = os.fsencode(temporary)
            cases = make_plan(root)
            report['plan_identity'] = byte_identity(canonical_bytes(list(map(case_record, cases))))
            with ExitStack() as resources:
                directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                resources.callback(os.close, directory_fd)
                present = resources.enter_context(open(root + b'/x', 'x+b'))
                regular = resources.enter_context(open(root + b'/dirfd', 'x+b'))
                fixture_rows = {}
                for name, handle, content in (('x', present, b'HeptaKernel slash reference\n'),
                                               ('dirfd', regular, b'regular dirfd\n')):
                    if handle.write(content) != len(content):
                        raise OSError('Incomplete fixture write')
                    handle.flush()
                    report['setup_fstat_calls'] += 1
                    metadata = stat_identity(os.fstat(handle.fileno()))
                    if not stat.S_ISREG(metadata['st_mode']) or metadata['st_size'] != len(content):
                        raise RuntimeError('Fixture is not the expected regular file')
                    fixture_rows[name] = dict(metadata=metadata,
                                              written_content_identity=byte_identity(content))
                descriptors = dict(directory=directory_fd, regular_file=regular.fileno())
                report['fixtures'] = dict(owned_temporary_directory=temporary,
                                           files=fixture_rows, absent_basename='missing',
                                           descriptors=descriptors)
                for case in cases:
                    if time.monotonic() - started >= DEADLINE_SECONDS:
                        raise TimeoutError('Between-call reference time budget exhausted')
                    report['observations'].append(observe_case(
                        case, descriptors, fixture_rows['x']['metadata'], os.stat))
        report['fixture_cleanup_complete'] = True
        report['runner_source_after'] = source_identity()
        report['runner_source_unchanged'] = (
            report['runner_source_before'] == report['runner_source_after'])
        if not report['runner_source_unchanged']:
            raise RuntimeError('Runner source changed during the campaign')
        report['status'] = ('PASS' if len(report['observations']) == MAX_STAT_CALLS
                            and all(row['passed'] for row in report['observations']) else 'FAIL')
    except Exception as error:
        report.update(status='FAIL', error=dict(type=type(error).__name__, message=str(error)))
    finally:
        report['counts'] = summarize(report['observations'])
        report['elapsed_seconds'] = round(time.monotonic() - started, 6)
    return report


def seal_report(report):
    encoded = canonical_bytes(report)
    return dict(report=json.loads(encoded), report_identity=dict(
        encoding='ASCII JSON, sorted keys, compact separators; report value only',
        **byte_identity(encoded)))


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-reference', action='store_true',
                        help='explicitly run the bounded current-host Linux reference')
    parser.add_argument('-v', '--verbose', action='store_true', help='verbose offline tests')
    options = parser.parse_args(arguments)
    if options.live_reference:
        report = run_reference()
        print(json.dumps(seal_report(report), indent=2, sort_keys=True))
        return 0 if report['status'] == 'PASS' else 2 if report['status'] == 'UNSUPPORTED' else 1
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LinuxReferenceOfflineTests)
    result = unittest.TextTestRunner(verbosity=2 if options.verbose else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


class LinuxReferenceOfflineTests(unittest.TestCase):
    def setUp(self):
        self.root = b'/tmp/nfat-offline'
        self.cases = make_plan(self.root)
        self.metadata = dict(zip(STAT_FIELDS, (3, 19, stat.S_IFREG | 0o600,
                                              1, 1000, 1000, 27, 123, 456)))
        self.result = SimpleNamespace(**self.metadata)
        self.descriptors = dict(directory=41, regular_file=42)

    def observe(self, case, effect=None, result=None):
        operation = Mock(side_effect=effect, return_value=self.result if result is None else result)
        return observe_case(case, self.descriptors, self.metadata, operation), operation

    def test_fixed_plan_size_and_unique_labels(self):
        self.assertEqual(len(self.cases), 36)
        self.assertEqual(len({case['label'] for case in self.cases}), 36)

    def test_group_counts(self):
        self.assertEqual({group: sum(case['group'] == group for case in self.cases)
                          for group in ('leading_slashes', 'relative_dirfd', 'capture_length')},
                         dict(leading_slashes=20, relative_dirfd=4, capture_length=12))

    def test_leading_slashes_include_single_slash_controls(self):
        self.assertEqual({case_record(case)['leading_slashes'] for case in self.cases
                          if case['group'] == 'leading_slashes'}, {1, 2, 3, 32, 64})

    def test_every_path_is_confined_to_the_owned_directory(self):
        allowed = {self.root[1:] + b'/x', self.root[1:] + b'/missing'}
        for case in self.cases:
            pathname = case['pathname']
            with self.subTest(label=case['label']):
                if pathname.startswith(b'/'):
                    self.assertIn(pathname.lstrip(b'/'), allowed)
                else:
                    self.assertIn(pathname, (b'x', b'missing'))

    def test_only_nonempty_normal_pathnames_are_planned(self):
        for case in self.cases:
            pathname = case['pathname']
            self.assertTrue(pathname)
            self.assertNotIn(b'\0', pathname)
            self.assertFalse(pathname.endswith(b'/'))
            self.assertNotIn(b'.', pathname.split(b'/'))
            self.assertNotIn(b'..', pathname.split(b'/'))

    def test_absolute_expectations_do_not_depend_on_dirfd(self):
        grouped = {}
        for case in self.cases:
            if case['pathname'].startswith(b'/'):
                grouped.setdefault(case['pathname'], {})[case['descriptor_role']] = case['expected_errno']
        for expected in grouped.values():
            self.assertEqual(set(expected), {'directory', 'regular_file'})
            self.assertEqual(expected['directory'], expected['regular_file'])

    def test_relative_dirfd_errno_precedence(self):
        expected = {(case['pathname'], case['descriptor_role']): case['expected_errno']
                    for case in self.cases if case['group'] == 'relative_dirfd'}
        self.assertEqual(expected, {(b'x', 'directory'): 0, (b'missing', 'directory'): errno.ENOENT,
                                    (b'x', 'regular_file'): errno.ENOTDIR,
                                    (b'missing', 'regular_file'): errno.ENOTDIR})

    def test_exact_capture_boundary_lengths(self):
        for length in (63, 64, 65):
            cases = [case for case in self.cases if case['group'] == 'capture_length'
                     and len(case['pathname']) == length]
            self.assertEqual(len(cases), 4)
            for case in cases:
                self.assertEqual(capture_length_only(case['pathname'])['fits_capture'], length < 64)
                self.assertNotEqual(case['expected_errno'], errno.ENAMETOOLONG)

    def test_nul_byte_and_all_leading_slashes_count_towards_capture(self):
        accepted = capture_length_only(b'/' * 62 + b'x')
        refused = capture_length_only(b'/' * 63 + b'x')
        self.assertEqual(accepted['nul_terminated_bytes'], 64)
        self.assertTrue(accepted['fits_capture'])
        self.assertEqual(refused['nul_terminated_bytes'], 65)
        self.assertFalse(refused['fits_capture'])

    def test_noncanonical_roots_are_rejected_without_execution(self):
        for root in (b'relative', b'/tmp/../escape', b'/tmp//nfat', b'/tmp/nfat/', b'/', '/tmp/nfat'):
            with self.subTest(root=root), self.assertRaises(ValueError):
                make_plan(root)

    def test_long_roots_cannot_silently_drop_boundary_cases(self):
        with self.assertRaises(ValueError):
            make_plan(b'/tmp/' + b'a' * 60)

    def test_success_requires_complete_selected_metadata_equality(self):
        observed, operation = self.observe(self.cases[0])
        self.assertTrue(observed['passed'])
        self.assertEqual(observed['metadata'], self.metadata)
        self.assertEqual(operation.call_count, 1)

    def test_exact_os_stat_arguments_use_the_owned_descriptor(self):
        case = next(case for case in self.cases if case['descriptor_role'] == 'regular_file')
        observed, operation = self.observe(case)
        operation.assert_called_once_with(case['pathname'], dir_fd=42, follow_symlinks=True)
        self.assertTrue(observed['passed'])

    def test_expected_errno_is_a_pass_not_a_failed_case(self):
        case = next(case for case in self.cases if case['expected_errno'] == errno.ENOENT)
        observed, unused_operation = self.observe(case, OSError(errno.ENOENT, 'missing'))
        self.assertTrue(observed['passed'])
        self.assertEqual(observed['observed_errno_name'], 'ENOENT')

    def test_wrong_errno_is_not_credited(self):
        case = next(case for case in self.cases if case['expected_errno'] == errno.ENOENT)
        observed, unused_operation = self.observe(case, OSError(errno.EACCES, 'denied'))
        self.assertFalse(observed['passed'])

    def test_unexpected_success_is_not_credited(self):
        case = next(case for case in self.cases if case['expected_errno'] == errno.ENOENT)
        observed, unused_operation = self.observe(case)
        self.assertFalse(observed['passed'])

    def test_metadata_mismatch_is_not_credited(self):
        changed = SimpleNamespace(**dict(self.metadata, st_size=999))
        observed, unused_operation = self.observe(self.cases[0], result=changed)
        self.assertFalse(observed['passed'])
        self.assertFalse(observed['metadata_matches'])

    def test_unexpected_exception_is_reported_and_counted(self):
        observed, unused_operation = self.observe(self.cases[0], NotImplementedError('unsupported'))
        counts = summarize([observed])
        self.assertEqual(counts['actual_stat_calls'], 1)
        self.assertEqual(counts['stat_other_errors'], 1)
        self.assertEqual(counts['failed_cases'], 1)

    def test_invalid_metadata_does_not_erase_an_actual_successful_return(self):
        observed, unused_operation = self.observe(self.cases[0], result=SimpleNamespace())
        counts = summarize([observed])
        self.assertEqual((counts['actual_stat_calls'], counts['stat_successes'], counts['failed_cases']),
                         (1, 1, 1))
        self.assertEqual(counts['stat_other_errors'], 0)
        self.assertIn('validation_error', observed)

    def test_complete_synthetic_accounting_has_no_live_execution_credit(self):
        rows = []
        for case in self.cases:
            effect = OSError(case['expected_errno'], 'synthetic') if case['expected_errno'] else None
            observed, unused_operation = self.observe(case, effect)
            rows.append(observed)
        counts = summarize(rows)
        self.assertEqual((counts['actual_stat_calls'], counts['passed_cases'], counts['failed_cases']),
                         (36, 36, 0))
        self.assertEqual((counts['stat_successes'], counts['stat_os_errors'], counts['stat_other_errors']),
                         (17, 19, 0))
        self.assertEqual(counts['matched_expected_errors'], 19)
        self.assertEqual(counts['errno_counts'], {'ENOENT': 17, 'ENOTDIR': 2})
        self.assertEqual(counts['not_run_cases'], 0)

    def test_partial_campaign_cannot_claim_planned_calls(self):
        observed, unused_operation = self.observe(self.cases[0], OSError(errno.EIO, 'synthetic'))
        counts = summarize([observed])
        self.assertEqual((counts['actual_stat_calls'], counts['failed_cases'], counts['not_run_cases']),
                         (1, 1, 35))

    def test_report_identity_is_deterministic_and_detached(self):
        report = dict(status='PASS', counts=dict(actual_stat_calls=36))
        envelope = seal_report(report)
        self.assertEqual(envelope, seal_report(dict(counts=dict(actual_stat_calls=36), status='PASS')))
        encoded = canonical_bytes(envelope['report'])
        self.assertEqual(envelope['report_identity']['sha256'], hashlib.sha256(encoded).hexdigest())
        self.assertEqual(envelope['report_identity']['bytes'], len(encoded))
        report['counts']['actual_stat_calls'] = 0
        self.assertEqual(envelope['report']['counts']['actual_stat_calls'], 36)

    def test_report_changes_change_identity(self):
        self.assertNotEqual(seal_report(dict(status='PASS'))['report_identity']['sha256'],
                            seal_report(dict(status='FAIL'))['report_identity']['sha256'])

    def test_host_reference_never_claims_pinned_or_hia_credit(self):
        scope = reference_scope()
        self.assertFalse(scope['pinned_linux_7_3_4_evidence'])
        self.assertFalse(scope['hia_runtime_qualified'])
        self.assertFalse(scope['raw_newfstatat_dispatch_verified'])
        self.assertEqual((scope['hia_native_calls'], scope['hia_guest_boots']), (0, 0))
        self.assertIsNone(scope['raw_kernel_syscall_count'])
        self.assertEqual(scope['full_linux_acceptance'], 'HOLD')

    def test_host_identity_uses_uname_not_a_pinned_version(self):
        information = SimpleNamespace(sysname='Linux', release='unit-release',
                                      version='unit-version', machine='unit-architecture')
        with patch.object(os, 'uname', return_value=information, create=True) as uname_call:
            observed = host_identity()
        uname_call.assert_called_once_with()
        self.assertEqual((observed['kernel_release'], observed['kernel_version'], observed['architecture']),
                         ('unit-release', 'unit-version', 'unit-architecture'))

    def test_unsupported_host_does_not_create_fixtures(self):
        host = dict(system='NotLinux', stat_dir_fd_supported=True, directory_open_supported=True)
        with patch(f'{__name__}.host_identity', return_value=host), \
                patch.object(time, 'monotonic', return_value=1), \
                patch.object(time, 'time_ns', return_value=0), \
                patch.object(tempfile, 'TemporaryDirectory') as temporary, \
                patch(f'{__name__}.source_identity') as source:
            report = run_reference()
        self.assertEqual(report['status'], 'UNSUPPORTED')
        self.assertEqual(report['counts']['actual_stat_calls'], 0)
        temporary.assert_not_called()
        source.assert_not_called()

    def test_default_cli_runs_only_offline_suite(self):
        with patch(f'{__name__}.run_reference') as live, \
                patch.object(unittest, 'TextTestRunner') as runner:
            runner.return_value.run.return_value.wasSuccessful.return_value = True
            self.assertEqual(main([]), 0)
        live.assert_not_called()
        runner.return_value.run.assert_called_once()

    def test_live_cli_is_explicit_and_seals_the_report(self):
        report = dict(schema=SCHEMA, status='PASS', scope=reference_scope())
        with patch(f'{__name__}.run_reference', return_value=report) as live, \
                patch.object(sys, 'stdout', new_callable=io.StringIO) as output:
            self.assertEqual(main(['--live-reference']), 0)
        live.assert_called_once_with()
        self.assertEqual(json.loads(output.getvalue()), seal_report(report))

    def test_failed_and_unsupported_live_cli_return_nonzero(self):
        for status, expected in (('FAIL', 1), ('UNSUPPORTED', 2)):
            with self.subTest(status=status), \
                    patch(f'{__name__}.run_reference', return_value=dict(status=status)), \
                    patch.object(sys, 'stdout', new_callable=io.StringIO):
                self.assertEqual(main(['--live-reference']), expected)


if __name__ == '__main__':
    raise SystemExit(main())
