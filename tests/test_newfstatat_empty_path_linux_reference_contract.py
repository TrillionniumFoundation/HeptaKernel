#!/usr/bin/env python3
"""Offline contracts for the opt-in empty-path Linux reference; all native calls mocked."""
from __future__ import annotations

import ctypes
import errno
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_newfstatat_empty_path_linux_reference as reference


def synthetic_metadata(inode, directory=False):
    return dict(st_dev=17, st_ino=inode, st_nlink=2 if directory else 1,
                st_mode=(stat.S_IFDIR | 0o700) if directory else (stat.S_IFREG | 0o600),
                st_uid=1000, st_gid=1000, st_rdev=0, st_size=96 if directory else inode,
                st_blksize=4096, st_blocks=0 if directory else 8,
                st_atime_ns=1_234_567_891, st_mtime_ns=2_234_567_892,
                st_ctime_ns=3_234_567_893)


def synthetic_return(metadata=None, observed_errno=0):
    output = reference.LinuxX8664Stat()
    if metadata is not None:
        for field in reference.METADATA_FIELDS[:-3]:
            setattr(output, field, metadata[field])
        for timestamp in ('atime', 'mtime', 'ctime'):
            seconds, nanoseconds = divmod(metadata[f'st_{timestamp}_ns'], 1_000_000_000)
            setattr(output, f'st_{timestamp}', seconds)
            setattr(output, f'st_{timestamp}_nsec', nanoseconds)
    return dict(return_value=-1 if observed_errno else 0, observed_errno=observed_errno,
                stat_bytes_hex=bytes(output).hex())


def supported_host():
    return dict(system='Linux', architecture='x86_64', process_pointer_bits=64,
                byteorder='little', directory_open_supported=True, fchdir_supported=True,
                kernel_release='offline-release', kernel_version='offline-version')


class ReportFileStub:
    def __init__(self):
        self.write = Mock()
        self.flush = Mock()
        self.close = Mock()

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception_value, traceback):
        return False


class EmptyPathReferenceContractTests(unittest.TestCase):
    def setUp(self):
        self.cases = reference.make_plan(b'/tmp/nfat-empty-offline')
        self.by_label = {case['label']: case for case in self.cases}
        self.descriptors = dict(cwd=-100, directory=40, target=41, regular=42, closed=43)
        self.baselines = dict(directory=synthetic_metadata(31, True),
                              target=synthetic_metadata(32), descriptor=synthetic_metadata(33))

    def observe(self, label, metadata=None, observed_errno=None, effect=None):
        case = self.by_label[label]
        if observed_errno is None:
            observed_errno = case['expected_errno']
        if metadata is None:
            metadata = self.baselines.get(case['target'])
        operation = Mock(return_value=synthetic_return(metadata, observed_errno), side_effect=effect)
        native = SimpleNamespace(call=operation)
        return reference.observe_case(case, self.descriptors, self.baselines, native), operation

    def complete_rows(self, null_supported=True):
        return [self.observe(case['label'], observed_errno=(errno.EFAULT
                if case['optional_null'] and not null_supported else case['expected_errno']))[0]
                for case in self.cases]

    def test_fixed_bounded_plan_and_flags(self):
        self.assertEqual((len(self.cases), len(self.by_label)), (22, 22))
        self.assertEqual({case['flags'] for case in self.cases}, {0, 0x1000})
        self.assertEqual(sum(case['optional_null'] for case in self.cases), 2)
        self.assertEqual((reference.AT_FDCWD, reference.SYS_NEWFSTATAT), (-100, 262))

    def test_only_owned_paths_and_documented_null_inputs(self):
        allowed = {None, b'', b'\0ignored', b'target', b'missing',
                   b'/tmp/nfat-empty-offline/target', b'/tmp/nfat-empty-offline/missing'}
        self.assertEqual({case['pathname'] for case in self.cases}, allowed)
        for case in self.cases:
            if case['pathname'] is None:
                self.assertEqual(case['flags'], reference.AT_EMPTY_PATH)
                self.assertIn(case['descriptor_role'], ('cwd', 'regular'))

    def test_noncanonical_fixture_roots_are_rejected_offline(self):
        for root in ('/tmp/owned', b'relative', b'/', b'/tmp//owned', b'/tmp/../owned',
                     b'/tmp/./owned', b'/tmp/owned/', b'/tmp/owned\0'):
            with self.subTest(root=root), self.assertRaises(ValueError):
                reference.make_plan(root)

    def test_null_empty_and_leading_nul_have_distinct_input_identities(self):
        inputs = [reference.case_record(self.by_label[f'cwd-{suffix}'], self.descriptors)['input']
                  for suffix in ('null', 'empty', 'leading-nul')]
        self.assertEqual([item['buffer_bytes'] for item in inputs], [0, 1, 9])
        self.assertEqual([item['c_string_hex'] for item in inputs], [None, '', ''])
        self.assertEqual([item['buffer_bytes_hex'] for item in inputs],
                         [None, '00', '0069676e6f72656400'])
        identities = [reference.shared.byte_identity(reference.shared.canonical_bytes(item))['sha256']
                      for item in inputs]
        self.assertEqual(len(set(identities)), 3)

    def test_absolute_path_ignores_live_regular_and_closed_descriptors(self):
        for label in ('absolute-target-regular', 'absolute-target-closed'):
            case = self.by_label[label]
            self.assertEqual((case['target'], case['expected_errno']), ('target', 0))
            observed, operation = self.observe(label)
            self.assertEqual(observed['metadata'], self.baselines['target'])
            operation.assert_called_once_with(self.descriptors[case['descriptor_role']],
                                              case['pathname'], 0)
        self.assertNotEqual(self.baselines['target']['st_ino'], self.baselines['descriptor']['st_ino'])

    def test_empty_regular_fd_selects_descriptor_identity(self):
        observed, operation = self.observe('regular-empty')
        operation.assert_called_once_with(42, b'', reference.AT_EMPTY_PATH)
        self.assertEqual(observed['metadata'], self.baselines['descriptor'])
        self.assertEqual(observed['comparison'], 'PASS')

    def test_empty_without_flag_precedes_closed_descriptor_validation(self):
        for role in ('cwd', 'regular', 'closed'):
            self.assertEqual(self.by_label[f'{role}-empty-without-flag']['expected_errno'], errno.ENOENT)
        self.assertEqual(self.by_label['closed-empty']['expected_errno'], errno.EBADF)

    def test_nonempty_relative_controls_keep_directory_requirements_with_empty_flag(self):
        for suffix in ('relative-target', 'relative-with-flag'):
            self.assertEqual(self.by_label[f'cwd-{suffix}']['expected_errno'], 0)
            self.assertEqual(self.by_label[f'regular-{suffix}']['expected_errno'], errno.ENOTDIR)
            self.assertEqual(self.by_label[f'closed-{suffix}']['expected_errno'], errno.EBADF)

    def test_hia_boundary_is_declarative_and_never_compares_host_root_values(self):
        scope = reference.reference_scope()
        model = scope['hia_comparison']
        self.assertEqual(tuple(model['metadata'][field] for field in
                               ('st_dev', 'st_ino', 'st_nlink', 'st_mode', 'st_size',
                                'st_blksize', 'st_blocks')), (1, 3, 2, 0o040755, 96, 4096, 0))
        for flag in ('linux_metadata_expected_to_equal_hia', 'mutable_cwd', 'mount_model',
                     'general_directory_fds'):
            self.assertFalse(model[flag])
        self.assertFalse(scope['hia_runtime_qualified'])
        self.assertFalse(scope['pinned_linux_7_3_4_evidence'])
        self.assertFalse(scope['kernel_dispatch_independently_traced'])
        self.assertEqual(scope['full_linux_acceptance'], 'HOLD')
        for case in self.cases:
            if case['hia_scope'] == 'FIXED_CWD_SHAPE_ONLY':
                self.assertEqual(case['descriptor_role'], 'cwd')
                self.assertIn(case['pathname'], (None, b'', b'\0ignored'))
                self.assertEqual(case['flags'], reference.AT_EMPTY_PATH)
        self.assertEqual(self.by_label['directory-empty']['hia_scope'], 'LINUX_CONTROL_ONLY')

    def test_supported_synthetic_distribution_does_not_earn_native_credit(self):
        rows = self.complete_rows()
        counts = reference.summarize(rows)
        self.assertEqual(reference.campaign_status(rows), 'PASS')
        self.assertEqual(reference.null_support(rows), 'SUPPORTED')
        self.assertEqual((counts['successes'], counts['errno_returns'], counts['passed_cases']),
                         (12, 10, 22))
        self.assertEqual(counts['errno_counts'], dict(ENOENT=5, EBADF=3, ENOTDIR=2))
        self.assertEqual(counts['libc_syscall_attempts'], 0)
        self.assertEqual(counts['native_newfstatat_reference_calls_completed'], 0)
        for name in ('compiler_invocations', 'hia_python_model_calls', 'hia_native_calls',
                     'hia_guest_calls', 'hia_guest_boots'):
            self.assertEqual(counts[name], 0)

    def test_older_null_behavior_is_explicit_and_excluded_from_passed_cases(self):
        rows = self.complete_rows(False)
        counts = reference.summarize(rows)
        self.assertEqual(reference.campaign_status(rows), 'PASS_WITH_NULL_UNSUPPORTED')
        self.assertEqual(reference.null_support(rows), 'UNSUPPORTED_EFAULT')
        self.assertEqual((counts['successes'], counts['errno_returns'], counts['passed_cases'],
                          counts['null_unsupported_cases'], counts['failed_cases']), (10, 12, 20, 2, 0))
        self.assertEqual(counts['errno_counts'], dict(ENOENT=5, EBADF=3, ENOTDIR=2, EFAULT=2))

    def test_mixed_null_outcomes_and_non_null_efault_fail(self):
        rows = self.complete_rows()
        null_index = next(index for index, row in enumerate(rows) if row['label'] == 'cwd-null')
        rows[null_index] = self.observe('cwd-null', observed_errno=errno.EFAULT)[0]
        self.assertEqual(reference.null_support(rows), 'INCONSISTENT_OR_FAILED')
        self.assertEqual(reference.campaign_status(rows), 'FAIL')
        self.assertEqual(self.observe('cwd-empty', observed_errno=errno.EFAULT)[0]['comparison'], 'FAIL')

    def test_mismatched_metadata_errno_and_unexpected_success_fail(self):
        mismatched = dict(self.baselines['directory'], st_ino=999)
        variants = (self.observe('cwd-empty', metadata=mismatched)[0],
                    self.observe('closed-empty', observed_errno=errno.ENOENT)[0],
                    self.observe('closed-empty', observed_errno=0)[0])
        for row in variants:
            self.assertEqual(row['comparison'], 'FAIL')

    def test_validation_error_keeps_actual_successful_return(self):
        native = SimpleNamespace(call=Mock(return_value=dict(
            return_value=0, observed_errno=0, stat_bytes_hex='00')))
        row = reference.observe_case(self.by_label['cwd-empty'], self.descriptors,
                                     self.baselines, native)
        counts = reference.summarize([row], native_attempts=1, native_completed=1)
        self.assertEqual((counts['successes'], counts['failed_cases'], counts['other_errors']), (1, 1, 0))
        self.assertEqual(row['stat_bytes_hex'], '00')
        self.assertIn('error', row)

    def test_partial_and_wrapper_failure_counts_stay_separate(self):
        row, operation = self.observe('cwd-empty', effect=RuntimeError('synthetic FFI failure'))
        counts = reference.summarize([row], setup_attempts=3, setup_completed=2,
                                     native_attempts=1, native_completed=0)
        operation.assert_called_once()
        self.assertEqual((counts['observed_cases'], counts['not_run_cases'], counts['other_errors']),
                         (1, 21, 1))
        self.assertEqual((counts['python_os_fstat_setup_attempts'],
                          counts['python_os_fstat_setup_completed']), (3, 2))
        self.assertEqual((counts['libc_syscall_attempts'],
                          counts['native_newfstatat_reference_calls_completed']), (1, 0))
        self.assertIsNone(counts['total_process_syscalls'])
        self.assertIsNone(counts['independently_traced_kernel_newfstatat_calls'])
        self.assertEqual(reference.campaign_status([row]), 'FAIL')

    def test_native_layout_and_timestamp_conversion_are_offline(self):
        layout = reference.abi_description()
        if ctypes.sizeof(ctypes.c_long) == 8 and ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertTrue(reference.supported_host(supported_host(), layout))
            raw = bytes.fromhex(synthetic_return(self.baselines['target'])['stat_bytes_hex'])
            self.assertEqual(reference.native_metadata(raw), self.baselines['target'])
        self.assertEqual(layout['offsets']['st_mode'], 24)

    def test_native_marshalling_uses_owned_empty_buffers_and_real_null(self):
        if not reference.supported_host(supported_host(), reference.abi_description()):
            self.skipTest('LP64-only buffer marshalling contract')
        seen = []
        expected_buffers = iter((b'\0', b'\0ignored\0', None))

        def operation(number, descriptor, pathname, output, flags):
            expected = next(expected_buffers)
            supplied = None if not pathname.value else ctypes.string_at(pathname, len(expected))
            seen.append((number.value, descriptor.value, supplied, flags.value))
            return 0

        mocked = Mock(side_effect=operation)
        with patch.object(ctypes, 'CDLL') as library:
            native = reference.NativeNewfstatat(mocked)
            for pathname in (b'', b'\0ignored', None):
                native.call(-100, pathname, reference.AT_EMPTY_PATH)
        library.assert_not_called()
        self.assertEqual(seen, [(262, -100, b'\0', 4096), (262, -100, b'\0ignored\0', 4096),
                                (262, -100, None, 4096)])
        self.assertEqual((native.attempts, native.completed), (3, 3))
        self.assertIs(mocked.restype, ctypes.c_long)

    def test_errno_is_captured_immediately_and_reset_for_each_mock_invocation(self):
        def refused(*arguments):
            ctypes.set_errno(errno.EBADF)
            return -1

        operation = Mock(side_effect=refused)
        native = reference.NativeNewfstatat(operation)
        self.assertEqual(native.call(43, b'', 4096)['observed_errno'], errno.EBADF)
        operation.side_effect = None
        operation.return_value = 0
        self.assertEqual(native.call(-100, b'', 4096)['observed_errno'], 0)
        operation.side_effect = RuntimeError('mock binding failed')
        with self.assertRaises(RuntimeError):
            native.call(-100, b'', 4096)
        self.assertEqual((native.attempts, native.completed), (3, 2))

    def test_platform_and_abi_guards_reject_other_targets(self):
        layout = reference.abi_description()
        changes = (dict(system='Darwin'), dict(architecture='aarch64'),
                   dict(process_pointer_bits=32), dict(byteorder='big'),
                   dict(directory_open_supported=False), dict(fchdir_supported=False))
        for change in changes:
            self.assertFalse(reference.supported_host(dict(supported_host(), **change), layout))
        self.assertFalse(reference.supported_host(supported_host(), dict(layout, bytes=128)))

    def test_unsupported_worker_never_loads_libc_or_creates_fixtures(self):
        with patch.object(reference, 'host_identity', return_value=dict(supported_host(), system='Other')), \
                patch.object(reference, 'source_identities', return_value={'source': 'offline'}), \
                patch.object(reference, 'NativeNewfstatat') as native, \
                patch.object(reference.tempfile, 'TemporaryDirectory') as temporary:
            report = reference.run_worker_reference()
        self.assertEqual(report['status'], 'UNSUPPORTED')
        self.assertEqual(report['counts']['native_newfstatat_reference_calls_completed'], 0)
        native.assert_not_called()
        temporary.assert_not_called()

    def test_worker_binding_failure_retains_zero_call_report(self):
        with patch.object(reference, 'host_identity', return_value=supported_host()), \
                patch.object(reference, 'supported_host', return_value=True), \
                patch.object(reference, 'source_identities', return_value={'source': 'offline'}), \
                patch.object(reference, 'NativeNewfstatat', side_effect=OSError('missing syscall symbol')), \
                patch.object(reference.tempfile, 'TemporaryDirectory') as temporary:
            report = reference.run_worker_reference()
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(report['error']['message'], 'missing syscall symbol')
        self.assertEqual(report['counts']['libc_syscall_attempts'], 0)
        temporary.assert_not_called()

    def test_host_version_is_observed_and_upstream_version_is_documentation(self):
        information = SimpleNamespace(sysname='Linux', release='observed-release',
                                      version='observed-build', machine='x86_64')
        with patch.object(reference.os, 'uname', return_value=information, create=True):
            host = reference.host_identity()
        self.assertEqual((host['kernel_release'], host['kernel_version']),
                         ('observed-release', 'observed-build'))
        upstream = reference.reference_scope()['upstream']
        self.assertEqual((upstream['empty_path_since_linux'], upstream['null_path_since_linux']),
                         ('2.6.39', '6.11'))
        self.assertFalse(upstream['host_source_commit_verified'])

    def test_report_and_input_identity_reuse_existing_reference_helpers(self):
        report = reference.empty_report()
        envelope = reference.shared.seal_report(report)
        self.assertEqual(envelope, reference.shared.seal_report(envelope['report']))
        report['status'] = 'changed-after-seal'
        self.assertEqual(envelope['report']['status'], 'FAIL')
        before = reference.case_record(self.by_label['cwd-empty'], self.descriptors)
        after = reference.case_record(self.by_label['cwd-empty'], dict(self.descriptors, cwd=40))
        self.assertNotEqual(reference.shared.byte_identity(reference.shared.canonical_bytes(before)),
                            reference.shared.byte_identity(reference.shared.canonical_bytes(after)))

    def test_default_cli_only_runs_offline_suite(self):
        with patch.object(reference, 'run_offline_tests', return_value=0) as offline, \
                patch.object(reference, 'launch_reference') as live, \
                patch.object(reference, 'run_worker_reference') as worker, \
                patch.object(reference.subprocess, 'run') as process, \
                patch.object(ctypes, 'CDLL') as library:
            self.assertEqual(reference.main([]), 0)
        offline.assert_called_once_with(False)
        for operation in (live, worker, process, library):
            operation.assert_not_called()

    def test_report_and_internal_worker_cannot_implicitly_enable_live_mode(self):
        for arguments in (['--report', '/tmp/unused-report.json'], ['--worker']):
            with self.subTest(arguments=arguments), \
                    patch.object(reference, 'launch_reference') as live, \
                    patch.object(reference, 'run_worker_reference') as worker, \
                    patch.object(reference.sys, 'stderr', new_callable=io.StringIO), \
                    self.assertRaises(SystemExit) as caught:
                reference.main(arguments)
            self.assertEqual(caught.exception.code, 2)
            live.assert_not_called()
            worker.assert_not_called()

    def test_existing_report_is_refused_before_starting_worker(self):
        with patch.object(Path, 'open', side_effect=FileExistsError('keep existing report')) as opening, \
                patch.object(reference, 'launch_reference') as live, \
                patch.object(reference.sys, 'stdout', new_callable=io.StringIO) as output:
            result = reference.main(['--live-reference', '--report', '/tmp/existing.json'])
        opening.assert_called_once_with('x', encoding='ascii')
        live.assert_not_called()
        report = json.loads(output.getvalue())['report']
        self.assertEqual((result, report['status']), (1, 'FAIL'))
        self.assertEqual(report['counts']['native_newfstatat_reference_calls_completed'], 0)

    def test_optional_report_keeps_same_envelope_on_stdout_and_create_only_file(self):
        report = reference.empty_report()
        report['status'] = 'PASS_WITH_NULL_UNSUPPORTED'
        opening = Mock(return_value=ReportFileStub())
        with patch.object(Path, 'open', opening), \
                patch.object(reference, 'launch_reference', return_value=report) as live, \
                patch.object(reference.sys, 'stdout', new_callable=io.StringIO) as output:
            result = reference.main(['--live-reference', '--report', '/tmp/new-report.json'])
        self.assertEqual(result, 0)
        live.assert_called_once_with()
        opening.assert_called_once_with('x', encoding='ascii')
        written = opening.return_value.write.call_args.args[0]
        self.assertEqual(json.loads(written), json.loads(output.getvalue()))
        self.assertEqual(json.loads(written)['report']['report_destination']['policy'], 'CREATE_ONLY')

    def test_output_failure_preserves_observations_on_stdout(self):
        for stage in ('write', 'flush', 'close'):
            report = reference.empty_report()
            report['observations'] = self.complete_rows()
            report['status'] = 'PASS'
            opening = Mock(return_value=ReportFileStub())
            getattr(opening.return_value, stage).side_effect = OSError(
                errno.ENOSPC, 'synthetic output failure')
            with self.subTest(stage=stage), patch.object(Path, 'open', opening), \
                    patch.object(reference, 'launch_reference', return_value=report), \
                    patch.object(reference.sys, 'stdout', new_callable=io.StringIO) as output:
                result = reference.main(['--live-reference', '--report', '/tmp/new-report.json'])
            saved = json.loads(output.getvalue())['report']
            self.assertEqual((result, saved['status']), (1, 'FAIL'))
            self.assertEqual(len(saved['observations']), 22)
            self.assertEqual(saved['output_error']['type'], 'OSError')

    def test_live_cli_without_path_emits_sealed_failures_and_nonzero_exit(self):
        for status, expected in (('FAIL', 1), ('UNSUPPORTED', 2)):
            report = dict(reference.empty_report(), status=status)
            with self.subTest(status=status), \
                    patch.object(reference, 'launch_reference', return_value=report), \
                    patch.object(reference.sys, 'stdout', new_callable=io.StringIO) as output:
                self.assertEqual(reference.main(['--live-reference']), expected)
            self.assertEqual(json.loads(output.getvalue()), reference.shared.seal_report(report))

    def test_worker_transport_is_separate_and_retains_failure_streams(self):
        report = reference.empty_report()
        raw = json.dumps(reference.shared.seal_report(report)).encode('ascii')
        completed = subprocess.CompletedProcess([], 1, raw, b'synthetic worker diagnostic\n')
        with patch.object(reference.subprocess, 'run', return_value=completed) as process:
            received = reference.launch_reference()
        arguments, keywords = process.call_args
        self.assertEqual(arguments[0][1:4], ['-I', '-S', '-B'])
        self.assertEqual(arguments[0][-2:], ['--live-reference', '--worker'])
        self.assertEqual(keywords, dict(capture_output=True, check=False, timeout=20))
        boundary = received['execution_boundary']
        self.assertEqual(boundary['stdout']['hex'], raw.hex())
        self.assertEqual(boundary['stderr']['text'], 'synthetic worker diagnostic\n')
        self.assertFalse(boundary['parent_changes_cwd'])
        self.assertTrue(received['counts_complete'])

    def test_timeout_preserves_partial_streams_without_inventing_zero_calls(self):
        failure = subprocess.TimeoutExpired(['synthetic'], 20, output=b'{partial', stderr=b'partial error')
        with patch.object(reference.subprocess, 'run', side_effect=failure):
            report = reference.launch_reference()
        self.assertEqual(report['status'], 'FAIL')
        self.assertIsNone(report['counts']['native_newfstatat_reference_calls_completed'])
        self.assertIsNone(report['counts']['python_os_fstat_setup_attempts'])
        self.assertEqual(report['counts']['hia_native_calls'], 0)
        self.assertFalse(report['counts_complete'])
        self.assertIsNone(report['fixture_cleanup_complete'])
        self.assertEqual(report['execution_boundary']['stdout']['text'], '{partial')

    def test_malformed_mismatched_identity_and_exit_mismatch_keep_unknown_counts(self):
        report = reference.empty_report()
        valid = reference.shared.seal_report(report)
        changed = json.loads(json.dumps(valid))
        changed['report']['status'] = 'PASS'
        failures = ((b'not-json', 1), (json.dumps(changed).encode(), 0),
                    (json.dumps(valid).encode(), -9))
        for raw, returncode in failures:
            with self.subTest(returncode=returncode), patch.object(reference.subprocess, 'run',
                    return_value=subprocess.CompletedProcess([], returncode, raw, b'kept')):
                received = reference.launch_reference()
            self.assertEqual(received['status'], 'FAIL')
            self.assertFalse(received['counts_complete'])
            self.assertIsNone(received['counts']['native_newfstatat_reference_calls_completed'])
            self.assertEqual(received['execution_boundary']['stdout']['hex'], raw.hex())

    def test_process_oserror_does_not_assume_worker_never_started(self):
        with patch.object(reference.subprocess, 'run', side_effect=FileNotFoundError('no interpreter')):
            report = reference.launch_reference()
        self.assertFalse(report['counts_complete'])
        self.assertIsNone(report['execution_boundary']['worker_processes_started'])
        self.assertIsNone(report['counts']['native_newfstatat_reference_calls_completed'])


if __name__ == '__main__':
    unittest.main()
