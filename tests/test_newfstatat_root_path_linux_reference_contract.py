#!/usr/bin/env python3
"""Offline all-slash Linux reference contracts; native interfaces are mocked."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import ctypes
import errno
import importlib.util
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
import test_newfstatat_root_path_linux_reference as reference


def synthetic_metadata(inode, directory=False):
    return dict(st_dev=17, st_ino=inode, st_nlink=2 if directory else 1,
                st_mode=(stat.S_IFDIR | 0o755) if directory else (stat.S_IFREG | 0o600),
                st_uid=1000, st_gid=1000, st_rdev=0,
                st_size=4096 if directory else len(reference.FIXTURE_CONTENT),
                st_blksize=4096, st_blocks=8,
                st_atime_ns=1_234_567_891, st_mtime_ns=2_234_567_892, st_ctime_ns=3_234_567_893)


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
                byteorder='little', directory_open_supported=True, cloexec_supported=True,
                kernel_release='offline-release', kernel_version='offline-version')


def supported_layout():
    return dict(bytes=144, alignment=8, long_bytes=8, int_bytes=4, pointer_bytes=8,
                offsets=dict(st_dev=0, st_ino=8, st_nlink=16, st_mode=24, st_uid=28, st_gid=32,
                             padding=36, st_rdev=40, st_size=48, st_blksize=56, st_blocks=64,
                             st_atime=72, st_atime_nsec=80, st_mtime=88, st_mtime_nsec=96,
                             st_ctime=104, st_ctime_nsec=112, reserved=120))


class FixtureFileStub:
    def __init__(self):
        self.fileno = Mock(return_value=42)
        self.write = Mock(return_value=len(reference.FIXTURE_CONTENT))
        self.flush = Mock()
        self.close = Mock()

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception_value, traceback):
        self.close()
        return False


class RootPathReferenceContractTests(unittest.TestCase):
    def setUp(self):
        self.cases = reference.make_plan()
        self.by_label = {case['label']: case for case in self.cases}
        self.descriptors = dict(cwd=-100, invalid=-1, regular=42)
        self.root = synthetic_metadata(98765, directory=True)
        self.regular = synthetic_metadata(54321)

    def observe(self, label, metadata=None, observed_errno=None, effect=None):
        case = self.by_label[label]
        operation = Mock(side_effect=effect, return_value=synthetic_return(
            self.root if metadata is None else metadata,
            case['expected_errno'] if observed_errno is None else observed_errno))
        row = reference.observe_case(case, self.descriptors, self.root, SimpleNamespace(call=operation))
        return row, operation

    def complete_rows(self):
        return [self.observe(case['label'])[0] for case in self.cases]

    def complete_report(self):
        report = reference.empty_report()
        rows = self.complete_rows()
        identities = {'/offline/runner': reference.shared.byte_identity(b'offline source')}
        report.update(status='PASS', host=supported_host(), abi=supported_layout(), observations=rows,
                      counts=reference.summarize(rows, 2, 2, 1, 1, 240, 240),
                      fixture_cleanup_complete=True, root_baseline_unchanged=True,
                      root_baseline_after=dict(self.root), source_inputs_unchanged=True,
                      source_inputs_before=identities, source_inputs_after=deepcopy(identities),
                      fixtures=dict(descriptors=dict(self.descriptors),
                                    baselines=dict(root=dict(self.root), regular=dict(self.regular))),
                      input_plan_identity=reference.shared.byte_identity(reference.shared.canonical_bytes(
                          [reference.case_record(case, self.descriptors) for case in self.cases])))
        return report

    def run_synthetic_worker(self, fstats=None, identities=None, clock=None):
        if not reference.supported_host(supported_host(), reference.abi_description()):
            self.skipTest('LP64-only mocked native buffer contract')
        raw = bytes.fromhex(synthetic_return(self.root)['stat_bytes_hex'])

        def operation(number, descriptor, pathname, output, flags):
            if flags.value & reference.MASK32 in reference.INVALID_FLAGS:
                ctypes.set_errno(errno.EINVAL)
                return -1
            ctypes.memmove(output, raw, len(raw))
            return 0

        native = reference.NativeNewfstatat(Mock(side_effect=operation))
        temporary = Mock()
        temporary.name = '/tmp/nfat-root-offline-unused'
        opening = Mock(return_value=FixtureFileStub())
        baseline_results = [SimpleNamespace(**self.root), SimpleNamespace(**self.regular),
                            SimpleNamespace(**self.root)] if fstats is None else fstats
        sources = [{'source': 'offline'}, {'source': 'offline'}] if identities is None else identities
        with patch.object(reference, 'host_identity', return_value=supported_host()), \
                patch.object(reference, 'source_identities', side_effect=sources), \
                patch.object(reference, 'NativeNewfstatat', return_value=native), \
                patch.object(reference.tempfile, 'TemporaryDirectory', return_value=temporary), \
                patch.object(reference.os, 'open', return_value=40) as root_open, \
                patch.object(reference.os, 'close') as close, \
                patch.object(reference.os, 'fstat', side_effect=baseline_results) as fstat, \
                patch('builtins.open', opening), \
                patch.object(reference.time, 'monotonic', side_effect=clock, return_value=0):
            report = reference.run_worker_reference()
        return report, SimpleNamespace(native=native, temporary=temporary, root_open=root_open,
                                       close=close, fstat=fstat, opening=opening)

    def test_fixed_plan_sweeps_every_length_and_descriptor_role(self):
        self.assertEqual((reference.SYS_NEWFSTATAT, reference.AT_FDCWD), (262, -100))
        self.assertEqual((len(self.cases), len(self.by_label)), (240, 240))
        self.assertEqual(Counter(case['group'] for case in self.cases),
                         dict(slash_lengths=189, accepted_flags=21, high_register_bits=12, invalid_flags=18))
        sweep = [case for case in self.cases if case['group'] == 'slash_lengths']
        self.assertEqual({(len(case['pathname']), case['descriptor_role']) for case in sweep},
                         {(length, role) for length in range(1, 64) for role in ('cwd', 'invalid', 'regular')})
        self.assertTrue(all(case['flags'] == case['expected_errno'] == 0 for case in sweep))

    def test_every_input_is_owned_bounded_all_slash_and_nul_terminated(self):
        for case in self.cases:
            with self.subTest(label=case['label']):
                pathname = case['pathname']
                self.assertTrue(1 <= len(pathname) <= 63)
                self.assertEqual(pathname, b'/' * len(pathname))
                record = reference.case_record(case, self.descriptors)
                self.assertEqual(record['input']['pointer_kind'], 'OWNED_NUL_TERMINATED_BUFFER')
                self.assertEqual(bytes.fromhex(record['input']['buffer_bytes_hex']), pathname + b'\0')
                self.assertEqual(record['input']['buffer_bytes'], len(pathname) + 1)
                self.assertEqual(record['syscall_number_low32'], 262)
        self.assertEqual({case['expected_errno'] for case in self.cases}, {0, errno.EINVAL})

    def test_root_spellings_have_distinct_input_identities_and_one_independent_baseline(self):
        identities = []
        for length in (1, 2, 7, 63):
            row, operation = self.observe(f'length-{length}-regular')
            operation.assert_called_once_with(262, 42, b'/' * length, 0)
            self.assertEqual((row['comparison'], row['metadata']), ('PASS', self.root))
            identities.append(reference.shared.byte_identity(reference.shared.canonical_bytes(row['input']))['sha256'])
        self.assertEqual(len(set(identities)), 4)
        self.assertNotEqual(self.root['st_ino'], 3)
        self.assertEqual(self.observe('length-1-regular', metadata=self.regular)[0]['comparison'], 'FAIL')

    def test_standard_flag_combinations_and_only_ordinary_flag_errors(self):
        self.assertEqual(set(reference.ALLOWED_FLAGS),
                         {nofollow | automount | empty for nofollow in (0, 0x100)
                          for automount in (0, 0x800) for empty in (0, 0x1000)})
        for case in self.cases:
            low_flags = case['flags'] & reference.MASK32
            self.assertEqual(case['expected_errno'], errno.EINVAL if low_flags in (1, 0x400, 0x80000000) else 0)
            if not case['expected_errno']:
                self.assertIn(low_flags, reference.ALLOWED_FLAGS)
        self.assertEqual({case['flags'] & reference.MASK32 for case in self.cases
                          if case['group'] == 'invalid_flags'}, {1, 0x400, 0x80000000})

    def test_signed_low32_dirfd_and_high_words_remain_explicit(self):
        for value, expected in ((0xffffffff, -1), (0xffffff9c, -100), (0x80000000, -(1 << 31)),
                                (0x7fffffff, (1 << 31) - 1), (42, 42)):
            self.assertEqual(reference.signed_low32(reference.HIGH | value), expected)
        for variant in ('dirfd', 'syscall', 'flags', 'combined'):
            for role in self.descriptors:
                record = reference.case_record(self.by_label[f'high-{variant}-{role}'], self.descriptors)
                self.assertEqual(record['dirfd_signed_low32'], self.descriptors[role])
                self.assertEqual(record['syscall_number_low32'], 262)
                self.assertEqual(record['flags_low32'], 0x1900)
                if variant in ('dirfd', 'combined'):
                    self.assertEqual(record['dirfd'] >> 32, reference.HIGH >> 32)
                if variant in ('syscall', 'combined'):
                    self.assertEqual(record['syscall_number'] >> 32, reference.HIGH >> 32)
                if variant in ('flags', 'combined'):
                    self.assertEqual(record['flags'] >> 32, reference.HIGH >> 32)

    def test_hia_scope_never_equates_host_metadata_or_claims_pinned_parity(self):
        scope = reference.reference_scope()
        model = scope['hia_comparison']
        self.assertEqual(model['root_inode'], 3)
        self.assertTrue(model['root_immutable'])
        self.assertFalse(model['linux_metadata_expected_to_equal_hia'])
        self.assertFalse(model['host_filesystem_attributes_modeled'])
        for key in ('hia_runtime_qualified', 'pinned_linux_7_3_4_evidence',
                    'host_source_commit_verified', 'kernel_dispatch_independently_traced'):
            self.assertFalse(scope[key])
        self.assertEqual(scope['full_linux_acceptance'], 'HOLD')
        for key in ('compiled_helpers', 'compiler_invocations', 'offline_contract_tests',
                    'hia_python_model_calls', 'hia_native_calls', 'hia_guest_calls', 'hia_guest_boots'):
            self.assertEqual(scope[key], 0)

    def test_synthetic_distribution_does_not_earn_live_native_credit(self):
        rows = self.complete_rows()
        counts = reference.summarize(rows)
        self.assertEqual(reference.campaign_status(rows), 'PASS')
        self.assertEqual((counts['successes'], counts['errno_returns'], counts['passed_cases']), (222, 18, 240))
        self.assertEqual(counts['errno_counts'], dict(EINVAL=18))
        for key in ('libc_syscall_attempts', 'native_newfstatat_reference_calls_completed',
                    'python_os_fstat_setup_attempts', 'python_os_fstat_validation_attempts',
                    'compiler_invocations', 'hia_python_model_calls', 'hia_native_calls',
                    'hia_guest_calls', 'hia_guest_boots'):
            self.assertEqual(counts[key], 0)
        self.assertIsNone(counts['independently_traced_kernel_newfstatat_calls'])
        self.assertIsNone(counts['total_process_syscalls'])

    def test_partial_duplicate_and_reordered_campaigns_cannot_pass(self):
        rows = self.complete_rows()
        for altered in (rows[:-1], [rows[0]] * 240, list(reversed(rows)), rows + [rows[0]]):
            self.assertEqual(reference.campaign_status(altered), 'FAIL')
        row, operation = self.observe('length-1-cwd', effect=RuntimeError('synthetic FFI failure'))
        operation.assert_called_once()
        counts = reference.summarize([row], 2, 1, 0, 0, 1, 0)
        self.assertEqual((counts['observed_cases'], counts['not_run_cases'], counts['other_errors']), (1, 239, 1))
        self.assertEqual((counts['python_os_fstat_setup_attempts'], counts['python_os_fstat_setup_completed']), (2, 1))
        self.assertEqual((counts['libc_syscall_attempts'], counts['native_newfstatat_reference_calls_completed']), (1, 0))

    def test_wrong_identity_wrong_errno_and_unexpected_success_fail(self):
        label = 'invalid-flags-1-False-invalid'
        for row in (self.observe('length-1-invalid', metadata=dict(self.root, st_ino=3))[0],
                    self.observe('length-1-invalid', observed_errno=errno.EBADF)[0],
                    self.observe(label, observed_errno=errno.ENOENT)[0],
                    self.observe(label, observed_errno=0)[0]):
            self.assertEqual(row['comparison'], 'FAIL')

    def test_bad_output_preserves_completed_return_and_failure_accounting(self):
        case = self.by_label['length-1-cwd']
        for raw in ('00', 'not hex'):
            native = SimpleNamespace(call=Mock(return_value=dict(return_value=0, observed_errno=0, stat_bytes_hex=raw)))
            row = reference.observe_case(case, self.descriptors, self.root, native)
            counts = reference.summarize([row], native_attempts=1, native_completed=1)
            self.assertEqual((counts['successes'], counts['failed_cases'], counts['other_errors']), (1, 1, 0))
            self.assertEqual(row['stat_bytes_hex'], raw)
            self.assertIn('error', row)
        native = SimpleNamespace(call=Mock(return_value=dict(return_value=1, observed_errno=0, stat_bytes_hex='')))
        self.assertEqual(reference.observe_case(case, self.descriptors, self.root, native)['outcome'], 'INVALID_RETURN')

    def test_layout_and_metadata_decode_ignore_padding_not_host_attributes(self):
        if not reference.supported_host(supported_host(), reference.abi_description()):
            self.skipTest('LP64-only layout contract')
        self.assertEqual(reference.abi_description(), supported_layout())
        raw = bytes.fromhex(synthetic_return(self.root)['stat_bytes_hex'])
        output = reference.LinuxX8664Stat.from_buffer_copy(raw)
        output.padding = 0xffffffff
        output.reserved[0] = 12345
        self.assertNotEqual(bytes(output), raw)
        self.assertEqual(reference.native_metadata(bytes(output)), self.root)
        output.st_mtime_nsec = 1_000_000_000
        with self.assertRaises(ValueError):
            reference.native_metadata(bytes(output))

    def test_marshalling_preserves_full_register_words_and_owned_pointer_addresses(self):
        if not reference.supported_host(supported_host(), reference.abi_description()):
            self.skipTest('LP64-only marshalling contract')
        buffers = []
        original_buffer = ctypes.create_string_buffer
        raw = bytes.fromhex(synthetic_return(self.root)['stat_bytes_hex'])
        record = reference.case_record(self.by_label['high-combined-cwd'], self.descriptors)

        def buffer(pathname):
            result = original_buffer(pathname)
            buffers.append(result)
            return result

        def operation(number, descriptor, pathname, output, flags):
            self.assertEqual((number.value, descriptor.value, flags.value),
                             (reference.HIGH | 262, reference.HIGH | 0xffffff9c, reference.HIGH | 0x1900))
            self.assertIsInstance(pathname, ctypes.c_void_p)
            self.assertEqual(pathname.value, ctypes.addressof(buffers[-1]))
            self.assertEqual(ctypes.cast(output, ctypes.c_void_p).value, ctypes.addressof(output._obj))
            self.assertEqual(ctypes.string_at(pathname, 3), b'//\0')
            ctypes.memmove(output, raw, len(raw))
            return 0

        mocked = Mock(side_effect=operation)
        with patch.object(ctypes, 'CDLL') as library, patch.object(ctypes, 'create_string_buffer', side_effect=buffer):
            native = reference.NativeNewfstatat(mocked)
            observed = native.call(record['syscall_number'], record['dirfd'], b'//', record['flags'])
        library.assert_not_called()
        self.assertEqual(reference.native_metadata(bytes.fromhex(observed['stat_bytes_hex'])), self.root)
        self.assertEqual((native.attempts, native.completed), (1, 1))
        self.assertIs(mocked.restype, ctypes.c_long)
        self.assertEqual(mocked.argtypes, [ctypes.c_long, ctypes.c_uint64, ctypes.c_void_p,
                                          ctypes.c_void_p, ctypes.c_uint64])

    def test_wrapper_rejects_out_of_scope_inputs_before_invocation(self):
        operation = Mock()
        native = reference.NativeNewfstatat(operation)
        for pathname in (None, b'', b'/x', b'//\0', b'/' * 64, '/'):
            with self.subTest(pathname=pathname), self.assertRaises(ValueError):
                native.call(262, 42, pathname, 0)
        for number, descriptor, flags in ((263, 42, 0), (262, -1, 0), (1 << 64, 42, 0),
                                           (262, 1 << 64, 0), (262, 42, -1), (True, 42, 0)):
            with self.subTest(number=number, descriptor=descriptor, flags=flags), self.assertRaises(ValueError):
                native.call(number, descriptor, b'/', flags)
        operation.assert_not_called()
        self.assertEqual((native.attempts, native.completed), (0, 0))
        native.attempts = reference.MAX_REFERENCE_CALLS
        with self.assertRaises(RuntimeError):
            native.call(262, 42, b'/', 0)
        operation.assert_not_called()

    def test_errno_reset_and_attempts_are_independent_of_completions(self):
        def refused(*arguments):
            ctypes.set_errno(errno.EINVAL)
            return -1

        operation = Mock(side_effect=refused)
        native = reference.NativeNewfstatat(operation)
        self.assertEqual(native.call(262, 42, b'/', 1)['observed_errno'], errno.EINVAL)
        operation.side_effect = None
        operation.return_value = 0
        self.assertEqual(native.call(262, 42, b'/', 0)['observed_errno'], 0)
        operation.side_effect = RuntimeError('synthetic wrapper failure')
        with self.assertRaises(RuntimeError):
            native.call(262, 42, b'/', 0)
        self.assertEqual((native.attempts, native.completed), (3, 2))

    def test_exact_host_and_struct_gates_reject_guessed_abis(self):
        self.assertTrue(reference.supported_host(supported_host(), supported_layout()))
        for change in (dict(system='Darwin'), dict(architecture='aarch64'), dict(architecture='AMD64'),
                       dict(process_pointer_bits=32), dict(byteorder='big'),
                       dict(directory_open_supported=False), dict(cloexec_supported=False)):
            self.assertFalse(reference.supported_host(dict(supported_host(), **change), supported_layout()))
        for key, value in (('bytes', 128), ('alignment', 4), ('long_bytes', 4),
                           ('int_bytes', 8), ('pointer_bytes', 4), ('offsets', {'st_ino': 0})):
            self.assertFalse(reference.supported_host(supported_host(), dict(supported_layout(), **{key: value})))
        self.assertFalse(reference.supported_host({}, supported_layout()))

    def test_unsupported_worker_and_direct_binding_never_load_libc_or_create_fixtures(self):
        with patch.object(reference, 'host_identity', return_value=dict(supported_host(), system='Other')), \
                patch.object(reference, 'source_identities', return_value={'source': 'offline'}), \
                patch.object(ctypes, 'CDLL') as library, \
                patch.object(reference.tempfile, 'TemporaryDirectory') as temporary:
            report = reference.run_worker_reference()
            with self.assertRaises(RuntimeError):
                reference.NativeNewfstatat()
        self.assertEqual(report['status'], 'UNSUPPORTED')
        self.assertEqual(report['counts']['native_newfstatat_reference_calls_completed'], 0)
        library.assert_not_called()
        temporary.assert_not_called()
        reference.validate_worker_report(report)

    def test_binding_failure_keeps_known_zero_counts(self):
        with patch.object(reference, 'host_identity', return_value=supported_host()), \
                patch.object(reference, 'abi_description', return_value=supported_layout()), \
                patch.object(reference, 'source_identities', return_value={'source': 'offline'}), \
                patch.object(reference, 'NativeNewfstatat', side_effect=OSError('synthetic missing symbol')), \
                patch.object(reference.tempfile, 'TemporaryDirectory') as temporary:
            report = reference.run_worker_reference()
        self.assertEqual((report['status'], report['counts']['libc_syscall_attempts']), ('FAIL', 0))
        self.assertEqual(report['error']['message'], 'synthetic missing symbol')
        temporary.assert_not_called()

    def test_worker_uses_independent_root_fstat_and_cleans_owned_fixture(self):
        report, operations = self.run_synthetic_worker()
        self.assertEqual(report['status'], 'PASS')
        reference.validate_worker_report(report)
        operations.root_open.assert_called_once_with('/', reference.os.O_RDONLY | reference.os.O_DIRECTORY | reference.os.O_CLOEXEC)
        self.assertEqual([call.args for call in operations.fstat.call_args_list], [(40,), (42,), (40,)])
        operations.close.assert_called_once_with(40)
        operations.opening.return_value.close.assert_called_once_with()
        operations.temporary.cleanup.assert_called_once_with()
        self.assertTrue(report['fixture_cleanup_complete'])
        self.assertTrue(report['root_baseline_unchanged'])
        self.assertEqual(report['counts'], reference.summarize(report['observations'], 2, 2, 1, 1, 240, 240))

    def test_root_change_and_source_change_fail_without_retry(self):
        changed_root = dict(self.root, st_ctime_ns=self.root['st_ctime_ns'] + 1)
        cases = (dict(fstats=[SimpleNamespace(**self.root), SimpleNamespace(**self.regular),
                              SimpleNamespace(**changed_root)]),
                 dict(identities=[{'source': 'before'}, {'source': 'after'}]))
        for arguments in cases:
            report, operations = self.run_synthetic_worker(**arguments)
            self.assertEqual(report['status'], 'FAIL')
            self.assertIn('changed during the run', report['error']['message'])
            self.assertEqual((operations.native.attempts, operations.native.completed), (240, 240))
            operations.opening.return_value.close.assert_called_once_with()
            operations.temporary.cleanup.assert_called_once_with()

    def test_setup_failure_and_deadline_keep_partial_counts_and_cleanup(self):
        report, operations = self.run_synthetic_worker(fstats=[OSError('synthetic fstat failure')])
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual((report['counts']['python_os_fstat_setup_attempts'],
                          report['counts']['python_os_fstat_setup_completed']), (1, 0))
        self.assertEqual(report['counts']['libc_syscall_attempts'], 0)
        operations.temporary.cleanup.assert_called_once_with()
        report, operations = self.run_synthetic_worker(clock=[0, 10, 10])
        self.assertEqual(report['error']['type'], 'TimeoutError')
        self.assertEqual(report['counts']['not_run_cases'], 240)
        self.assertEqual(report['counts']['python_os_fstat_validation_attempts'], 0)
        operations.temporary.cleanup.assert_called_once_with()

    def test_host_version_is_observed_without_inferred_pinned_version(self):
        information = SimpleNamespace(sysname='Linux', release='observed-release',
                                      version='observed-build', machine='x86_64')
        with patch.object(reference.os, 'uname', return_value=information, create=True):
            host = reference.host_identity()
        self.assertEqual((host['kernel_release'], host['kernel_version']), ('observed-release', 'observed-build'))
        self.assertFalse(reference.reference_scope()['pinned_linux_7_3_4_evidence'])

    def test_sealed_report_is_detached_and_validated_beyond_its_hash(self):
        report = self.complete_report()
        reference.validate_worker_report(report)
        envelope = reference.shared.seal_report(report)
        self.assertEqual(envelope, reference.shared.seal_report(envelope['report']))
        report['status'] = 'changed-after-seal'
        self.assertEqual(envelope['report']['status'], 'PASS')
        changed = deepcopy(envelope['report'])
        changed['counts']['hia_native_calls'] = 1
        changed = reference.shared.seal_report(changed)['report']
        with self.assertRaises(ValueError):
            reference.validate_worker_report(changed)

    def test_report_rejects_inflated_or_inconsistent_counts(self):
        report = self.complete_report()
        for key, value in (('libc_syscall_attempts', 239), ('native_newfstatat_reference_calls_completed', 241),
                           ('python_os_fstat_setup_attempts', 3), ('python_os_fstat_validation_completed', 0),
                           ('passed_cases', 239), ('errno_counts', {'EBADF': 18}),
                           ('offline_contract_tests', 1), ('compiler_invocations', 1),
                           ('hia_native_calls', 1), ('hia_guest_boots', 1)):
            changed = deepcopy(report)
            changed['counts'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                reference.validate_worker_report(changed)

    def test_report_rejects_missing_guards_changed_plan_and_fabricated_success(self):
        report = self.complete_report()
        mutations = [lambda item: item.update(schema='wrong'),
                     lambda item: item.update(status='UNSUPPORTED'),
                     lambda item: item.update(fixture_cleanup_complete=False),
                     lambda item: item.update(root_baseline_unchanged=False),
                     lambda item: item.update(source_inputs_unchanged=False),
                     lambda item: item['source_inputs_after'].clear(),
                     lambda item: item['host'].update(architecture='aarch64'),
                     lambda item: item['scope'].update(pinned_linux_7_3_4_evidence=True),
                     lambda item: item['input_plan_identity'].update(sha256='0' * 64),
                     lambda item: item['fixtures']['descriptors'].update(invalid=42),
                     lambda item: item['root_baseline_after'].update(st_ino=3),
                     lambda item: item['observations'][0].update(label='duplicate'),
                     lambda item: item['observations'][0]['input'].update(pathname_hex='2f2f'),
                     lambda item: item['observations'][0]['metadata'].update(st_ino=3),
                     lambda item: item['observations'][0].update(stat_bytes_hex='00'),
                     lambda item: item['observations'][-1].update(observed_errno=errno.EBADF)]
        for index, mutate in enumerate(mutations):
            changed = deepcopy(report)
            mutate(changed)
            with self.subTest(index=index), self.assertRaises(ValueError):
                reference.validate_worker_report(changed)

    def test_import_never_loads_libc_launches_worker_or_creates_fixture(self):
        spec = importlib.util.spec_from_file_location('offline_root_reference_import', reference.__file__)
        module = importlib.util.module_from_spec(spec)
        with patch.object(ctypes, 'CDLL') as library, patch.object(reference.subprocess, 'run') as process, \
                patch.object(reference.tempfile, 'TemporaryDirectory') as temporary, \
                patch.object(reference.os, 'fstat') as fstat:
            spec.loader.exec_module(module)
        for operation in (library, process, temporary, fstat):
            operation.assert_not_called()

    def test_default_cli_and_unittest_loading_do_not_enable_live_execution(self):
        with patch.object(reference, 'run_offline_tests', return_value=0) as offline, \
                patch.object(reference, 'launch_reference') as live, \
                patch.object(reference, 'run_worker_reference') as worker, \
                patch.object(reference.subprocess, 'run') as process, patch.object(ctypes, 'CDLL') as library:
            self.assertEqual(reference.main([]), 0)
            self.assertEqual(unittest.defaultTestLoader.loadTestsFromModule(reference).countTestCases(), 0)
        offline.assert_called_once_with(False)
        for operation in (live, worker, process, library):
            operation.assert_not_called()

    def test_internal_worker_and_unknown_report_option_do_not_enable_live_mode(self):
        for arguments in (['--worker'], ['--report', '/tmp/never-created.json']):
            with self.subTest(arguments=arguments), patch.object(reference, 'launch_reference') as live, \
                    patch.object(reference, 'run_worker_reference') as worker, \
                    patch.object(reference.sys, 'stderr', new_callable=io.StringIO), \
                    self.assertRaises(SystemExit) as caught:
                reference.main(arguments)
            self.assertEqual(caught.exception.code, 2)
            live.assert_not_called()
            worker.assert_not_called()

    def test_live_cli_emits_only_sealed_stdout_with_matching_exit_code(self):
        for status, expected in (('PASS', 0), ('FAIL', 1), ('UNSUPPORTED', 2)):
            report = self.complete_report() if status == 'PASS' else dict(reference.empty_report(), status=status)
            with self.subTest(status=status), patch.object(reference, 'launch_reference', return_value=report) as live, \
                    patch.object(reference.sys, 'stdout', new_callable=io.StringIO) as output, \
                    patch.object(Path, 'open') as opening:
                result = reference.main(['--live-reference'])
            self.assertEqual(result, expected)
            self.assertEqual(json.loads(output.getvalue()), reference.shared.seal_report(report))
            live.assert_called_once_with()
            opening.assert_not_called()

    def test_worker_transport_uses_isolated_timeout_and_validates_success(self):
        report = self.complete_report()
        raw = json.dumps(reference.shared.seal_report(report)).encode('ascii')
        with patch.object(reference.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, raw, b'')) as process:
            received = reference.launch_reference()
        arguments, keywords = process.call_args
        self.assertEqual(arguments[0][1:4], ['-I', '-S', '-B'])
        self.assertEqual(arguments[0][-2:], ['--live-reference', '--worker'])
        self.assertEqual(keywords, dict(capture_output=True, check=False, timeout=20))
        self.assertEqual(received['status'], 'PASS')
        self.assertTrue(received['counts_complete'])
        self.assertFalse(received['execution_boundary']['parent_changes_cwd'])
        self.assertEqual(received['execution_boundary']['stdout_identity'], reference.shared.byte_identity(raw))

    def test_worker_failure_retains_streams_and_exact_known_counts(self):
        report = reference.empty_report()
        raw = json.dumps(reference.shared.seal_report(report)).encode('ascii')
        with patch.object(reference.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, raw, b'offline error')):
            received = reference.launch_reference()
        self.assertTrue(received['counts_complete'])
        self.assertEqual(received['counts']['native_newfstatat_reference_calls_completed'], 0)
        self.assertEqual(received['execution_boundary']['stdout']['hex'], raw.hex())
        self.assertEqual(received['execution_boundary']['stderr']['text'], 'offline error')

    def test_timeout_and_launch_error_never_invent_zero_completed_calls(self):
        failures = (subprocess.TimeoutExpired(['synthetic'], 20, output=b'{partial', stderr=b'partial error'),
                    FileNotFoundError('synthetic missing interpreter'))
        for failure in failures:
            with self.subTest(error=type(failure).__name__), patch.object(reference.subprocess, 'run', side_effect=failure):
                report = reference.launch_reference()
            self.assertEqual(report['status'], 'FAIL')
            self.assertFalse(report['counts_complete'])
            for key in ('libc_syscall_attempts', 'native_newfstatat_reference_calls_completed',
                        'python_os_fstat_setup_attempts', 'python_os_fstat_validation_attempts'):
                self.assertIsNone(report['counts'][key])
            self.assertEqual(report['counts']['hia_native_calls'], 0)
            self.assertIsNone(report['fixture_cleanup_complete'])
            if isinstance(failure, subprocess.TimeoutExpired):
                self.assertEqual(report['execution_boundary']['stdout']['text'], '{partial')
            else:
                self.assertIsNone(report['execution_boundary']['worker_processes_started'])

    def test_malformed_unsealed_inconsistent_and_exit_mismatch_reports_are_rejected(self):
        report = self.complete_report()
        valid = reference.shared.seal_report(report)
        unsealed = deepcopy(valid)
        unsealed['report']['status'] = 'FAIL'
        inconsistent = deepcopy(report)
        inconsistent['counts']['successes'] += 1
        failures = ((b'not json', 0), (b'[]', 0), (b'{"report": null}', 0),
                    (json.dumps(unsealed).encode(), 0),
                    (json.dumps(reference.shared.seal_report(inconsistent)).encode(), 0),
                    (json.dumps(valid).encode(), -9))
        for raw, returncode in failures:
            with self.subTest(raw=raw[:32], returncode=returncode), patch.object(reference.subprocess, 'run',
                    return_value=subprocess.CompletedProcess([], returncode, raw, b'kept')):
                received = reference.launch_reference()
            self.assertEqual(received['status'], 'FAIL')
            self.assertFalse(received['counts_complete'])
            self.assertIsNone(received['counts']['native_newfstatat_reference_calls_completed'])
            self.assertEqual(received['execution_boundary']['stdout']['hex'], raw.hex())


if __name__ == '__main__':
    unittest.main()
