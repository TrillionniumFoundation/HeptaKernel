"""Focused offline getcwd reference contracts; every syscall interface is mocked."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import ctypes
import errno
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_getcwd_linux_reference as reference


def supported_host():
    return dict(system='Linux', architecture='x86_64', byteorder='little',
                kernel_release='offline-release', kernel_version='offline-version')


def supported_layout():
    return dict(pointer_bytes=8, long_bytes=8, unsigned_long_bytes=8, size_t_bytes=8, int_bytes=4)


def synthetic_sources():
    return {'/offline/reference.py': reference.byte_identity(b'offline runner'),
            '/offline/contract.py': reference.byte_identity(b'offline contracts')}


def synthetic_return(case):
    return dict(return_value=-1 if case['expected_errno'] else 2,
                observed_errno=case['expected_errno'],
                allocation_hex=reference.expected_allocation(case).hex())


def owned_buffer_operation(number, output, size):
    if number.value & 0xffffffff != 79:
        raise AssertionError('Unexpected low syscall number in mocked operation')
    if size.value < 2:
        ctypes.set_errno(errno.ERANGE)
        return -1
    ctypes.memmove(output, b'/\0', 2)
    return 2


class GetcwdLinuxReferenceContractTests(unittest.TestCase):
    def setUp(self):
        self.plan = reference.make_plan()

    def complete_rows(self):
        return [reference.observe_case(case, SimpleNamespace(call=Mock(return_value=synthetic_return(case))))
                for case in self.plan]

    def complete_report(self):
        rows = self.complete_rows()
        report = reference.empty_report()
        report.update(status='PASS', host=supported_host(), abi=supported_layout(), observations=rows,
                      counts=reference.summarize(rows, 2, 2, 60, 60),
                      cwd_before_hex='2f', cwd_after_hex='2f', cwd_stable_at_root=True,
                      source_inputs_before=synthetic_sources(), source_inputs_after=synthetic_sources(),
                      source_inputs_unchanged=True,
                      input_plan_identity=reference.byte_identity(reference.canonical_bytes(
                          list(map(reference.case_record, self.plan)))),
                      initial_allocation_identity=reference.byte_identity(reference.initial_allocation()))
        return report

    def synthetic_worker(self, *, cwd=None, sources=None, clock=None, operation=None):
        if reference.abi_description() != supported_layout():
            self.skipTest('LP64-only mocked buffer marshalling')
        operation = Mock(side_effect=owned_buffer_operation) if operation is None else operation
        native = reference.RawGetcwd(operation)
        with patch.object(reference, 'host_identity', return_value=supported_host()), \
                patch.object(reference, 'abi_description', return_value=supported_layout()), \
                patch.object(reference, 'source_identities', side_effect=sources or
                             [synthetic_sources(), synthetic_sources()]), \
                patch.object(reference, 'RawGetcwd', return_value=native) as constructor, \
                patch.object(reference.os, 'getcwdb', side_effect=cwd or [b'/', b'/']) as cwd_check, \
                patch.object(reference.os, 'chdir') as chdir, \
                patch.object(reference.time, 'monotonic', side_effect=clock, return_value=0):
            report = reference.run_worker_reference()
        chdir.assert_not_called()
        return report, SimpleNamespace(native=native, operation=operation, constructor=constructor, cwd_check=cwd_check)

    def test_fixed_plan_and_expected_distribution(self):
        self.assertEqual((reference.SYS_GETCWD, reference.MAX_REFERENCE_CALLS, len(self.plan)), (79, 60, 60))
        self.assertEqual(len({case['label'] for case in self.plan}), 60)
        self.assertEqual(Counter(case['group'] for case in self.plan),
                         dict(unsigned_sizes=48, syscall_high_words=12))
        self.assertEqual(Counter(case['expected_errno'] for case in self.plan), {0: 48, errno.ERANGE: 12})
        self.assertEqual({(case['size'], case['offset']) for case in self.plan if case['number'] == 79},
                         {(size, offset) for size in reference.SIZES for offset in reference.OFFSETS})

    def test_full_width_sizes_and_safe_high_number_words_are_explicit(self):
        self.assertEqual(len(reference.SIZES), 16)
        self.assertTrue({0, 1, 2, 1 << 32, (1 << 32) + 1, 1 << 63, reference.MASK64} <= set(reference.SIZES))
        for case in self.plan:
            self.assertEqual(case['number'] & 0xffffffff, 79)
            self.assertTrue(0 <= case['size'] <= reference.MASK64)
            self.assertTrue(0 <= case['offset'] <= reference.USER_BYTES - 2)
            self.assertEqual(case['expected_errno'], errno.ERANGE if case['size'] < 2 else 0)
        self.assertIn(0xffffffff0000004f, reference.NUMBERS)
        self.assertNotIn(0x4000004f, reference.NUMBERS)

    def test_owned_allocation_and_expected_two_byte_publication(self):
        before = reference.initial_allocation()
        self.assertEqual(len(before), 4160)
        self.assertEqual(before[32:-32], b'\xa5' * 4096)
        for case in self.plan:
            expected = reference.expected_allocation(case)
            self.assertEqual(len(expected), len(before))
            self.assertEqual(expected[:32], before[:32])
            self.assertEqual(expected[-32:], before[-32:])
            start = 32 + case['offset']
            self.assertEqual(expected[:start], before[:start])
            self.assertEqual(expected[start + 2:], before[start + 2:])
            self.assertEqual(expected[start:start + 2], b'\xa5\xa5' if case['expected_errno'] else b'/\0')

    def test_ffi_uses_owned_pointer_full_long_number_and_unsigned_long_size(self):
        if reference.abi_description() != supported_layout():
            self.skipTest('LP64-only FFI shape')
        allocations = []
        original_buffer = ctypes.create_string_buffer

        def allocate(payload, length):
            storage = original_buffer(payload, length)
            allocations.append(storage)
            return storage

        def operation(number, output, size):
            self.assertEqual(number.value & reference.MASK64, 0xffffffff0000004f)
            self.assertEqual(size.value, reference.MASK64)
            self.assertIsInstance(number, ctypes.c_long)
            self.assertIsInstance(size, ctypes.c_ulong)
            self.assertIsInstance(output, ctypes.c_void_p)
            self.assertEqual(output.value, ctypes.addressof(allocations[-1]) + 32)
            return owned_buffer_operation(number, output, size)

        mocked = Mock(side_effect=operation)
        with patch.object(ctypes, 'CDLL') as library, patch.object(ctypes, 'create_string_buffer', side_effect=allocate):
            native = reference.RawGetcwd(mocked)
            observed = native.call(0xffffffff0000004f, reference.MASK64, 0)
        library.assert_not_called()
        self.assertEqual((observed['return_value'], observed['observed_errno']), (2, 0))
        self.assertEqual(bytes.fromhex(observed['allocation_hex'])[32:34], b'/\0')
        self.assertEqual((native.attempts, native.completed), (1, 1))
        self.assertIs(mocked.restype, ctypes.c_long)
        self.assertEqual(mocked.argtypes, [ctypes.c_long, ctypes.c_void_p, ctypes.c_ulong])

    def test_wrapper_rejects_nonplan_values_and_budget_before_invocation(self):
        operation = Mock()
        native = reference.RawGetcwd(operation)
        for arguments in ((80, 2, 0), (0x4000004f, 2, 0), (-1, 2, 0), (1 << 64, 2, 0),
                          (True, 2, 0), (79, -1, 0), (79, 1 << 64, 0), (79, 1 << 40, 0),
                          (79, True, 0), (79, 2, -1), (79, 2, 4095), (79, 2, 4096),
                          (79, 2, True), (79, 2, ctypes.c_void_p())):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                native.call(*arguments)
        operation.assert_not_called()
        self.assertEqual((native.attempts, native.completed), (0, 0))
        native.attempts = reference.MAX_REFERENCE_CALLS
        with self.assertRaisesRegex(RuntimeError, 'budget'):
            native.call(79, 2, 0)
        operation.assert_not_called()

    def test_errno_reset_and_attempts_are_distinct_from_completed_returns(self):
        operation = Mock(side_effect=owned_buffer_operation)
        native = reference.RawGetcwd(operation)
        self.assertEqual(native.call(79, 0, 0)['observed_errno'], errno.ERANGE)
        self.assertEqual(native.call(79, 2, 17)['observed_errno'], 0)
        operation.side_effect = RuntimeError('mocked FFI failure')
        with self.assertRaises(RuntimeError):
            native.call(79, 2, 0)
        self.assertEqual((native.attempts, native.completed), (3, 2))

    def test_synthetic_plan_cannot_earn_live_or_hia_credit(self):
        rows = self.complete_rows()
        self.assertEqual(reference.campaign_status(rows), 'PASS')
        counts = reference.summarize(rows)
        self.assertEqual((counts['observed_cases'], counts['successes'], counts['errno_returns']), (60, 48, 12))
        for field in ('libc_syscall_attempts', 'libc_syscall_returns_completed', 'python_getcwdb_check_attempts',
                      'python_getcwdb_checks_completed', 'compiler_invocations', 'hia_python_model_calls',
                      'hia_native_calls', 'hia_guest_calls', 'hia_guest_boots', 'offline_contract_tests'):
            self.assertEqual(counts[field], 0)
        self.assertIsNone(counts['independently_traced_kernel_getcwd_calls'])
        self.assertIsNone(counts['total_process_syscalls'])

    def test_raw_success_length_one_zero_and_other_values_fail(self):
        case = next(case for case in self.plan if case['size'] == 2)
        for returned in (0, 1, 3, -34, True):
            result = dict(synthetic_return(case), return_value=returned)
            row = reference.observe_case(case, SimpleNamespace(call=Mock(return_value=result)))
            self.assertEqual(row['comparison'], 'FAIL')
            self.assertEqual(row['outcome'], 'INVALID_RETURN')
        result = dict(synthetic_return(case), observed_errno=errno.EINVAL)
        self.assertEqual(reference.observe_case(case, SimpleNamespace(call=Mock(return_value=result)))['comparison'], 'FAIL')

    def test_error_result_and_preservation_must_both_match(self):
        case = self.plan[0]
        row = reference.observe_case(case, SimpleNamespace(call=Mock(return_value=synthetic_return(case))))
        self.assertEqual((row['return_value'], row['observed_errno'], row['kernel_style_result']), (-1, 34, -34))
        self.assertTrue(row['memory']['entire_allocation_unchanged'])
        for result in (dict(synthetic_return(case), observed_errno=errno.EFAULT),
                       dict(synthetic_return(case), return_value=2, observed_errno=0),
                       dict(synthetic_return(case), observed_errno=0),
                       dict(synthetic_return(case), observed_errno=4096)):
            self.assertEqual(reference.observe_case(case, SimpleNamespace(call=Mock(return_value=result)))['comparison'], 'FAIL')

    def test_canary_and_outside_interval_changes_are_retained_and_fail(self):
        case = next(case for case in self.plan if case['size'] == 2 and case['offset'] == 17)
        for offset in (0, 32, 32 + 17 + 2, reference.ALLOCATION_BYTES - 1):
            allocation = bytearray(reference.expected_allocation(case))
            allocation[offset] ^= 1
            result = dict(synthetic_return(case), allocation_hex=bytes(allocation).hex())
            row = reference.observe_case(case, SimpleNamespace(call=Mock(return_value=result)))
            self.assertEqual(row['comparison'], 'FAIL')
            self.assertFalse(row['memory']['complete_allocation_matches'])
            self.assertEqual(row['unexpected_allocation_hex'], allocation.hex())

    def test_bad_buffer_or_wrapper_exception_cannot_pass(self):
        case = self.plan[0]
        for payload in ('00', 'invalid hex'):
            result = dict(synthetic_return(case), allocation_hex=payload)
            row = reference.observe_case(case, SimpleNamespace(call=Mock(return_value=result)))
            self.assertEqual((row['comparison'], row['return_value']), ('FAIL', -1))
            self.assertIn('error', row)
        row = reference.observe_case(case, SimpleNamespace(call=Mock(side_effect=RuntimeError('mocked error'))))
        self.assertEqual((row['comparison'], row['outcome']), ('FAIL', 'PYTHON_ERROR'))

    def test_exact_host_and_lp64_gate(self):
        self.assertTrue(reference.supported_host(supported_host(), supported_layout()))
        for change in (dict(system='Other'), dict(architecture='AMD64'), dict(architecture='aarch64'), dict(byteorder='big')):
            self.assertFalse(reference.supported_host(dict(supported_host(), **change), supported_layout()))
        for field, value in (('pointer_bytes', 4), ('long_bytes', 4), ('unsigned_long_bytes', 4),
                             ('size_t_bytes', 4), ('int_bytes', 8)):
            self.assertFalse(reference.supported_host(supported_host(), dict(supported_layout(), **{field: value})))
        self.assertFalse(reference.supported_host({}, supported_layout()))

    def test_scope_separates_libc_returns_and_host_reference_from_hia(self):
        scope = reference.reference_scope()
        self.assertEqual(scope['expected_success_return'], 2)
        self.assertEqual(scope['expected_success_payload_hex'], '2f00')
        self.assertEqual(scope['limits']['worker_cwd'], '/')
        for field in ('raw_error_register_observed', 'reference_calls_use_libc_getcwd_or_strlen',
                      'kernel_dispatch_independently_traced', 'hia_runtime_qualified',
                      'pinned_linux_7_3_4_evidence', 'host_source_commit_verified'):
            self.assertFalse(scope[field])
        self.assertEqual(scope['full_linux_acceptance'], 'HOLD')
        for field in ('compiled_helpers', 'compiler_invocations', 'hia_python_model_calls',
                      'hia_native_calls', 'hia_guest_calls', 'hia_guest_boots'):
            self.assertEqual(scope[field], 0)

    def test_import_has_no_live_cwd_or_library_side_effects(self):
        specification = importlib.util.spec_from_file_location('offline_getcwd_reference_import', reference.__file__)
        module = importlib.util.module_from_spec(specification)
        with patch.object(ctypes, 'CDLL') as library, patch.object(reference.subprocess, 'run') as process, \
                patch.object(reference.os, 'getcwdb') as cwd_check, patch.object(reference.os, 'chdir') as chdir:
            specification.loader.exec_module(module)
        for operation in (library, process, cwd_check, chdir):
            operation.assert_not_called()

    def test_default_cli_and_unittest_loading_are_offline(self):
        with patch.object(reference, 'run_offline_tests', return_value=0) as offline, \
                patch.object(reference, 'launch_reference') as live, \
                patch.object(reference, 'run_worker_reference') as worker, \
                patch.object(ctypes, 'CDLL') as library, patch.object(reference.subprocess, 'run') as process:
            self.assertEqual(reference.main([]), 0)
            self.assertEqual(unittest.defaultTestLoader.loadTestsFromModule(reference).countTestCases(), 0)
        offline.assert_called_once_with(False)
        for operation in (live, worker, library, process):
            operation.assert_not_called()

    def test_worker_and_report_options_cannot_enable_implicit_live_mode(self):
        for arguments in (['--worker'], ['--report', '/unused'], ['--output', '/unused']):
            with self.subTest(arguments=arguments), patch.object(reference, 'launch_reference') as live, \
                    patch.object(reference, 'run_worker_reference') as worker, \
                    patch.object(reference.sys, 'stderr', new_callable=io.StringIO), \
                    self.assertRaises(SystemExit) as caught:
                reference.main(arguments)
            self.assertEqual(caught.exception.code, 2)
            live.assert_not_called()
            worker.assert_not_called()

    def test_explicit_live_cli_emits_sealed_stdout_and_matching_exit_status(self):
        for status, expected_code in (('PASS', 0), ('FAIL', 1), ('UNSUPPORTED', 2)):
            report = self.complete_report() if status == 'PASS' else dict(reference.empty_report(), status=status)
            with patch.object(reference, 'launch_reference', return_value=report) as launch, \
                    patch.object(reference.sys, 'stdout', new_callable=io.StringIO) as output, \
                    patch.object(Path, 'write_bytes') as writing:
                code = reference.main(['--live-reference'])
            self.assertEqual(code, expected_code)
            self.assertEqual(json.loads(output.getvalue()), reference.seal_report(report))
            launch.assert_called_once_with()
            writing.assert_not_called()

    def test_mocked_worker_checks_root_before_and_after_all_owned_calls(self):
        report, operations = self.synthetic_worker()
        reference.validate_worker_report(report)
        self.assertEqual(report['status'], 'PASS')
        self.assertEqual((operations.native.attempts, operations.native.completed), (60, 60))
        self.assertEqual(operations.cwd_check.call_count, 2)
        self.assertTrue(report['source_inputs_unchanged'])
        self.assertTrue(report['cwd_stable_at_root'])
        self.assertEqual(report['counts'], reference.summarize(report['observations'], 2, 2, 60, 60))

    def test_unsupported_worker_and_binding_never_load_libc_or_check_cwd(self):
        with patch.object(reference, 'host_identity', return_value=dict(supported_host(), system='Other')), \
                patch.object(reference, 'source_identities', return_value=synthetic_sources()), \
                patch.object(ctypes, 'CDLL') as library, patch.object(reference.os, 'getcwdb') as cwd_check:
            report = reference.run_worker_reference()
            with self.assertRaises(RuntimeError):
                reference.RawGetcwd()
        self.assertEqual(report['status'], 'UNSUPPORTED')
        self.assertEqual(report['counts']['libc_syscall_attempts'], 0)
        library.assert_not_called()
        cwd_check.assert_not_called()
        reference.validate_worker_report(report)

    def test_nonroot_worker_and_cwd_check_failure_stop_before_binding(self):
        for cwd in ([b'/different'], [OSError('mocked cwd check failure')]):
            report, operations = self.synthetic_worker(cwd=cwd)
            self.assertEqual(report['status'], 'FAIL')
            operations.constructor.assert_not_called()
            operations.operation.assert_not_called()
            self.assertEqual(report['counts']['python_getcwdb_check_attempts'], 1)
            self.assertEqual(report['counts']['python_getcwdb_checks_completed'], 0 if isinstance(cwd[0], OSError) else 1)
            self.assertEqual(report['counts']['libc_syscall_attempts'], 0)

    def test_binding_failure_and_deadline_preserve_known_counts(self):
        with patch.object(reference, 'host_identity', return_value=supported_host()), \
                patch.object(reference, 'abi_description', return_value=supported_layout()), \
                patch.object(reference, 'source_identities', return_value=synthetic_sources()), \
                patch.object(reference.os, 'getcwdb', return_value=b'/'), \
                patch.object(reference, 'RawGetcwd', side_effect=OSError('mocked missing syscall symbol')):
            report = reference.run_worker_reference()
        self.assertEqual((report['status'], report['counts']['libc_syscall_attempts']), ('FAIL', 0))
        for clock, expected_calls in (([0, 10, 10], 0), ([0, 0, 10, 10], 1)):
            report, operations = self.synthetic_worker(clock=clock)
            self.assertEqual(report['error']['type'], 'TimeoutError')
            self.assertEqual(report['counts']['libc_syscall_returns_completed'], expected_calls)
            self.assertEqual(report['counts']['not_run_cases'], 60 - expected_calls)
            self.assertEqual(operations.cwd_check.call_count, 1)

    def test_source_and_cwd_drift_fail_without_retry(self):
        changed = dict(synthetic_sources(), extra=reference.byte_identity(b'changed'))
        for arguments in (dict(cwd=[b'/', b'/changed']), dict(sources=[synthetic_sources(), changed])):
            report, operations = self.synthetic_worker(**arguments)
            self.assertEqual(report['status'], 'FAIL')
            self.assertIn('changed during the run', report['error']['message'])
            self.assertEqual((operations.native.attempts, operations.native.completed), (60, 60))

    def test_host_version_is_recorded_without_pinned_version_claim(self):
        information = SimpleNamespace(sysname='Linux', machine='x86_64', release='observed-release', version='observed-build')
        with patch.object(reference.os, 'uname', return_value=information, create=True):
            observed = reference.host_identity()
        self.assertEqual((observed['kernel_release'], observed['kernel_version']), ('observed-release', 'observed-build'))
        self.assertFalse(reference.reference_scope()['pinned_linux_7_3_4_evidence'])

    def test_report_seal_is_detached_and_semantics_are_revalidated(self):
        report = self.complete_report()
        reference.validate_worker_report(report)
        sealed = reference.seal_report(report)
        report['status'] = 'changed'
        self.assertEqual(sealed['report']['status'], 'PASS')
        self.assertEqual(sealed, reference.seal_report(sealed['report']))
        altered = deepcopy(sealed['report'])
        altered['counts']['hia_native_calls'] = 1
        with self.assertRaises(ValueError):
            reference.validate_worker_report(reference.seal_report(altered)['report'])

    def test_report_rejects_inflated_counts_and_execution_credit(self):
        for field, value in (('libc_syscall_attempts', 59), ('libc_syscall_returns_completed', 61),
                             ('python_getcwdb_check_attempts', 3), ('python_getcwdb_checks_completed', 1),
                             ('passed_cases', 59), ('offline_contract_tests', 1), ('compiler_invocations', 1),
                             ('hia_python_model_calls', 1), ('hia_native_calls', 1), ('hia_guest_calls', 1),
                             ('hia_guest_boots', 1), ('libc_syscall_attempts', True)):
            report = self.complete_report()
            report['counts'][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                reference.validate_worker_report(report)

    def test_report_rejects_missing_guards_and_forged_results(self):
        mutations = [lambda report: report.update(schema='wrong'),
                     lambda report: report.update(status='UNSUPPORTED'),
                     lambda report: report.update(cwd_stable_at_root=False),
                     lambda report: report.update(cwd_after_hex='2f78'),
                     lambda report: report.update(source_inputs_unchanged=False),
                     lambda report: report['source_inputs_after'].clear(),
                     lambda report: report['host'].update(architecture='aarch64'),
                     lambda report: report['scope'].update(raw_error_register_observed=True),
                     lambda report: report['input_plan_identity'].update(sha256='0' * 64),
                     lambda report: report['observations'][0].update(label='duplicate'),
                     lambda report: report['observations'][0].update(kernel_style_result=2),
                     lambda report: report['observations'][0].update(observed_errno=errno.EFAULT),
                     lambda report: report['observations'][-1].update(return_value=1),
                     lambda report: report['observations'][-1]['memory'].update(output_hex='2f'),
                     lambda report: report['observations'][-1]['memory'].update(prefix_canary_unchanged=False)]
        for index, mutate in enumerate(mutations):
            report = self.complete_report()
            mutate(report)
            with self.subTest(index=index), self.assertRaises(ValueError):
                reference.validate_worker_report(report)

    def test_partial_duplicate_and_reordered_campaigns_fail(self):
        rows = self.complete_rows()
        for altered in (rows[:-1], [rows[0]] * 60, list(reversed(rows)), rows + [rows[0]]):
            self.assertEqual(reference.campaign_status(altered), 'FAIL')
            report = self.complete_report()
            report['observations'] = altered
            report['counts'] = reference.summarize(altered, 2, 2, len(altered), len(altered))
            with self.assertRaises(ValueError):
                reference.validate_worker_report(report)

    def test_worker_transport_is_isolated_in_root_with_timeout_and_no_parent_chdir(self):
        report = self.complete_report()
        raw = reference.canonical_bytes(reference.seal_report(report))
        with patch.object(reference, 'source_identities', return_value=synthetic_sources()), \
                patch.object(reference.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, raw, b'')) as process, \
                patch.object(reference.os, 'chdir') as chdir:
            received = reference.launch_reference()
        command = process.call_args.args[0]
        self.assertEqual(command[:4], [sys.executable, '-I', '-S', '-B'])
        self.assertEqual(command[-2:], ['--live-reference', '--worker'])
        self.assertEqual(process.call_args.kwargs,
                         dict(cwd='/', stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=20))
        chdir.assert_not_called()
        self.assertTrue(received['counts_complete'])
        self.assertEqual(received['execution_boundary']['worker_processes_started'], 1)
        self.assertEqual(received['counts']['libc_syscall_returns_completed'], 60)

    def test_timeout_and_launch_error_keep_unknown_calls_unknown(self):
        failures = (subprocess.TimeoutExpired(['mocked'], 20, output=b'{partial', stderr=b'error\xff'),
                    FileNotFoundError('mocked missing interpreter'))
        for failure in failures:
            with patch.object(reference, 'source_identities', return_value=synthetic_sources()), \
                    patch.object(reference.subprocess, 'run', side_effect=failure):
                report = reference.launch_reference()
            self.assertEqual(report['status'], 'FAIL')
            self.assertFalse(report['counts_complete'])
            self.assertIsNone(report['counts']['libc_syscall_attempts'])
            self.assertIsNone(report['counts']['libc_syscall_returns_completed'])
            self.assertEqual(report['counts']['hia_native_calls'], 0)
            if isinstance(failure, subprocess.TimeoutExpired):
                self.assertEqual(report['execution_boundary']['stdout']['hex'], b'{partial'.hex())
                self.assertEqual(report['execution_boundary']['stderr']['hex'], b'error\xff'.hex())

    def test_malformed_unsealed_and_exit_mismatch_reports_are_rejected(self):
        report = self.complete_report()
        sealed = reference.seal_report(report)
        unsealed = deepcopy(sealed)
        unsealed['report']['status'] = 'FAIL'
        inconsistent = deepcopy(report)
        inconsistent['counts']['successes'] += 1
        failures = ((b'not json', 0), (b'[]', 0), (b'{"report":null}', 0),
                    (reference.canonical_bytes(unsealed), 0),
                    (reference.canonical_bytes(reference.seal_report(inconsistent)), 0),
                    (reference.canonical_bytes(sealed), -9))
        for raw, returncode in failures:
            with patch.object(reference, 'source_identities', return_value=synthetic_sources()), \
                    patch.object(reference.subprocess, 'run', return_value=subprocess.CompletedProcess([], returncode, raw, b'kept')):
                received = reference.launch_reference()
            self.assertEqual(received['status'], 'FAIL')
            self.assertFalse(received['counts_complete'])
            self.assertIsNone(received['counts']['libc_syscall_returns_completed'])
            self.assertEqual(received['execution_boundary']['stdout']['hex'], raw.hex())

    def test_parent_rechecks_source_identity_and_preserves_valid_worker_failure(self):
        report = self.complete_report()
        raw = reference.canonical_bytes(reference.seal_report(report))
        with patch.object(reference, 'source_identities', side_effect=[synthetic_sources(), {}]), \
                patch.object(reference.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, raw, b'')):
            received = reference.launch_reference()
        self.assertFalse(received['counts_complete'])
        report = dict(reference.empty_report(), source_inputs_before=synthetic_sources())
        raw = reference.canonical_bytes(reference.seal_report(report))
        with patch.object(reference, 'source_identities', return_value=synthetic_sources()), \
                patch.object(reference.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, raw, b'worker failure')):
            received = reference.launch_reference()
        self.assertTrue(received['counts_complete'])
        self.assertEqual(received['counts']['libc_syscall_returns_completed'], 0)
        self.assertEqual(received['execution_boundary']['stdout']['hex'], raw.hex())


if __name__ == '__main__':
    unittest.main()
