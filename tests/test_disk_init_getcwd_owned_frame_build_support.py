"""Offline build/readback refusal tests; mocked compiler bytes are not native evidence."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_frame_build_support as support


class OwnedGetcwdBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binding = support.source_binding()
        cls.current_source = support.SOURCE.read_bytes()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='owned-getcwd-build-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / 'fixture-source.hepta'
        self.source.write_bytes(b'offline source fixture, never executed\n')
        self.compiler_directory = self.root / 'fixture-compiler'
        self.compiler_directory.mkdir()
        self.compiler = self.compiler_directory / 'compiler-rebuilt-2'
        self.compiler.write_bytes(b'offline compiler identity, never executed\n')
        self.object_bytes = b'\x7fELFoffline mocked output, not a native object'
        self.contract = {'records': list(range(20)), 'relocations': list(range(37)),
                         'offline_fixture_only': True}

    @contextmanager
    def fixture_environment(self):
        with mock.patch.multiple(support, ROOT=self.root, SOURCE=self.source,
                                 source_binding=mock.Mock(return_value={'offline_fixture_only': True}),
                                 source_paths=mock.Mock(return_value=[self.source]),
                                 inspect_object=mock.Mock(return_value=self.contract)), \
                mock.patch.object(support.compiler_support, 'validate_compiler',
                                  return_value={'offline_fixture_only': True}) as qualification, \
                mock.patch.object(support.subprocess, 'run') as compiler_run:
            compiler_run.return_value = subprocess.CompletedProcess(
                [str(self.compiler)], 0, self.object_bytes, b'fixture diagnostic\n')
            yield compiler_run, qualification

    def fixture_build(self):
        return support.build(self.root / 'build', self.compiler_directory)

    def read_compile_report(self, output):
        return json.loads((output / 'compile-report.json').read_bytes())

    def test_actual_source_and_abi_are_recomposed(self):
        self.assertEqual(self.binding['source'], support.identity(support.SOURCE))
        self.assertEqual(self.binding['abi'], support.identity(support.ABI))
        self.assertTrue(self.binding['complete_recomposition_byte_identical'])
        self.assertEqual(self.binding['expected_metadata_records'], 20)
        self.assertEqual(self.binding['expected_external_relocations'], 37)

    def test_import_types_and_predecessor_are_unchanged(self):
        self.assertEqual(len(support.IMPORTS), 19)
        self.assertEqual(sum(row[3] for row in support.IMPORTS.values()), 37)
        self.assertEqual(sum(row[3] for row in support.predecessor.IMPORTS.values()), 35)
        for name, signature in support.predecessor.IMPORTS.items():
            with self.subTest(provider=name):
                self.assertEqual(support.IMPORTS[name][:3], signature[:3])
                self.assertIsNot(support.IMPORTS[name][0], signature[0])
                self.assertEqual(support.IMPORTS[name][3] - signature[3],
                                 1 if name in support.EXTRA_CALLS else 0)
        self.assertEqual(support.EXPORTS, {support.author.EXPORT: ([7, 7, 7], 3, 30, 0)})

    def test_complete_source_and_compiler_closure_is_present(self):
        paths = support.source_paths()
        self.assertEqual(paths, sorted(set(paths)))
        self.assertTrue(set(support.predecessor.source_paths()).issubset(paths))
        self.assertTrue({support.SOURCE, support.ABI, Path(support.__file__).resolve(),
                         Path(support.author.__file__).resolve(),
                         support.compiler_support.LOCK}.issubset(paths))
        for path in paths:
            with self.subTest(path=str(path)):
                self.assertTrue(path.is_file())
                path.relative_to(support.ROOT)

    def test_extra_call_cannot_change_without_contract_change(self):
        self.source.write_bytes(self.current_source.replace(
            b'"function":"native_disk_init_usercopy_plan"',
            b'"function":"fixture_wrong_provider"', 1))
        with mock.patch.object(support, 'SOURCE', self.source):
            with self.assertRaisesRegex(ValueError, 'External call count differs'):
                support.source_binding()

    def test_ordinary_caller_cannot_acquire_raw_intrinsics(self):
        for token in (b'x86.cli', b'buffer.address', b'borrow.address'):
            with self.subTest(token=token):
                self.source.write_bytes(self.current_source + b'\n' + token)
                with mock.patch.object(support, 'SOURCE', self.source):
                    with self.assertRaisesRegex(ValueError, 'privileged intrinsic'):
                        support.source_binding()

    def test_real_object_parser_rejects_non_elf(self):
        with self.assertRaises((AssertionError, ValueError)):
            support.inspect_object(b'not an ELF object')

    def test_object_wrapper_enforces_full_metadata_and_call_counts(self):
        with mock.patch.object(support.object_contract, 'inspect_object',
                               return_value=self.contract) as inspect:
            self.assertEqual(support.inspect_object(self.object_bytes), self.contract)
            inspect.assert_called_once_with(self.object_bytes, imports=support.IMPORTS,
                                            exports=support.EXPORTS)
        for field, count in (('records', 19), ('records', 21),
                             ('relocations', 35), ('relocations', 38)):
            with self.subTest(field=field, count=count):
                changed = copy.deepcopy(self.contract)
                changed[field] = list(range(count))
                with mock.patch.object(support.object_contract, 'inspect_object', return_value=changed):
                    with self.assertRaises(ValueError):
                        support.inspect_object(self.object_bytes)

    def test_two_compiles_use_exact_input_and_empty_path(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            report = support.compile_source(output, self.compiler)
            self.assertEqual(compiler_run.call_count, 2)
            for call in compiler_run.call_args_list:
                self.assertEqual(call, mock.call([str(self.compiler)], input=self.source.read_bytes(),
                                                 capture_output=True, cwd=output,
                                                 env={'PATH': ''}, timeout=90))
            qualification.assert_not_called()
        self.assertEqual(report, self.read_compile_report(output))
        self.assertEqual(report['status'], 'COMPILED')
        self.assertEqual(report['identical_native_compiles'], 2)
        self.assertEqual((output / 'getcwd-owned-frame.o').read_bytes(), self.object_bytes)
        self.assertEqual((output / 'compile-1.stderr').read_bytes(), b'fixture diagnostic\n')

    def test_nonzero_exit_retains_output_and_never_retries(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            compiler_run.return_value = subprocess.CompletedProcess([], 2, b'partial', b'rejected\n')
            with self.assertRaisesRegex(ValueError, 'failed with exit 2'):
                support.compile_source(output, self.compiler)
            self.assertEqual(compiler_run.call_count, 1)
        report = self.read_compile_report(output)
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(report['runs'][0]['exit_code'], 2)
        self.assertEqual((output / 'compile-0.stdout').read_bytes(), b'partial')
        self.assertFalse((output / 'getcwd-owned-frame.o').exists())

    def test_zero_exit_without_elf_is_not_a_build(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            compiler_run.return_value = subprocess.CompletedProcess([], 0, b'', b'')
            with self.assertRaisesRegex(ValueError, 'did not produce an ELF'):
                support.compile_source(output, self.compiler)
            self.assertEqual(compiler_run.call_count, 1)
        self.assertEqual(self.read_compile_report(output)['status'], 'FAIL')

    def test_timeout_retains_partial_streams_without_relaunch(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            compiler_run.side_effect = subprocess.TimeoutExpired(
                [str(self.compiler)], 90, output=b'partial object', stderr=b'timeout diagnostic')
            with self.assertRaisesRegex(ValueError, 'timed out'):
                support.compile_source(output, self.compiler)
            self.assertEqual(compiler_run.call_count, 1)
        report = self.read_compile_report(output)
        self.assertIsNone(report['runs'][0]['exit_code'])
        self.assertTrue(report['runs'][0]['timed_out'])
        self.assertEqual((output / 'compile-0.stdout').read_bytes(), b'partial object')
        self.assertEqual((output / 'compile-0.stderr').read_bytes(), b'timeout diagnostic')
        self.assertEqual(report['status'], 'FAIL')

    def test_launch_error_keeps_failure_receipt(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            compiler_run.side_effect = OSError('offline fixture launch refusal')
            with self.assertRaisesRegex(OSError, 'launch refusal'):
                support.compile_source(output, self.compiler)
            self.assertEqual(compiler_run.call_count, 1)
        report = self.read_compile_report(output)
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(report['runs'], [])
        self.assertIn('launch refusal', report['error'])

    def test_different_outputs_cannot_publish_an_object(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            compiler_run.side_effect = [subprocess.CompletedProcess([], 0, self.object_bytes, b''),
                                       subprocess.CompletedProcess([], 0, self.object_bytes + b'changed', b'')]
            with self.assertRaisesRegex(ValueError, 'outputs differ'):
                support.compile_source(output, self.compiler)
            self.assertEqual(compiler_run.call_count, 2)
        self.assertFalse((output / 'getcwd-owned-frame.o').exists())
        self.assertEqual(len(self.read_compile_report(output)['runs']), 2)

    def test_object_contract_failure_is_retained(self):
        output = self.root / 'compile'
        with self.fixture_environment():
            support.inspect_object.side_effect = ValueError('fixture metadata mismatch')
            with self.assertRaisesRegex(ValueError, 'metadata mismatch'):
                support.compile_source(output, self.compiler)
        self.assertFalse((output / 'getcwd-owned-frame.o').exists())
        self.assertEqual(self.read_compile_report(output)['status'], 'FAIL')

    def test_source_change_during_compile_is_rejected(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            def changed_source(*args, **kwargs):
                self.source.write_bytes(b'changed during fixture compile')
                return subprocess.CompletedProcess([], 0, self.object_bytes, b'')
            compiler_run.side_effect = changed_source
            with self.assertRaisesRegex(ValueError, 'Candidate changed'):
                support.compile_source(output, self.compiler)
        self.assertEqual(self.read_compile_report(output)['status'], 'FAIL')

    def test_compiler_change_during_compile_is_rejected(self):
        output = self.root / 'compile'
        with self.fixture_environment() as (compiler_run, qualification):
            def changed_compiler(*args, **kwargs):
                self.compiler.write_bytes(b'changed compiler fixture')
                return subprocess.CompletedProcess([], 0, self.object_bytes, b'')
            compiler_run.side_effect = changed_compiler
            with self.assertRaisesRegex(ValueError, 'Compiler changed'):
                support.compile_source(output, self.compiler)
        self.assertEqual(self.read_compile_report(output)['status'], 'FAIL')

    def test_existing_compile_directory_is_not_overwritten(self):
        output = self.root / 'compile'
        output.mkdir()
        marker = output / 'original'
        marker.write_bytes(b'preserve')
        with self.fixture_environment() as (compiler_run, qualification):
            with self.assertRaises(FileExistsError):
                support.compile_source(output, self.compiler)
            compiler_run.assert_not_called()
        self.assertEqual(marker.read_bytes(), b'preserve')

    def test_unqualified_compiler_is_refused_before_execution(self):
        with self.fixture_environment() as (compiler_run, qualification):
            qualification.side_effect = ValueError('fixture unqualified compiler')
            with self.assertRaisesRegex(ValueError, 'unqualified compiler'):
                self.fixture_build()
            compiler_run.assert_not_called()
        report = json.loads((self.root / 'build/report.json').read_bytes())
        self.assertEqual(report['status'], 'FAIL')
        support.require_unexecuted_scope(report)
        self.assertFalse((self.root / 'build/objects').exists())

    def test_source_binding_failure_is_retained_without_compiler_use(self):
        with self.fixture_environment() as (compiler_run, qualification):
            support.source_binding.side_effect = ValueError('fixture binding failure')
            with self.assertRaisesRegex(ValueError, 'binding failure'):
                self.fixture_build()
            compiler_run.assert_not_called()
            qualification.assert_not_called()
        self.assertEqual(json.loads((self.root / 'build/report.json').read_bytes())['status'], 'FAIL')

    def test_build_and_readback_do_not_claim_candidate_execution(self):
        with self.fixture_environment() as (compiler_run, qualification):
            report = self.fixture_build()
            self.assertEqual(compiler_run.call_count, 2)
            compiler_run.reset_mock()
            self.assertEqual(support.verify(report), report)
            compiler_run.assert_not_called()
        self.assertEqual(report['status'], 'COMPILED')
        self.assertTrue(report['every_source_tool_compiler_and_object_reread'])
        support.require_unexecuted_scope(report)

    def test_existing_build_directory_is_not_overwritten(self):
        with self.fixture_environment() as (compiler_run, qualification):
            report = self.fixture_build()
            original = (self.root / 'build/report.json').read_bytes()
            compiler_run.reset_mock()
            with self.assertRaises(FileExistsError):
                self.fixture_build()
            compiler_run.assert_not_called()
        self.assertEqual((self.root / 'build/report.json').read_bytes(), original)
        self.assertEqual(json.loads(original), report)

    def test_execution_flags_cannot_be_promoted_by_readback(self):
        with self.fixture_environment() as (compiler_run, qualification):
            report = self.fixture_build()
            compiler_run.reset_mock()
            for name in ('runtime_qualified', 'native_prelink_gate',
                         'unified_mixed_profile_gate_claimed', 'default_runtime_integrated'):
                for value in (True, None, 0):
                    with self.subTest(field=name, value=value):
                        changed = copy.deepcopy(report)
                        changed[name] = value
                        with self.assertRaisesRegex(ValueError, 'Unsupported execution claim'):
                            support.verify(changed)
            compiler_run.assert_not_called()

    def test_execution_counts_and_acceptance_are_strict(self):
        with self.fixture_environment() as (compiler_run, qualification):
            report = self.fixture_build()
            for name in ('native_calls', 'actual_privileged_calls', 'guest_executions'):
                for value in (1, -1, False, None, '0'):
                    with self.subTest(field=name, value=value):
                        changed = copy.deepcopy(report)
                        changed[name] = value
                        with self.assertRaisesRegex(ValueError, 'Unsupported execution count'):
                            support.verify(changed)
            changed = copy.deepcopy(report)
            changed['full_linux_acceptance'] = 'PASS'
            with self.assertRaisesRegex(ValueError, 'Whole Linux acceptance differs'):
                support.verify(changed)

    def test_readback_rejects_missing_or_changed_source_closure(self):
        with self.fixture_environment():
            report = self.fixture_build()
            changed = copy.deepcopy(report)
            changed['source_inputs'].clear()
            with self.assertRaisesRegex(ValueError, 'Complete input closure differs'):
                support.verify(changed)
            captured = self.root / 'build/inputs/fixture-source.hepta'
            captured.write_bytes(b'changed snapshot')
            with self.assertRaisesRegex(ValueError, 'Captured input differs'):
                support.verify(report)

    def test_readback_rejects_current_source_changes(self):
        with self.fixture_environment():
            report = self.fixture_build()
            self.source.write_bytes(b'current source changed')
            with self.assertRaisesRegex(ValueError, 'Current input differs'):
                support.verify(report)

    def test_readback_rejects_compiler_replacement(self):
        with self.fixture_environment():
            report = self.fixture_build()
            self.compiler.write_bytes(b'compiler replacement')
            with self.assertRaisesRegex(ValueError, 'Native compiler identity differs'):
                support.verify(report)

    def test_readback_rechecks_compiler_qualification(self):
        with self.fixture_environment() as (compiler_run, qualification):
            report = self.fixture_build()
            qualification.return_value = {'offline_fixture_changed': True}
            with self.assertRaisesRegex(ValueError, 'compiler qualification differs'):
                support.verify(report)

    def test_readback_rejects_changed_object(self):
        with self.fixture_environment():
            report = self.fixture_build()
            (self.root / 'build/objects/getcwd-owned-frame.o').write_bytes(b'changed object')
            with self.assertRaisesRegex(ValueError, 'Native caller object differs'):
                support.verify(report)

    def test_readback_rejects_changed_original_receipt(self):
        with self.fixture_environment():
            report = self.fixture_build()
            support.write_json(self.root / 'build/objects/compile-report.json', {})
            with self.assertRaisesRegex(ValueError, 'Original compile receipt differs'):
                support.verify(report)

    def test_readback_rejects_changed_original_streams(self):
        with self.fixture_environment():
            report = self.fixture_build()
            for name in ('compile-0.stdout', 'compile-1.stderr'):
                with self.subTest(stream=name):
                    path = self.root / 'build/objects' / name
                    original = path.read_bytes()
                    path.write_bytes(b'changed retained stream')
                    with self.assertRaisesRegex(ValueError, 'Original compiler output differs'):
                        support.verify(report)
                    path.write_bytes(original)

    def test_readback_rejects_mutated_invocation_or_execution_count(self):
        with self.fixture_environment():
            report = self.fixture_build()
            receipt_path = self.root / 'build/objects/compile-report.json'
            for field, value in (('command', ['unqualified']), ('cwd', '/wrong-directory'),
                                 ('environment', {'PATH': '/usr/bin'}), ('timeout_seconds', 1),
                                 ('exit_code', 2), ('timed_out', True), ('index', 9)):
                with self.subTest(field=field):
                    changed = copy.deepcopy(report)
                    changed['compile']['runs'][0][field] = value
                    support.write_json(receipt_path, changed['compile'])
                    with self.assertRaisesRegex(ValueError, 'compiler invocation differs'):
                        support.verify(changed)
            for name in ('native_calls', 'actual_privileged_calls', 'guest_executions'):
                changed = copy.deepcopy(report)
                changed['compile'][name] = False
                support.write_json(receipt_path, changed['compile'])
                with self.assertRaisesRegex(ValueError, 'Compile receipt claims execution'):
                    support.verify(changed)

    def test_cli_help_and_missing_arguments_are_isolated(self):
        entry = str(Path(support.__file__).resolve())
        for arguments, expected in ((['--help'], 0), ([], 2),
                                    (['--output', str(self.root / 'unused')], 2),
                                    (['--verify-report', '/not-read', '--output', '/not-created'], 2)):
            with self.subTest(arguments=arguments):
                process = subprocess.run([sys.executable, '-I', '-S', '-B', entry, *arguments],
                                         capture_output=True, cwd=self.root, timeout=30)
                self.assertEqual(process.returncode, expected, process.stderr.decode())
        self.assertFalse((self.root / 'unused').exists())

    def test_cli_rejects_optimized_assertion_bypass(self):
        process = subprocess.run([sys.executable, '-I', '-S', '-B', '-O',
                                  str(Path(support.__file__).resolve()), '--help'],
                                 capture_output=True, cwd=self.root, timeout=30)
        self.assertNotEqual(process.returncode, 0)
        self.assertIn(b'requires Python assertions', process.stderr)

    def test_readback_rejects_failed_and_unrecognized_reports(self):
        for report in ({}, {'schema': support.SCHEMA, 'status': 'FAIL'},
                       {'schema': 'unrecognized', 'status': 'COMPILED'}):
            with self.subTest(report=report):
                with self.assertRaisesRegex(ValueError, 'completed owned getcwd compile report'):
                    support.verify(report)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OwnedGetcwdBuildTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps(dict(status='PASS' if result.wasSuccessful() else 'FAIL', tests=result.testsRun,
                          failures=len(result.failures), errors=len(result.errors),
                          mocked_compiler_bytes_are_not_native_evidence=True,
                          native_compiler_invocations=0, native_calls=0,
                          actual_privileged_calls=0, guest_executions=0), sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(main())
