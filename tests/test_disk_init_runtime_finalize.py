"""Finalization contract tests with mocked readback and no native or guest work."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import finalize_disk_init_runtime as finalizer


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def file_identity(path):
    raw = path.read_bytes()
    return dict(path=str(path.resolve()), bytes=len(raw), sha256=sha256(raw))


class RuntimeFinalizationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='hepta-runtime-finalize-unit-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.output = self.root / 'runtime101'
        self.output.mkdir()
        self.original_path = self.output / 'report.json'
        self.output_report = self.output / 'report-finalized.json'
        self.manifest_path = self.output / 'artifact-manifest.json'
        self.source = self.root / 'source.fixture'
        self.tool = self.root / 'tool.fixture'
        self.image = self.output / 'kernel.fixture'
        self.proof = self.output / 'callback_finish_stack_proof.json'
        self.source.write_bytes(b'mocked source input\n')
        self.tool.write_bytes(b'mocked tool input\n')
        self.image.write_bytes(b'mocked kernel image\n')
        self.proof.write_bytes(b'{"fixture": "callback finish proof"}\n')
        self.protected_bytes = {
            path: path.read_bytes()
            for path in (self.source, self.tool, self.image, self.proof)
        }
        self.original = dict(
            schema='heptakernel.disk-init-runtime-build.v1',
            status='FAIL',
            error="OSError(122, 'Disk quota exceeded')",
            output=str(self.output),
            runtime_qualified=False,
            full_linux_acceptance='HOLD',
            native_linked_object_count=101,
            image_frozen_monotonic_ns=123456789,
            native=dict(linked_object_count=101, fixture=dict(labels=['native fixture'])),
            executable=dict(image=file_identity(self.image)),
            source_inputs={'source.fixture': file_identity(self.source)},
            tools={'fixture-tool': file_identity(self.tool)},
            physical_binding=dict(fixture=['physical binding']),
            native_callback_dispatch_binding=dict(fixture=['dispatch binding']),
            boot_stack_proof=dict(fixture='boot proof'),
            fault_stack_proof=dict(fixture='fault proof'),
            syscall_exit_stack_proof=dict(fixture='syscall exit proof'),
            callback_finish_stack_proof=dict(fixture='callback finish proof'),
            callback_finish_stack_proof_file=file_identity(self.proof),
            extra_metadata=dict(labels=['preserved fixture', '\u03c0']),
        )
        self.save_original(self.original)
        self.manifest_raw = b'{}\n'
        self.manifest_result = dict(
            path=str(self.manifest_path), sha256=sha256(self.manifest_raw),
            files=0, all_artifacts_reread=True,
        )
        self.verify = self.patch(finalizer.runtime, 'verify_runtime',
                                 side_effect=lambda candidate: candidate)
        self.manifest = self.patch(finalizer.runtime, 'artifact_manifest',
                                   side_effect=self.write_manifest)
        self.build = self.patch(finalizer.runtime, 'build',
                                side_effect=AssertionError('unit test attempted a native build'))
        self.addCleanup(self.build.assert_not_called)

    def patch(self, target, name, **options):
        patcher = mock.patch.object(target, name, **options)
        patched = patcher.start()
        self.addCleanup(patcher.stop)
        return patched

    def save_original(self, report):
        self.original_raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
        self.original_path.write_bytes(self.original_raw)
        self.expected_sha256 = sha256(self.original_raw)

    def write_manifest(self, output):
        self.assertEqual(Path(output), self.output)
        self.manifest_path.write_bytes(self.manifest_raw)
        return self.manifest_result

    def finalize(self, **overrides):
        arguments = dict(runtime_report=self.original_path,
                         expected_sha256=self.expected_sha256,
                         output_report=self.output_report)
        arguments.update(overrides)
        return finalizer.finalize(**arguments)

    def assert_rejected(self, error_type=ValueError, **overrides):
        destination = Path(overrides.get('output_report', self.output_report))
        existed = destination.exists() or destination.is_symlink()
        with self.assertRaises(error_type):
            self.finalize(**overrides)
        self.assertEqual(self.original_path.read_bytes(), self.original_raw)
        self.verify.assert_not_called()
        self.manifest.assert_not_called()
        if not existed:
            self.assertFalse(destination.exists())
            self.assertFalse(destination.is_symlink())

    def assert_no_publication(self, original_raw=None):
        self.assertFalse(self.output_report.exists())
        self.assertFalse(self.output_report.is_symlink())
        expected = self.original_raw if original_raw is None else original_raw
        self.assertEqual(self.original_path.read_bytes(), expected)
        self.assertEqual(list(self.output.glob('.runtime-finalization-*.tmp')), [])

    def test_verifies_building_then_creates_manifest_then_verifies_built_before_publication(self):
        events = []
        candidates = []

        def verify(candidate):
            events.append(('verify', candidate['status']))
            candidates.append(candidate)
            self.assert_no_publication()
            self.assertNotIn('error', candidate)
            self.assertIs(candidate['runtime_qualified'], False)
            self.assertEqual(candidate['full_linux_acceptance'], 'HOLD')
            if candidate['status'] == 'BUILDING':
                self.assertNotIn('artifact_manifest', candidate)
                self.assertNotIn('all_sources_and_tools_reread', candidate)
            else:
                self.assertEqual(candidate['artifact_manifest'], self.manifest_result)
                self.assertIs(candidate['all_sources_and_tools_reread'], True)
            return candidate

        def manifest(output):
            events.append(('manifest', None))
            self.assertEqual(candidates[0]['status'], 'BUILDING')
            self.assert_no_publication()
            return self.write_manifest(output)

        self.verify.side_effect = verify
        self.manifest.side_effect = manifest
        result = self.finalize()
        self.assertEqual(events, [('verify', 'BUILDING'), ('manifest', None),
                                  ('verify', 'BUILT')])
        self.assertEqual(self.verify.call_count, 2)
        self.manifest.assert_called_once_with(self.output)
        self.assertIs(candidates[0], result)
        self.assertIs(candidates[1], result)
        self.assertEqual(json.loads(self.output_report.read_bytes()), result)
        self.assertEqual(self.original_path.read_bytes(), self.original_raw)

    def test_deep_copies_original_fields_and_preserves_source_tool_kernel_and_proof_bytes(self):
        before = copy.deepcopy(self.original)
        with mock.patch.object(finalizer.json, 'loads', return_value=self.original):
            result = self.finalize()
        self.assertEqual(self.original, before)
        for key, value in before.items():
            if key not in ('status', 'error'):
                with self.subTest(field=key):
                    self.assertEqual(result[key], value)
        self.assertEqual(result['status'], 'BUILT')
        self.assertNotIn('error', result)
        self.assertIsNot(result['native'], self.original['native'])
        self.assertIsNot(result['native']['fixture'], self.original['native']['fixture'])
        result['native']['fixture']['labels'].append('returned candidate only')
        self.assertEqual(self.original, before)
        self.assertEqual(self.original_path.read_bytes(), self.original_raw)
        for path, raw in self.protected_bytes.items():
            self.assertEqual(path.read_bytes(), raw)

    def test_records_exact_original_failure_and_finalizer_source_provenance(self):
        result = self.finalize()
        recovery = result['finalization_recovery']
        self.assertEqual(recovery, dict(
            schema='heptakernel.disk-init-runtime-finalization.v1',
            original_failed_report=dict(
                path=str(self.original_path), bytes=len(self.original_raw),
                sha256=self.expected_sha256, error=self.original['error']),
            finalizer=file_identity(Path(finalizer.__file__).resolve()),
            original_failure_preserved=True,
            full_verification_repeated=True,
            rebuilt_objects=0,
            guest_executions=0,
        ))
        self.assertIs(recovery['original_failure_preserved'], True)
        self.assertIs(recovery['full_verification_repeated'], True)
        self.assertIs(type(recovery['rebuilt_objects']), int)
        self.assertIs(type(recovery['guest_executions']), int)
        self.assertEqual(json.loads(self.original_path.read_bytes())['status'], 'FAIL')

    def test_requires_digest_of_complete_raw_bytes_including_json_whitespace(self):
        canonical = json.dumps(self.original, sort_keys=True).encode()
        self.original_raw = b'\n\t' + canonical + b'\n \t'
        self.original_path.write_bytes(self.original_raw)
        self.expected_sha256 = sha256(self.original_raw)
        self.assert_rejected(expected_sha256=sha256(canonical))
        result = self.finalize(runtime_report=str(self.original_path),
                               output_report=str(self.output_report))
        identity = result['finalization_recovery']['original_failed_report']
        self.assertEqual(identity['sha256'], sha256(self.original_raw))
        self.assertEqual(identity['bytes'], len(self.original_raw))
        self.assertEqual(self.original_path.read_bytes(), self.original_raw)

    def test_rejects_missing_malformed_truncated_or_incorrect_expected_sha256(self):
        for digest in (None, b'0' * 64, '', '0' * 63, '0' * 65, 'g' * 64,
                       'A' * 64, '0' * 64, self.expected_sha256[:-1]):
            with self.subTest(digest=digest):
                self.assert_rejected(expected_sha256=digest)

    def test_rejects_unexpected_schema_status_or_failure_error(self):
        cases = {
            'schema': ('heptakernel.disk-init-runtime-build.v2', '', None),
            'status': ('BUILDING', 'BUILT', 'PASS', 'fail', None),
            'error': ("OSError(28, 'No space left on device')", 'Disk quota exceeded',
                      self.original['error'] + '\n', '', None),
        }
        for field, values in cases.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    report = copy.deepcopy(self.original)
                    report[field] = value
                    self.save_original(report)
                    self.assert_rejected()

    def test_rejects_invalid_qualification_acceptance_or_native_object_count(self):
        cases = {
            'runtime_qualified': (True, 0, None, 'False'),
            'full_linux_acceptance': ('PASS', 'BUILT', 'hold', False, None),
            'native_linked_object_count': (100, 102, True, False, 101.0, '101', None),
        }
        for field, values in cases.items():
            for value in values:
                with self.subTest(field=field, value=repr(value)):
                    report = copy.deepcopy(self.original)
                    report[field] = value
                    self.save_original(report)
                    self.assert_rejected()

    def test_requires_a_positive_exact_integer_image_frozen_timestamp(self):
        for value in (0, -1, True, False, 1.0, '1', None):
            with self.subTest(value=repr(value)):
                report = copy.deepcopy(self.original)
                report['image_frozen_monotonic_ns'] = value
                self.save_original(report)
                self.assert_rejected()

    def test_rejects_each_missing_required_report_field(self):
        fields = (
            'schema', 'status', 'error', 'output', 'runtime_qualified',
            'full_linux_acceptance', 'native_linked_object_count',
            'image_frozen_monotonic_ns', 'native', 'executable', 'source_inputs',
            'tools', 'physical_binding', 'native_callback_dispatch_binding',
            'boot_stack_proof', 'fault_stack_proof', 'syscall_exit_stack_proof',
            'callback_finish_stack_proof', 'callback_finish_stack_proof_file',
        )
        for field in fields:
            with self.subTest(field=field):
                report = copy.deepcopy(self.original)
                del report[field]
                self.save_original(report)
                self.assert_rejected()

    def test_rejects_preexisting_completion_or_recovery_fields_even_if_false_or_empty(self):
        for field in ('artifact_manifest', 'all_sources_and_tools_reread',
                      'finalization_recovery'):
            for value in (False, None, {}):
                with self.subTest(field=field, value=value):
                    report = copy.deepcopy(self.original)
                    report[field] = value
                    self.save_original(report)
                    self.assert_rejected()

    def test_rejects_invalid_json_and_non_object_reports(self):
        for raw in (b'{', b'[]', b'null', b'"report"', b'101'):
            with self.subTest(raw=raw):
                self.original_raw = raw
                self.original_path.write_bytes(raw)
                self.expected_sha256 = sha256(raw)
                expected = json.JSONDecodeError if raw == b'{' else ValueError
                self.assert_rejected(error_type=expected)

    def test_rejects_original_path_and_both_reserved_output_filenames(self):
        self.original_path = self.original_path.rename(self.output / 'failed-build.json')
        for destination in (self.original_path, self.output / 'report.json', self.manifest_path):
            with self.subTest(destination=destination.name):
                self.assert_rejected(output_report=destination)

    def test_rejects_existing_destination_file_or_directory_without_overwriting(self):
        existing = b'existing report must remain byte-for-byte unchanged\n'
        self.output_report.write_bytes(existing)
        self.assert_rejected()
        self.assertEqual(self.output_report.read_bytes(), existing)
        self.output_report.unlink()
        self.output_report.mkdir()
        sentinel = self.output_report / 'keep.fixture'
        sentinel.write_bytes(existing)
        self.assert_rejected()
        self.assertEqual(sentinel.read_bytes(), existing)

    def test_rejects_destination_outside_the_original_resolved_output_directory(self):
        nested = self.output / 'nested'
        nested.mkdir()
        for directory in (self.root, nested):
            with self.subTest(directory=directory):
                self.assert_rejected(output_report=directory / 'finalized.json')

    def test_rejects_original_report_outside_its_recorded_output_directory(self):
        other = self.root / 'other-output'
        other.mkdir()
        report = copy.deepcopy(self.original)
        report['output'] = str(other)
        self.save_original(report)
        self.assert_rejected()

    def test_rejects_missing_or_directory_original_report(self):
        for path in (self.output / 'missing.json', self.output):
            with self.subTest(path=path):
                self.assert_rejected(runtime_report=path)

    def test_rejects_report_and_destination_symlinks_including_dangling_links(self):
        original_alias = self.output / 'original-alias.json'
        original_alias.symlink_to(self.original_path)
        self.assert_rejected(runtime_report=original_alias)
        self.assertTrue(original_alias.is_symlink())
        target = self.root / 'untouched.fixture'
        target.write_bytes(b'untouched symlink target\n')
        for target_path in (target, self.root / 'missing-target'):
            with self.subTest(target=target_path):
                self.output_report.symlink_to(target_path)
                self.assert_rejected()
                self.assertTrue(self.output_report.is_symlink())
                self.assertEqual(self.output_report.readlink(), target_path)
                self.output_report.unlink()
        self.assertEqual(target.read_bytes(), b'untouched symlink target\n')

    def test_rejects_symlink_ancestors_for_original_destination_and_recorded_output(self):
        alias = self.root / 'workspace-alias'
        alias.symlink_to(self.root, target_is_directory=True)
        aliased_output = alias / self.output.name
        self.assert_rejected(runtime_report=aliased_output / self.original_path.name)
        self.assert_rejected(output_report=aliased_output / self.output_report.name)
        report = copy.deepcopy(self.original)
        report['output'] = str(aliased_output)
        self.save_original(report)
        self.assert_rejected()

    def test_rejects_existing_root_manifest_file_directory_or_dangling_symlink(self):
        self.manifest_path.write_bytes(b'existing manifest\n')
        self.assert_rejected()
        self.assertEqual(self.manifest_path.read_bytes(), b'existing manifest\n')
        self.manifest_path.unlink()
        self.manifest_path.mkdir()
        self.assert_rejected()
        self.assertTrue(self.manifest_path.is_dir())
        self.manifest_path.rmdir()
        self.manifest_path.symlink_to(self.root / 'missing-manifest')
        self.assert_rejected()
        self.assertTrue(self.manifest_path.is_symlink())

    def test_first_verifier_source_digest_failure_propagates_without_manifest_or_publication(self):
        error = AssertionError('mocked runtime source digest drift')

        def verify(candidate):
            self.source.write_bytes(b'changed synthetic source\n')
            recorded = candidate['source_inputs']['source.fixture']['sha256']
            self.assertNotEqual(sha256(self.source.read_bytes()), recorded)
            raise error

        self.verify.side_effect = verify
        with self.assertRaises(AssertionError) as caught:
            self.finalize()
        self.assertIs(caught.exception, error)
        self.verify.assert_called_once()
        self.manifest.assert_not_called()
        self.assertFalse(self.manifest_path.exists())
        self.assert_no_publication()
        self.assertEqual(self.source.read_bytes(), b'changed synthetic source\n')

    def test_manifest_failure_propagates_without_second_verification_or_publication(self):
        error = OSError(122, 'mocked manifest quota failure')
        self.manifest.side_effect = error
        with self.assertRaises(OSError) as caught:
            self.finalize()
        self.assertIs(caught.exception, error)
        self.verify.assert_called_once()
        self.assertEqual(self.verify.call_args.args[0]['status'], 'BUILDING')
        self.manifest.assert_called_once_with(self.output)
        self.assert_no_publication()

    def test_second_verifier_failure_propagates_without_publication(self):
        error = RuntimeError('mocked BUILT readback failure')
        self.verify.side_effect = [None, error]
        with self.assertRaises(RuntimeError) as caught:
            self.finalize()
        self.assertIs(caught.exception, error)
        self.assertEqual(self.verify.call_count, 2)
        self.assertEqual(self.verify.call_args.args[0]['status'], 'BUILT')
        self.manifest.assert_called_once_with(self.output)
        self.assert_no_publication()

    def test_rejects_finalizer_source_digest_drift_during_either_verification(self):
        identity = file_identity(Path(finalizer.__file__).resolve())
        changed = dict(identity, sha256='0' * 64)
        for phase in ('BUILDING', 'BUILT'):
            with self.subTest(phase=phase):
                self.verify.reset_mock()
                self.manifest.reset_mock()
                self.manifest_path.unlink(missing_ok=True)
                with mock.patch.object(finalizer, 'identity', return_value=identity) as read_identity:
                    def verify(candidate):
                        if candidate['status'] == phase:
                            read_identity.return_value = changed
                        return candidate

                    self.verify.side_effect = verify
                    with self.assertRaises(ValueError):
                        self.finalize()
                self.assertEqual(self.verify.call_count, 1 if phase == 'BUILDING' else 2)
                self.assertEqual(self.manifest.call_count, 0 if phase == 'BUILDING' else 1)
                self.assert_no_publication()

    def test_rejects_original_report_byte_drift_during_either_verification(self):
        changed_raw = self.original_raw + b' \n'
        for phase in ('BUILDING', 'BUILT'):
            with self.subTest(phase=phase):
                self.original_path.write_bytes(self.original_raw)
                self.manifest_path.unlink(missing_ok=True)
                self.verify.reset_mock()
                self.manifest.reset_mock()

                def verify(candidate):
                    if candidate['status'] == phase:
                        self.original_path.write_bytes(changed_raw)
                    return candidate

                self.verify.side_effect = verify
                with self.assertRaises(ValueError):
                    self.finalize()
                self.assertEqual(self.verify.call_count, 1 if phase == 'BUILDING' else 2)
                self.assertEqual(self.manifest.call_count, 0 if phase == 'BUILDING' else 1)
                self.assert_no_publication(original_raw=changed_raw)

    def test_rechecks_original_bytes_after_staging_and_before_atomic_publication(self):
        changed_raw = self.original_raw + b'\t'
        real_fsync = finalizer.os.fsync

        def change_original(descriptor):
            real_fsync(descriptor)
            self.original_path.write_bytes(changed_raw)

        with mock.patch.object(finalizer.os, 'fsync', side_effect=change_original), \
             mock.patch.object(finalizer.os, 'link', wraps=finalizer.os.link) as link:
            with self.assertRaises(ValueError):
                self.finalize()
            link.assert_not_called()
        self.assertEqual(self.verify.call_count, 2)
        self.manifest.assert_called_once_with(self.output)
        self.assert_no_publication(original_raw=changed_raw)

    def test_rejects_root_manifest_appearing_during_first_verification(self):
        existing = b'concurrently created manifest\n'

        def verify(candidate):
            self.manifest_path.write_bytes(existing)
            return candidate

        self.verify.side_effect = verify
        with self.assertRaises(ValueError):
            self.finalize()
        self.verify.assert_called_once()
        self.manifest.assert_not_called()
        self.assertEqual(self.manifest_path.read_bytes(), existing)
        self.assert_no_publication()

    def test_atomically_links_complete_verified_json_and_fsyncs_file_and_directory(self):
        real_link = finalizer.os.link
        real_fsync = finalizer.os.fsync
        events = []

        def fsync(descriptor):
            events.append('fsync')
            return real_fsync(descriptor)

        def link(source, destination, **options):
            events.append('link')
            self.assertEqual(self.verify.call_count, 2)
            self.assertEqual(self.manifest.call_count, 1)
            self.assertFalse(self.output_report.exists())
            self.assertEqual(Path(source).parent, self.output)
            self.assertEqual(Path(destination), self.output_report)
            self.assertEqual(json.loads(Path(source).read_bytes()), self.verify.call_args.args[0])
            self.assertEqual(self.original_path.read_bytes(), self.original_raw)
            return real_link(source, destination, **options)

        with mock.patch.object(finalizer.os, 'link', side_effect=link) as publication, \
             mock.patch.object(finalizer.os, 'fsync', side_effect=fsync):
            result = self.finalize()
        publication.assert_called_once()
        self.assertEqual(events, ['fsync', 'link', 'fsync'])
        self.assertEqual(json.loads(self.output_report.read_bytes()), result)
        self.assertFalse(self.output_report.is_symlink())
        self.assertEqual(list(self.output.glob('.runtime-finalization-*.tmp')), [])

    def test_atomic_create_only_publication_preserves_a_concurrently_created_destination(self):
        real_link = finalizer.os.link
        existing = b'concurrent publisher owns this destination\n'

        def race(source, destination, **options):
            self.output_report.write_bytes(existing)
            return real_link(source, destination, **options)

        with mock.patch.object(finalizer.os, 'link', side_effect=race):
            with self.assertRaises(FileExistsError):
                self.finalize()
        self.assertEqual(self.output_report.read_bytes(), existing)
        self.assertEqual(self.original_path.read_bytes(), self.original_raw)
        self.assertEqual(self.verify.call_count, 2)
        self.manifest.assert_called_once_with(self.output)
        self.assertEqual(list(self.output.glob('.runtime-finalization-*.tmp')), [])

    def test_publication_io_failures_before_link_leave_no_report_or_staging_file(self):
        for operation in ('fsync', 'link'):
            with self.subTest(operation=operation):
                self.manifest_path.unlink(missing_ok=True)
                self.verify.reset_mock()
                self.manifest.reset_mock()
                error = OSError('mocked publication failure')
                with mock.patch.object(finalizer.os, operation, side_effect=error):
                    with self.assertRaises(OSError) as caught:
                        self.finalize()
                self.assertIs(caught.exception, error)
                self.assertEqual(self.verify.call_count, 2)
                self.manifest.assert_called_once_with(self.output)
                self.assert_no_publication()

    def test_cli_help_lists_required_arguments_without_building_or_publishing(self):
        completed = subprocess.run(
            [sys.executable, '-B', str(Path(finalizer.__file__).resolve()), '--help'],
            cwd=self.root, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        for option in ('--runtime-report', '--expected-sha256', '--output-report'):
            self.assertIn(option, completed.stdout)
        self.verify.assert_not_called()
        self.manifest.assert_not_called()
        self.assertFalse(self.manifest_path.exists())
        self.assert_no_publication()


if __name__ == '__main__':
    unittest.main()
