#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic boundary checks for preparation, with no kernel or guest credit."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import qualify_disk_init_wait4_nochild_tools as subject


class ToolPreparationBoundaries(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='heptakernel-wait4-preparation-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.payload = self.root / 'runtime'; self.payload.mkdir()
        self.file = self.payload / 'lib/tool'; self.file.parent.mkdir()
        self.file.write_bytes(b'synthetic payload'); self.file.chmod(0o755)
        self.row = dict(path='lib/tool', bytes=self.file.stat().st_size,
                        sha256=hashlib.sha256(self.file.read_bytes()).hexdigest(), mode=0o755)

    def test_complete_payload_identity(self):
        self.assertEqual(subject.verify_payload(self.payload, [self.row], 1),
                         [subject.identity(self.file)])

    def test_missing_file_is_refused(self):
        self.file.unlink()
        with self.assertRaises(FileNotFoundError):
            subject.verify_payload(self.payload, [self.row], 1)

    def test_count_cannot_be_filtered(self):
        with self.assertRaisesRegex(ValueError, 'count'):
            subject.verify_payload(self.payload, [], 1)

    def test_duplicate_inventory_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            subject.verify_payload(self.payload, [self.row, self.row], 2)

    def test_same_length_changed_bytes_are_refused(self):
        self.file.write_bytes(b'X' * self.row['bytes'])
        with self.assertRaisesRegex(ValueError, 'bytes changed'):
            subject.verify_payload(self.payload, [self.row], 1)

    def test_missing_executable_mode_is_refused(self):
        self.file.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'mode changed'):
            subject.verify_payload(self.payload, [self.row], 1)

    def test_boolean_size_is_not_an_integer_receipt(self):
        self.file.write_bytes(b'x')
        row = dict(self.row, bytes=True, sha256=hashlib.sha256(b'x').hexdigest())
        with self.assertRaisesRegex(ValueError, 'bytes changed'):
            subject.verify_payload(self.payload, [row], 1)

    def test_path_aliases_and_parent_traversal_are_refused(self):
        for value in ('../runtime/lib/tool', '/lib/tool', 'lib//tool', './lib/tool', 'lib/./tool', 'lib/../lib/tool'):
            with self.subTest(path=value), self.assertRaisesRegex(ValueError, 'Noncanonical'):
                subject.captured_path(self.payload, value)

    def test_symlink_file_is_refused(self):
        (self.payload / 'alias').symlink_to('lib/tool')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            subject.captured_path(self.payload, 'alias')

    def test_symlink_parent_is_refused(self):
        (self.payload / 'alias').symlink_to('lib', target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            subject.captured_path(self.payload, 'alias/tool')

    def test_symlink_escape_is_refused(self):
        other = self.root / 'outside'; other.write_bytes(b'outside')
        (self.payload / 'alias').symlink_to(other)
        with self.assertRaisesRegex(ValueError, 'escaped'):
            subject.captured_path(self.payload, 'alias')

    def test_ldd_captures_library_and_loader(self):
        value = ' linux-vdso.so.1 (0x000abc)\n libc.so.6 => /lib/libc.so.6 (0x00123)\n /lib64/ld.so (0x00456)\n'
        self.assertEqual(subject.ldd_paths(value), [Path('/lib/libc.so.6'), Path('/lib64/ld.so')])

    def test_ldd_missing_dependency_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'unresolved'):
            subject.ldd_paths('liba.so => not found\n/lib64/ld.so (0x001)\n')

    def test_ldd_unknown_rows_cannot_be_ignored(self):
        with self.assertRaisesRegex(ValueError, 'Unrecognized'):
            subject.ldd_paths('/lib64/ld.so (0x001)\nunexpected dependency format\n')

    def test_ldd_empty_or_static_input_is_refused(self):
        for value in ('', 'linux-vdso.so.1 (0x001)\n', 'statically linked\n'):
            with self.subTest(output=value), self.assertRaises(ValueError):
                subject.ldd_paths(value)

    def test_loader_injection_and_locale_are_removed(self):
        with patch.dict(os.environ, {'LD_PRELOAD': 'not-a-library', 'LD_LIBRARY_PATH': '/unqualified',
                                     'LC_ALL': 'unqualified', 'MKE2FS_CONFIG': '/unqualified'}):
            result = subject.clean_environment()
        self.assertFalse(any(key.startswith('LD_') for key in result))
        self.assertEqual(result['LC_ALL'], 'C')
        self.assertEqual(result['MKE2FS_CONFIG'], '/dev/null')

    def test_failed_real_process_preserves_both_streams(self):
        journal = []
        with self.assertRaisesRegex(ValueError, 'command failed'):
            subject.command(self.root, journal, 'controlled-failure',
                            [sys.executable, '-I', '-S', '-B', '-c',
                             'import sys; print("out"); print("err",file=sys.stderr); sys.exit(7)'])
        self.assertEqual(journal[0]['returncode'], 7)
        self.assertFalse(journal[0]['timed_out'])
        self.assertEqual(Path(journal[0]['stdout']['path']).read_text(), 'out\n')
        self.assertEqual(Path(journal[0]['stderr']['path']).read_text(), 'err\n')
        self.assertEqual(json.loads((self.root / 'commands.json').read_bytes()), journal)

    def test_real_timeout_preserves_partial_output(self):
        journal = []
        with self.assertRaisesRegex(ValueError, 'command failed'):
            subject.command(self.root, journal, 'controlled-timeout',
                            [sys.executable, '-I', '-S', '-B', '-c',
                             'import time; print("started",flush=True); time.sleep(10)'], timeout=0.3)
        self.assertTrue(journal[0]['timed_out'])
        self.assertIsNone(journal[0]['returncode'])
        self.assertEqual(Path(journal[0]['stdout']['path']).read_text(), 'started\n')

    def test_duplicate_journal_labels_cannot_overwrite_streams(self):
        journal = []
        arguments = [sys.executable, '-I', '-S', '-B', '-c', 'print("first")']
        subject.command(self.root, journal, 'once', arguments)
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            subject.command(self.root, journal, 'once', arguments)
        self.assertEqual((self.root / 'once.stdout').read_text(), 'first\n')

    def test_missing_capture_leaves_failure_and_no_success(self):
        args = type('Arguments', (), dict(output=self.root / 'out',
                    qemu_runtime=self.root / 'missing', qemu_receipt=self.root / 'missing-receipt'))()
        with self.assertRaises(FileNotFoundError):
            subject.qualify(args)
        report = json.loads((args.output / 'report.json').read_bytes())
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(report['guest_executions'], 0)
        self.assertFalse(report['default_runtime_integrated'])

    def test_output_reuse_is_refused_before_overwriting(self):
        output = self.root / 'out'; output.mkdir()
        saved = output / 'report.json'; saved.write_text('existing evidence\n')
        args = type('Arguments', (), dict(output=output))()
        with self.assertRaises(FileExistsError):
            subject.qualify(args)
        self.assertEqual(saved.read_text(), 'existing evidence\n')

    def test_launch_error_has_a_durable_command_record(self):
        journal = []
        with self.assertRaisesRegex(ValueError, 'command failed'):
            subject.command(self.root, journal, 'missing-executable', [self.root / 'missing'])
        self.assertIsNone(journal[0]['returncode'])
        self.assertIn('FileNotFoundError', Path(journal[0]['stderr']['path']).read_text())
        self.assertEqual(json.loads((self.root / 'commands.json').read_bytes()), journal)

    def capture_receipt(self):
        return dict(status='PASS', files=169, qemu_sha256=subject.QEMU_SHA,
                    guest_executions=0, manifest_sha256='synthetic-manifest')

    def test_package_capture_receipt_uses_exact_manifest(self):
        row = self.capture_receipt()
        self.assertEqual(subject.qemu_receipt_binding(row, {'sha256': 'synthetic-manifest'}, []),
                         'current-package-capture')
        with self.assertRaisesRegex(ValueError, 'capture receipt differs'):
            subject.qemu_receipt_binding(row, {'sha256': 'changed'}, [])

    def test_capture_boolean_guest_counter_is_refused(self):
        row = dict(self.capture_receipt(), guest_executions=False)
        with self.assertRaisesRegex(ValueError, 'capture receipt differs'):
            subject.qemu_receipt_binding(row, {'sha256': 'synthetic-manifest'}, [])

    def test_incomplete_capture_receipt_is_refused(self):
        row = dict(self.capture_receipt(), files=168)
        with self.assertRaisesRegex(ValueError, 'capture receipt differs'):
            subject.qemu_receipt_binding(row, {'sha256': 'synthetic-manifest'}, [])

    def test_restoration_receipt_cannot_replace_current_payload(self):
        manifest = subject.identity(self.file)
        row = dict(schema='heptakernel.local-restored-tool-bundle.v1', status='PASS_PAYLOAD_AND_VERSION',
                   bundle='qemu', original_manifest_unchanged=True, runtime_manifest=manifest,
                   payload_files=[manifest], new_guest_executions=0, new_kernel_executions=0,
                   archive=manifest)
        self.assertEqual(subject.qemu_receipt_binding(row, manifest, [manifest]), 'restored-captured-runtime')
        with self.assertRaisesRegex(ValueError, 'Restored QEMU receipt differs'):
            subject.qemu_receipt_binding(row, manifest, [])
        self.file.write_bytes(b'changed archive')
        with self.assertRaisesRegex(ValueError, 'archive changed'):
            subject.qemu_receipt_binding(row, manifest, [manifest])


if __name__ == '__main__':
    unittest.main()
