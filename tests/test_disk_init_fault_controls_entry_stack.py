#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Local derivation and replay-integrity controls; no native or guest credit."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_entry_stack_support as support
import test_host_disk_init_fault_controls_entry_stack as runner


class Derivation(unittest.TestCase):
    def test_complete_inverse_and_separate_scope(self):
        for kind, (name, _) in support.ORIGINALS.items():
            raw = (ROOT / name).read_bytes()
            derived, result = support.derive(kind, raw)
            self.assertNotEqual(raw, derived)
            self.assertTrue(result['complete_original_inverse'])
            self.assertFalse(result['original_main_executed'])
            self.assertFalse(result['original_source_files_changed'])
            text = derived.decode()
            for row in reversed(result['changes']):
                self.assertEqual(text.count(row['after']), row['count'])
                text = text.replace(row['after'], row['before'])
            self.assertEqual(text.encode(), raw)

    def test_original_bytes_cannot_change(self):
        for kind, (name, _) in support.ORIGINALS.items():
            raw = (ROOT / name).read_bytes()
            for changed in (raw + b'\n', b'# changed\n' + raw, raw[:-1]):
                with self.assertRaisesRegex(ValueError, 'source identity'):
                    support.derive(kind, changed)

    def test_all_original_syscall_mutations_preserved(self):
        raw = (ROOT / support.ORIGINALS['syscall'][0]).read_bytes()
        derived, record = support.derive('syscall', raw)
        start = raw.index(b'        controls=[]\n')
        end = raw.index(b'        assert runtime_report.read_bytes()==original_report', start)
        self.assertIn(raw[start:end], derived)
        self.assertEqual(record['unchanged_mutation_controls'], 57)

    def test_fault_migration_inventory_is_explicit(self):
        raw = (ROOT / support.ORIGINALS['fault'][0]).read_bytes()
        derived, record = support.derive('fault', raw)
        self.assertEqual(len(support.REPLACED), 8)
        self.assertEqual(len(set(support.REPLACED)), 8)
        self.assertEqual(record['unchanged_mutation_controls'], 32)
        self.assertIn(b'controls.extend(_native_capture_controls', derived)
        self.assertNotIn(b"part('read_' + register)", derived)
        self.assertIn(b"baseline['controls_maximum_stack_bytes']", derived)

    def test_snapshot_paths_are_relative_and_unique(self):
        names = [support.snapshot_name('/a/source.py'), support.snapshot_name('/b/source.py')]
        self.assertNotEqual(*names)
        self.assertTrue(all(not Path(name).is_absolute() and '..' not in name for name in names))


class Replay(unittest.TestCase):
    def roots(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        left, right = Path(temp.name) / 'old', Path(temp.name) / 'fresh-longer-path'
        left.mkdir(); right.mkdir()
        for directory in (left, right):
            (directory / 'bytes.bin').write_bytes(b'original\x00bytes')
            support.write_json(directory / 'manifest.json',
                {'file': support.identity(directory / 'bytes.bin'), 'status': 'REJECT'})
        return left, right

    def test_equal_outputs_with_distinct_receipt_paths(self):
        left, right = self.roots()
        self.assertEqual(runner.compare_cohorts(left, right)['files'], 2)

    def test_fresh_hash_does_not_hide_changed_payload(self):
        left, right = self.roots()
        (left / 'bytes.bin').write_bytes(b'changed!\x00bytes')
        support.write_json(left / 'manifest.json',
            {'file': support.identity(left / 'bytes.bin'), 'status': 'REJECT'})
        with self.assertRaisesRegex(ValueError, 'bytes differ'):
            runner.compare_cohorts(left, right)

    def test_changed_result_rejected_with_valid_payload(self):
        left, right = self.roots()
        support.write_json(left / 'manifest.json',
            {'file': support.identity(left / 'bytes.bin'), 'status': 'PASS'})
        with self.assertRaisesRegex(ValueError, 'JSON differs'):
            runner.compare_cohorts(left, right)

    def test_missing_and_added_artifacts_reject(self):
        left, right = self.roots()
        (right / 'extra.bin').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'inventory differs'):
            runner.compare_cohorts(left, right)

    def test_stale_receipt_rejects(self):
        left, right = self.roots()
        value = json.loads((left / 'manifest.json').read_bytes())
        value['file']['sha256'] = '0' * 64
        support.write_json(left / 'manifest.json', value)
        with self.assertRaisesRegex(ValueError, 'receipt changed'):
            runner.compare_cohorts(left, right)


if __name__ == '__main__':
    unittest.main()
