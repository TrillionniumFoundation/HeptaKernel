#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small receipt controls; no HIA compilation, provider call, or guest boot.

The temporary JSON and object-shaped byte files are deliberately synthetic.
Reader refusals exercise actual files. Tests of the outer projection mock the
existing predecessor/coordinator validators and explicitly check delegation;
these fixtures never establish native qualification.
"""
from __future__ import annotations
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Receipt controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_exec_fetch_build_support as native


class ExpectedRefusal(Exception):
    pass


class ExecFetchReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='exec-fetch-receipts-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.output = self.root / 'runtime'
        self.child = self.output / 'usercopy-runtime'
        self.child.mkdir(parents=True)
        self.path = self.child / 'report.json'
        self.original = dict(schema=native.base.SCHEMA, status='COMPILED', output=str(self.child),
            linked_object_count=77, object_paths=[str(self.child / f'object-{i}.o') for i in range(77)],
            object_sha256=[f'{i + 1:064x}' for i in range(77)],
            retained_semantic_fields=dict(tools=['unchanged-tool-receipt'], readonly=True,
                nested=[dict(value=7), dict(value='all fields retained')]))
        self.raw = self.serialize(self.original)
        self.path.write_bytes(self.raw)
        self.built = dict(schema=native.SCHEMA, status='COMPILED', output=str(self.output),
            exec_fetch_predecessor_storage='sha256-bound-json-report',
            preserved_usercopy_runtime_report=native.identity(self.path), exec_fetch={})

    @staticmethod
    def serialize(value):
        return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()

    def refused(self, candidate=None):
        with self.assertRaises((AssertionError, KeyError, ValueError, OSError)):
            native.read_preserved_runtime(self.built if candidate is None else candidate)

    def test_complete_original_fields_are_read_from_the_bound_bytes(self):
        actual = native.read_preserved_runtime(self.built)
        self.assertEqual(actual, self.original)
        self.assertEqual(self.serialize(actual), self.raw)
        self.assertEqual(len(actual['object_paths']), 77)

    def test_storage_marker_and_old_inline_layout_fail_closed(self):
        for name, change in (
            ('missing-marker', lambda r: r.pop('exec_fetch_predecessor_storage')),
            ('wrong-marker', lambda r: r.update(exec_fetch_predecessor_storage='unchecked-json')),
            ('inline-reintroduced', lambda r: r.update(preserved_usercopy_runtime_native=self.original)),
            ('missing-receipt', lambda r: r.pop('preserved_usercopy_runtime_report')),
        ):
            with self.subTest(name=name):
                changed = copy.deepcopy(self.built)
                change(changed)
                self.refused(changed)

    def test_unknown_outer_schema_and_failed_outer_status_are_rejected(self):
        for field, value in (('schema', 'unknown-runtime-schema'), ('status', 'FAIL')):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.built)
                changed[field] = value
                self.refused(changed)

    def test_missing_file_and_directory_in_place_of_report_are_rejected(self):
        self.path.unlink()
        self.refused()
        self.path.mkdir()
        self.refused()
        self.path.rmdir()
        self.path.write_bytes(self.raw)

    def test_receipt_rejects_wrong_hash_size_and_extra_fields(self):
        for field, value in (('sha256', '0' * 64), ('bytes', len(self.raw) + 1), ('extra', True)):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.built)
                changed['preserved_usercopy_runtime_report'][field] = value
                self.refused(changed)

    def test_other_path_with_identical_bytes_is_rejected(self):
        other = self.root / 'same-bytes.json'
        other.write_bytes(self.raw)
        changed = copy.deepcopy(self.built)
        changed['preserved_usercopy_runtime_report'] = native.identity(other)
        self.refused(changed)

    def test_stale_receipt_rejects_truncation_content_change_and_extra_whitespace(self):
        changed = self.raw.replace(b'all fields retained', b'all fields modified')
        self.assertEqual(len(changed), len(self.raw))
        self.assertEqual(json.loads(self.raw + b'\n'), self.original)
        for name, raw in (('truncated', self.raw[:-2]), ('content', changed), ('same-json-new-bytes', self.raw + b'\n')):
            with self.subTest(name=name):
                self.path.write_bytes(raw)
                self.refused()
        self.path.write_bytes(self.raw)

    def test_fresh_receipt_does_not_bypass_schema_status_output_or_inventory(self):
        changes = (
            ('schema', lambda r: r.update(schema='wrong-schema')),
            ('status', lambda r: r.update(status='FAIL')),
            ('output', lambda r: r.update(output=str(self.root / 'wrong-parent'))),
            ('count', lambda r: r.update(linked_object_count=78)),
            ('paths', lambda r: r['object_paths'].pop()),
            ('digests', lambda r: r['object_sha256'].pop()),
        )
        for name, change in changes:
            with self.subTest(name=name):
                original = copy.deepcopy(self.original)
                change(original)
                self.path.write_bytes(self.serialize(original))
                changed = copy.deepcopy(self.built)
                changed['preserved_usercopy_runtime_report'] = native.identity(self.path)
                self.refused(changed)
        self.path.write_bytes(b'{invalid JSON')
        changed = copy.deepcopy(self.built)
        changed['preserved_usercopy_runtime_report'] = native.identity(self.path)
        self.refused(changed)

    def test_hash_and_parse_use_one_read_buffer(self):
        original_sha = native.sha
        original_read = Path.read_bytes
        reads = []
        def read(path):
            if path == self.path:
                reads.append(path)
            return original_read(path)
        def hash_then_replace(raw):
            digest = original_sha(raw)
            self.path.write_bytes(b'not the authenticated JSON')
            return digest
        with patch.object(Path, 'read_bytes', read), patch.object(native, 'sha', hash_then_replace):
            actual = native.read_preserved_runtime(self.built)
        self.assertEqual(reads, [self.path])
        self.assertEqual(actual, self.original)
        self.assertNotEqual(self.path.read_bytes(), self.raw)

    def test_original_predecessor_refusal_is_called_and_propagates(self):
        with patch.object(native.base, 'verify_build', side_effect=ExpectedRefusal('base')) as base_check, \
             patch.object(native, 'verify_coordinator') as coordinator:
            with self.assertRaisesRegex(ExpectedRefusal, 'base'):
                native.verify_build(self.built)
        base_check.assert_called_once_with(self.original)
        coordinator.assert_not_called()

    def test_coordinator_receives_the_exact_verified_predecessor(self):
        with patch.object(native.base, 'verify_build') as base_check, \
             patch.object(native, 'verify_coordinator', side_effect=ExpectedRefusal('coordinator')) as coordinator:
            with self.assertRaisesRegex(ExpectedRefusal, 'coordinator'):
                native.verify_build(self.built)
        base_check.assert_called_once_with(self.original)
        coordinator.assert_called_once_with({}, self.original)
        self.assertIs(base_check.call_args.args[0], coordinator.call_args.args[1])

    def test_linked_binding_delegates_the_complete_bound_predecessor(self):
        with patch.object(native, 'verify_build') as verify, \
             patch.object(native.base, 'linked_binding', side_effect=ExpectedRefusal('loaded text')) as linked:
            with self.assertRaisesRegex(ExpectedRefusal, 'loaded text'):
                native.linked_binding(self.built, 'linked.elf', 'image.elf')
        verify.assert_called_once_with(self.built)
        linked.assert_called_once_with(self.original, 'linked.elf', 'image.elf')


if __name__ == '__main__':
    unittest.main(verbosity=2)
