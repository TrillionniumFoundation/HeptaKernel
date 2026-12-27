#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-closure growth and tampering regressions; no native subjects or guests."""
from __future__ import annotations

import copy
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from verify_task_pair_source_closure import verify_source_closure


def identity(path):
    path = path.resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest())


class SourceClosureTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='task-pair-source-closure-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.paths = []
        for name, raw in [('source.hepta', b'original source\n'),
                          ('tools/check.py', b'original checker\n')]:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            self.paths.append(path)
        self.report = {'source_inputs': {
            path.relative_to(self.root).as_posix(): identity(path)
            for path in self.paths}}

    def verify(self, report=None, paths=None):
        return verify_source_closure(self.report if report is None else report,
                                     self.paths if paths is None else paths, self.root)

    def test_valid_closure_and_legitimate_growth(self):
        self.assertEqual(self.verify(), 2)
        extra = self.root / 'compatibility/new-toolchain-lock.json'
        extra.parent.mkdir()
        extra.write_bytes(b'{"version": 1}\n')
        grown_paths = self.paths + [extra]
        with self.assertRaises(ValueError):
            self.verify(paths=grown_paths)
        self.report['source_inputs'][extra.relative_to(self.root).as_posix()] = identity(extra)
        self.assertEqual(self.verify(paths=grown_paths), 3)

    def test_missing_input_rejected(self):
        del self.report['source_inputs']['source.hepta']
        with self.assertRaises(ValueError):
            self.verify()

    def test_extra_input_rejected_even_with_valid_identity(self):
        extra = self.root / 'unrequested.hepta'
        extra.write_bytes(b'unrequested source\n')
        self.report['source_inputs'][extra.name] = identity(extra)
        with self.assertRaises(ValueError):
            self.verify()

    def test_same_count_substitution_rejected(self):
        extra = self.root / 'substitute.hepta'
        extra.write_bytes(self.paths[0].read_bytes())
        del self.report['source_inputs']['source.hepta']
        self.report['source_inputs'][extra.name] = identity(extra)
        self.assertEqual(len(self.report['source_inputs']), len(self.paths))
        with self.assertRaises(ValueError):
            self.verify()

    def test_same_length_mutation_rejected(self):
        raw = self.paths[0].read_bytes()
        self.paths[0].write_bytes(b'X' + raw[1:])
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_absolute_identity_rejected_with_identical_bytes(self):
        copy_path = self.root / 'copy.hepta'
        copy_path.write_bytes(self.paths[0].read_bytes())
        self.report['source_inputs']['source.hepta'] = identity(copy_path)
        with self.assertRaises(ValueError):
            self.verify()

    def test_changed_identity_fields_rejected(self):
        for field, value in [('bytes', 0), ('bytes', False),
                             ('sha256', '0' * 64), ('unexpected', 'value')]:
            with self.subTest(field=field, value=value):
                altered = copy.deepcopy(self.report)
                altered['source_inputs']['source.hepta'][field] = value
                with self.assertRaises(ValueError):
                    self.verify(altered)

    def test_noncanonical_key_rejected(self):
        rows = self.report['source_inputs']
        rows['tools/../source.hepta'] = rows.pop('source.hepta')
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_expected_path_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(paths=self.paths + [self.paths[0]])

    def test_external_expected_path_rejected(self):
        with self.assertRaises(ValueError):
            self.verify(paths=self.paths + [self.root.parent / 'outside.hepta'])

    def test_empty_expected_closure_rejected(self):
        with self.assertRaises(ValueError):
            self.verify({'source_inputs': {}}, paths=[])


if __name__ == '__main__':
    unittest.main()
