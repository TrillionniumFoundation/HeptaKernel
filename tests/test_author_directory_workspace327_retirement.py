#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/inverse/refusal controls only; no HIA compiler or subject is run."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_directory_workspace327_retirement as author

class DerivationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = author.ORIGINAL.read_text()
        cls.source = author.SOURCE.read_text()
        cls.contract = json.loads(author.ABI.read_text())

    def test_complete_inverse_and_all_thirty_function_bodies(self):
        actual = author.check()
        rows = author.inverse(self.source, self.original)
        self.assertEqual(len(rows), 30)
        self.assertEqual(actual, self.contract)
        self.assertEqual({x["original"] for x in rows}, set(author.functions(self.original)))
        self.assertEqual({x["derived"] for x in rows}, set(author.functions(self.source)))

    def test_eight_qualified_edits_keep_header_and_snapshot_256(self):
        self.assertEqual(len(author.LITERALS), 8)
        self.assertEqual(len({x[0] for x in author.LITERALS}), 4)
        bodies = author.functions(self.source)
        header = bodies["d327r_header_word"]
        self.assertIn('  value4:u64 = const() {"value":256}\n', header)
        self.assertIn('  value18:u64 = const() {"value":327}\n', header)
        self.assertIn('  at:usize = const() {"value":256}\n',
                      bodies["d327r_snapshot_matches"])
        self.assertIn('  snapshot_at:usize = const() {"value":256}\n',
                      bodies["d327r_materialize"])
        self.assertEqual(self.contract["geometry"]["workspace_table_words"], [1568, 1895])

    def test_changed_original_body_refused_before_derivation(self):
        altered = self.original.replace('{"value":24576}', '{"value":24568}', 1)
        self.assertNotEqual(altered, self.original)
        with self.assertRaisesRegex(ValueError, "Original retirement"):
            author.derive(altered)

    def test_changed_unapproved_body_refused(self):
        altered = self.source.replace('{"value":320320}', '{"value":320312}', 1)
        with self.assertRaisesRegex(ValueError, "Derived source"):
            author.verify_bytes(altered, self.contract)

    def test_old_mapping_import_refused(self):
        altered = self.source.replace(author.IMPORT, author.OLD_IMPORT)
        with self.assertRaisesRegex(ValueError, "Derived source"):
            author.verify_bytes(altered, self.contract)

    def test_old_geometry_and_record_magics_refused(self):
        for old, new in [(1895, 1824), (327, 256),
                         (author.INPUT_MAGIC, 3544425623663692616),
                         (author.RECORD_MAGIC, 3544425619368725320)]:
            with self.subTest(old=old, new=new):
                altered = self.source.replace('{"value":' + str(old) + '}',
                                              '{"value":' + str(new) + '}', 1)
                self.assertNotEqual(altered, self.source)
                with self.assertRaisesRegex(ValueError, "Derived source"):
                    author.verify_bytes(altered, self.contract)

    def test_duplicate_function_refused(self):
        body = next(iter(author.functions(self.source).values()))
        with self.assertRaisesRegex(ValueError, "Function inventory"):
            author.functions(self.source + body)

    def test_contract_geometry_and_scope_mutations_refused(self):
        for group, field, value in [("geometry", "workspace_pages", 256),
                                    ("scope", "exclusive_workspace_lease", True),
                                    ("scope", "actual_alias_retirement", True)]:
            with self.subTest(group=group, field=field):
                altered = copy.deepcopy(self.contract)
                altered[group][field] = value
                with self.assertRaisesRegex(ValueError, "Derived ABI"):
                    author.verify_bytes(self.source, altered)

    def test_header_edit_is_not_global_256_replacement(self):
        altered = self.source.replace('  value4:u64 = const() {"value":256}\n',
                                      '  value4:u64 = const() {"value":327}\n', 1)
        with self.assertRaisesRegex(ValueError, "Whole-source inverse"):
            author.inverse(altered, self.original)

    def test_optimized_author_refused(self):
        proc = subprocess.run([sys.executable, "-I", "-S", "-B", "-O",
                               str(author.__file__), "--check"],
                              capture_output=True, timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"unoptimized execution", proc.stderr)

if __name__ == "__main__":
    unittest.main()
