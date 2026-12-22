#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/inverse controls only; no compiler, library, subject or guest execution."""
from __future__ import annotations
import contextlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "dir_stat_owner_author", ROOT / "tools/author_ext2_dir_fd_stat_owner_v1.py")
author = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(author)

@contextlib.contextmanager
def fixture_root():
    with tempfile.TemporaryDirectory(prefix="dir-fstat-source-control-") as directory:
        root = Path(directory)
        for rel in [*author.PINS, author.SOURCE_REL, author.ABI_REL]:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        yield root

class DirectoryStatOwnerSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = (ROOT / "src/ext2_dir_fd_owner.hepta").read_text()
        cls.linear = (ROOT / "src/ext2_dir_linear.hepta").read_text()
        cls.source = author.SOURCE.read_text()
        cls.old_functions = author.functions(cls.old)
        cls.new_functions = author.functions(cls.source)

    def test_checked_contract_is_json_stable(self):
        result = author.check()
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(result["inverse"]["unchanged_complete_function_count"], 111)
        self.assertEqual(result["inverse"]["metadata_helper_count"], 8)
        self.assertEqual(result["inverse"]["total_functions"], 121)
        self.assertEqual((result["native_compilations"], result["native_calls"],
                          result["guest_executions"]), (0, 0, 0))

    def test_all_other_owner_functions_are_byte_identical(self):
        for name, body in self.old_functions.items():
            if name != author.DISPATCH:
                self.assertEqual(self.new_functions[name], body, name)
        self.assertEqual(self.source[:self.source.index("fn ")],
                         self.old[:self.old.index("fn ")])

    def test_dispatch_has_one_invertible_nr5_adapter(self):
        body = self.new_functions[author.DISPATCH]
        self.assertEqual(author.reverse_dispatch(body), self.old_functions[author.DISPATCH])
        self.assertEqual(body.count(author.ADAPTER), 1)
        self.assertEqual(body.count(author.NEW_BRANCH), 1)
        self.assertNotIn(author.OLD_BRANCH, body)
        self.assertIn("stat_v1_match stat_v1_kind", body)
        self.assertIn("stat_v1_kind_index) unsupported()", body)

    def test_complete_metadata_dependency_closure_is_rename_only(self):
        original = author.helper_closure(self.linear)
        self.assertEqual(list(original), author.HELPERS)
        for name, body in original.items():
            derived = self.new_functions[author.PREFIX + name[4:]]
            self.assertEqual(author.inverse_helper(name, derived), body, name)
            self.assertNotIn("effects(read,write", derived)
            self.assertNotIn("effects(write", derived)

    def test_metadata_does_not_map_or_copy_directory_blocks(self):
        fstat = self.new_functions["dfstat1_fstat"]
        self.assertNotIn("block_get", fstat)
        self.assertNotIn("map_block", fstat)
        self.assertNotIn("read_copy", fstat)
        self.assertNotIn("native_ext2_dir_linear", fstat)
        self.assertNotIn("native_ext2_dir_emit_batch", fstat)

    def test_metadata_reads_and_checks_precede_publication(self):
        body = self.new_functions["dfstat1_fstat"]
        prefix, publication = body.split("block publish(", 1)
        publication, refusals = publication.split("block error(", 1)
        self.assertNotIn('"function":"dfo_op_put"', prefix)
        self.assertNotIn('"function":"dfo_op_put"', refusals)
        self.assertNotIn(":mutbuf", publication.split("\n", 1)[0].replace("output:mutbuf", ""))
        self.assertNotIn("context", publication)
        self.assertEqual(publication.count('"function":"dfo_op_put"'), 18)
        first_store = publication.index('"function":"dfo_op_put"')
        self.assertNotIn('"function":"' + author.PREFIX, publication[first_store:])
        self.assertNotIn("branch ", publication)
        self.assertNotIn("buffer.store", body)

    def test_original_abi_regions_and_other_dispatches_unchanged(self):
        old = json.loads((ROOT / "compatibility/native-ext2-dir-fd-owner-abi.json").read_text())
        new = json.loads(author.ABI.read_text())
        for field in ["profile", "compiler_lock", "exports", "parameters", "parameter_codes",
                      "result", "effects", "contract", "register_words", "imports", "canonical",
                      "context", "header", "typed_row", "mirror", "request", "cursor", "preconditions"]:
            self.assertEqual(new[field], old[field], field)
        for nr, rule in old["dispatch"].items():
            if nr != "5":
                self.assertEqual(new["dispatch"][nr], rule, nr)
        self.assertEqual(new["output"]["exact_bytes"], 4096)
        self.assertFalse(new["default_runtime_integrated"])

    def test_stat_layout_covers_exactly_144_bytes(self):
        fields = author.abi_document()["stat_v1"]["fields"]
        covered = []
        for field in fields:
            covered.extend(range(field["offset"], field["offset"] + field["bytes"]))
        self.assertEqual(covered, list(range(144)))
        by_name = {field["name"]: field for field in fields}
        self.assertEqual((by_name["st_mode"]["offset"], by_name["st_mode"]["bytes"]), (24, 4))
        self.assertEqual((by_name["st_uid"]["offset"], by_name["st_uid"]["bytes"]), (28, 4))
        self.assertEqual((by_name["st_gid"]["offset"], by_name["st_gid"]["bytes"]), (32, 4))
        self.assertEqual((by_name["unused"]["offset"], by_name["unused"]["bytes"]), (120, 24))

    def test_tampered_old_function_cannot_pass_checked_source(self):
        with fixture_root() as root:
            target = root / author.SOURCE_REL
            raw = target.read_text()
            self.assertIn('"value":1336192', raw)
            target.write_text(raw.replace('"value":1336192', '"value":1336193', 1))
            with self.assertRaisesRegex(ValueError, "Authored fstat source differs"):
                author.check(root)

    def test_tampered_parser_helper_fails_complete_inverse(self):
        name = author.PREFIX + "r16"
        body = self.new_functions[name]
        altered = body.replace('"value":2}', '"value":3}', 1)
        self.assertNotEqual(body, altered)
        with self.assertRaisesRegex(ValueError, "Complete parser helper inverse differs"):
            author.verify_inverse(self.source.replace(body, altered, 1), self.old, self.linear)

    def test_extra_function_is_not_an_admitted_inverse(self):
        extra = "fn injected() -> (u64) effects(trap) entry(start)\nblock start()\n  x:u64 = const() {\"value\":0}\n  ret(x)\nend\n"
        with self.assertRaisesRegex(ValueError, "Derived complete function inventory differs"):
            author.verify_inverse(self.source + extra, self.old, self.linear)

    def test_changed_original_source_is_refused(self):
        with fixture_root() as root:
            path = root / "src/ext2_dir_linear.hepta"
            path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "Pinned original differs"):
                author.check(root)

    def test_changed_abi_cannot_pass_source_check(self):
        with fixture_root() as root:
            path = root / author.ABI_REL
            abi = json.loads(path.read_text())
            abi["output"]["fstat"]["bytes"] = 143
            path.write_text(json.dumps(abi, sort_keys=True, indent=2) + "\n")
            with self.assertRaisesRegex(ValueError, "Authored fstat ABI differs"):
                author.check(root)

if __name__ == "__main__":
    unittest.main()
