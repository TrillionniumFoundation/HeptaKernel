#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise real Core receipt admission, frozen-v1 compatibility, and v2 refusals."""
from __future__ import annotations

import copy
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_production_runtime_toolchains_v2 as subject


@contextmanager
def changed(path, body):
    before = path.read_bytes()
    try:
        path.write_bytes(body)
        yield
    finally:
        path.write_bytes(before)


class OriginalCoreReceiptAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="hia-production-restore-v2-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name).resolve()
        cls.output = cls.directory / "restored"
        cls.report = subject.restore(cls.output)
        cls.catalog, _ = subject.load_catalog()

    def test_complete_readback_and_original_v1_compatibility(self):
        result = subject.verify(self.output)
        self.assertEqual(result["status"], "RESTORED_READBACK_PASS")
        self.assertEqual(result["restored_payload_files"], 3424)
        self.assertEqual(result["restored_files"], 3425)
        self.assertEqual(len(list(self.output.rglob("*"))) > 3426, True)
        self.assertEqual(sum(p.is_file() for p in self.output.rglob("*")), 3426)
        self.assertEqual(result["compiler_invocations"], 0)
        self.assertEqual(result["subject_calls"], 0)
        self.assertEqual(result["guest_executions"], 0)
        self.assertEqual(tuple(result["runtime_builder_argv"][::2]), subject.base.RUNTIME_FLAGS)
        self.assertEqual(result["runtime_builder_argv"][1],
                         str(self.output / "core/native-compiler-rebuilt-2"))
        self.assertEqual(self.report["core_consumer_qualification"]["result"]["new_bootstraps"], 0)
        nested = subject.base.verify(self.output / "runtime-v1")
        self.assertEqual(nested["status"], "RESTORED_READBACK_PASS")
        self.assertFalse((self.output / "runtime-v1/profiles/core/bootstrap-report.json").exists())
        receipt = subject.base.identity(self.output / "core/bootstrap-report.json")
        self.assertEqual(receipt["sha256"], "70c289633b8c2c4d05205575800881068a549458f8bbcf983638858485a4935c")
        self.assertEqual(receipt["bytes"], 2235)
        self.assertEqual(receipt["mode"], 0o600)

    def test_unmodified_original_consumer_requires_receipt(self):
        sys.path.insert(0, str(ROOT / "tests"))
        import linux_dirent64_batch_support as consumer
        with subject.base.qualification_guard(self.output):
            with self.assertRaises(FileNotFoundError):
                consumer.qualify(self.output / "runtime-v1/profiles/core/native-compiler-rebuilt-2",
                                 self.output / "runtime-v1/profiles/views")
            result = consumer.qualify(self.output / "core/native-compiler-rebuilt-2",
                                      self.output / "runtime-v1/profiles/views")
        self.assertEqual(result["core_original_bootstrap"]["sha256"],
                         self.catalog["core_component"]["members"]["bootstrap-report.json"]["sha256"])

    def test_original_consumer_refuses_semantically_wrong_receipts(self):
        path = self.output / "core/bootstrap-report.json"
        original = json.loads(path.read_bytes())
        variants = []
        row = copy.deepcopy(original); row["source"]["commit"] = "0" * 40; variants.append(row)
        row = copy.deepcopy(original); row["source"]["worktree_clean"] = False; variants.append(row)
        row = copy.deepcopy(original); row["standalone_rebuilds"] = row["standalone_rebuilds"][:1]; variants.append(row)
        row = copy.deepcopy(original); row["standalone_rebuilds"][0]["exit_code"] = 1; variants.append(row)
        row = copy.deepcopy(original); row["native_compiler_sha256"] = "0" * 64; variants.append(row)
        row = copy.deepcopy(original); row["compiler_source_sha256"] = "0" * 64; variants.append(row)
        for index, row in enumerate(variants):
            with self.subTest(index=index), changed(path, json.dumps(row).encode()):
                with self.assertRaises(AssertionError):
                    subject.qualify_component(self.output, self.catalog)

    def test_verify_refuses_changed_receipt_bytes(self):
        path = self.output / "core/bootstrap-report.json"
        body = path.read_bytes()
        with changed(path, bytes([body[0] ^ 1]) + body[1:]):
            with self.assertRaises(AssertionError):
                subject.verify(self.output)

    def test_verify_refuses_altered_saved_builder_mapping(self):
        path = self.output / "report.json"
        report = json.loads(path.read_bytes())
        report["runtime_builder_argv"][1] = str(self.output / "runtime-v1/profiles/core/native-compiler-rebuilt-2")
        with changed(path, json.dumps(report).encode()), self.assertRaises(AssertionError):
            subject.verify(self.output)

    def test_verify_refuses_extra_component_files(self):
        extra = self.output / "core/unlisted"
        extra.write_bytes(b"unlisted evidence")
        try:
            with self.assertRaises(AssertionError):
                subject.verify(self.output)
        finally:
            extra.unlink()

    def test_rejects_modified_catalog_before_creating_output(self):
        catalog = self.directory / "modified-catalog.json"
        raw = subject.CATALOG.read_bytes()
        catalog.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        output = self.directory / "must-not-exist"
        with patch.object(subject, "CATALOG", catalog), self.assertRaises(AssertionError):
            subject.restore(output)
        self.assertFalse(output.exists())

    def test_rejects_existing_or_nested_output(self):
        for output in (self.output, ROOT / "new-restoration-output"):
            with self.subTest(output=str(output)), self.assertRaises(AssertionError):
                subject.restore(output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
