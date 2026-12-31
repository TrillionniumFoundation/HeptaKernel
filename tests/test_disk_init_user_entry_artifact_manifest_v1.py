#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real file-custody controls; no ancestor, image, stack, HIA or guest execution.

The selected function bodies are compiled from the current composer AST without
rewriting them. Ancestor/image/source/stack functions are deliberately absent:
an invalid saved report reaching any such function fails with an uncaught
NameError, rather than receiving a mocked successful kernel verification.
"""
from __future__ import annotations
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/build_disk_init_user_entry_runtime_v1.py"
TREE = ast.parse(SOURCE.read_bytes(), filename=str(SOURCE))
NAMES = {"read", "save", "artifact_rows", "artifact_manifest", "verify_artifact_manifest", "verify"}
FUNCTIONS = {node.name: node for node in TREE.body if isinstance(node, ast.FunctionDef) and node.name in NAMES}
assert set(FUNCTIONS) == NAMES
SCHEMA = next(ast.literal_eval(node.value) for node in TREE.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == "SCHEMA" for target in node.targets))


def sha(raw): return hashlib.sha256(raw).hexdigest()


class ArtifactManifestTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="user-entry-artifact-control-")
        self.output = Path(self.temporary.name)
        self.namespace = {"Path": Path, "json": json, "stat": stat, "sha": sha, "SCHEMA": SCHEMA}
        selected = ast.Module(body=list(FUNCTIONS.values()), type_ignores=[])
        exec(compile(selected, str(SOURCE), "exec"), self.namespace)
        self.payload = self.output / "payload.fixture"
        self.payload.write_bytes(b"metadata fixture only; never executable\n")
        self.payload.chmod(0o600)
        nested = self.output / "nested/report.json"
        nested.parent.mkdir()
        nested.write_bytes(b'{"fixture_only":true}\n')
        self.report = dict(schema=SCHEMA, status="BUILT", output=str(self.output),
            native_linked_object_count=105, hia_compiler_invocations=0, new_native_calls=0,
            guest_executions=0, runtime_qualified=False, default_runtime_installed=False,
            full_linux_acceptance="HOLD")
        self.report_path = self.output / "report.json"
        self.namespace["save"](self.report_path, self.report)
        self.report["artifact_manifest"] = self.namespace["artifact_manifest"](self.output)
        self.namespace["save"](self.report_path, self.report)

    def tearDown(self): self.temporary.cleanup()

    def reject_before_ancestor(self, error=AssertionError):
        self.namespace["save"](self.report_path, self.report)
        self.assertNotIn("baseline_report", self.namespace)
        with self.assertRaises(error): self.namespace["verify"](self.report_path)

    def test_complete_real_tree_is_read_without_mutation(self):
        before = {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
                  for path in self.output.rglob("*") if path.is_file()}
        self.assertIsNone(self.namespace["verify_artifact_manifest"](self.report))
        self.assertEqual(set(self.namespace["artifact_rows"](self.output)),
                         {"payload.fixture", "nested/report.json"})
        self.assertEqual(before, {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
                                  for path in self.output.rglob("*") if path.is_file()})

    def test_missing_manifest_field_is_refused_before_ancestor(self):
        del self.report["artifact_manifest"]
        self.reject_before_ancestor(KeyError)

    def test_missing_manifest_file_is_refused_before_ancestor(self):
        Path(self.report["artifact_manifest"]["path"]).unlink()
        self.reject_before_ancestor(FileNotFoundError)

    def test_wrong_manifest_path_hash_count_and_readback_flag_are_refused(self):
        original = copy.deepcopy(self.report["artifact_manifest"])
        for field, value in (("path", str(self.output / "other.json")), ("sha256", "0" * 64),
                             ("files", original["files"] + 1), ("all_artifacts_reread", False)):
            with self.subTest(field=field):
                self.report["artifact_manifest"] = dict(original, **{field: value})
                self.reject_before_ancestor()
        self.report["artifact_manifest"] = original

    def test_changed_manifest_bytes_are_refused(self):
        path = Path(self.report["artifact_manifest"]["path"])
        path.write_bytes(path.read_bytes() + b" ")
        self.reject_before_ancestor()

    def test_missing_listed_file_is_refused(self):
        self.payload.unlink()
        self.reject_before_ancestor()

    def test_changed_listed_file_with_same_length_is_refused(self):
        self.payload.write_bytes(b"X" * len(self.payload.read_bytes()))
        self.reject_before_ancestor()

    def test_extra_file_and_unlisted_nested_report_are_refused(self):
        for name in ("extra.fixture", "unlisted/report.json"):
            with self.subTest(name=name):
                path = self.output / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"unlisted metadata\n")
                self.reject_before_ancestor()
                path.unlink()

    def test_forged_manifest_row_with_matching_outer_digest_is_refused(self):
        manifest = self.report["artifact_manifest"]
        path = Path(manifest["path"])
        rows = json.loads(path.read_bytes())
        rows["payload.fixture"]["sha256"] = "0" * 64
        self.namespace["save"](path, rows)
        manifest["sha256"] = sha(path.read_bytes())
        self.reject_before_ancestor()

    def test_symlink_and_fifo_are_refused_without_following_or_reading_them(self):
        path = self.output / "special"
        for kind in ("symlink", "fifo"):
            with self.subTest(kind=kind):
                if kind == "symlink": path.symlink_to(self.payload)
                else: os.mkfifo(path)
                try: self.reject_before_ancestor()
                finally: path.unlink()

    def test_second_real_readback_rejects_changes_since_initial_readback(self):
        self.namespace["verify_artifact_manifest"](self.report)
        self.payload.write_bytes(b"changed after initial readback\n")
        with self.assertRaises(AssertionError): self.namespace["verify_artifact_manifest"](self.report)

    def test_whole_verifier_checks_inventory_before_ancestors_and_after_proofs(self):
        body = FUNCTIONS["verify"].body
        calls = [index for index, node in enumerate(body) if isinstance(node, ast.Expr)
                 and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
                 and node.value.func.id == "verify_artifact_manifest"]
        baseline = next(index for index, node in enumerate(body) if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "baseline" for target in node.targets))
        final_proof = next(index for index, node in enumerate(body) if isinstance(node, ast.Assert)
                           and any(isinstance(item, ast.Call) and isinstance(item.func, ast.Name)
                                   and item.func.id == "proofs" for item in ast.walk(node)))
        self.assertEqual(len(calls), 2)
        self.assertLess(calls[0], baseline)
        self.assertGreater(calls[1], final_proof)
        self.assertEqual(calls[1], len(body) - 2)
        self.assertIsInstance(body[-1], ast.Return)
        for index in calls:
            self.assertEqual(ast.dump(body[index].value.args[0]), ast.dump(ast.Name(id="report", ctx=ast.Load())))


if __name__ == "__main__": unittest.main()
