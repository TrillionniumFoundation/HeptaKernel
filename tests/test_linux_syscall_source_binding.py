#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end immutable-source controls for both x86 syscall projections.

The fixtures use real Git objects and replacement refs. They qualify the
inventory admission code only, never a syscall or an implemented Linux ABI.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import linux_x86_ia32_syscall_matrix as ia32
import linux_x86_syscall_matrix as native


def encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def jsonl(rows: list[dict]) -> bytes:
    return b"".join((json.dumps(row, sort_keys=True) + "\n").encode()
                    for row in rows)


class SourceFixture:
    def __init__(self, root: Path, module):
        self.module = module
        self.root = root
        self.repo = root / "repo"
        self.repo.mkdir()
        self.inventory = root / "inventory"
        self.inventory.mkdir()
        self.lock = root / "lock.json"
        self.vendor = root / "vendor.tbl"
        self.path = module.TABLE.decode("ascii")
        self.source = (b"0 common read sys_read\n1 64 write sys_write\n"
                       b"512 x32 ioctl compat_sys_ioctl\n" if module is native
                       else b"0 i386 read sys_read\n1 i386 write sys_write\n")
        self.alternative = self.source.replace(b"read", b"fake")
        self.git("init", "-q")
        target = self.repo / self.path
        target.parent.mkdir(parents=True)
        target.write_bytes(self.source)
        self.git("add", self.path)
        self.git("-c", "user.name=Source Binding Test", "-c",
                 "user.email=source-test@example.invalid", "commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").decode().strip()
        self.oid = self.git("rev-parse", "HEAD:" + self.path).decode().strip()
        self.other_oid = self.git("hash-object", "-w", "--stdin",
                                  data=self.alternative).decode().strip()
        self.lock.write_text(json.dumps({
            "linux": {"commit": self.commit},
            "inventories": {"x86_64_table_rows": 3,
                            "native_x86_64_table_rows": 2,
                            "x32_special_table_rows": 1},
        }))
        self.write_inventory(self.oid, self.source)

    def git(self, *args: str, data: bytes | None = None) -> bytes:
        return subprocess.run(["git", "-C", str(self.repo), *args],
                              input=data, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=15).stdout

    def write_inventory(self, oid: str, blob: bytes, *, mode="100644",
                        kind="blob") -> None:
        path = {"path": self.path, "path_b64": encode(self.module.TABLE),
                "mode": mode, "type": kind, "oid": oid, "size": len(blob)}
        rows = [{"path": self.path, "path_b64": encode(self.module.TABLE),
                 "blob_oid": oid, "line": i, "raw_b64": encode(raw),
                 "columns_b64": [encode(word) for word in raw.split()],
                 "status": "LEXICAL_ROW"}
                for i, raw in enumerate(blob.splitlines(), 1)]
        paths_data, rows_data = jsonl([path]), jsonl(rows)
        (self.inventory / "source-paths.jsonl").write_bytes(paths_data)
        (self.inventory / "syscall-table-rows.jsonl").write_bytes(rows_data)
        (self.inventory / "report.json").write_text(json.dumps({
            "linux_commit": self.commit, "linux_root_tree": self.tree,
            "source_paths_sha256": hashlib.sha256(paths_data).hexdigest(),
            "syscall_table_rows_sha256": hashlib.sha256(rows_data).hexdigest(),
        }))
        self.vendor.write_bytes(blob)

    def run(self) -> dict:
        if self.module is native:
            return native.run(self.repo, self.inventory, self.lock, self.vendor)
        return ia32.run(self.repo, self.inventory, self.lock)

    def output_paths(self) -> list[Path]:
        return list(self.inventory.glob("syscall-*-obligations.jsonl")) + list(
            self.inventory.glob("syscall-*-report.json"))


class ImmutableSourceContract:
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="heptakernel-abi-source-")
        self.addCleanup(temporary.cleanup)
        self.fixture = SourceFixture(Path(temporary.name), self.module)

    def test_exact_tree_acceptance_ignores_poisoned_worktree(self):
        f = self.fixture
        (f.repo / f.path).write_bytes(f.alternative)
        result = f.run()
        self.assertEqual(result["source_blob_oid"], f.oid)
        self.assertEqual(result["source_blob_sha256"],
                         hashlib.sha256(f.source).hexdigest())
        self.assertEqual(result["status"],
                         "SOURCE_ONLY_NO_IMPLEMENTATION_OR_KCONFIG_EVALUATION")
        self.assertFalse(result["inventory_complete"])
        self.assertFalse(result["full_rewrite_complete"])

    def test_isolated_python_cli_accepts_exact_source(self):
        f = self.fixture
        command = [sys.executable, "-I", "-B", f.module.__file__,
                   "--repo", str(f.repo), "--inventory", str(f.inventory),
                   "--lock", str(f.lock)]
        if f.module is native:
            command += ["--vendor", str(f.vendor)]
        run = subprocess.run(command, check=True, capture_output=True, timeout=15)
        self.assertEqual(json.loads(run.stdout)["source_blob_oid"], f.oid)

    def test_substituted_valid_blob_rejected_despite_matching_ledger_hashes(self):
        f = self.fixture
        f.write_inventory(f.other_oid, f.alternative)
        with self.assertRaisesRegex(ValueError, "pinned.*path|tree.*path"):
            f.run()
        self.assertEqual(f.output_paths(), [])

    def test_replacement_ref_does_not_change_original_qualified_bytes(self):
        f = self.fixture
        f.git("replace", f.oid, f.other_oid)
        self.assertEqual(f.git("cat-file", "blob", f.oid), f.alternative)
        result = f.run()
        self.assertEqual(result["source_blob_oid"], f.oid)
        self.assertEqual(result["source_blob_sha256"],
                         hashlib.sha256(f.source).hexdigest())

    def test_replacement_bytes_cannot_be_relabelled_as_original_oid(self):
        f = self.fixture
        f.git("replace", f.oid, f.other_oid)
        f.write_inventory(f.oid, f.alternative)
        with self.assertRaises(ValueError):
            f.run()
        self.assertEqual(f.output_paths(), [])

    def test_corrupted_loose_object_is_rehashed_before_admission(self):
        f = self.fixture
        object_path = f.repo / ".git" / "objects" / f.oid[:2] / f.oid[2:]
        self.assertTrue(object_path.is_file())
        header = b"blob " + str(len(f.alternative)).encode() + b"\0"
        object_path.chmod(0o600)
        object_path.write_bytes(zlib.compress(header + f.alternative))
        f.write_inventory(f.oid, f.alternative)
        # Git's blob lookup alone does not validate the object's own name.
        self.assertEqual(f.git("cat-file", "blob", f.oid), f.alternative)
        with self.assertRaisesRegex(ValueError, "object identity"):
            f.run()
        self.assertEqual(f.output_paths(), [])

    def test_ledger_mode_and_type_must_match_exact_tree_entry(self):
        f = self.fixture
        f.write_inventory(f.oid, f.source, mode="100755")
        with self.assertRaises(ValueError):
            f.run()
        self.assertEqual(f.output_paths(), [])

    def test_ledger_type_must_match_exact_tree_entry(self):
        f = self.fixture
        f.write_inventory(f.oid, f.source, kind="commit")
        with self.assertRaises(ValueError):
            f.run()
        self.assertEqual(f.output_paths(), [])


class NativeSourceBindingTests(ImmutableSourceContract, unittest.TestCase):
    module = native


class Ia32SourceBindingTests(ImmutableSourceContract, unittest.TestCase):
    module = ia32


if __name__ == "__main__":
    unittest.main()
