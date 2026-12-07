#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Adversarial host-only tests for bounded inventories in partial clones."""
from __future__ import annotations

import base64
import importlib.util
import json
import lzma
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sparse_inventory", ROOT / "tools/linux_sparse_inventory.py")
INV = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INV)


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def put(repo: Path, path: str, data: bytes) -> None:
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def fixture(parent: Path) -> tuple[Path, Path]:
    repo = parent / "source"
    repo.mkdir()
    git(repo, "init", "-q")
    put(repo, "Kconfig", b"config 64BIT\r\n"
        b"\tbool \"numeric first character\"\r\n"
        b"menuconfig CORE\n"
        b"  help\n"
        b"    config EXAMPLE_IN_HELP\n"
        b"config BAD-NAME\n"
        b"config \n"
        b"# config COMMENTED\n"
        b"config DUP\n"
        b"config DUP # repeated definition retained\n"
        b"config PREFIX\x0cconfig FALSE_FORMFEED\n"
        b"config CR\rconfig FALSE_CR\n"
        b"config CONTINUED \\\n"
        b"  NEXT\n"
        b"configuration ignored\n"
        b"config EOF")
    put(repo, "odd\nname/Kconfig.extra", b"config ODD_PATH\n")
    opaque = os.fsencode(repo) + b"/nonutf8_\xff"
    os.mkdir(opaque)
    with open(opaque + b"/Kconfig.extra", "wb") as stream:
        stream.write(b"config OPAQUE_PATH\n")
    put(repo, "not-Kconfig", b"config OUTSIDE_SELECTOR\n")
    put(repo, "tab\tname.txt", b"not source code\n")
    put(repo, "name/file.txt", b"directory sorts after name.c\n")
    put(repo, "name.c", b"fixture data only\n")
    (repo / "name.c").chmod(0o755)
    (repo / "Kconfig.symlink").symlink_to("Kconfig")
    put(repo, "arch/x86/entry/syscalls/syscall_64.tbl", b"0 common read sys_read\n")
    put(repo, "scripts/syscall.tbl", b"0 common generic sys_generic\n")
    put(repo, "tools/syscalls/fixture.tbl", b"outside arch selector\n")
    put(repo, "include/uapi/linux/demo.h", b"fixture header bytes\n")
    put(repo, "arch/x86/include/uapi/asm/demo.h", b"fixture arch header bytes\n")
    put(repo, "tools/include/uapi/linux/demo.h", b"mirror outside declared selector\n")
    put(repo, "include/uapi/Makefile", b"not a header\n")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=Source Inventory Fixture", "-c",
        "user.email=fixture@example.invalid", "commit", "-qm", "fixture seed")
    seed = git(repo, "rev-parse", "HEAD")
    git(repo, "update-index", "--add", "--cacheinfo", "160000," + seed + ",vendor/submodule")
    git(repo, "-c", "user.name=Source Inventory Fixture", "-c",
        "user.email=fixture@example.invalid", "commit", "-qm", "opaque gitlink")
    lock = parent / "lock.json"
    lock.write_text(json.dumps({"linux": {"commit": git(repo, "rev-parse", "HEAD")}}))
    return repo, lock


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="linux-sparse-inventory-")
        self.addCleanup(self.temporary.cleanup)
        self.parent = Path(self.temporary.name)
        self.repo, self.lock = fixture(self.parent)
        self.out = self.parent / "inventory"

    def read_jsonl(self, name: str) -> list[dict]:
        return [json.loads(line) for line in lzma.decompress((self.out / name).read_bytes()).split(b"\n") if line]

    def rewrite_artifact(self, name: str, raw: bytes) -> None:
        encoded = lzma.compress(raw, preset=6)
        (self.out / name).write_bytes(encoded)
        report_path = self.out / "inventory-report.json"
        report = json.loads(report_path.read_bytes())
        report["artifacts"][name] = {
            "file_bytes": len(encoded), "file_sha256": INV.digest(encoded),
            "uncompressed_bytes": len(raw), "uncompressed_sha256": INV.digest(raw)}
        report_path.write_text(json.dumps(report))

    def test_raw_paths_modes_gitlinks_and_tree_binding(self) -> None:
        report = INV.build(self.repo, self.lock, self.out)
        raw = lzma.decompress((self.out / "tracked-tree.ls-tree.z.xz").read_bytes())
        leaves, dirs = INV.parse_listing(raw)
        entries = dict(leaves)
        self.assertIn(b"odd\nname/Kconfig.extra", entries)
        self.assertIn(b"tab\tname.txt", entries)
        self.assertIsNone(entries[b"nonutf8_\xff/Kconfig.extra"]["path"])
        self.assertEqual(entries[b"name.c"]["mode"], "100755")
        self.assertEqual(entries[b"Kconfig.symlink"]["mode"], "120000")
        self.assertEqual(entries[b"vendor/submodule"]["mode"], "160000")
        self.assertNotIn("size", entries[b"name.c"])
        self.assertEqual(report["tree_objects_reconstructed"], len(dirs) + 1)
        checked = INV.verify(self.repo, self.lock, self.out)
        self.assertTrue(all(checked["checks"].values()))
        self.assertFalse(checked["inventory_complete"])
        self.assertFalse(checked["full_rewrite_complete"])

    def test_numeric_symbols_physical_lines_and_unparsed_operands(self) -> None:
        INV.build(self.repo, self.lock, self.out)
        rows = [r for r in self.read_jsonl("kconfig-declarations.jsonl.xz") if r["path"] == "Kconfig"]
        self.assertEqual([r["line"] for r in rows], [1, 3, 5, 6, 7, 9, 10, 11, 12, 13, 16])
        self.assertEqual([r["symbol"] for r in rows],
            ["64BIT", "CORE", "EXAMPLE_IN_HELP", None, None, "DUP", "DUP", None, None, None, "EOF"])
        self.assertEqual(base64.b64decode(rows[0]["raw_b64"]), b"config 64BIT\r")
        blob = (self.repo / "Kconfig").read_bytes()
        for row in rows:
            self.assertEqual(blob[row["start_byte"]:row["end_byte"]], base64.b64decode(row["raw_b64"]))
        self.assertNotIn("FALSE_FORMFEED", [r["symbol"] for r in rows])

    def test_explicit_path_selectors_and_nonregular_kconfig(self) -> None:
        report = INV.build(self.repo, self.lock, self.out)
        self.assertEqual(report["counts"]["kconfig_paths"], 4)
        self.assertEqual(report["counts"]["kconfig_nonregular_not_followed"], 1)
        link = next(r for r in self.read_jsonl("kconfig-files.jsonl.xz") if r["path"] == "Kconfig.symlink")
        self.assertEqual(link["status"], "NONREGULAR_NOT_FOLLOWED")
        self.assertEqual(link["declaration_candidates"], 0)
        self.assertEqual([r["path"] for r in self.read_jsonl("arch-syscall-table-paths.jsonl.xz")],
                         ["arch/x86/entry/syscalls/syscall_64.tbl"])
        self.assertEqual([r["path"] for r in self.read_jsonl("generic-syscall-table-paths.jsonl.xz")],
                         ["scripts/syscall.tbl"])
        self.assertEqual([r["path"] for r in self.read_jsonl("uapi-header-paths.jsonl.xz")],
                         ["arch/x86/include/uapi/asm/demo.h", "include/uapi/linux/demo.h"])

    def test_immutable_objects_ignore_worktree_poison(self) -> None:
        first = INV.build(self.repo, self.lock, self.out)
        put(self.repo, "Kconfig", b"config POISON\n")
        put(self.repo, "include/uapi/poison.h", b"untracked\n")
        second = INV.build(self.repo, self.lock, self.parent / "repeat")
        self.assertEqual(first, second)
        INV.verify(self.repo, self.lock, self.out)

    def test_missing_unrelated_blob_does_not_prevent_inventory(self) -> None:
        oid = git(self.repo, "rev-parse", "HEAD:name.c")
        (self.repo / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
        INV.build(self.repo, self.lock, self.out)
        INV.verify(self.repo, self.lock, self.out)

    def test_missing_kconfig_blob_fails_closed(self) -> None:
        oid = git(self.repo, "rev-parse", "HEAD:Kconfig")
        (self.repo / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
        with self.assertRaisesRegex(ValueError, "missing Kconfig blob"):
            INV.build(self.repo, self.lock, self.out)
        self.assertFalse((self.out / "inventory-report.json").exists())

    def test_wrong_pinned_head_fails_closed(self) -> None:
        self.lock.write_text(json.dumps({"linux": {"commit": "f" * 40}}))
        with self.assertRaisesRegex(ValueError, "HEAD mismatch"):
            INV.build(self.repo, self.lock, self.out)

    def test_omitted_subtree_fails_even_with_resigned_artifact(self) -> None:
        INV.build(self.repo, self.lock, self.out)
        name = "tracked-tree.ls-tree.z.xz"
        raw = lzma.decompress((self.out / name).read_bytes())
        kept = [row for row in raw[:-1].split(b"\0") if not
                (row.split(b"\t", 1)[1] == b"arch" or row.split(b"\t", 1)[1].startswith(b"arch/"))]
        self.rewrite_artifact(name, b"\0".join(kept) + b"\0")
        with self.assertRaisesRegex(ValueError, "Git tree hash mismatch"):
            INV.verify(self.repo, self.lock, self.out)

    def test_duplicate_leaf_fails_even_with_resigned_artifact(self) -> None:
        INV.build(self.repo, self.lock, self.out)
        name = "tracked-tree.ls-tree.z.xz"
        raw = lzma.decompress((self.out / name).read_bytes())
        self.rewrite_artifact(name, raw + raw.split(b"\0", 1)[0] + b"\0")
        with self.assertRaisesRegex(ValueError, "duplicate Git tree path"):
            INV.verify(self.repo, self.lock, self.out)

    def test_count_tampering_and_file_corruption_fail_closed(self) -> None:
        INV.build(self.repo, self.lock, self.out)
        report_file = self.out / "inventory-report.json"
        original = report_file.read_bytes()
        report = json.loads(original)
        report["counts"]["tracked_leaves"] -= 1
        report_file.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "count mismatch"):
            INV.verify(self.repo, self.lock, self.out)
        report_file.write_bytes(original)
        manifest = self.out / "kconfig-declarations.jsonl.xz"
        manifest.write_bytes(manifest.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "artifact identity mismatch"):
            INV.verify(self.repo, self.lock, self.out)

    def test_kconfig_location_tampering_fails_after_resigning(self) -> None:
        INV.build(self.repo, self.lock, self.out)
        name = "kconfig-declarations.jsonl.xz"
        rows = self.read_jsonl(name)
        rows[0]["line"] += 1
        self.rewrite_artifact(name, INV.jsonl(rows))
        with self.assertRaisesRegex(ValueError, "candidate replay differs"):
            INV.verify(self.repo, self.lock, self.out)

    def test_truncated_listing_and_invalid_modes_rejected(self) -> None:
        for raw, reason in [
            (b"truncated", "truncated NUL-delimited"),
            (b"row\0\0", "empty record"),
            (b"100644 blob " + b"a" * 40 + b"\t../escape\0", "invalid Git path"),
            (b"160000 blob " + b"a" * 40 + b"\tbad-mode\0", "invalid Git mode"),
        ]:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(ValueError, reason):
                    INV.parse_listing(raw)

    def test_git_reads_disable_lazy_fetch_and_replacement_objects(self) -> None:
        with mock.patch.object(INV.subprocess, "run") as run:
            run.return_value.stdout = b""
            run.return_value.returncode = 0
            INV.git(self.repo, "ls-tree", "--full-tree", "-r", "-z", "HEAD")
        args, kwargs = run.call_args
        self.assertEqual(args[0][:4], ["git", "--no-replace-objects", "-C", str(self.repo)])
        self.assertNotIn("-l", args[0])
        self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")

    def test_batch_content_hash_and_blob_scope_checks(self) -> None:
        row = (b"Kconfig", {"oid": "1" * 40, "mode": "100644"})
        fake = b"1" * 40 + b" blob 3\nabc\n"
        with mock.patch.object(INV, "git", return_value=fake):
            with self.assertRaisesRegex(ValueError, "content hash mismatch"):
                INV.read_kconfig_blobs(self.repo, [row])
        with self.assertRaisesRegex(ValueError, "regular Kconfig candidates only"):
            INV.read_kconfig_blobs(self.repo, [(b"drivers/huge.c", row[1])])


if __name__ == "__main__":
    unittest.main(verbosity=2)
