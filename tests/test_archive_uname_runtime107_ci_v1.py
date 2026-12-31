#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real Git/source custody and unchanged tar archiver tests; no runtime credit."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import archive_uname_runtime107_ci_v1 as subject


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="runtime107-source-custody-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.serial = 0

    def git(self, checkout, *args):
        result = subprocess.run(["git", "-c", "safe.directory=" + str(checkout), *args],
            cwd=checkout, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def commit(self, checkout):
        self.git(checkout, "add", ".")
        self.git(checkout, "-c", "user.name=HeptaKernel fixture",
            "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            "commit", "-qm", "Transport fixture only, zero runtime qualification")
        return self.git(checkout, "rev-parse", "HEAD").decode().strip()

    def fixture(self, *, freeze=True):
        self.serial += 1
        root = self.root / str(self.serial)
        root.mkdir()
        checkout, output = root / "checkout", root / "evidence"
        checkout.mkdir()
        output.mkdir(mode=0o700)
        for name in sorted(subject.REQUIRED):
            target = checkout / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if name in (subject.FILES[1], "tools/archive_uname_runtime107_ci_v1.py"):
                target.write_bytes((ROOT / name).read_bytes())
            else:
                target.write_text("Transport fixture, no runtime credit: " + name + "\n")
            target.chmod(0o644)
        extras = {
            "tools/indirect-helper.py": b"value = 'complete imported-source fixture'\n",
            "tools/early-import-failure.py": b"raise RuntimeError('deliberate transport-fixture import failure')\n",
            "tests/fixtures/nested/source-data.bin": bytes(range(256)) * 4097,
            "compatibility/fixture-abi.json": b'{"fixture_only":true,"runtime_qualified":false}\n',
            "arch/x86_64/fixture.S": b"/* transport fixture only */\n",
            "src/fixture.hepta": b"transport fixture only\n",
            "validation/excluded-runtime/toolchain.bin": b"not copied: baseline archive retains real binaries\n",
            "toolchains/excluded.bin": b"not copied: no runtime credit\n",
        }
        for name, raw in extras.items():
            path = checkout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
        (checkout / "tools/indirect-helper.py").chmod(0o751)
        self.git(checkout, "init", "-q")
        commit = self.commit(checkout)
        environment = dict(os.environ, GITHUB_SHA=commit, GITHUB_RUN_ID="fixture",
                           GITHUB_RUN_ATTEMPT="1", GITHUB_EVENT_NAME="transport-test")
        argv = [sys.executable, "-I", "-S", "-B", str(checkout / "tools/archive_uname_runtime107_ci_v1.py"),
                "--root", str(output)]
        (output / "fixture-scope.json").write_text(json.dumps(dict(fixture_only=True,
            runtime_qualified=False, new_guest_executions=0, new_hia_compiler_invocations=0,
            full_linux_acceptance="HOLD")) + "\n")
        if freeze:
            self.invoke(argv + ["--freeze"], environment, success=True)
        (output / "payload").mkdir(mode=0o750)
        file = output / "payload/native-mode-fixture"
        file.write_bytes(b"transport-only\0" * 1024)
        file.chmod(0o751)
        return checkout, output, environment, argv

    def invoke(self, argv, environment, *, success):
        result = subprocess.run(argv, env=environment, capture_output=True, timeout=30)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        else:
            self.assertNotEqual(result.returncode, 0)
        return result

    def refused(self, output, argv, environment):
        self.invoke(argv, environment, success=False)
        self.assertFalse(output.with_name(output.name + ".tar.xz").exists())
        self.assertFalse(output.with_name(output.name + ".tar.xz.index.json").exists())

    def test_real_full_source_freeze_pack_and_complete_tar_readback(self):
        checkout, output, environment, argv = self.fixture()
        context = json.loads((output / "context.json").read_bytes())
        names = set(context["source_inputs"])
        expected = {path.relative_to(checkout).as_posix() for folder in subject.SOURCE_DIRECTORIES
                    for path in (checkout / folder).rglob("*") if path.is_file()} | set(subject.WORKFLOWS)
        self.assertEqual(names, expected)
        self.assertGreater(len(names), len(subject.FILES))
        self.assertEqual(context["source_files"], len(names))
        self.assertEqual(context["source_bytes"], sum((checkout / name).stat().st_size for name in names))
        self.assertFalse(context["runtime_qualified"])
        self.assertEqual(context["full_linux_acceptance"], "HOLD")
        self.assertFalse(any(name.startswith(("validation/", "toolchains/")) for name in names))
        self.assertGreater((checkout / "tests/fixtures/nested/source-data.bin").stat().st_size, subject.CHUNK)
        for name in names:
            original, frozen = checkout / name, output / "ci-sources" / name
            self.assertEqual(frozen.read_bytes(), original.read_bytes())
            self.assertEqual(stat.S_IMODE(frozen.stat().st_mode), stat.S_IMODE(original.stat().st_mode))
            self.assertEqual(context["source_inputs"][name]["mode"], stat.S_IMODE(original.stat().st_mode))
        self.invoke(argv, environment, success=True)
        archive = output.with_name(output.name + ".tar.xz")
        index = json.loads(archive.with_name(archive.name + ".index.json").read_bytes())
        self.assertEqual(index["status"], "ARCHIVE_READBACK_PASS")
        self.assertEqual(index["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertEqual((output / "archive-evidence.py").read_bytes(), subject.original_archiver())
        with tarfile.open(archive, "r:xz") as packed:
            self.assertEqual(set(packed.getnames()), set(index["files"]))
            for name in ("payload/native-mode-fixture", "ci-sources/tools/indirect-helper.py"):
                self.assertEqual(packed.getmember(name).mode, 0o751)
                self.assertEqual(packed.extractfile(name).read(), (output / name).read_bytes())
            self.assertEqual(packed.extractfile("context.json").read(), (output / "context.json").read_bytes())

    def test_early_interpreter_failure_keeps_all_source_custody_without_runtime_credit(self):
        checkout, output, environment, argv = self.fixture()
        failed = subprocess.run([sys.executable, "-I", "-S", "-B",
            str(checkout / "tools/early-import-failure.py")], capture_output=True, env=environment, timeout=10)
        self.assertNotEqual(failed.returncode, 0)
        (output / "preflight.stdout").write_bytes(failed.stdout)
        (output / "preflight.stderr").write_bytes(failed.stderr)
        (output / "preflight.exitcode").write_text(str(failed.returncode) + "\n")
        self.invoke(argv, environment, success=True)
        with tarfile.open(output.with_name(output.name + ".tar.xz"), "r:xz") as archive:
            self.assertEqual(archive.extractfile("preflight.stderr").read(), failed.stderr)
            self.assertIn(b"deliberate transport-fixture import failure", failed.stderr)
            for name in subject.REQUIRED:
                self.assertEqual(archive.extractfile("ci-sources/" + name).read(), (checkout / name).read_bytes())
            context = json.loads(archive.extractfile("context.json").read())
            scope = json.loads(archive.extractfile("fixture-scope.json").read())
            self.assertFalse(context["runtime_qualified"])
            self.assertEqual(context["new_guest_executions"], 0)
            self.assertTrue(scope["fixture_only"])
            self.assertFalse(scope["runtime_qualified"])

    def test_source_byte_or_permission_changes_refused_before_packing(self):
        for change in ("bytes", "permission", "executable"):
            with self.subTest(change=change):
                checkout, output, environment, argv = self.fixture()
                path = checkout / "tools/disk_init_uname_runtime107_provider_v1.py"
                if change == "bytes":
                    path.write_bytes(path.read_bytes() + b"changed\n")
                else:
                    path.chmod(0o600 if change == "permission" else 0o755)
                self.refused(output, argv, environment)

    def test_new_untracked_staged_or_committed_source_membership_is_refused(self):
        for change in ("untracked", "staged", "committed"):
            with self.subTest(change=change):
                checkout, output, environment, argv = self.fixture()
                (checkout / "tools/new-source.py").write_text("unfrozen input\n")
                if change == "staged":
                    self.git(checkout, "add", "tools/new-source.py")
                elif change == "committed":
                    environment["GITHUB_SHA"] = self.commit(checkout)
                self.refused(output, argv, environment)

    def test_deleted_working_or_staged_source_is_refused(self):
        for staged in (False, True):
            with self.subTest(staged=staged):
                checkout, output, environment, argv = self.fixture()
                name = "tools/indirect-helper.py"
                (checkout / name).unlink()
                if staged:
                    self.git(checkout, "add", "-u", name)
                self.refused(output, argv, environment)

    def test_ignored_untracked_source_is_not_an_allowed_import_backdoor(self):
        checkout, output, environment, argv = self.fixture()
        (checkout / ".git/info/exclude").write_text("tools/ignored-shadow.py\n")
        (checkout / "tools/ignored-shadow.py").write_text("unfrozen ignored input\n")
        self.refused(output, argv, environment)

    def test_frozen_copy_bytes_modes_additions_and_removals_are_refused(self):
        for change in ("bytes", "mode", "added", "removed", "directory"):
            with self.subTest(change=change):
                checkout, output, environment, argv = self.fixture()
                frozen = output / "ci-sources/tools/indirect-helper.py"
                if change == "bytes":
                    frozen.write_text("altered custody\n")
                elif change == "mode":
                    frozen.chmod(0o700)
                elif change == "added":
                    frozen.with_name("extra-source.py").write_text("unexpected\n")
                elif change == "directory":
                    frozen.with_name("extra-empty-directory").mkdir()
                else:
                    frozen.unlink()
                self.refused(output, argv, environment)

    def test_symlink_hardlink_and_fifo_sources_are_refused_without_blocking(self):
        for kind in ("symlink", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                checkout, output, environment, argv = self.fixture(freeze=False)
                path = checkout / "tools/indirect-helper.py"
                original = checkout.parent / "external-source"
                path.rename(original)
                if kind == "symlink":
                    path.symlink_to(original)
                elif kind == "hardlink":
                    os.link(original, path)
                else:
                    os.mkfifo(path)
                self.invoke(argv + ["--freeze"], environment, success=False)
                self.assertFalse((output / "context.json").exists())

    def test_tracked_symlink_and_symlink_parent_are_refused(self):
        checkout, output, environment, argv = self.fixture(freeze=False)
        (checkout / "tools/tracked-link.py").symlink_to("indirect-helper.py")
        environment["GITHUB_SHA"] = self.commit(checkout)
        self.invoke(argv + ["--freeze"], environment, success=False)
        self.assertFalse((output / "context.json").exists())
        checkout, output, environment, argv = self.fixture()
        directory = checkout / "tests/fixtures"
        destination = checkout.parent / "external-fixtures"
        directory.rename(destination)
        directory.symlink_to(destination, target_is_directory=True)
        self.refused(output, argv, environment)

    def test_assume_unchanged_index_does_not_hide_modified_bytes(self):
        checkout, output, environment, argv = self.fixture(freeze=False)
        name = "tools/indirect-helper.py"
        self.git(checkout, "update-index", "--assume-unchanged", name)
        (checkout / name).write_text("modified but index pretends unchanged\n")
        self.invoke(argv + ["--freeze"], environment, success=False)
        self.assertFalse((output / "context.json").exists())

    def test_excluded_baseline_binary_changes_do_not_enter_source_snapshot(self):
        checkout, output, environment, argv = self.fixture()
        (checkout / "validation/excluded-runtime/toolchain.bin").write_bytes(b"changed excluded fixture")
        (checkout / "toolchains/new-untracked-bin").write_bytes(b"excluded fixture")
        self.invoke(argv, environment, success=True)
        context = json.loads((output / "context.json").read_bytes())
        self.assertTrue(context["source_policy"]["root_validation_and_toolchains_directories_excluded"])
        self.assertFalse(any(name.startswith(("validation/", "toolchains/"))
                             for name in context["source_inputs"]))

    def test_special_payload_entry_remains_rejected_by_original_archiver(self):
        checkout, output, environment, argv = self.fixture()
        (output / "escape").symlink_to(checkout, target_is_directory=True)
        self.invoke(argv, environment, success=False)
        self.assertFalse(output.with_name(output.name + ".tar.xz.index.json").exists())

    def test_changed_context_manifest_policy_and_scope_are_refused(self):
        for kind in ("commit", "membership", "mode", "policy", "scope", "duplicate"):
            with self.subTest(kind=kind):
                checkout, output, environment, argv = self.fixture()
                path = output / "context.json"
                context = json.loads(path.read_bytes())
                if kind == "commit":
                    context["source_commit"] = "0" * 40
                elif kind == "membership":
                    context["source_inputs"].pop("tools/indirect-helper.py")
                elif kind == "mode":
                    context["source_inputs"]["tools/indirect-helper.py"]["mode"] = 0o700
                elif kind == "policy":
                    context["source_policy"]["selected_git_tracked_files_complete"] = False
                elif kind == "scope":
                    context["runtime_qualified"] = True
                raw = json.dumps(context).encode()
                if kind == "duplicate":
                    raw = raw[:-1] + b', "source_files": 1}'
                path.write_bytes(raw)
                self.refused(output, argv, environment)

    def test_second_freeze_cannot_replace_existing_custody(self):
        checkout, output, environment, argv = self.fixture()
        before = (output / "context.json").read_bytes()
        self.invoke(argv + ["--freeze"], environment, success=False)
        self.assertEqual((output / "context.json").read_bytes(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
