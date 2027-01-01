#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise portable compiler restoration and zero-execution replay selection."""
from __future__ import annotations
import fnmatch
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Clock-step entry tests require assertions")
ROOT = Path(__file__).resolve().parents[1]
BYTECODE = tempfile.TemporaryDirectory(prefix="clock-step-entry-source-cache-")
sys.pycache_prefix = BYTECODE.name
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import restore_task_cpu_clock_step_toolchains_v1 as portable


class PortableEntry(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="clock-step-entry-")
        self.base = Path(self.temporary.name).resolve()

    def tearDown(self):
        self.temporary.cleanup()

    def test_all_originals_and_current_sources(self):
        report, selected = portable.check_capsule()
        self.assertEqual((report["members"], report["source_file_count"]), (488, 96))
        self.assertEqual((report["original_source_file_count"], report["supplemental_source_file_count"]), (85, 11))
        self.assertEqual(set(selected), set(portable.COMPILER_FILES))
        self.assertEqual(report["new_native_subject_calls"], 0)

    def test_restore_and_original_compiler_admission(self):
        report = portable.restore(self.base / "toolchains")
        self.assertEqual(report["status"], "RESTORED")
        self.assertEqual(report["restored_files"], 8)
        self.assertFalse(report["compiler_execution_performed"])
        self.assertTrue(Path(report["core_compiler"]).stat().st_mode & 0o111)
        self.assertEqual(json.loads((self.base / "toolchains/report.json").read_text()), report)

    def test_existing_output_is_unchanged(self):
        target = self.base / "existing"
        target.mkdir()
        (target / "sentinel").write_bytes(b"retained")
        with self.assertRaisesRegex(AssertionError, "already exists"):
            portable.restore(target)
        self.assertEqual(list(target.iterdir()), [target / "sentinel"])
        self.assertEqual((target / "sentinel").read_bytes(), b"retained")

    def test_corrupt_archive_is_refused(self):
        capsule = self.base / "corrupt"
        capsule.mkdir()
        shutil.copyfile(portable.CAPSULE / "archive-members.json", capsule / "archive-members.json")
        raw = bytearray((portable.CAPSULE / "complete-originals.tar.xz").read_bytes())
        raw[50] ^= 1
        (capsule / "complete-originals.tar.xz").write_bytes(raw)
        with self.assertRaisesRegex(AssertionError, "changed archive"):
            portable.check_capsule(capsule=capsule)

    def test_changed_current_source_is_refused(self):
        report, _ = portable.check_capsule()
        candidate = self.base / "source"
        for row in report["current_source_files"]:
            path = candidate / row["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / row["path"], path)
        source = candidate / "src/task_cpu_clock_step_v1.hepta"
        source.write_bytes(source.read_bytes() + b"\n")
        with self.assertRaisesRegex(AssertionError, "current source differs"):
            portable.check_capsule(root=candidate)

    def test_each_supplemental_dependency_change_is_refused(self):
        report, _ = portable.check_capsule()
        candidate = self.base / "supplemental-source"
        for row in report["current_source_files"]:
            path = candidate / row["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / row["path"], path)
        for name in portable.SUPPLEMENTAL_SOURCES:
            with self.subTest(path=name):
                path = candidate / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(AssertionError, "supplemental source differs"):
                    portable.check_capsule(root=candidate)
                path.write_bytes(original)

    def test_new_dynamic_toolchain_dependency_is_refused(self):
        report, _ = portable.check_capsule()
        candidate = self.base / "expanded-source"
        for row in report["current_source_files"]:
            path = candidate / row["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / row["path"], path)
        (candidate / "compatibility/future-clock-toolchain-lock.json").write_text("{}\n")
        with self.assertRaisesRegex(AssertionError, "toolchain lock inventory differs"):
            portable.check_capsule(root=candidate)

    def test_actual_provider_reads_are_bound(self):
        # Observe fresh-process provider imports and author checks rather than
        # deriving expected dependencies from the same declared source list.
        code = '''
import json, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
reads = set()
bytecode = set()
def observe(event, args):
    if event != "open" or not isinstance(args[0], (str, bytes)):
        return
    path = Path(args[0]).resolve()
    if path.is_relative_to(root) and path.suffix == ".pyc":
        bytecode.add(str(path.relative_to(root)))
    if path.is_relative_to(root) and path.suffix in (".py", ".hepta", ".json", ".md"):
        reads.add(str(path.relative_to(root)))
sys.addaudithook(observe)
sys.path[:0] = [str(root / "tests"), str(root / "tools")]
import task_cpu_clock_step_v1_build_support as support
support.source_binding()
support.source_paths()
print(json.dumps({"reads": sorted(reads), "bytecode": sorted(bytecode)}))
'''
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-X",
            "pycache_prefix=" + str(self.base / "unused-bytecode"), "-c", code, str(ROOT)],
            capture_output=True, text=True, timeout=30, check=True)
        trace = json.loads(result.stdout)
        self.assertEqual(trace["bytecode"], [])
        observed = set(trace["reads"])
        self.assertIn("src/task_cpu_clock_step_v1.hepta", observed)
        self.assertIn("src/linux_clocksource_elapsed_v1.hepta", observed)
        report, _ = portable.check_capsule()
        bound = {row["path"] for row in report["current_source_files"]}
        self.assertEqual(observed - bound, set(), sorted(observed - bound))

    def test_optimized_cli_refuses_before_output(self):
        for flag in ("-O", "-OO"):
            output = self.base / flag.removeprefix("-")
            result = subprocess.run([sys.executable, "-I", "-S", "-B", flag,
                str(ROOT / "tools/restore_task_cpu_clock_step_toolchains_v1.py"),
                "--output", str(output)], capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"requires assertions", result.stderr)
            self.assertFalse(output.exists())

    def test_make_replay_has_no_build_dependency(self):
        output = self.base / "retained campaign"
        result = subprocess.run(["make", "--no-print-directory", "-n", "-f",
            "tools/task_cpu_clock_step_v1.mk", "replay-cpu-clock-step-v1",
            "CPU_CLOCK_STEP_OUTPUT=" + str(output)], cwd=ROOT,
            capture_output=True, text=True, timeout=10, check=True)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(shlex.split(lines[0]), ["test", "!", "-e", str(output / "unused-bytecode")])
        args = shlex.split(lines[1])
        self.assertIn("pycache_prefix=" + str(output / "unused-bytecode"), args)
        self.assertIn("--verify-only", args)
        self.assertEqual(args[-1], str(output / "native/report.json"))
        self.assertNotIn("--core-compiler", args)
        self.assertFalse(output.exists())

    def test_workflow_triggers_cover_frozen_source_closure(self):
        report, _ = portable.check_capsule()
        workflow = (ROOT / ".github/workflows/native-task-cpu-clock-step-v1.yml").read_text()
        patterns = re.findall(r"^      - (.+)$", workflow, re.M)
        required = [row["path"] for row in report["current_source_files"]]
        required += ["tools/restore_task_cpu_clock_step_toolchains_v1.py",
                     "tools/task_cpu_clock_step_v1.mk",
                     "tests/test_task_cpu_clock_step_entry_v1.py",
                     "compatibility/future-clock-toolchain-lock.json"]
        for name in required:
            self.assertTrue(any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns), name)


if __name__ == "__main__":
    unittest.main()
