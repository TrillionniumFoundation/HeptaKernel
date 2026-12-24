#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the two real foundation image publication recipes as build data.

Only the exact Makefile stanzas for kernel.elf and kernel-multiboot.elf are
copied into a fresh fixture. Controlled ld/objcopy replacements write ordinary
bytes and never compile, load, boot or execute an image. No other Make target,
HIA compiler, guest runner or production payload is invoked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LINK = "build/kernel.elf"
WRAP = "build/kernel-multiboot.elf"
LINK_INPUTS = (
    "build/boot.o", "build/kernel.o", "build/e820-boot.o",
    "build/arena-boot.o", "build/owner-boot.o", "build/reservation-boot.o",
    "build/pte-boot.o", "build/pt-commit-boot.o", "build/pf-gate-boot.o",
    "build/idt-gate-boot.o", "build/user-gdt-boot.o",
    "build/tss-gdt-boot.o", "build/tss-state-boot.o",
)
LINK_FLAGS = (
    "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
    "-T", "arch/x86_64/linker.ld",
)
SUCCESS = {
    "ld": b"complete linked-image fixture\n" + bytes(range(256)) * 3,
    "objcopy": b"complete multiboot-container fixture\n" + bytes(range(255, -1, -1)) * 3,
}
PARTIAL = b"partial rejected image\n"
PREVIOUS = b"previously accepted image bytes\n"
EPOCH_NS = 1_600_000_000_000_000_000
OBSERVATIONS = []

# Child tool fixture. The recipe shell is this process's direct parent.
# A signal case affects only that fresh shell, never the test runner or Make.
TOOL_SOURCE = r'''import json
import os
from pathlib import Path
import signal
import sys

kind = sys.argv[1]
args = sys.argv[2:]
if kind == "ld":
    output = Path(args[args.index("-o") + 1])
elif kind == "objcopy":
    if args[:2] != ["-O", "elf32-i386"] or len(args) != 4:
        raise SystemExit("unexpected objcopy arguments")
    output = Path(args[-1])
else:
    raise SystemExit("unexpected tool")
mode = os.environ["IMAGE_TOOL_MODE"]
with Path(os.environ["IMAGE_TOOL_LOG"]).open("a", encoding="utf-8") as stream:
    stream.write(json.dumps({"tool": kind, "mode": mode, "args": args,
                             "output": str(output)}, sort_keys=True) + "\n")
if mode == "fail-before-write":
    raise SystemExit(37)
if mode == "success":
    if kind == "ld":
        payload = b"complete linked-image fixture\n" + bytes(range(256)) * 3
    else:
        payload = b"complete multiboot-container fixture\n" + bytes(range(255, -1, -1)) * 3
    output.write_bytes(payload)
    raise SystemExit(0)
if mode == "empty-success":
    output.write_bytes(b"")
    raise SystemExit(0)
output.write_bytes(b"partial rejected image\n")
if mode == "fail-after-write":
    raise SystemExit(37)
if mode in ("signal-HUP", "signal-INT", "signal-TERM"):
    os.kill(os.getppid(), getattr(signal, "SIG" + mode.split("-")[1]))
    raise SystemExit(0)
raise SystemExit("unexpected fixture mode")
'''


def recipe(text: str, target: str) -> tuple[str, tuple[str, ...]]:
    lines = text.splitlines(keepends=True)
    indexes = [i for i, line in enumerate(lines) if line.startswith(target + ":")]
    if len(indexes) != 1:
        raise AssertionError("expected one explicit recipe for " + target)
    start = indexes[0]
    stop = start + 1
    while stop < len(lines) and lines[stop].startswith("\t"):
        stop += 1
    if stop == start + 1:
        raise AssertionError("missing recipe for " + target)
    header = lines[start].rstrip("\n")
    prerequisites = tuple(header.split(":", 1)[1].split())
    if any(token in header for token in ("$", "|", ";")):
        raise AssertionError("unexpected dynamic prerequisites")
    return "".join(lines[start:stop]), prerequisites


def write_fixture(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    os.utime(path, ns=(EPOCH_NS, EPOCH_NS))


class ImagePublication(unittest.TestCase):
    fixture_parent = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.production = (ROOT / "Makefile").read_text(encoding="utf-8")
        cls.rules = {name: recipe(cls.production, name)[0] for name in (LINK, WRAP)}
        cls.make = shutil.which("make")
        if cls.make is None:
            raise AssertionError("GNU make is required; this control may not be skipped")

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="foundation-image-publication-", dir=self.fixture_parent)
        self.addCleanup(self.temporary.cleanup)
        self.project = Path(self.temporary.name)
        self.makefile = self.project / "Makefile"
        self.install_rules(self.rules)
        for name in (*LINK_INPUTS, "arch/x86_64/linker.ld"):
            write_fixture(self.project / name, ("input:" + name + "\n").encode())
        binaries = self.project / "test-bin"
        binaries.mkdir()
        driver = binaries / "image_tool.py"
        driver.write_text(TOOL_SOURCE, encoding="utf-8")
        for name in ("ld", "objcopy"):
            wrapper = binaries / name
            wrapper.write_text(
                "#!/bin/sh\nexec \"$IMAGE_TEST_PYTHON\" -I -S -B "
                "\"$IMAGE_TOOL_DRIVER\" " + name + " \"$@\"\n",
                encoding="utf-8",
            )
            wrapper.chmod(0o755)
        self.log = self.project / "tool-calls.jsonl"
        self.environment = {
            "PATH": str(binaries) + os.pathsep + os.defpath,
            "LC_ALL": "C",
            "IMAGE_TEST_PYTHON": sys.executable,
            "IMAGE_TOOL_DRIVER": str(driver),
            "IMAGE_TOOL_LOG": str(self.log),
        }

    def install_rules(self, rules: dict[str, str]) -> None:
        text = "SHELL := /bin/sh\n.DEFAULT_GOAL := " + LINK + "\n\n"
        text += rules[LINK] + "\n" + rules[WRAP]
        write_fixture(self.makefile, text.encode())

    def seed(self, target: str, existing: bool) -> Path:
        # Isolate objcopy: its existing input is newer than every link input.
        if target == WRAP:
            linked = self.project / LINK
            write_fixture(linked, SUCCESS["ld"])
            os.utime(linked, ns=(EPOCH_NS + 100, EPOCH_NS + 100))
        output = self.project / target
        if existing:
            write_fixture(output, PREVIOUS)
            os.utime(output, ns=(EPOCH_NS - 100, EPOCH_NS - 100))
        else:
            output.unlink(missing_ok=True)
        return output

    def calls(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def invoke(self, target: str, mode: str) -> subprocess.CompletedProcess:
        before = len(self.calls())
        result = subprocess.run(
            [self.make, "--no-print-directory", "-rR", "-s", target],
            cwd=self.project,
            env=dict(self.environment, IMAGE_TOOL_MODE=mode),
            text=True, capture_output=True, timeout=15,
        )
        called = self.calls()[before:]
        OBSERVATIONS.append({
            "test": self.id().rsplit(".", 1)[-1], "target": target,
            "mode": mode, "make_exit": result.returncode, "tool_calls": called,
            "stdout": result.stdout, "stderr": result.stderr,
        })
        return result

    def check_tool_call(self, row: dict, target: str, temporary: bool = True) -> None:
        kind = "ld" if target == LINK else "objcopy"
        self.assertEqual(row["tool"], kind)
        output = Path(row["output"])
        if temporary:
            self.assertEqual(output.parent, Path("build"))
            prefix = ".kernel-link." if target == LINK else ".kernel-multiboot."
            self.assertTrue(output.name.startswith(prefix))
            self.assertNotEqual(str(output), target)
        else:
            self.assertEqual(str(output), target)
        if kind == "ld":
            self.assertEqual(row["args"], [*LINK_FLAGS, "-o", str(output), *LINK_INPUTS])
        else:
            self.assertEqual(row["args"], ["-O", "elf32-i386", LINK, str(output)])

    def no_temporary_files(self) -> None:
        self.assertEqual(list((self.project / "build").glob(".kernel-*")), [])

    def refusal_then_retry(self, target: str, mode: str, existing: bool) -> None:
        output = self.seed(target, existing)
        before_stat = output.stat() if existing else None
        result = self.invoke(target, mode)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.check_tool_call(self.calls()[-1], target)
        if existing:
            self.assertEqual(output.read_bytes(), PREVIOUS)
            self.assertEqual(output.stat().st_mtime_ns, before_stat.st_mtime_ns)
            self.assertEqual(output.stat().st_ino, before_stat.st_ino)
        else:
            self.assertFalse(output.exists())
        self.no_temporary_files()
        first_temporary = self.calls()[-1]["output"]
        before = len(self.calls())
        retried = self.invoke(target, "success")
        self.assertEqual(retried.returncode, 0, retried.stdout + retried.stderr)
        self.assertEqual(len(self.calls()), before + 1)
        self.check_tool_call(self.calls()[-1], target)
        self.assertNotEqual(self.calls()[-1]["output"], first_temporary)
        self.assertEqual(output.read_bytes(), SUCCESS["ld" if target == LINK else "objcopy"])
        self.no_temporary_files()

    def test_01_link_first_partial_failure_then_retry(self) -> None:
        self.refusal_then_retry(LINK, "fail-after-write", False)

    def test_02_link_existing_partial_failure_then_retry(self) -> None:
        self.refusal_then_retry(LINK, "fail-after-write", True)

    def test_03_wrap_first_partial_failure_then_retry(self) -> None:
        self.refusal_then_retry(WRAP, "fail-after-write", False)

    def test_04_wrap_existing_partial_failure_then_retry(self) -> None:
        self.refusal_then_retry(WRAP, "fail-after-write", True)

    def test_05_zero_exit_empty_output_is_refused(self) -> None:
        for target in (LINK, WRAP):
            for existing in (False, True):
                with self.subTest(target=target, existing=existing):
                    self.refusal_then_retry(target, "empty-success", existing)

    def test_06_nonzero_exit_without_output_is_refused(self) -> None:
        for target in (LINK, WRAP):
            for existing in (False, True):
                with self.subTest(target=target, existing=existing):
                    self.refusal_then_retry(target, "fail-before-write", existing)

    def test_07_hup_int_term_clean_and_preserve(self) -> None:
        for target in (LINK, WRAP):
            for signal_name in ("HUP", "INT", "TERM"):
                for existing in (False, True):
                    with self.subTest(target=target, signal=signal_name, existing=existing):
                        self.refusal_then_retry(target, "signal-" + signal_name, existing)

    def test_08_success_bytes_and_incremental_noop(self) -> None:
        for target in (LINK, WRAP):
            with self.subTest(target=target):
                output = self.seed(target, False)
                result = self.invoke(target, "success")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(output.read_bytes(), SUCCESS["ld" if target == LINK else "objcopy"])
                self.check_tool_call(self.calls()[-1], target)
                before = len(self.calls())
                same = self.invoke(target, "fail-after-write")
                self.assertEqual(same.returncode, 0, same.stdout + same.stderr)
                self.assertEqual(len(self.calls()), before)
                self.no_temporary_files()

    def test_09_makefile_edit_rebuilds_both_products(self) -> None:
        for target in (LINK, WRAP):
            with self.subTest(target=target):
                output = self.seed(target, True)
                os.utime(output, ns=(EPOCH_NS + 100, EPOCH_NS + 100))
                os.utime(self.makefile, ns=(EPOCH_NS + 200, EPOCH_NS + 200))
                if target == WRAP:
                    os.utime(self.project / LINK, ns=(EPOCH_NS + 300, EPOCH_NS + 300))
                before = len(self.calls())
                result = self.invoke(target, "success")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(len(self.calls()), before + 1)
                self.assertEqual(output.read_bytes(), SUCCESS["ld" if target == LINK else "objcopy"])
                self.check_tool_call(self.calls()[-1], target)

    def test_10_all_original_link_inputs_and_flags_remain(self) -> None:
        self.assertEqual(recipe(self.production, LINK)[1],
                         (*LINK_INPUTS, "arch/x86_64/linker.ld", "Makefile"))
        self.assertEqual(recipe(self.production, WRAP)[1], (LINK, "Makefile"))
        for target in (LINK, WRAP):
            self.seed(target, False)
            result = self.invoke(target, "success")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.check_tool_call(self.calls()[-1], target)
        self.assertIn("test-foundation-image-publication:\n", self.production)

    def test_11_previous_direct_output_rules_expose_the_defect(self) -> None:
        # Independent negative controls model the exact old commands. They
        # intentionally demonstrate Make accepting a partial file on retry.
        old = {
            LINK: LINK + ": " + " ".join((*LINK_INPUTS, "arch/x86_64/linker.ld"))
                  + "\n\tld " + " ".join(LINK_FLAGS)
                  + " -o \"$@\" " + " ".join(LINK_INPUTS) + "\n",
            WRAP: WRAP + ": " + LINK + "\n\tobjcopy -O elf32-i386 \"$<\" \"$@\"\n",
        }
        self.install_rules(old)
        for target in (LINK, WRAP):
            for existing in (False, True):
                with self.subTest(target=target, existing=existing):
                    output = self.seed(target, existing)
                    failed = self.invoke(target, "fail-after-write")
                    self.assertNotEqual(failed.returncode, 0)
                    self.check_tool_call(self.calls()[-1], target, temporary=False)
                    self.assertEqual(output.read_bytes(), PARTIAL)
                    before = len(self.calls())
                    skipped = self.invoke(target, "success")
                    self.assertEqual(skipped.returncode, 0)
                    self.assertEqual(len(self.calls()), before)
                    self.assertEqual(output.read_bytes(), PARTIAL)

    def test_12_source_fixture_never_invokes_real_build_or_guest(self) -> None:
        text = self.makefile.read_text()
        self.assertNotIn("include ", text)
        self.assertNotIn("HEPTA_COMPILER", text)
        self.assertNotIn("QEMU", text)
        self.assertNotIn("test-boot", text)
        self.assertEqual({line.split(":", 1)[0] for line in text.splitlines()
                          if line.startswith("build/")}, {LINK, WRAP})



class RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.method_outcomes = {}

    def startTest(self, test):
        self.method_outcomes[test.id()] = "RUNNING"
        super().startTest(test)

    def addSuccess(self, test):
        self.method_outcomes[test.id()] = "PASS"
        super().addSuccess(test)

    def addFailure(self, test, err):
        self.method_outcomes[test.id()] = "FAIL"
        super().addFailure(test, err)

    def addError(self, test, err):
        self.method_outcomes[test.id()] = "ERROR"
        super().addError(test, err)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.method_outcomes[test.id()] = (
                "FAIL" if issubclass(err[0], test.failureException) else "ERROR")
        super().addSubTest(test, subtest, err)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--work-root", type=Path)
    args = parser.parse_args()
    if args.work_root is not None:
        args.work_root.mkdir(parents=True, exist_ok=True)
        ImagePublication.fixture_parent = args.work_root.resolve()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ImagePublication)
    result = unittest.TextTestRunner(verbosity=2, resultclass=RecordedResult).run(suite)
    report = {
        "schema": "heptakernel.foundation-image-publication.v1",
        "status": "PASS" if result.wasSuccessful() else "FAIL",
        "tests": result.testsRun, "failures": len(result.failures),
        "errors": len(result.errors), "skipped": len(result.skipped),
        "source_makefile_sha256": hashlib.sha256((ROOT / "Makefile").read_bytes()).hexdigest(),
        "source_test_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "recipe_sha256": {key: hashlib.sha256(value.encode()).hexdigest()
                          for key, value in getattr(ImagePublication, "rules", {}).items()},
        "method_outcomes": result.method_outcomes,
        "observations": OBSERVATIONS,
        "make_invocations": len(OBSERVATIONS),
        "controlled_tool_invocations": sum(len(row["tool_calls"]) for row in OBSERVATIONS),
        "execution_scope": {
            "make": "two extracted production recipes in fresh fixtures",
            "external_image_tools": "controlled byte-writing replacements only",
            "hia_compiler_calls": 0, "real_linker_calls": 0,
            "payload_loads": 0, "payload_calls": 0, "guest_runs": 0,
        },
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
    print(json.dumps({key: report[key] for key in
                      ("schema", "status", "tests", "failures", "errors", "skipped")},
                     sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
