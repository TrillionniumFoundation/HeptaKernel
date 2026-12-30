#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual host ELF publication recipes with controlled failures.

These build-layer fixtures use small GNU-assembled ELF inputs. They do not
compile HIA, execute a kernel, or establish whole-Linux compatibility.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FAKE_TOOL = r'''import json, os, signal, sys
from pathlib import Path
args = sys.argv[1:]
compiler = Path(sys.argv[0]).name == "hia-compiler"
received = sys.stdin.buffer.read() if compiler else b""
destination = None if compiler else Path(args[args.index("-o") + 1])
configuration = json.loads((Path(sys.argv[0]).resolve().parent / "tool-config.json").read_text())
mode = configuration["mode"]
with open(configuration["log"], "a") as stream:
    stream.write(json.dumps(dict(mode=mode, compiler=compiler, argv=args,
                                input=received.hex(), compiler_path=os.environ.get("PATH"),
                                inherited_marker=os.environ.get("HIA_PUBLICATION_INHERITED"))) + "\n")
good = Path(configuration["good"]).read_bytes()
if mode == "empty-success":
    payload = b""
elif mode == "malformed-success":
    payload = b"not a complete ELF artifact"
elif mode == "truncated-success":
    payload = good[:64]
elif mode == "fail-partial" or mode.startswith("signal-"):
    payload = b"partial artifact from interrupted producer"
else:
    payload = good
if compiler:
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()
else:
    destination.write_bytes(payload)
if mode.startswith("signal-"):
    os.kill(os.getppid(), getattr(signal, "SIG" + mode[7:]))
if mode in ("fail-partial", "fail-complete"):
    sys.exit(73)
'''


def publication_rules(text):
    lines = text.splitlines()
    result = []
    for index, line in enumerate(lines):
        if not line.startswith("\t$(call HIA_PUBLISH_OBJECT,"):
            continue
        declaration = lines[index - 1]
        target, dependencies = declaration.split(":", 1)
        assert target.startswith("build/")
        source = dependencies.split("|", 1)[0].split()[0]
        assert "$" not in source
        kind = "shared" if target.endswith(".so") else "negative"
        assert target.endswith(".so") or (target.endswith(".o") and source.startswith("tests/negative/"))
        result.append(dict(target=target, source=source, kind=kind,
                           declaration=declaration, recipe=line,
                           empty_environment=",env -i PATH= " in line))
    return result


class HostLinkPublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.makefile = (ROOT / "Makefile").read_text()
        macro = re.search(r"^define HIA_PUBLISH_OBJECT\n.*?^endef$", cls.makefile,
                          re.MULTILINE | re.DOTALL)
        if macro is None:
            raise AssertionError("production publication macro missing")
        cls.macro = macro.group(0)
        cls.rules = publication_rules(cls.makefile)
        cls.shared = [row for row in cls.rules if row["kind"] == "shared"]
        cls.negative = [row for row in cls.rules if row["kind"] == "negative"]
        if not cls.shared or not cls.negative:
            raise AssertionError("both production rule families must be exercised")
        empty_environment = [row for row in cls.negative if row["empty_environment"]]
        if not empty_environment:
            raise AssertionError("the existing empty-environment compiler rules must be exercised")
        cls.representatives = (cls.shared[0], cls.negative[0], empty_environment[0])
        cls.seed_directory = tempfile.TemporaryDirectory(prefix="hia-host-link-seed-")
        cls.seed = Path(cls.seed_directory.name)
        cls.real_ld = shutil.which("ld")
        cls.cc = shutil.which("cc")
        cls.objcopy = shutil.which("objcopy")
        if not all((cls.real_ld, cls.cc, cls.objcopy, shutil.which("objdump"), shutil.which("make"))):
            raise AssertionError("GNU build tools required for real ELF fixtures")
        cls.payload = {}
        for name, value in (("accepted", 7), ("candidate", 29)):
            source = ('.text\n.globl f0\n.type f0,@function\nf0:\n'
                      f'mov ${value}, %eax\nret\n.section .note.GNU-stack,"",@progbits\n')
            obj, shared = cls.seed / (name + ".o"), cls.seed / (name + ".so")
            subprocess.run([cls.cc, "-c", "-m64", "-x", "assembler", "-o", str(obj), "-"],
                           input=source.encode(), capture_output=True, check=True)
            subprocess.run([cls.real_ld, "-shared", "-z", "noexecstack", "-o", str(shared), str(obj)],
                           capture_output=True, check=True)
            cls.payload[name] = {"negative": obj, "shared": shared}

    @classmethod
    def tearDownClass(cls):
        print(json.dumps(dict(scope="host-ELF publication", shared_rules=len(cls.shared),
                              negative_compiler_rules=len(cls.negative),
                              empty_environment_compilers=sum(row["empty_environment"] for row in cls.negative),
                              real_gnu_elf_fixture=True, hia_compilations=0, guest_executions=0),
                         sort_keys=True))
        cls.seed_directory.cleanup()

    def make_fixture(self, directory, rule, *, accepted=True, historical=False):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "bin").mkdir()
        source, target = directory / rule["source"], directory / rule["target"]
        source.parent.mkdir(parents=True, exist_ok=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(self.payload["candidate"]["negative"].read_bytes()
                           if rule["kind"] == "shared" else b"negative HIA fixture input\n")
        os.utime(source, ns=(2_000_000_000, 2_000_000_000))
        if accepted:
            target.write_bytes(self.payload["accepted"][rule["kind"]].read_bytes())
            target.chmod(0o640)
            os.utime(target, ns=(1_000_000_000, 1_000_000_000))
        recipe = rule["recipe"]
        if historical:
            recipe = ('\tld -shared -z noexecstack -o "$@" "$<"' if rule["kind"] == "shared"
                      else '\t"$(HEPTA_COMPILER)" < "$<" > "$@"')
            if rule["empty_environment"]:
                recipe = recipe.replace('\t"$(HEPTA_COMPILER)"', '\tenv -i PATH= "$(HEPTA_COMPILER)"')
        fixture = directory / "Makefile"
        fixture.write_text("SHELL := /bin/sh\n" + self.macro + "\n" + rule["declaration"] + "\n" +
                           recipe + "\n.PHONY: check-compiler\ncheck-compiler:\n\t@:\n"
                           "build:\n\tmkdir -p build\n")
        os.utime(fixture, ns=(3_000_000_000, 3_000_000_000))
        for name in ("ld", "hia-compiler"):
            tool = directory / "bin" / name
            tool.write_text("#!" + sys.executable + "\n" + FAKE_TOOL)
            tool.chmod(0o755)
        return source, target

    def run_make(self, directory, rule, mode, *, real_linker=False):
        environment = dict(os.environ)
        for name in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "GNUMAKEFLAGS"):
            environment.pop(name, None)
        environment.update(LC_ALL="C", LANG="C", HIA_PUBLICATION_INHERITED="present")
        (directory / "bin/tool-config.json").write_text(json.dumps(dict(mode=mode,
            log=str(directory / "invocations.jsonl"), good=str(self.payload["candidate"][rule["kind"]]))))
        if not real_linker:
            environment["PATH"] = str(directory / "bin") + os.pathsep + environment.get("PATH", os.defpath)
        return subprocess.run(["make", "--no-print-directory", rule["target"],
                               "HEPTA_COMPILER=" + str(directory / "bin/hia-compiler")],
                              cwd=directory, env=environment, capture_output=True, text=True, timeout=15)

    def invocations(self, directory):
        log = directory / "invocations.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def assert_clean(self, directory, rule):
        target = directory / rule["target"]
        self.assertEqual(list(target.parent.glob("." + target.name + ".*")), [])

    def accepted_identity(self, target):
        metadata = target.stat()
        return target.read_bytes(), metadata.st_ino, metadata.st_mode, metadata.st_mtime_ns

    def assert_retry_publishes(self, directory, rule, target, previous_count):
        result = self.run_make(directory, rule, "success")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), self.payload["candidate"][rule["kind"]].read_bytes())
        self.assertEqual(len(self.invocations(directory)), previous_count + 1)
        self.assert_clean(directory, rule)
        second = self.run_make(directory, rule, "fail-partial")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(len(self.invocations(directory)), previous_count + 1,
                         "a completed current output should not be rebuilt")

    def test_every_current_rule_preserves_accepted_output_and_retries(self):
        for rule in self.rules:
            with self.subTest(target=rule["target"]), tempfile.TemporaryDirectory(prefix="hia-host-link-") as temp:
                directory = Path(temp)
                source, target = self.make_fixture(directory, rule)
                before = self.accepted_identity(target)
                result = self.run_make(directory, rule, "fail-partial")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.accepted_identity(target), before)
                self.assert_clean(directory, rule)
                calls = self.invocations(directory)
                self.assertEqual(len(calls), 1)
                if rule["kind"] == "shared":
                    args = calls[0]["argv"]
                    self.assertEqual(args[:4], ["-shared", "-z", "noexecstack", "-o"])
                    self.assertEqual(args[5:], [rule["source"]])
                    candidate = directory / args[4]
                    self.assertEqual(candidate.parent, target.parent)
                    self.assertNotEqual(candidate, target)
                else:
                    self.assertEqual(calls[0]["argv"], [])
                    self.assertEqual(bytes.fromhex(calls[0]["input"]), source.read_bytes())
                    if rule["empty_environment"]:
                        self.assertEqual(calls[0]["compiler_path"], "")
                        self.assertIsNone(calls[0]["inherited_marker"])
                    else:
                        self.assertEqual(calls[0]["inherited_marker"], "present")
                self.assert_retry_publishes(directory, rule, target, 1)

    def test_empty_malformed_truncated_and_failed_complete_outputs_are_refused(self):
        for rule in self.representatives:
            for mode in ("empty-success", "malformed-success", "truncated-success", "fail-complete"):
                with self.subTest(target=rule["target"], mode=mode), tempfile.TemporaryDirectory(prefix="hia-host-link-") as temp:
                    directory = Path(temp)
                    _, target = self.make_fixture(directory, rule)
                    before = self.accepted_identity(target)
                    result = self.run_make(directory, rule, mode)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(self.accepted_identity(target), before)
                    self.assert_clean(directory, rule)
                    self.assert_retry_publishes(directory, rule, target, 1)

    def test_caught_signals_preserve_output_and_remove_candidate(self):
        for rule in self.representatives:
            for signal_name in ("HUP", "INT", "TERM"):
                with self.subTest(target=rule["target"], signal=signal_name), tempfile.TemporaryDirectory(prefix="hia-host-link-") as temp:
                    directory = Path(temp)
                    _, target = self.make_fixture(directory, rule)
                    before = self.accepted_identity(target)
                    result = self.run_make(directory, rule, "signal-" + signal_name)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(self.accepted_identity(target), before)
                    self.assert_clean(directory, rule)
                    self.assert_retry_publishes(directory, rule, target, 1)

    def test_failed_first_build_does_not_publish_a_target(self):
        for rule in self.representatives:
            with self.subTest(target=rule["target"]), tempfile.TemporaryDirectory(prefix="hia-host-link-") as temp:
                directory = Path(temp)
                _, target = self.make_fixture(directory, rule, accepted=False)
                result = self.run_make(directory, rule, "fail-partial")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(target.exists())
                self.assert_clean(directory, rule)
                self.assert_retry_publishes(directory, rule, target, 1)

    def test_recipe_changes_invalidate_existing_outputs(self):
        for rule in self.rules:
            prerequisites = rule["declaration"].split(":", 1)[1].split("|", 1)[0].split()
            self.assertIn("Makefile", prerequisites, rule["target"])
            self.assertEqual(prerequisites[0], rule["source"])
        for rule in self.representatives:
            with self.subTest(target=rule["target"]), tempfile.TemporaryDirectory(prefix="hia-host-link-") as temp:
                directory = Path(temp)
                _, target = self.make_fixture(directory, rule)
                os.utime(target, ns=(4_000_000_000, 4_000_000_000))
                os.utime(directory / "Makefile", ns=(5_000_000_000, 5_000_000_000))
                before = self.accepted_identity(target)
                result = self.run_make(directory, rule, "fail-partial")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.accepted_identity(target), before)
                self.assert_retry_publishes(directory, rule, target, 1)

    def test_actual_gnu_linker_preserves_complete_input_text(self):
        rule = self.shared[0]
        with tempfile.TemporaryDirectory(prefix="hia-host-real-link-") as temp:
            directory = Path(temp)
            source, target = self.make_fixture(directory, rule)
            result = self.run_make(directory, rule, "success", real_linker=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(target.read_bytes(), self.payload["candidate"]["shared"].read_bytes(),
                             "temporary publication must preserve the complete linked ELF bytes")
            for filename, elf in (("input.text", source), ("output.text", target)):
                subprocess.run([self.objcopy, "--dump-section", ".text=" + str(directory / filename), str(elf)],
                               capture_output=True, check=True)
            self.assertEqual((directory / "input.text").read_bytes(), (directory / "output.text").read_bytes())
            self.assertGreater(len((directory / "output.text").read_bytes()), 0)
            self.assert_clean(directory, rule)

    def test_previous_direct_output_rules_exhibit_the_original_regression(self):
        for rule in self.representatives:
            with self.subTest(target=rule["target"]), tempfile.TemporaryDirectory(prefix="hia-host-old-link-") as temp:
                directory = Path(temp)
                _, target = self.make_fixture(directory, rule, historical=True)
                before = target.read_bytes()
                first = self.run_make(directory, rule, "fail-partial")
                self.assertNotEqual(first.returncode, 0)
                self.assertNotEqual(target.read_bytes(), before)
                self.assertEqual(target.read_bytes(), b"partial artifact from interrupted producer")
                second = self.run_make(directory, rule, "success")
                self.assertEqual(second.returncode, 0)
                self.assertEqual(len(self.invocations(directory)), 1,
                                 "the historical recipe incorrectly treats the partial artifact as current")

    def test_no_old_direct_writes_remain_in_the_selected_rule_families(self):
        self.assertNotIn('\tld -shared -z noexecstack -o "$@" "$<"', self.makefile)
        self.assertNotIn('\t"$(HEPTA_COMPILER)" < "$<" > "$@"', self.makefile)
        self.assertNotIn('\tenv -i PATH= "$(HEPTA_COMPILER)" < "$<" > "$@"', self.makefile)


if __name__ == "__main__":
    unittest.main()
