#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise runtime107 reader scratch directories and exact saved journals.

The subprocesses are small test readers, never native kernel subjects, HIA
compilers or guests. The complete production function bodies are loaded from
the actual composer without importing its historical build dependency graph.
"""
from __future__ import annotations
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit("Reader regressions require assertions")

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "tools/build_disk_init_uname_runtime107_v1.py"


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def require(value, message):
    if not value:
        raise AssertionError(message)


def same(left, right, message):
    require(left == right, message)


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True) + "\n")


def checked(row):
    actual = identity(row["path"])
    require(all(row[name] == value for name, value in actual.items()), "Receipt differs")
    return Path(row["path"]).read_bytes()


def capsule():
    scope = dict(__file__=str(BUILDER), Path=Path, json=json, os=os, subprocess=subprocess,
                 sys=sys, tempfile=tempfile, time=time, identity=identity,
                 require=require, same=same, save=save, checked=checked)
    names = {"read", "source_identity_equivalent", "reader_environment",
             "reader", "baseline105", "verify_journals"}
    nodes = [node for node in ast.parse(BUILDER.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    require({node.name for node in nodes} == names, "Missing complete reader functions")
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(BUILDER), "exec"), scope)
    return scope


READER_SOURCE = r'''from pathlib import Path
import json,os,sys,tempfile
data=json.loads(Path(sys.argv[-1]).read_bytes())
base=Path(os.environ["TMPDIR"])
assert base.is_absolute() and base.is_dir()
assert set(os.environ) <= {"PATH","LC_ALL","LANG","TMPDIR"}
if "expected_tmp" in data:
    assert base == Path(data["expected_tmp"])
if "expected_tmp_parent" in data:
    assert base.parent == Path(data["expected_tmp_parent"])
with tempfile.TemporaryDirectory(prefix="actual-child-") as temporary:
    scratch=Path(temporary)
    assert scratch.parent == base
    (scratch/"writable.bin").write_bytes(b"actual child scratch")
assert not scratch.exists()
Path(data["capture"]).write_text(json.dumps({"base":str(base),"temporary":str(scratch),"nested_removed":True}))
print(json.dumps(data["result"],sort_keys=True))
raise SystemExit(data.get("exit_code",0))
'''


class ReaderScratch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="runtime107-reader-unit-")
        self.root = Path(self.temp.name).resolve()
        self.addCleanup(self.temp.cleanup)
        self.output = self.root / "output"
        self.output.mkdir()
        self.source = self.root / "source"
        (self.source / "tools").mkdir(parents=True)
        self.scope = capsule()
        self.scripts = {
            "baseline": self.source / "tools" / "baseline105.py",
            "candidate": self.source / "tools" / "caller.py",
            "owner": self.source / "tools" / "owner.py",
        }
        for path in self.scripts.values():
            path.write_text(READER_SOURCE)
        self.scope["previous"] = SimpleNamespace(SCHEMA="unit.runtime105", __file__=str(self.scripts["baseline"]))
        self.scope["owner_component"] = SimpleNamespace(__file__=str(self.scripts["owner"]))
        self.tools = {}
        for name in ("as", "ld", "nm", "objcopy"):
            target = self.root / name
            target.write_bytes(("not-executed-tool-" + name).encode())
            self.tools[name] = identity(target)
        self.scope["uname"] = SimpleNamespace(
            tools_for=lambda ancestor: self.tools,
            caller_build=SimpleNamespace(__file__=str(self.scripts["candidate"])))
        self.scope["ancestors"] = lambda baseline: ({}, {}, {})
        boot = self.source / "boot.S"
        boot.write_bytes(b"unit fixture: no assembly executed\n")
        self.scope["author"] = SimpleNamespace(BOOT=boot)
        self.expected = {
            "baseline": dict(status="BUILT", native_linked_object_count=105,
                             hia_compiler_invocations=0, guest_executions=0),
            "candidate": dict(status="PASS", mode="saved-replay", new_subject_executions=0),
            "owner": dict(status="PASS", replayed_cases=3746, new_native_calls=0),
        }
        self.labels = {"baseline": "baseline105-readback", "candidate": "uname-caller-readback",
                       "owner": "uts-owner-readback"}
        self.flags = {"baseline": "--verify-only", "candidate": "--replay-report", "owner": "--replay"}
        self.targets = {}
        for key in self.scripts:
            target = self.root / (key + "-report.json")
            data = dict(capture=str(self.root / (key + "-capture.json")),
                        expected_tmp=str(self.output / "reader-temporary" / self.labels[key]),
                        result=self.expected[key])
            if key == "baseline":
                data.update(schema="unit.runtime105", status="BUILT", native_linked_object_count=105,
                    source_inputs={"tools/build_disk_init_user_entry_runtime_v1.py": identity(self.scripts[key])},
                    tools=dict(python=identity(sys.executable)), runtime_qualified=False, full_linux_acceptance="HOLD")
            save(target, data)
            self.targets[key] = target

    def run_readers(self):
        rows = []
        for key in ("baseline", "candidate", "owner"):
            result = self.scope["reader"](self.output, self.labels[key], self.scripts[key],
                self.targets[key], self.flags[key], rows, timeout=7200 if key == "baseline" else 300)
            self.assertEqual(result, self.expected[key])
        return rows

    def journal_fixture(self):
        rows = self.run_readers()
        executable = dict(
            assembly_sealing=dict(descriptors=[30], seals=15, source=identity(self.scope["author"].BOOT)),
            sealed_inputs=dict(native_descriptors=[40, 41], host_descriptors=[42, 43]),
            observer=dict(path=str(self.output / "runtime.o")),
            linked=dict(path=str(self.output / "guest.elf")),
            image=dict(path=str(self.output / "guest32.elf")))
        fd = lambda value: "/proc/self/fd/" + str(value)
        commands = [
            ("assemble", [self.tools["as"]["path"], "--64", "-o", executable["observer"]["path"], fd(30)], [30]),
            ("link", [self.tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                "-T", fd(43), "-o", executable["linked"]["path"], fd(42), fd(40), fd(41)], [40, 41, 42, 43]),
            ("undefined", [self.tools["nm"]["path"], "-u", executable["linked"]["path"]], []),
            ("convert", [self.tools["objcopy"]["path"], "-O", "elf32-i386",
                executable["linked"]["path"], executable["image"]["path"]], []),
        ]
        host = []
        for label, command, descriptors in commands:
            streams = {}
            for stream in ("stdout", "stderr"):
                path = self.output / (label + "." + stream)
                path.write_bytes(b"")
                streams[stream] = identity(path)
            host.append(dict(label=label, command=command, inherited_descriptors=descriptors,
                cwd=str(self.output), environment={"PATH": ""}, timeout_seconds=120,
                exit_code=0, timed_out=False, elapsed_seconds=0.01, **streams))
        report = dict(output=str(self.output), executable=executable, tools=self.tools,
            inputs={key: identity(path) for key, path in self.targets.items()}, commands=host, readers=rows)
        baseline = json.loads(self.targets["baseline"].read_bytes())
        return report, baseline

    def test_actual_child_receives_separate_writable_scratch(self):
        with patch.dict(os.environ, {"TMPDIR": str(self.root / "unavailable-parent-choice")}):
            rows = self.run_readers()
        directories = set()
        for key, row in zip(("baseline", "candidate", "owner"), rows, strict=True):
            captured = json.loads((self.root / (key + "-capture.json")).read_bytes())
            expected = self.output / "reader-temporary" / self.labels[key]
            self.assertEqual(row["environment"]["TMPDIR"], str(expected))
            self.assertEqual(captured["base"], str(expected))
            self.assertTrue(captured["nested_removed"])
            self.assertFalse(Path(captured["temporary"]).exists())
            self.assertEqual(list(expected.iterdir()), [])
            directories.add(captured["base"])
        self.assertEqual(len(directories), 3)

    def test_history_uses_recorded_output_not_current_tmpdir(self):
        report, baseline = self.journal_fixture()
        different = self.root / "unrelated-current-temporary"
        different.mkdir()
        with patch.dict(os.environ, {"TMPDIR": str(different)}):
            self.scope["verify_journals"](report, baseline)
        shutil.rmtree(self.output / "reader-temporary")
        self.scope["verify_journals"](report, baseline)

    def test_missing_changed_or_expanded_reader_environment_is_refused(self):
        report, baseline = self.journal_fixture()
        for mutation in ("missing", "ambient", "extra"):
            bad = copy.deepcopy(report)
            environment = bad["readers"][0]["environment"]
            if mutation == "missing":
                environment.pop("TMPDIR")
            elif mutation == "ambient":
                environment["TMPDIR"] = str(self.root / "current")
            else:
                environment["PYTHONPATH"] = "/injected"
            with self.subTest(mutation=mutation), self.assertRaises(AssertionError):
                self.scope["verify_journals"](bad, baseline)

    def test_reader_duplicate_label_and_escaping_label_are_refused(self):
        rows = self.run_readers()
        before = identity(self.output / "readers.json")
        with self.assertRaises(FileExistsError):
            self.scope["reader"](self.output, self.labels["owner"], self.scripts["owner"],
                self.targets["owner"], "--replay", rows)
        self.assertEqual(identity(self.output / "readers.json"), before)
        for label in ("../outside", "/absolute", "", "a/b"):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                self.scope["reader"](self.output, label, self.scripts["owner"],
                    self.targets["owner"], "--replay", rows)
        self.assertEqual(identity(self.output / "readers.json"), before)

    def test_reader_symlink_scratch_parent_is_refused(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (self.output / "reader-temporary").symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(AssertionError):
            self.scope["reader"](self.output, self.labels["owner"], self.scripts["owner"],
                self.targets["owner"], "--replay", [])
        self.assertEqual(list(elsewhere.iterdir()), [])

    def baseline_scratch(self, exit_code=0):
        scratch_parent = self.root / "current-valid-tmpdir"
        scratch_parent.mkdir()
        data = json.loads(self.targets["baseline"].read_bytes())
        data.pop("expected_tmp")
        data.update(expected_tmp_parent=str(scratch_parent), exit_code=exit_code)
        save(self.targets["baseline"], data)
        return scratch_parent, data

    def test_verify_baseline_inherits_current_tmpdir_and_cleans_private_scratch(self):
        parent, data = self.baseline_scratch()
        before = identity(self.targets["baseline"])
        with patch.dict(os.environ, {"TMPDIR": str(parent)}):
            result = self.scope["baseline105"](self.targets["baseline"])
        self.assertEqual(result, data)
        self.assertEqual(identity(self.targets["baseline"]), before)
        captured = json.loads((self.root / "baseline-capture.json").read_bytes())
        self.assertEqual(Path(captured["base"]).parent, parent)
        self.assertFalse(Path(captured["base"]).exists())
        self.assertTrue(captured["nested_removed"])
        self.assertEqual(list(parent.iterdir()), [])

    def test_failed_baseline_reader_also_cleans_scratch(self):
        parent, _ = self.baseline_scratch(exit_code=17)
        with patch.dict(os.environ, {"TMPDIR": str(parent)}), self.assertRaises(AssertionError):
            self.scope["baseline105"](self.targets["baseline"])
        captured = json.loads((self.root / "baseline-capture.json").read_bytes())
        self.assertFalse(Path(captured["base"]).exists())
        self.assertEqual(list(parent.iterdir()), [])

    def test_invalid_current_tmpdir_is_refused_without_spawning_reader(self):
        for value in ("relative", str(self.root / "missing")):
            with self.subTest(value=value), patch.dict(os.environ, {"TMPDIR": value}), self.assertRaises(AssertionError):
                self.scope["baseline105"](self.targets["baseline"])
        self.assertFalse((self.root / "baseline-capture.json").exists())


class BoundedSourceChange(unittest.TestCase):
    def test_full_composer_inverse_only_changes_reader_scratch_handling(self):
        source = BUILDER.read_text()
        original = source.replace("import tempfile\n", "", 1)
        helper = '''def reader_environment(temporary):
    temporary = Path(temporary)
    require(temporary.is_absolute(), "Reader temporary directory must be absolute")
    return dict(PATH=os.defpath, LC_ALL="C", LANG="C", TMPDIR=str(temporary))


'''
        self.assertEqual(original.count(helper), 1)
        original = original.replace(helper, "", 1)
        current = '''    require(isinstance(label, str) and label and
            all(character in "abcdefghijklmnopqrstuvwxyz0123456789-_" for character in label),
            "Invalid saved reader label")
    temporary = Path(output).resolve() / "reader-temporary" / label
    require(not temporary.parent.is_symlink() and temporary.resolve() == temporary,
            "Reader scratch escaped output")
    temporary.mkdir(parents=True, exist_ok=False)
    environment = reader_environment(temporary)
'''
        previous = '    environment = dict(PATH=os.defpath, LC_ALL="C", LANG="C")\n'
        self.assertEqual(original.count(current), 1)
        original = original.replace(current, previous, 1)
        current = '''        temporary_root = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        require(temporary_root.is_absolute() and temporary_root.is_dir(),
                "No valid temporary directory for baseline readback")
        with tempfile.TemporaryDirectory(prefix="hia-uname107-baseline105-",
                                         dir=temporary_root) as directory:
            process = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-S", "-B",
                row["path"], "--verify-only", str(path)], cwd=Path(row["path"]).parent.parent,
                env=reader_environment(Path(directory)), capture_output=True, timeout=7200)
'''
        previous = '''        process = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-S", "-B",
            row["path"], "--verify-only", str(path)], cwd=Path(row["path"]).parent.parent,
            env=dict(PATH=os.defpath, LC_ALL="C", LANG="C"), capture_output=True, timeout=7200)
'''
        self.assertEqual(original.count(current), 1)
        original = original.replace(current, previous, 1)
        current = '''(label, command, str(script.parent.parent),
              reader_environment(output / "reader-temporary" / label), timeout),'''
        previous = '(label, command, str(script.parent.parent), dict(PATH=os.defpath, LC_ALL="C", LANG="C"), timeout),'
        self.assertEqual(original.count(current), 1)
        original = original.replace(current, previous, 1)
        self.assertEqual(hashlib.sha256(original.encode()).hexdigest(),
                         "010b5cc6a35736cb25e23e4330f4a0c83821b1fd52bf7c41f562883f83844220")


if __name__ == "__main__":
    unittest.main(verbosity=2)
