#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise source-only execution refusals and Make stage failure propagation."""
from __future__ import annotations
import argparse
import contextlib
import ctypes
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit("Build entry checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import test_disk_init_anon_coordinator_linux_bitmap_v2_native as component


def source_args(output):
    # Nonexistent tools demonstrate that source-only does not need restored tools.
    return argparse.Namespace(output=output,source_only=True,
        **{name:output/"must-not-read-tool"/name for name in component.COMPILER_ARGUMENTS})


class BuildEntryTests(unittest.TestCase):
    def test_cli_and_import_collect_identical_sources(self):
        expected={str(path.relative_to(ROOT)) for path in component.source_paths()}
        with tempfile.TemporaryDirectory(prefix="anon-bitmap-process-") as name:
            output=Path(name)/"source"
            result=subprocess.run([sys.executable,"-I","-S","-B",str(component.__file__),
                "--source-only","--output",str(output)],capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
            report=json.loads((output/"report.json").read_bytes())
            self.assertEqual(set(report["source_inputs"]),expected)
            self.assertEqual(report["source_only_execution_events"],[])

    def test_unrelated_import_does_not_change_component_inputs(self):
        before=component.source_paths()
        unrelated=types.ModuleType("unrelated_guest_reader")
        unrelated.__file__=str(ROOT/"tests/test_boot.py")
        self.assertTrue(Path(unrelated.__file__).is_file())
        self.assertNotIn(Path(unrelated.__file__),before)
        with mock.patch.dict(sys.modules,{unrelated.__name__:unrelated}):
            self.assertEqual(component.source_paths(),before)

    def test_real_source_check_has_no_native_or_process_execution(self):
        with tempfile.TemporaryDirectory(prefix="anon-bitmap-source-") as name:
            output=Path(name)/"source"
            with mock.patch.object(component,"compile_objects",side_effect=AssertionError("compiler invoked")):
                report=component.run(source_args(output))
            self.assertEqual(report["status"],"PASS")
            self.assertTrue(report["source_only_execution_guard"])
            self.assertEqual(report["source_only_execution_events"],[])
            for key in ("subject_compiler_invocations","prelink_gate_compiler_invocations",
                        "actual_subject_calls","actual_privileged_executions","guest_executions"):
                self.assertEqual(report[key],0,key)
            self.assertFalse(report["default_runtime_installed"])
            self.assertEqual(report["full_linux_acceptance"],"HOLD")
            self.assertNotIn("linked",report)
            self.assertNotIn("tools",report)
            self.assertTrue(set(component.ENTRY_INPUTS)<=set(report["source_inputs"]))

    def refused_source_action(self,action,event):
        with tempfile.TemporaryDirectory(prefix="anon-bitmap-refusal-") as name:
            output=Path(name)/"source"
            with mock.patch.object(component,"source_binding",side_effect=action):
                with self.assertRaisesRegex(AssertionError,"source-only must not execute"):
                    component.run(source_args(output))
            report=json.loads((output/"report.json").read_bytes())
            self.assertEqual(report["status"],"FAIL")
            self.assertEqual(report["source_only_execution_events"],[event])
            self.assertEqual(report["subject_compiler_invocations"],0)
            self.assertNotIn("source_inputs",report)

    def test_source_rejects_process_before_spawn(self):
        self.refused_source_action(
            lambda:subprocess.run([sys.executable,"-c","raise SystemExit(99)"],check=True),
            "subprocess.Popen")

    def test_source_rejects_native_library_before_load(self):
        self.refused_source_action(lambda:ctypes.CDLL(None),"ctypes.dlopen")

    def test_native_cli_requires_all_profiles_before_output(self):
        with tempfile.TemporaryDirectory(prefix="anon-bitmap-cli-") as name:
            output=Path(name)/"component"
            with mock.patch.object(sys,"argv",[str(component.__file__),"--output",str(output)]):
                with contextlib.redirect_stderr(io.StringIO()) as error:
                    with self.assertRaises(SystemExit) as raised:
                        component.main()
            self.assertEqual(raised.exception.code,2)
            self.assertIn("native component build requires",error.getvalue())
            self.assertFalse(output.exists())

    def test_parallel_make_stops_before_restore_when_source_fails(self):
        make=shutil.which("make")
        self.assertIsNotNone(make,"make is required for build entry validation")
        with tempfile.TemporaryDirectory(prefix="anon-bitmap-make-") as name:
            directory=Path(name)
            calls=directory/"calls.jsonl"
            shim=directory/"failing-python"
            shim.write_text("#!"+sys.executable+"\nimport json,sys\nfrom pathlib import Path\n"
                +"with Path("+repr(str(calls))+").open('a') as stream:\n"
                +"    stream.write(json.dumps(sys.argv[1:])+'\\n')\n"
                +"raise SystemExit(29)\n")
            shim.chmod(0o700)
            result=subprocess.run([make,"--no-print-directory","-j4","-f",
                "tools/disk_init_anon_bitmap_component_v2.mk",
                "test-anon-bitmap-component","restore-anon-bitmap-component-tools",
                "build-anon-bitmap-component","PYTHON="+str(shim),
                "HIA_ANON_BITMAP_ROOT="+str(directory/"campaign")],
                cwd=ROOT,capture_output=True,timeout=30)
            self.assertNotEqual(result.returncode,0)
            rows=[json.loads(line) for line in calls.read_text().splitlines()]
            self.assertEqual(len(rows),1,"a failed source stage must block every dependent stage")
            self.assertEqual(rows[0][:4],["-I","-S","-B",
                "tests/test_disk_init_anon_coordinator_linux_bitmap_v2_native.py"])
            self.assertIn("--source-only",rows[0])
            self.assertFalse((directory/"campaign"/"ordinary-tools").exists())
            self.assertFalse((directory/"campaign"/"component").exists())


if __name__=="__main__":
    unittest.main(verbosity=2)
