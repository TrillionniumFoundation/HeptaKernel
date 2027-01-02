#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-only controls for exact Core binary/bootstrap-receipt restoration."""
from __future__ import annotations
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import restore_hia_core_bootstrap_receipt_v1 as restore

class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary=tempfile.TemporaryDirectory(prefix="core-bootstrap-receipt-")
        cls.output=Path(cls.temporary.name)/"restored"
        cls.report=restore.restore(cls.output)
        cls.inputs,cls.raw=restore.inspect_capsule()
        cls.bootstrap=restore.strict_json(cls.raw["bootstrap-report.json"])
        cls.lock=restore.strict_json(restore.LOCK.read_bytes())

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_complete_pinned_capsule_and_exact_pair(self):
        self.assertEqual(self.inputs["checked_regular_members"],455)
        self.assertEqual(set(self.raw),set(restore.PINS))
        self.assertEqual(restore.verify(self.output),self.report)

    def test_old_receipt_keeps_original_paths_and_flags(self):
        self.assertEqual((self.output/"core/bootstrap-report.json").read_bytes(),self.raw["bootstrap-report.json"])
        self.assertNotEqual(self.bootstrap["output"],str(self.output/"core"))
        self.assertFalse(self.inputs["qualification"]["complete_old_bootstrap_tree_restored"])
        self.assertFalse(self.inputs["qualification"]["full_upstream_cold_qualification"])

    def test_existing_target_rejected(self):
        with self.assertRaises(AssertionError):
            restore.restore(self.output)

    def test_repository_target_rejected(self):
        with self.assertRaises(AssertionError):
            restore.output_path(ROOT/"new-core-copy")

    def test_symlink_target_rejected(self):
        alias=Path(self.temporary.name)/"alias"
        alias.symlink_to(self.output,target_is_directory=True)
        try:
            with self.assertRaises(AssertionError):
                restore.output_path(alias/"new")
        finally:
            alias.unlink()

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaisesRegex(AssertionError,"duplicate JSON key"):
            restore.strict_json('{"status":"PASS","status":"FAIL"}')

    def test_failure_or_unqualified_bootstrap_refused(self):
        for key,value in (("status","FAIL"),("native_compiler_bytes",True),
                          ("native_compiler_sha256","0"*64),("compiler_source_sha256","0"*64),
                          ("full_upstream_cold_qualification",True),("compiler_correctness_formally_proved",True)):
            doc=copy.deepcopy(self.bootstrap);doc[key]=value
            with self.subTest(key=key),self.assertRaises(AssertionError):
                restore.bootstrap_facts(doc,self.lock)

    def test_rebuild_generation_and_full_exit_status_refused(self):
        for key,value in (("exit_code",1<<32),("exit_code",False),("generation",2),
                          ("sha256","0"*64),("environment",{"PATH":"/usr/bin"})):
            doc=copy.deepcopy(self.bootstrap);doc["standalone_rebuilds"][0][key]=value
            with self.subTest(key=key,value=value),self.assertRaises(AssertionError):
                restore.bootstrap_facts(doc,self.lock)
        doc=copy.deepcopy(self.bootstrap);doc["standalone_rebuilds"].pop()
        with self.assertRaises(AssertionError):
            restore.bootstrap_facts(doc,self.lock)

    def test_source_clean_flag_requires_boolean(self):
        doc=copy.deepcopy(self.bootstrap);doc["source"]["worktree_clean"]=1
        with self.assertRaises(AssertionError):
            restore.bootstrap_facts(doc,self.lock)

    def test_rewritten_receipt_and_updated_claims_refused(self):
        path=self.output/"core/bootstrap-report.json";raw=path.read_bytes()
        report_path=self.output/"report.json";before=report_path.read_bytes()
        try:
            changed=copy.deepcopy(self.bootstrap);changed["output"]=str(self.output/"core")
            path.write_text(json.dumps(changed))
            report=copy.deepcopy(self.report);report["files"]["core/bootstrap-report.json"]=restore.identity(path)
            report_path.write_text(json.dumps(report))
            with self.assertRaises(AssertionError):
                restore.verify(self.output)
        finally:
            path.write_bytes(raw);report_path.write_bytes(before)

    def test_compiler_bytes_and_updated_claims_refused(self):
        path=self.output/"core/native-compiler-rebuilt-2";raw=path.read_bytes()
        report_path=self.output/"report.json";before=report_path.read_bytes()
        try:
            path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            report=copy.deepcopy(self.report);report["files"]["core/native-compiler-rebuilt-2"]=restore.identity(path)
            report_path.write_text(json.dumps(report))
            with self.assertRaises(AssertionError):
                restore.verify(self.output)
        finally:
            path.write_bytes(raw);report_path.write_bytes(before)

    def test_missing_mode_or_extra_file_refused(self):
        path=self.output/"core/bootstrap-report.json";mode=path.stat().st_mode&0o777
        try:
            path.chmod(0o644)
            with self.assertRaises(AssertionError):restore.verify(self.output)
        finally:path.chmod(mode)
        extra=self.output/"core/report.json";extra.write_text("{}")
        try:
            with self.assertRaises(AssertionError):restore.verify(self.output)
        finally:extra.unlink()
        renamed=self.output/"core/hidden"
        path.rename(renamed)
        try:
            with self.assertRaises(AssertionError):restore.verify(self.output)
        finally:renamed.rename(path)

    def test_forged_execution_credit_refused(self):
        path=self.output/"report.json";before=path.read_bytes()
        try:
            for key,value in (("new_hia_compilers",1),("new_subject_calls",1),
                              ("original_profiles_modified",True),("restored_files",3)):
                report=copy.deepcopy(self.report);report[key]=value;path.write_text(json.dumps(report))
                with self.subTest(key=key),self.assertRaises(AssertionError):
                    restore.verify(self.output)
        finally:path.write_bytes(before)

if __name__=="__main__":
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    def audit(event,args):
        assert event not in ("subprocess.Popen","os.system","ctypes.dlopen"),event
        assert not event.startswith(("os.exec","os.spawn","os.posix_spawn")),event
    sys.addaudithook(audit)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    print(json.dumps(dict(status="PASS" if result.wasSuccessful() else "FAIL",tests=result.testsRun,
        skipped=len(result.skipped),new_hia_compilers=0,new_native_gate_calls=0,
        new_subject_calls=0,new_guest_executions=0,new_library_loads=0),sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
