#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small refusal controls for the additive builder; no native or guest claims."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import build_disk_init_fault_controls_runtime as candidate


class FrozenCallerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        for name in ("src/disk_init_fault_controls.hepta",
            "arch/x86_64/disk_init_fault_controls_candidate_boot.S",
            "arch/x86_64/disk_init_callback_dispatch_boot.S",
            "compatibility/disk-init-fault-controls-source-candidate-v1.json"):
            target=self.root/name
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/name,target)
        self.abi=self.root/"compatibility/disk-init-fault-controls-source-candidate-v1.json"

    def tearDown(self):
        self.temp.cleanup()

    def change_abi(self, edit):
        value=json.loads(self.abi.read_bytes())
        edit(value)
        self.abi.write_text(json.dumps(value))

    def test_frozen_source_tuple(self):
        result=candidate.check_sources(self.root)
        self.assertEqual(set(result["sources"]),set(candidate.FROZEN))
        self.assertEqual(result["new_helper_argument_words"],3)
        self.assertEqual(result["original176B_frame_preserved"],True)

    def test_source_edits_cannot_be_approved_by_rewriting_abi(self):
        paths=dict(helper="src/disk_init_fault_controls.hepta",
            assembly="arch/x86_64/disk_init_fault_controls_candidate_boot.S",
            default_boot_parent="arch/x86_64/disk_init_callback_dispatch_boot.S")
        for key,name in paths.items():
            with self.subTest(source=key):
                path=self.root/name
                before=path.read_bytes()
                raw=before+b"\n"
                path.write_bytes(raw)
                def rewrite(value):
                    value["source"][key].update(bytes=len(raw),sha256=candidate.sha(raw))
                self.change_abi(rewrite)
                with self.assertRaisesRegex(ValueError,"Frozen source changed"):
                    candidate.check_sources(self.root)
                path.write_bytes(before)
                shutil.copyfile(ROOT/"compatibility/disk-init-fault-controls-source-candidate-v1.json",self.abi)

    def test_different_parent_tree_is_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory)/"arch/x86_64/disk_init_callback_dispatch_boot.S"
            parent.parent.mkdir(parents=True)
            shutil.copyfile(ROOT/"arch/x86_64/disk_init_callback_dispatch_boot.S",parent)
            result=candidate.check_sources(self.root,Path(directory))
            self.assertEqual(result["sources"]["default_boot_parent"]["path"],str(parent.resolve()))
            parent.write_bytes(parent.read_bytes()+b"\n")
            with self.assertRaisesRegex(ValueError,"Frozen source changed"):
                candidate.check_sources(self.root,Path(directory))

    def test_alias_cannot_select_a_different_entry(self):
        self.change_abi(lambda value:value["entry"].update(
            required_future_symbol_alias={"f0":"native_other"}))
        with self.assertRaisesRegex(ValueError,"scalar call contract"):
            candidate.check_sources(self.root)

    def test_argument_count_is_frozen(self):
        self.change_abi(lambda value:value["entry"].update(physical_parameter_words=4))
        with self.assertRaisesRegex(ValueError,"scalar call contract"):
            candidate.check_sources(self.root)


class GraphAndScopeRefusalTests(unittest.TestCase):
    def setUp(self):
        self.base={"native":{"object_paths":["original-%d.o"%n for n in range(101)],
            "object_sha256":["%064x"%n for n in range(101)]}}
        self.part={"object":{"path":"helper.o","sha256":"f"*64}}

    def test_incomplete_original_graph_refused(self):
        self.base["native"]["object_paths"].pop()
        self.base["native"]["object_sha256"].pop()
        with self.assertRaisesRegex(ValueError,"object paths collide"):
            candidate.selected_objects(self.base,self.part)

    def test_alias_cannot_replace_an_original_whole_object(self):
        self.part["object"]["path"]=self.base["native"]["object_paths"][80]
        with self.assertRaisesRegex(ValueError,"object paths collide"):
            candidate.selected_objects(self.base,self.part)

    def test_unearned_execution_or_acceptance_claims_refused_before_loading_baseline(self):
        valid=dict(schema=candidate.SCHEMA,status="BUILT",runtime_qualified=False,
            default_profile_changed=False,guest_executions=0,privileged_host_calls=0,
            actual_new_compiler_executions=2,full_linux_acceptance="HOLD",
            original101_verifier_completed=True)
        changes={"runtime_qualified":True,"default_profile_changed":True,
            "guest_executions":1,"privileged_host_calls":1,
            "actual_new_compiler_executions":0,"full_linux_acceptance":"PASS",
            "original101_verifier_completed":False}
        for key,value in changes.items():
            with self.subTest(field=key):
                changed=copy.deepcopy(valid)
                changed[key]=value
                with self.assertRaisesRegex(ValueError,"Unsupported candidate scope"):
                    candidate.verify(changed,rerun_stack=False,rerun_baseline=False)


if __name__=="__main__":
    unittest.main()
