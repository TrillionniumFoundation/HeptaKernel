#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject unintended changes to the complete fixed-destination snapshot."""
from __future__ import annotations
import json, sys, unittest
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_x86_virtio_blk_snapshot64 as author
class CompleteSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, contents=author.inputs()
        cls.original=author.original_source(contents)
        cls.candidate=author.derive(cls.original)
    def rejected(self, candidate):
        with self.assertRaises(ValueError):
            author.validate_candidate(candidate,self.original)
    def test_generated_exact_contract(self):
        value=author.check()
        self.assertEqual(value["provenance"]["whole_function_inventory"],27)
        self.assertEqual(value["provenance"]["unchanged_complete_functions"],26)
    def test_complete_inverse(self):
        restored=self.candidate
        for old,new in author.REPLACEMENTS:
            restored=restored.replace(new,old,1)
        self.assertEqual(restored,self.original)
    def test_old_destination_rejected(self):
        self.rejected(self.original)
    def test_admission_only_relocation_rejected(self):
        old,new=author.REPLACEMENTS[1]
        self.rejected(self.candidate.replace(new,old,1))
    def test_copy_only_relocation_rejected(self):
        old,new=author.REPLACEMENTS[0]
        self.rejected(self.candidate.replace(new,old,1))
    def test_changed_poll_bound_rejected(self):
        self.rejected(self.candidate.replace(b'"value":1000000',b'"value":1000001',1))
    def test_changed_copy_stride_rejected(self):
        self.rejected(self.candidate.replace(b's12_step:u64 = const() {"value":4}',b's12_step:u64 = const() {"value":8}',1))
    def test_driver_body_mutation_rejected(self):
        body=author.functions(self.candidate)["snapshot_block_driver"]
        changed=body.replace(b'"value":',b'"value":0',1)
        self.assertNotEqual(body,changed)
        self.rejected(self.candidate.replace(body,changed,1))
    def test_missing_complete_driver_function_rejected(self):
        body=author.functions(self.candidate)["poll_request"]
        self.rejected(self.candidate.replace(body,b"",1))
    def test_extra_function_rejected(self):
        self.rejected(self.candidate+b"fn unexpected() -> (u64) effects() entry(start)\nblock start()\n  z:u64 = const() {\"value\":0}\n  ret(z)\nend\n")
    def test_changed_profile_rejected(self):
        self.rejected(self.candidate.replace(b"kernel-tlb.v1",b"kernel-tlb.v2",1))
    def test_device_reservations_preserved(self):
        before,after=author.functions(self.original),author.functions(self.candidate)
        for name in before:
            if name != "f0":
                self.assertEqual(before[name],after[name],name)
        for line in (b's3_ctx:u64 = const() {"value":5242880}',b's3_dma:u64 = const() {"value":4194304}',b's12_payload:u64 = const() {"value":4227584}'):
            self.assertIn(line,after["f0"])
if __name__=="__main__":
    unittest.main(verbosity=2)
