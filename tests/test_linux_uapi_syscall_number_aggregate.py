#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import linux_uapi_syscall_number_aggregate as aggregate
class ActualScopeInventory(unittest.TestCase):
    def test_actual_scope_counts_and_held_no_target(self):
        v=ROOT/'validation';report,rows,text=aggregate.aggregate([v/'linux-uapi-syscall-constants-generated-cross2-20261224',v/'linux-uapi-syscall-constants-generated-cross3-20261224'],v/'linux-uapi-syscall-xtensa-text-observed-20261224')
        self.assertEqual(len(rows),9018);self.assertEqual(len(text),418)
        self.assertEqual(report['numeric_scope_counts']['REAL_ORIGINAL_TARGET_UAPI']['target_profiles'],21)
        self.assertEqual(report['numeric_totals']['explicit_wrapper_renames'],2)
        self.assertTrue(all('actual_number' not in x for x in text))
        self.assertFalse(report['held_xtensa_text_only']['actual_target_compiler_executed'])
    def test_duplicate_scope_refused(self):
        v=ROOT/'validation';d=v/'linux-uapi-syscall-constants-generated-cross2-20261224'
        with self.assertRaisesRegex(ValueError,'duplicate numeric target'):
            aggregate.aggregate([d,d],v/'linux-uapi-syscall-xtensa-text-observed-20261224')
if __name__=='__main__':unittest.main()
