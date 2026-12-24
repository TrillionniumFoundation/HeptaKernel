#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact source derivation, closed call inventory and explicit initial-only scope."""
import re,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_default_task_domain_usercopy_transfer_initial_v1 as author
class Source(unittest.TestCase):
    def test_exact_derivation(self):
        raw=author.derive();self.assertEqual(author.OUTPUT.read_bytes(),raw)
        _,old=author.split(author.BASE.read_text());_,new=author.split(raw.decode())
        self.assertEqual(len(old),16);self.assertEqual(len(new),22)
        modified={'f0','ut_plan','ut_context','ut_segment','ut_initial_index'}
        self.assertEqual({n for n in old if old[n]!=new[n]},modified)
        self.assertEqual(set(new)-set(old),{'dt_header','dt_state','dt_geometry','dt_actual','dt_zero','dt_frame_window'})
        self.assertEqual(new['ut_plan'].replace(str(author.magic('HKDCP001')),'3544386028025760584'),old['ut_plan'])
        for name in ('ut_copy','ut_copy_bytes','ut_store_byte','av_numeric','av_mode','av_parent','ut_identity'):
            self.assertEqual(old[name],new[name])
        refs=re.findall(r'"function":"([A-Za-z0-9_]+)"',raw.decode())
        self.assertLessEqual(set(refs),set(new))
    def test_initial_only_and_protected_copy(self):
        _,new=author.split(author.OUTPUT.read_text())
        self.assertNotIn('block anonymous(',new['ut_segment'])
        self.assertIn('branch ut_v497 initial(ro,rr,rv,rp,re) no()',new['ut_segment'])
        self.assertIn('dt_frame_window',new['ut_segment'])
        self.assertIn('41088',new['ut_segment'])
        self.assertIn('x86.cr3.read()',new['f0'])
        self.assertIn('x86.cr3.read()',new['ut_context'])
        self.assertIn('compare.eq',new['dt_state'])
        for name in ('dt_header','dt_state','dt_geometry','dt_actual','dt_zero','dt_frame_window','ut_context'):
            self.assertNotIn('x86.mmio.write',new[name])
            self.assertNotIn('x86.cr3.write',new[name])
if __name__=='__main__':unittest.main()
