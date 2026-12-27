#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the independent flag contract and exact additive source derivation."""
import json,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_typed_fd_flags_v1_model as m
import author_ext2_typed_fd_flags_v1 as author
class Model(unittest.TestCase):
 def test_source_inverse(self):
  result=author.check()
  self.assertEqual(result["functions"],128)
  self.assertEqual(result["unchanged_complete_parent_functions"],125)
 def test_descriptor_flag_is_local(self):
  for kind in (1,2,3):
   for fd in range(8):
    root,alias=m.kind_context(kind,fd,generation=m.MASK,ofd_generation=m.MASK)
    before=m.request(root,fd=fd,argument=m.MASK)
    code,after,out=m.oracle(m.DISPATCH,b"",before,m.OUTPUT_POISON)
    self.assertEqual(code,0);m.assert_fd_local(before,after,fd,1)
    self.assertEqual(m.word(after,m.STATE+256+16*alias+8),
                     m.word(before,m.STATE+256+16*alias+8))
    self.assertEqual(out,m.OUTPUT_POISON)
 def test_case_matrix(self):
  count=0
  for row in m.isolated_cases():
   code,after,out=m.oracle(row["entry"],*row["inputs"])
   self.assertEqual(len(after),len(row["inputs"][1]))
   self.assertEqual(len(out),len(row["inputs"][2]))
   if row["category"] in ("shape","owner-refusal","fd-precedence"):
    self.assertEqual(after,row["inputs"][1])
    self.assertEqual(out,row["inputs"][2])
   count+=1
  self.assertGreater(count,350)
 def test_retained_lifetimes(self):
  for block in (1024,2048,4096):
   image,context,output,steps=m.lifecycle(block)
   seen={}
   for name,entry,patch in steps:
    context=m.apply_request(context,patch)
    code,context,output=m.oracle(entry,image,context,output)
    seen[name]=code
   self.assertEqual(seen["get-first"],1)
   self.assertEqual(seen["get-dup-cleared"],0)
   self.assertEqual(seen["get-first-independent"],1)
   self.assertEqual(seen["get-replaced-cleared"],0)
   self.assertEqual(seen["get-dup3"],1)
   self.assertEqual(seen["get-self-preserved"],1)
   self.assertEqual(seen["get-reuse-cleared"],0)
   self.assertEqual(seen["get-closed"],(-9)&m.MASK)
   self.assertEqual(seen["set-closed"],(-9)&m.MASK)
   self.assertTrue(m.previous.bound(context))
   self.assertTrue(all(m.word(context,m.STATE+i*32+8)==0 for i in range(8)))
   self.assertEqual(context[m.ROWS:m.STATE],bytes(m.STATE-m.ROWS))
if __name__=="__main__":
 unittest.main()
