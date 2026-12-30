#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check complete source inverses and the two-word status import ABI."""
import re,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_typed_status_flags_v1 as author
class Derivation(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.base,cls.flags=author.inputs()
  cls.owner,cls.provider,cls.proof=author.transform(cls.base,cls.flags)
 def test_complete_parent(self):
  r=author.check()
  self.assertEqual(r["unchanged_complete_parent_functions"],127)
  self.assertEqual(r["changed_parent_functions"],["native_ext2_dir_fd_dispatch"])
 def test_helper_closure(self):
  bodies=author.functions(self.provider)
  self.assertEqual(len(bodies),35)
  for body in bodies.values():
   for target in re.findall(r'"function":"(\w+)"',body):self.assertIn(target,bodies)
  partial=author.functions(self.base);del partial["drf1_bound_regular"]
  with self.assertRaises(AssertionError):author.helper_closure(partial)
 def test_two_word_import(self):
  abi,pabi=author.metadata(self.owner,self.provider,self.proof)
  self.assertEqual(abi["imports"][-1]["parameters"],[7])
  self.assertEqual(abi["imports"][-1]["register_words"],2)
  self.assertEqual(pabi["register_words"],2)
  self.assertEqual(abi["composition"],dict(objects=9,exports=13,records=22,relocations=9,metadata_bytes=7328))
 def test_complete_retained_functions(self):
  originals=dict(author.helper_closure(author.functions(self.base)),**author.functions(self.flags))
  emitted=author.functions(self.provider)
  names="|".join(map(re.escape,sorted(originals,key=len,reverse=True)))
  for name,body in originals.items():
   restored=re.sub(r"\bsts1_("+names+r")\b",lambda m:m[1],emitted["sts1_"+name])
   self.assertEqual(restored,body,name)
if __name__=="__main__":unittest.main()
