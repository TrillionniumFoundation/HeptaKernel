#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import audit_ordinary_scalar_local_ssa as m

TEXT='''fn f(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  a:u64 = const() {"value":1}
  b:u64 = const() {"value":1}
  unused:u64 = bit.or(x,a)
  c:u64 = int.add.wrap(x,b)
  ret(c)
end
'''
class AuditTest(unittest.TestCase):
    def test_hints(self):
        q=m.audit_text(TEXT)
        self.assertEqual(q['functions'],1)
        self.assertEqual(q['lexically_unused_assignments'][0]['value'],'unused')
        self.assertEqual(q['same_block_duplicate_constants'][0]['duplicate'],'b')
    def test_block_scope(self):
        t='''fn f(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  a:u64 = const() {"value":1}
  jump next(x)
block next(y:u64)
  b:u64 = const() {"value":1}
  r:u64 = int.add.wrap(y,b)
  ret(r)
end
'''
        self.assertEqual(m.audit_text(t)['same_block_duplicate_constants'],[])
    def test_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);(d/'src').mkdir();p=d/'src/test.hepta';p.write_text(TEXT)
            doc={'schema':'ordinary-scalar-source-lexical-roster-v1','source_commit':'fixture','files':[{'path':'src/test.hepta','sha256':'0'*64,'git_blob':m.blob(p.read_bytes())}]}
            f=d/'manifest.json';f.write_text(json.dumps(doc))
            with self.assertRaisesRegex(ValueError,'identity mismatch'):m.audit(d,f)
    def test_reject_path(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);f=d/'manifest.json';f.write_text(json.dumps({'schema':'ordinary-scalar-source-lexical-roster-v1','source_commit':'fixture','files':[{'path':'src/../x.hepta'}]}))
            with self.assertRaisesRegex(ValueError,'invalid'):m.audit(d,f)
if __name__=='__main__':unittest.main()
