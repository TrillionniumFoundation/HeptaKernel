#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import verify_ordinary_chunked_evidence as m

class ChunkTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.fmt=self.root/'report-format.json'
        doc={'b':[1,2,3.125],'a':'ordinary proof'}
        compact=(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n').encode()
        raw=(json.dumps(doc,sort_keys=True,indent=2)+'\n').encode()
        parts=[compact[:13],compact[13:]]
        records=[]
        for i,b in enumerate(parts):
            p=f'proof.part-{i:02d}.txt';(self.root/p).write_bytes(b)
            records.append({'path':p,**m.identity(b)})
        self.doc={'reports':{'proof':{'compact':m.identity(compact),'raw':m.identity(raw),'ordered_parts':records}}}
        self.save()
    def tearDown(self):self.temp.cleanup()
    def save(self):self.fmt.write_text(json.dumps(self.doc))
    def test_positive(self):self.assertEqual(m.verify(self.fmt)['reports']['proof']['parts'],2)
    def test_tamper(self):
        p=self.root/'proof.part-00.txt';p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaisesRegex(ValueError,'identity'):m.verify(self.fmt)
    def test_order_swap(self):
        self.doc['reports']['proof']['ordered_parts'].reverse();self.save()
        with self.assertRaisesRegex(ValueError,'part order'):m.verify(self.fmt)
    def test_duplicate_part(self):
        self.doc['reports']['proof']['ordered_parts'][1]=self.doc['reports']['proof']['ordered_parts'][0];self.save()
        with self.assertRaisesRegex(ValueError,'part order'):m.verify(self.fmt)
    def test_path_traversal(self):
        self.doc['reports']['proof']['ordered_parts'][0]['path']='../proof.part-00.txt';self.save()
        with self.assertRaisesRegex(ValueError,'part order'):m.verify(self.fmt)
    def test_raw_pin(self):
        self.doc['reports']['proof']['raw']['sha256']='0'*64;self.save()
        with self.assertRaisesRegex(ValueError,'raw'):m.verify(self.fmt)
if __name__=='__main__':unittest.main()
