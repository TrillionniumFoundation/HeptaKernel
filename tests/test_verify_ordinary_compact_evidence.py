#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import importlib.util,json,tempfile,unittest
from pathlib import Path

spec=importlib.util.spec_from_file_location('evidence',Path(__file__).resolve().parents[1]/'tools/verify_ordinary_compact_evidence.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.receipt=self.root/'receipt.json'
        self.rows=[]
        (self.root/'validation').mkdir()
        for i in range(7):
            data={'index':i,'values':[4,-2,0.125],'nested':{'text':'proof'}}
            c=(json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode()
            r=(json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
            path=f'validation/{i}.compact.json'
            (self.root/path).write_bytes(c)
            self.rows.append({'path':path,'compact_bytes':len(c),'compact_sha256':m.digest(c),'compact_git_blob':m.git_blob(c),'restored_bytes':len(r),'restored_sha256':m.digest(r)})
        self.save()
    def tearDown(self):
        self.tmp.cleanup()
    def save(self):
        self.receipt.write_text(json.dumps({'status':'PASS_SEVEN_EXACT_REMOTE_JSON_RESTORATIONS','remote_reports':self.rows,'compact_total_bytes':sum(x['compact_bytes'] for x in self.rows),'restored_total_bytes':sum(x['restored_bytes'] for x in self.rows)}))
    def test_positive(self):
        self.assertEqual(m.verify(self.root,self.receipt)['reports'],7)
    def test_declared_count(self):
        doc=json.loads(self.receipt.read_bytes());doc['status']='PASS_EXACT_REMOTE_JSON_RESTORATIONS';doc['expected_reports']=7
        self.receipt.write_text(json.dumps(doc));self.assertEqual(m.verify(self.root,self.receipt)['reports'],7)
        doc['expected_reports']=6;self.receipt.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError,'unexpected report roster'):m.verify(self.root,self.receipt)
    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):m.strict_json('{"key":1,"key":2}')
    def test_nonfinite_json(self):
        with self.assertRaisesRegex(ValueError,'nonfinite'):m.strict_json('{"value":NaN}')
    def test_empty_path(self):
        self.rows[0]['path']='';self.save()
        with self.assertRaisesRegex(ValueError,'invalid'):m.verify(self.root,self.receipt)
    def test_compact_tamper(self):
        p=self.root/self.rows[0]['path'];p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaisesRegex(ValueError,'compact identity'):m.verify(self.root,self.receipt)
    def test_original_digest_tamper(self):
        self.rows[0]['restored_sha256']='0'*64;self.save()
        with self.assertRaisesRegex(ValueError,'restored identity'):m.verify(self.root,self.receipt)
    def test_traversal(self):
        self.rows[0]['path']='validation/../../outside';self.save()
        with self.assertRaisesRegex(ValueError,'invalid'):m.verify(self.root,self.receipt)
    def test_duplicate(self):
        self.rows[1]['path']=self.rows[0]['path'];self.save()
        with self.assertRaisesRegex(ValueError,'duplicate'):m.verify(self.root,self.receipt)
if __name__=='__main__':unittest.main()
