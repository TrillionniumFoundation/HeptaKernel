#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Original-C SOURCE provenance tests; zero compilers, loaders or C calls."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_timecounter_v1_reference as reference

class ReferenceSourceTests(unittest.TestCase):
    def setUp(self): self.lock=reference.load_lock()

    def copied(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        root=Path(temporary.name)
        for name in reference.source_paths():
            target=root/name; target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(ROOT/name,target)
        return root

    def test_whole_stable_files_and_dual_retrieval(self):
        self.assertEqual(self.lock['repository'],'gregkh/linux')
        self.assertEqual(len(self.lock['files']),15)
        self.assertEqual(sum(x['bytes'] for x in self.lock['files']),38603)
        for source,acquisition in zip(self.lock['files'],self.lock['acquisition']['actual_complete_file_readbacks'],strict=True):
            data=(ROOT/source['local_path']).read_bytes()
            self.assertEqual(reference.identity(data),{k:source[k] for k in ('bytes','sha256','git_blob')})
            self.assertEqual(source['git_blob'],acquisition['git_blob'])
            self.assertIs(acquisition['full_text_identical'],True)

    def test_thirteen_exact_original_regions(self):
        self.assertEqual(tuple(x['name'] for x in self.lock['definitions']),reference.REGIONS)
        self.assertEqual(sum(x['bytes'] for x in self.lock['definitions']),2300)
        for item in self.lock['definitions']:
            raw=(ROOT/item['local_path']).read_bytes()
            self.assertEqual(raw[item['byte_offset']:item['byte_offset']+item['bytes']],item['utf8'].encode())
        self.assertEqual(self.lock['original_source_modifications'],[])

    def test_exact_translation_unit(self):
        data=reference.reference_source()
        self.assertEqual(len(data),8195)
        self.assertEqual(hashlib.sha256(data).hexdigest(),'c9a33375de40d4ec0fdebf4c87f73e5b3a72ca130a6d201840619ffe68904834')
        self.assertIn(b'u64 (*read)(struct cyclecounter *cc);',data)
        self.assertIn(b'if (unlikely(delta > cc->mask / 2))',data)

    def test_original_callback_and_query_route(self):
        text=self.lock['wrappers']['utf8']
        self.assertIn('volatile u64 callback_count;',text)
        self.assertIn('source->callback_count++;',text)
        self.assertIn('source->cc.read = reference_read_sample;',text)
        self.assertIn('trace[0] = source->callback_count;',text)
        self.assertIn('trace[1] = source->last_callback_return;',text)
        query=text.split('u64 oracle_timecounter_cyc2time',1)[1]
        self.assertIn('result = timecounter_cyc2time(&tc, cycle_tstamp);',query)
        self.assertNotIn('timecounter_read(',query)
        self.assertNotIn('state[4] =',query)

    def test_real_void_and_full_u64_abi(self):
        signatures=reference.c_signatures()
        self.assertEqual(signatures[reference.EXPORTS[0]],{'parameters':['const-void-pointer','void-pointer','void-pointer'],'result':'void'})
        self.assertEqual(signatures[reference.EXPORTS[1]]['parameters'],['void-pointer','unsigned-long-long64','void-pointer'])
        self.assertEqual(signatures[reference.EXPORTS[2]]['parameters'],['const-void-pointer','unsigned-long-long64','void-pointer'])
        self.assertEqual([signatures[n]['result'] for n in reference.EXPORTS],['void','unsigned-long-long64','unsigned-long-long64'])

    def test_unused_original_byte_tamper_rejected(self):
        root=self.copied(); path=root/self.lock['files'][0]['local_path']
        raw=path.read_bytes(); path.write_bytes(raw.replace(b'based on code',b'Based on code',1))
        with self.assertRaises(ValueError): reference.reference_source(root)

    def test_translation_original_function_tamper_rejected(self):
        root=self.copied(); path=root/reference.SOURCE; raw=path.read_bytes()
        needle=b'ns = (ns * cc->mult) + *frac;'
        self.assertEqual(raw.count(needle),1)
        path.write_bytes(raw.replace(needle,b'ns = (ns * cc->mult) - *frac;'))
        with self.assertRaises(ValueError): reference.reference_source(root)

    def test_lock_tamper_rejected_before_substitution(self):
        root=self.copied(); path=root/reference.LOCK
        raw=json.loads(path.read_text()); raw['repository']='torvalds/linux'
        path.write_text(json.dumps(raw))
        with self.assertRaises(ValueError): reference.reference_source(root)

    def test_complete_self_contained_source_inventory(self):
        paths=reference.source_paths()
        self.assertEqual(paths,sorted(set(paths)))
        self.assertEqual(len(paths),19)
        self.assertTrue(all((ROOT/p).is_file() for p in paths))
        self.assertTrue(all(p.startswith(('tests/','compatibility/')) for p in paths))

    def test_source_only_result_cannot_claim_a_library(self):
        result=reference.check()
        self.assertEqual(result['status'],'SOURCE_PROVENANCE_ONLY')
        for name in ('actual_C_compilations','actual_C_calls','actual_HIA_calls','actual_guest_boots'):
            self.assertEqual(result[name],0)
        self.assertNotIn('library',result)

if __name__=='__main__':
    unittest.main(verbosity=2)
