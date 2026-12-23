# SPDX-License-Identifier: GPL-2.0-only
"""Full-root source/model regressions for one public directory call."""
from __future__ import annotations
import json
from pathlib import Path
import sys
import unittest
sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'tools')]
import ext2_dir_whole_call_reference as model
from ext2_dir_whole_call_source_walk import SourceWalk
import author_ext2_dir_whole_call as author

class WholeCallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.walker=SourceWalk();cls.owners=model.owner_fixture()
        cls.source_steps=0;cls.source_entries=0;cls.compared_bytes=0;cls.source_mutation_controls=0

    def compare(self,entry,before,after,events=(),*,overrides=(),walker=None):
        if entry not in (model.BEGIN,model.COPY):return
        actual=(walker or self.walker).run(entry,before[1:4],before[4],overrides=overrides)
        self.assertEqual(actual['status'],after[0],entry)
        for name,got,want in zip(('raw','system','owner'),actual['after'],after[1:4]):
            if got!=want:
                mismatches=[i for i,(a,b) in enumerate(zip(got,want)) if a!=b]
                self.fail(f'{entry} {name} differs at {mismatches[:24]}')
        self.assertEqual(actual['pages'],after[4],entry+' physical pages')
        if walker is None:
            self.__class__.source_steps+=actual['steps'];self.__class__.source_entries+=1
            self.__class__.compared_bytes+=sum(map(len,after[1:4]))+sum(map(len,after[4].values()))

    def campaign(self,names,count=8192,*,frames=None,payload=None,overrides=(),walker=None):
        spec=dict(payload=payload or model.payload(names),frames=frames or [model.raw_frame(count=count)],overrides=overrides)
        visit=lambda entry,before,after,events:self.compare(entry,before,after,events,overrides=overrides,walker=walker)
        return model.scenario(spec,owners=self.owners,visit=visit)

    def test_00_source_derivation(self):
        source,abi=author.author()
        self.assertEqual(source,author.SOURCE.read_bytes())
        self.assertEqual(abi,json.loads(author.ABI.read_bytes()))
        self.assertEqual(len(abi['retained_complete_functions']),27)
        self.assertEqual(abi['root_bytes'],[160,122880,1336192])
        self.assertFalse(abi['default_runtime_integrated'])

    def test_01_short_record_seams(self):
        for count in (65,129):
            with self.subTest(records=count):
                result=self.campaign([b'a']*count)
                self.assertEqual(result['transactions'][0]['raw_result'],count*24)
                self.assertEqual(result['transactions'][0]['committed_records'],count)
                self.assertEqual(sum(e['operation']=='publication' for e in result['operations']),1)
                self.assertEqual(sum(e.get('field')=='final_d_off' and e['operation']=='terminal' for e in result['operations']),1)
                for row in result['trace']:
                    if row['entry']==model.COPY and row['action'] in (1,2):self.assertEqual(row['raw_result'],217)

    def test_02_more_than_one_stage_of_bytes(self):
        result=self.campaign([b'x'*255]*24)
        self.assertEqual(result['transactions'][0]['raw_result'],6720)
        self.assertGreater(result['transactions'][0]['continued_batches'],1)

    def test_03_count_boundary_deleted_cookie(self):
        p=(model.enumeration.fd.coordinator.model.one_block(1024,[(11,b'a',1)]*64+[(0,b'',0)])
           +model.enumeration.fd.coordinator.model.one_block(1024,[(11,b'z',1),(0,b'',0)]))
        for count in (1536,1537):
            with self.subTest(count=count):
                result=self.campaign([],payload=p,count=count)
                self.assertEqual(result['transactions'][0]['raw_result'],1536)
                self.assertEqual(result['transactions'][0]['cursor'],1024)
                output=model.read_virtual(self.owners,result['pages'],0x40004080+63*24+8,8)
                self.assertEqual(int.from_bytes(output,'little'),1024)

    def test_04_exact_stage_bytes(self):
        result=self.campaign([b'x'*44]*65,count=4096)
        self.assertEqual(result['transactions'][0]['raw_result'],4096)
        self.assertEqual(result['transactions'][0]['committed_records'],64)

    def test_05_first_record_fault_in_later_stage(self):
        frame=model.raw_frame(address=0x40008000-1536,count=8192)
        result=self.campaign([b'a']*65,frames=[frame])
        self.assertEqual(result['transactions'][0]['raw_result'],1536)
        stores=[e for e in result['operations'] if e['operation']=='terminal' and e['record']==64]
        self.assertEqual([e['field'] for e in stores],['previous_d_off'])

    def test_06_injected_cross_batch_and_final_refusals(self):
        for field,record,wanted in (('previous_d_off',64,1536),('final_d_off',64,(-14)&model.MASK)):
            with self.subTest(field=field):
                controls=[dict(record=record,field=field,provider='planner',status=-14,
                    injected_control=True,label='explicit-test-'+field)]
                result=self.campaign([b'a']*65,overrides=controls)
                self.assertEqual(result['transactions'][0]['raw_result'],wanted)

    def test_07_later_bad_name_preserves_prefix(self):
        result=self.campaign([b'a']*64+[b'/'])
        self.assertEqual(result['transactions'][0]['raw_result'],1536)

    def test_08_high_words_and_negative_counts(self):
        for count,wanted in (((0xfedcba98<<32)|8192,24),(0x80000000,(-22)&model.MASK),(model.MASK,(-22)&model.MASK)):
            with self.subTest(count=count):
                frame=model.raw_frame(number=(0xaabb<<32)|217,descriptor=0xbeef<<32,count=count)
                result=self.campaign([b'a'],frames=[frame])
                self.assertEqual(result['transactions'][0]['raw_result'],wanted)
                self.assertEqual(model.get(result['system'],model.SAVED+40),count)

    def test_09_bad_fd_precedes_count_and_user_pointer(self):
        result=self.campaign([b'a'],frames=[model.raw_frame(descriptor=7,address=model.MASK,count=model.MASK)])
        self.assertEqual(result['transactions'][0]['raw_result'],(-9)&model.MASK)
        self.assertEqual(result['pages'],result['initial_pages'])

    def test_10_retained_control_and_request_refusals_preserve_all_bytes(self):
        saved=[]
        def visit(entry,before,after,events):
            if entry==model.enumeration.PROBE and model.outer(after[2],32)==1536:saved.append(after)
        model.scenario(dict(payload=model.payload([b'a']*65),frames=[model.raw_frame(count=8192)]),owners=self.owners,visit=visit)
        self.assertEqual(len(saved),1)
        original=saved[0][1:]
        mutations=[(0,88,model.get(original[0],88)^(1<<32)),(0,72,1<<32),
            (1,model.OUTER+32,1537),(1,model.OUTER+48,model.outer(original[1],48)+1),
            (1,model.OUTER+56,25),(1,model.OUTER+96,1),(1,model.OUTER+80,0),
            (1,model.OUTER+72,model.MASK),(1,model.SAVED+40,4096),
            (2,32,model.get(original[2],32)-24),(2,40,4097)]
        for root,at,value in mutations:
            with self.subTest(root=root,at=at):
                roots=list(original[:3]);changed=bytearray(roots[root]);model.put(changed,at,value);roots[root]=bytes(changed)
                before=(None,*roots,original[3]);wanted=model.copy(*roots,original[3])
                self.assertEqual(wanted[0],(-22)&model.MASK)
                self.assertEqual(wanted[1:4],tuple(roots));self.assertEqual(wanted[4],original[3])
                self.compare(model.COPY,before,wanted[:5])

    def test_11_sequence_exhaustion_stops_before_another_probe(self):
        payload=model.payload([b'a']*65);image,system,owner,pages=model.setup(payload,owners=self.owners)
        changed=bytearray(owner)
        model.enumeration.pput(changed,magic=model.enumeration.MAGIC,version=1,
            phase=model.enumeration.DONE,sequence=model.MASK-1)
        result=model.drive(model.raw_frame(count=8192),image,payload,system,bytes(changed),pages,
            visit=self.compare)
        self.assertEqual(result['action'],3)
        self.assertEqual(model.get(result['raw'],112),217)
        self.assertEqual(model.outer(result['system'],32),1536)
        self.assertEqual(model.control_get(result['system'],'fatal_reason'),8)
        self.assertEqual(model.control_get(result['system'],'last_operation'),(-75)&model.MASK)
        self.assertEqual(sum(row['entry']==model.enumeration.PROBE for row in result['trace']),1)
        self.assertFalse(any(row.get('field')=='final_d_off' for row in result['operations']))

    def test_12_refuse_initial_sequence_exhaustion_and_short_root(self):
        payload=model.payload([b'a']);image,system,owner,pages=model.setup(payload,owners=self.owners)
        changed=bytearray(owner)
        model.enumeration.pput(changed,magic=model.enumeration.MAGIC,version=1,
            phase=model.enumeration.DONE,sequence=model.MASK)
        frame=model.raw_frame()
        for roots,wanted in (((frame,system,bytes(changed)),-75),((frame[:-1],system,owner),-22)):
            result=model.begin(*roots);self.assertEqual(result[0],wanted&model.MASK)
            self.assertEqual(result[1:],roots)
            self.compare(model.BEGIN,(None,*roots,pages),(*result,pages))

    def test_13_final_cookie_source_mutation_is_detected(self):
        source=author.SOURCE.read_text();body=author.functions(source)['whole_patch']
        self.assertEqual(body.count('"value":80704'),1)
        wrong=source.replace(body,body.replace('"value":80704','"value":80672'))
        with self.assertRaises(AssertionError):
            self.campaign([b'a'],walker=SourceWalk(wrong))
        self.__class__.source_mutation_controls+=1

    def test_14_full_stage_trailing_deleted_eof(self):
        payload=model.enumeration.fd.coordinator.model.one_block(1024,[(11,b'a',1)]*64+[(0,b'',0)])
        for count in (1536,8192):
            with self.subTest(count=count):
                frames=[model.raw_frame(count=count),model.raw_frame(count=0)]
                result=self.campaign([],payload=payload,frames=frames)
                self.assertEqual([row['raw_result'] for row in result['transactions']],[1536,0])
                self.assertEqual([row['cursor'] for row in result['transactions']],[1024,1024])
                output=model.read_virtual(self.owners,result['pages'],0x40004080+63*24+8,8)
                self.assertEqual(int.from_bytes(output,'little'),1024)
                self.assertEqual(sum(e['operation']=='publication' for e in result['operations']),2)
                self.assertEqual(sum(e.get('field')=='final_d_off' and e['operation']=='terminal' for e in result['operations']),1)

    @classmethod
    def tearDownClass(cls):
        print(json.dumps(dict(source_entries=cls.source_entries,source_steps=cls.source_steps,
            compared_bytes=cls.compared_bytes,source_mutation_controls=cls.source_mutation_controls,
            native_calls=0,guest_boots=0),sort_keys=True))

if __name__=='__main__':unittest.main()
