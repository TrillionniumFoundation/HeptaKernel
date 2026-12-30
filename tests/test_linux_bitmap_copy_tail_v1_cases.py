#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent per-bit checks for the whole-integer copy/tail/extend catalog."""
from pathlib import Path
from collections import Counter
import json,os,subprocess,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_copy_tail_v1_cases as catalog


def per_bit(row):
    count=row['count']%4294967296;size=row['size']%4294967296
    source,destination=row['views'];roots=[bytearray.fromhex(text) for text in row['roots_hex']]
    source_bytes=0 if count==0 else ((count-1)//64+1)*8
    destination_bytes=0 if size==0 else ((size-1)//64+1)*8
    if destination['length']>4096:stage='destination-cap'
    elif source['length']>4096:stage='source-cap'
    elif count>32768:stage='count-bound'
    elif size>32768:stage='size-bound'
    elif source_bytes>destination_bytes:stage='word-order'
    elif destination_bytes>destination['length']:stage='destination-extent'
    elif source_bytes>source['length']:stage='source-extent'
    else:stage='admitted'
    ok=stage=='admitted'
    if ok:
        for bit in range(destination_bytes*8):
            index=destination['offset']+bit//8;mask=1<<(bit%8)
            selected=bit<count and ((roots[0][source['offset']+bit//8]>>(bit%8))&1)!=0
            if selected:roots[1][index]|=mask
            else:roots[1][index]&=255^mask
    return dict(return_u64=0 if ok else catalog.BAD,admitted=ok,stage=stage,
        normalized_count=count,normalized_size=size,required_source_bytes=source_bytes if ok else None,
        required_destination_bytes=destination_bytes if ok else None,
        roots_after_hex=[root.hex() for root in roots],original_c_admitted=ok)


class Cases(unittest.TestCase):
    def test_complete_unsigned_byte_and_low_count_domain_for_both_exports(self):
        domains={name:set() for name in catalog.EXPORTS}
        for row in catalog.cases():
            if row['id'].startswith('byte-domain/'):
                _,operation,byte,count=row['id'].split('/')
                domains[operation].add((int(byte),int(count)))
        for values in domains.values():self.assertEqual(values,{(byte,count) for byte in range(256) for count in range(9)})

    def test_every_complete_catalog_state_matches_independent_per_bit_result(self):
        ids=set();groups=Counter();stages=Counter()
        for group,rows in (('ordinary',catalog.cases()),('protected',catalog.protected_cases()),('retained',catalog.persistent_cases())):
            for row in rows:
                self.assertNotIn(row['id'],ids);ids.add(row['id']);groups[group]+=1
                actual=catalog.model(row);self.assertEqual(actual,per_bit(row),row['id']);stages[actual['stage']]+=1
                self.assertEqual(actual['roots_after_hex'][0],row['roots_hex'][0])
                if not actual['admitted']:self.assertEqual(actual['roots_after_hex'],row['roots_hex'])
        self.assertEqual(groups,dict(ordinary=7984,protected=115,retained=10))
        self.assertEqual(set(stages),{'admitted','source-cap','destination-cap','count-bound','size-bound',
                                    'word-order','source-extent','destination-extent'})

    def test_count_above_size_inside_one_word_preserves_original_count_mask(self):
        for count,size in ((7,1),(63,1),(64,1),(128,65),(32768,32767)):
            needed=((count+63)//64)*8
            row=catalog.case('same-word','extend',b'\xFF'*needed,count,size,output=b'\xA5'*(needed+8),output_length=needed)
            result=catalog.model(row);self.assertTrue(result['admitted']);self.assertEqual(result,per_bit(row))
            output=bytes.fromhex(result['roots_after_hex'][1])
            self.assertEqual(int.from_bytes(output[:needed],'little'),(1<<count)-1)
            self.assertEqual(output[needed:],b'\xA5'*8)
        row=catalog.case('different-word','extend',b'\xFF'*16,65,64)
        self.assertFalse(catalog.model(row)['admitted'])

    def test_zero_copy_can_extend_and_zero_size_can_remain_untouched(self):
        row=catalog.case('extension','extend',b'',0,65,output=b'\xFF'*24)
        result=catalog.model(row)
        self.assertEqual(bytes.fromhex(result['roots_after_hex'][1]),bytes(16)+b'\xFF'*8)
        self.assertTrue(result['original_c_admitted'])
        for operation in catalog.EXPORTS:
            row=catalog.case('empty',operation,b'',0,0,output=b'\xA5'*24)
            self.assertEqual(catalog.model(row)['roots_after_hex'],row['roots_hex'])

    def test_unsigned_count_and_size_narrow_independently(self):
        for high_count,high_size in ((1<<32,0),(0,1<<32),(1<<63,0),(0,1<<63),(catalog.MASK&~catalog.U32,catalog.MASK&~catalog.U32)):
            row=catalog.case('carriers','extend',b'\xFF'*8,high_count|1,high_size|65)
            actual=catalog.model(row);self.assertEqual(actual,per_bit(row))
            self.assertEqual((actual['normalized_count'],actual['normalized_size']),(1,65))
            self.assertEqual(bytes.fromhex(actual['roots_after_hex'][1]),b'\x01'+bytes(15)+b'\xA5'*8)

    def test_refusals_leave_both_full_owners_unchanged(self):
        rows=(catalog.case('destination-cap','extend',b'\xFF'*8,0,0,output=b'\xA5'*4097),
              catalog.case('source-cap','clear_tail',b'\xFF'*4097,0,0),
              catalog.case('count','extend',b'\xFF'*8,32769,32768),
              catalog.case('size','extend',b'\xFF'*8,1,32769),
              catalog.case('word-order','extend',b'\xFF'*16,65,64),
              catalog.case('destination-extent','extend',b'\xFF'*8,1,65,output=b'\xA5'*15),
              catalog.case('source-extent','clear_tail',b'\xFF'*7,1,1))
        for row in rows:
            actual=catalog.model(row);self.assertEqual(actual,per_bit(row))
            self.assertEqual(actual['return_u64'],catalog.BAD);self.assertEqual(actual['roots_after_hex'],row['roots_hex'])

    def test_retained_after_update_before_states_use_same_two_owners(self):
        previous=None;updates=0;updated_roles=set()
        for row in catalog.persistent_cases():
            if previous is not None:
                expected=[bytearray.fromhex(text) for text in previous]
                for update in row['caller_updates']:
                    expected[update['root']][update['offset']]=update['value'];updates+=1;updated_roles.add(update['root'])
                self.assertEqual([raw.hex() for raw in expected],row['roots_hex'])
            previous=catalog.model(row)['roots_after_hex']
        self.assertEqual(updates,3);self.assertEqual(updated_roles,{0,1})

    def test_raw_both_null_metadata_requires_refusal_or_zero_zero(self):
        ids=set();high_count=high_size=high_source=high_destination=False
        for row in catalog.raw_pointer_cases():
            self.assertNotIn(row['id'],ids);ids.add(row['id'])
            self.assertNotIn('roots_hex',row);self.assertNotIn('views',row)
            info=catalog.metadata(row['source_length'],row['output_length'],row['count'],row['size'])
            self.assertEqual(row['expected_return'],0 if info['admitted'] else catalog.BAD)
            if info['admitted']:self.assertEqual((info['normalized_count'],info['normalized_size']),(0,0))
            high_count|=row['count']>catalog.U32;high_size|=row['size']>catalog.U32
            high_source|=row['source_length']>=1<<63;high_destination|=row['output_length']>=1<<63
        self.assertEqual(len(ids),1360);self.assertTrue(all((high_count,high_size,high_source,high_destination)))

    def test_six_safe_wrong_witnesses_preserve_all_calls_and_control_flow_blocks(self):
        source=(ROOT/'src/linux_bitmap_copy_tail_v1.hepta').read_text();variants=list(catalog.variants(source))
        self.assertEqual(len(variants),6)
        for name,changed,row in variants:
            self.assertEqual(changed.count('\nfn '),source.count('\nfn '))
            self.assertEqual(changed.count('\nblock '),source.count('\nblock '))
            self.assertEqual(changed.count(' = call('),source.count(' = call('))
            correct=catalog.model(row);wrong=catalog.incorrect_outcome(name,row)
            self.assertTrue(correct['original_c_admitted'])
            self.assertNotEqual((correct['return_u64'],correct['roots_after_hex']),(wrong['return_u64'],wrong['roots_after_hex']))
            if name=='skips-tail-clear':self.assertEqual(bytes.fromhex(wrong['roots_after_hex'][1]),b'\xFF'*8+b'\xA5'*8)
            elif name=='clears-only-logical-size':self.assertEqual(bytes.fromhex(wrong['roots_after_hex'][1]),b'\x01'+bytes(7)+b'\xFE'+b'\xFF'*15)
            elif name=='skips-copy':self.assertEqual(wrong['roots_after_hex'],row['roots_hex'])
            else:self.assertEqual(wrong['return_u64'],catalog.BAD);self.assertEqual(wrong['roots_after_hex'],row['roots_hex'])

    def test_two_real_hash_seeds_preserve_complete_catalog_and_wrong_subject_plan(self):
        code="""import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import linux_bitmap_copy_tail_v1_cases as c
h=hashlib.sha256()
for name,rows in (('ordinary',c.cases()),('protected',c.protected_cases()),('retained',c.persistent_cases()),('raw',c.raw_pointer_cases())):
 for row in rows:h.update(json.dumps([name,row],sort_keys=True,separators=(',',':')).encode()+b'\\n')
for name,source,row in c.variants(Path(sys.argv[2]).read_text()):h.update(json.dumps([name,source,row],sort_keys=True,separators=(',',':')).encode()+b'\\n')
print(json.dumps({'digest':h.hexdigest(),'hash_seed_probe':hash('copy-tail-catalog-seed')}))
"""
        observed=[]
        with tempfile.TemporaryDirectory(prefix='copy-tail-hash-seed-') as temporary:
            for seed in ('1','937'):
                env={key:value for key,value in os.environ.items() if not key.startswith('PYTHON')};env['PYTHONHASHSEED']=seed
                result=subprocess.run([sys.executable,'-S','-B','-c',code,str(ROOT/'tests'),str(ROOT/'src/linux_bitmap_copy_tail_v1.hepta')],
                    cwd=temporary,env=env,capture_output=True,text=True,check=True,timeout=60)
                self.assertEqual(result.stderr,'');observed.append(json.loads(result.stdout))
        self.assertNotEqual(observed[0]['hash_seed_probe'],observed[1]['hash_seed_probe'])
        self.assertEqual(observed[0]['digest'],observed[1]['digest'])


if __name__=='__main__':unittest.main()
