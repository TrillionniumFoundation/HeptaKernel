#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent word relations, per-bit truth and unsigned metadata; model only."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_relations_dynamic_v1_cases as catalog
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
OPERATIONS=('equal','intersects','subset','or_equal')


def independent_admission(operation,length,raw,right,third):
    assert operation in OPERATIONS
    assert all(type(value) is int and 0<=value<=MASK for value in (length,raw,right,third))
    count=raw&U32;words,remainder=divmod(count,64);required=8*(words+(remainder!=0))
    offsets=(0,right,third) if operation=='or_equal' else (0,right)
    admitted=count==0 or all(offset+required<=length for offset in offsets)
    return dict(admitted=admitted,normalized_nbits=count,computed_extent_bytes=required,
        required_bytes=required if admitted else None,no_access=not admitted or count==0,
        effective_right_offset=right,effective_third_offset=third)


def independent_word_model(row):
    assert len(row['roots_hex'])==len(row['views'])==1
    root=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0];operation=row['operation']
    assert set(view)=={'root','offset','length'} and all(type(v) is int for v in view.values())
    assert view['root']==0 and 0<=view['offset']<=len(root) and 0<=view['length']<=len(root)-view['offset']
    shape=independent_admission(operation,view['length'],row['nbits'],row['right_offset'],row['third_offset'])
    value=operation!='intersects'
    if shape['admitted']:
        remaining=shape['normalized_nbits'];offset=view['offset']
        while remaining:
            active=min(64,remaining);modulus=1<<active
            a=int.from_bytes(root[offset:offset+8],'little')%modulus
            start=offset+row['right_offset'];b=int.from_bytes(root[start:start+8],'little')%modulus
            if operation=='equal':word=a==b
            elif operation=='intersects':word=bool(a&b)
            elif operation=='subset':word=(a&b)==a
            else:
                start=offset+row['third_offset'];c=int.from_bytes(root[start:start+8],'little')%modulus
                word=(a|b)==c
            if operation=='intersects':value=value or word
            else:value=value and word
            remaining-=active;offset+=8
    offsets=(0,row['right_offset'],row['third_offset']) if operation=='or_equal' else (0,row['right_offset'])
    c_admitted=shape['admitted'] and all(at<=view['length'] and at%8==0 for at in offsets)
    return dict(return_u64=int(value) if shape['admitted'] else BAD,roots_after_hex=[root.hex()],
        original_c_admitted=c_admitted,expected_c_return=bool(value) if c_admitted else None,**shape)


def per_bit_relation(operation,left,right,third,count):
    a=[bool(left&(1<<bit)) for bit in range(count)]
    b=[bool(right&(1<<bit)) for bit in range(count)]
    if operation=='equal':return all(x==y for x,y in zip(a,b))
    if operation=='intersects':return any(x and y for x,y in zip(a,b))
    if operation=='subset':return all(not x or y for x,y in zip(a,b))
    c=[bool(third&(1<<bit)) for bit in range(count)]
    return all((x or y)==z for x,y,z in zip(a,b,c))


class DynamicRelationsIndependentCases(unittest.TestCase):
    def checked(self,row):
        expected=independent_word_model(row);actual=catalog.model(row)
        self.assertEqual(actual,expected,row['id'])
        self.assertIs(type(actual['return_u64']),int)
        self.assertEqual(actual['roots_after_hex'],row['roots_hex'])
        if expected['original_c_admitted']:self.assertIs(type(actual['expected_c_return']),bool)
        else:self.assertIsNone(actual['expected_c_return'])
        return expected

    def test_literal_relations_and_terminal_padding(self):
        truth=[(0,0,0,(True,False,True,True)),(1,0,1,(False,False,False,True)),
               (0,1,1,(False,False,True,True)),(1,1,1,(True,True,True,True)),
               (1,2,3,(False,False,False,True)),(1,3,1,(False,True,True,False))]
        for left,right,third,wanted in truth:
            for operation,expected in zip(OPERATIONS,wanted):
                pair=left.to_bytes(8,'little')+right.to_bytes(8,'little')+third.to_bytes(8,'little')
                row=catalog.case('literal/'+str((operation,left,right,third)),operation,8,pair=pair,right_offset=8,third_offset=16)
                result=self.checked(row);self.assertIs(result['expected_c_return'],expected)
                self.assertEqual(result['return_u64'],int(expected))
        for count in (1,7,8,63,64,65,127,128,129):
            size=8*((count+63)//64);word_mask=(1<<(size*8))-1;active=(1<<count)-1;padding=word_mask-active
            for operation in OPERATIONS:
                pair=padding.to_bytes(size,'little')+bytes(size)+padding.to_bytes(size,'little')+b'\x7D'*9
                row=catalog.case('padding/'+str((operation,count)),operation,count,pair=pair,right_offset=size,third_offset=2*size)
                result=self.checked(row);self.assertIs(result['expected_c_return'],operation!='intersects')

    def test_complete_catalog_matches_independent_word_relations(self):
        counts={};seen=set()
        for name,rows in (('ordinary',catalog.cases()),('protected',catalog.protected_cases())):
            count=0
            for row in rows:
                self.checked(row);self.assertNotIn(row['id'],seen);seen.add(row['id']);count+=1
            counts[name]=count
        self.assertEqual(counts,dict(ordinary=5704,protected=503))

    def test_exhaustive_byte_pairs_and_four_bit_triples_have_per_bit_answers(self):
        for operation in ('equal','intersects','subset'):
            for left in range(256):
                for right in range(256):
                    pair=bytes([left])+bytes(7)+bytes([right])+bytes(7)
                    row=catalog.case('byte-pair',operation,8,pair=pair,right_offset=8,third_offset=MASK)
                    wanted=per_bit_relation(operation,left,right,0,8);actual=catalog.model(row)
                    self.assertIs(actual['expected_c_return'],wanted)
                    self.assertEqual(actual['return_u64'],int(wanted));self.assertEqual(actual['roots_after_hex'],row['roots_hex'])
        for left in range(16):
            for right in range(16):
                for third in range(16):
                    pair=bytes([left|0xA0])+b'\xB6'*7+bytes([right|0x50])+b'\xD7'*7+bytes([third|0x30])+b'\xE8'*7
                    row=catalog.case('four-bit-triple','or_equal',4,pair=pair,right_offset=8,third_offset=16)
                    wanted=per_bit_relation('or_equal',left,right,third,4)
                    self.assertIs(self.checked(row)['expected_c_return'],wanted)

    def test_partial_byte_subtraction_congruence_and_subset_direction(self):
        for bits in range(1,8):
            mask=(1<<bits)-1
            for left in range(256):
                for right in range(256):
                    self.assertEqual((((left-right)&MASK)&mask)==0,(left&mask)==(right&mask))
                    self.assertEqual((((left-(left&right))&MASK)&mask)==0,
                                     ((left&mask)&(right&mask))==(left&mask))
            for left in range(16):
                for right in range(16):
                    for third in range(16):
                        self.assertEqual((((left|right)-third)&MASK)&mask==0,
                                         ((left|right)&mask)==(third&mask))

    def test_full_unsigned32_word_geometry_never_wraps(self):
        boundaries=((0,0),(1,8),(64,8),(65,16),(0xFFFFFF80,536870896),
                    (0xFFFFFFBF,536870904),(0xFFFFFFC0,536870904),(0xFFFFFFC1,536870912),(U32,536870912))
        for operation in OPERATIONS:
            for count,required in boundaries:
                expected=independent_admission(operation,MASK,count,0,0)
                self.assertEqual(expected['required_bytes'],required)
                self.assertEqual(catalog.admission(operation,MASK,count,0,0),expected)
            for count in range(0xFFFFFFC1,0x100000000):
                row=catalog.case('max-refusal/'+str((operation,count)),operation,count,pair=b'\xA5'*24,right_offset=8,third_offset=16)
                result=self.checked(row);self.assertEqual(result['return_u64'],BAD)
                self.assertEqual(result['computed_extent_bytes'],536870912)
        for count in range(65536):
            self.assertEqual(catalog.admission('or_equal',24576,count,8192,16384),
                             independent_admission('or_equal',24576,count,8192,16384))

    def test_low32_count_full64_offsets_and_unused_third(self):
        for operation in OPERATIONS:
            for low in (0,1,63,64,65,32768,32769,65537,0xFFFFFFC0,0xFFFFFFC1,U32):
                for high in (0,1<<32,1<<63,MASK&~U32):
                    for right,third in ((0,0),(8,16),(1<<32,16),(8,1<<32),(1<<63,MASK),(MASK,0)):
                        self.assertEqual(catalog.admission(operation,32768,high|low,right,third),
                                         independent_admission(operation,32768,low,right,third))
            for right in (0,1,8,MASK-8,MASK-7,MASK):
                expected=independent_admission(operation,MASK,1,right,0)
                self.assertEqual(catalog.admission(operation,MASK,1,right,0),expected)
                self.assertEqual(expected['admitted'],right<=MASK-8)
        for operation in ('equal','intersects','subset'):
            for third in (1,7,15,1<<32,1<<63,MASK):
                row=catalog.case('unused-third',operation,65,pair=b'\xA5'*32,right_offset=16,third_offset=third)
                result=self.checked(row);self.assertTrue(result['original_c_admitted'])
                self.assertIs(result['expected_c_return'],True)

    def test_zero_hia_ignores_offsets_while_c_needs_legal_aligned_pointers(self):
        for operation in OPERATIONS:
            for count in (0,1<<32,1<<63,MASK&~U32):
                for right in (0,1,7,8,16,17,1<<32,1<<63,MASK):
                    for third in (0,1,16,17,MASK):
                        row=catalog.case('zero',operation,count,pair=b'\x63'*16,right_offset=right,third_offset=third)
                        result=self.checked(row);self.assertEqual(result['return_u64'],int(operation!='intersects'))
                        self.assertTrue(result['no_access'])
                        c_ok=right in (0,8,16) and (operation!='or_equal' or third in (0,8,16))
                        self.assertEqual(result['original_c_admitted'],c_ok)
                        if c_ok:self.assertIs(result['expected_c_return'],operation!='intersects')
                        else:self.assertIsNone(result['expected_c_return'])
            for length in (0,1<<63,MASK):self.assertTrue(catalog.admission(operation,length,0,MASK,MASK)['admitted'])

    def test_every_used_full_word_extent_is_checked_before_reads(self):
        for operation in OPERATIONS:
            for count in (1,63,64,65,127,128,129,32769):
                size=8*((count+63)//64);arity=3 if operation=='or_equal' else 2
                for right in (0,1,size):
                    for third in (0,1,2*size):
                        needed=max(right,third if arity==3 else 0)+size
                        for length in sorted({0,size-1,size,needed-1,needed,needed+1}):
                            row=catalog.case('short/'+str((operation,count,right,third,length)),operation,count,
                                pair=b'\xA5'*(3*size+9),right_offset=right,third_offset=third,length=length)
                            result=self.checked(row);self.assertEqual(result['admitted'],length>=needed)
                            if length<needed:self.assertEqual(result['return_u64'],BAD)

    def test_uncapped_counts_and_eight_one_mib_full_scan_candidates(self):
        found=[]
        for row in catalog.cases():
            if row['id'].startswith('one-mib/'):
                result=self.checked(row);found.append((row['operation'],row['nbits']))
                self.assertEqual(result['required_bytes'],1048576);self.assertTrue(result['original_c_admitted'])
                self.assertIs(result['expected_c_return'],row['operation']!='intersects')
        self.assertEqual(set(found),{(op,n) for op in OPERATIONS for n in (8388607,8388608)})
        self.assertEqual(len(found),8)
        for operation in OPERATIONS:
            row=catalog.case('uncapped',operation,65537,pair=b'\x6B'*24601,right_offset=8200,third_offset=16400)
            result=self.checked(row);self.assertTrue(result['admitted']);self.assertTrue(result['original_c_admitted'])
            self.assertEqual(result['required_bytes'],8200)

    def test_real_readonly_alias_offsets_and_unaligned_capture_starts(self):
        for operation in OPERATIONS:
            for offset in range(8):
                for right in (0,1,7,8,15,16,24):
                    for third in (0,1,8,15,16,24):
                        row=catalog.case('aliases',operation,65,pair=bytes(range(80)),right_offset=right,
                            third_offset=third,offset=offset,length=64)
                        result=self.checked(row);self.assertTrue(result['admitted'])
                        self.assertEqual(result['original_c_admitted'],right%8==0 and (operation!='or_equal' or third%8==0))
                        if right==0 and operation in ('equal','subset'):self.assertEqual(result['return_u64'],1)
                        if right==third==0:self.assertEqual(result['return_u64'],1)

    def test_all_raw_null_cases_are_metadata_only(self):
        rows=list(catalog.raw_pointer_cases());self.assertEqual(len(rows),1482)
        self.assertEqual(len({row['id'] for row in rows}),1482)
        accepted=refused=0
        for row in rows:
            expected=independent_admission(row['operation'],row['lengths'][0],row['nbits'],row['right_offset'],row['third_offset'])
            self.assertEqual({key:row[key] for key in expected},expected)
            self.assertTrue(expected['no_access']);self.assertFalse(expected['admitted'] and expected['computed_extent_bytes']>0)
            value=int(row['operation']!='intersects') if expected['admitted'] else BAD
            self.assertEqual(row['expected_return'],value)
            accepted+=expected['admitted'];refused+=not expected['admitted']
        self.assertGreater(accepted,0);self.assertGreater(refused,0)
        self.assertTrue(any(row['lengths'][0]>=1<<63 and row['admitted'] for row in rows))
        self.assertTrue(any(row['right_offset']==MASK and row['admitted'] for row in rows))
        self.assertTrue(any(row['operation']=='or_equal' and row['third_offset']==MASK and row['admitted'] for row in rows))
        self.assertTrue(all(not row['admitted'] for row in rows if row['normalized_nbits']>=0xFFFFFFC1))

    def test_retained_readonly_history_includes_all_caller_assignments(self):
        rows=list(catalog.persistent_cases());self.assertEqual(len(rows),14)
        previous=None;updates=transitions=0
        for row in rows:
            if previous is not None:
                expected=bytearray.fromhex(previous[0]);transitions+=1
                for update in row['caller_updates']:
                    self.assertEqual(set(update),{'root','offset','value'});self.assertEqual(update['root'],0)
                    expected[update['offset']]=update['value'];updates+=1
                self.assertEqual([expected.hex()],row['roots_hex'])
            previous=self.checked(row)['roots_after_hex']
        self.assertEqual((transitions,updates),(13,5))
        final=bytes.fromhex(previous[0]);self.assertEqual((final[0],final[16],final[24623]),(0xA8,0x73,0x48))

    def test_eight_safe_wrong_modules_have_literal_boolean_witnesses(self):
        source=(ROOT/'src/linux_bitmap_relations_dynamic_v1.hepta').read_text()
        variants=list(catalog.variants(source));self.assertEqual(len(variants),8)
        expected={'legacy-capture-cap':(1,BAD),'legacy-count-cap':(1,BAD),
            'right-offset-low32':(BAD,1),'third-offset-low32':(BAD,1),
            'unmasked-tail':(1,0),'subset-reversed':(1,0),'or-equal-uses-and':(1,0),'inverted-intersects':(0,1)}
        self.assertEqual({name for name,_,_ in variants},set(expected))
        self.assertEqual(len({hashlib.sha256(raw.encode()).hexdigest() for _,raw,_ in variants}),8)
        for name,changed,witness in variants:
            wanted=self.checked(witness);wrong=catalog.incorrect_outcome(name,witness)
            self.assertEqual((wanted['return_u64'],wrong['return_u64']),expected[name],name)
            self.assertEqual(wrong['roots_after_hex'],witness['roots_hex'])
            self.assertNotEqual(wanted['return_u64'],wrong['return_u64'])
            self.assertNotEqual(changed,source);self.assertEqual(changed.count('\nfn '),4)
            if name in ('right-offset-low32','third-offset-low32'):self.assertFalse(wanted['original_c_admitted'])
        self.assertEqual(5704+503+1482+14+len(variants),7711)

    def test_public_arity_and_readonly_unsigned_contract(self):
        abi=json.loads((ROOT/'compatibility/native-linux-bitmap-relations-dynamic-v1-abi.json').read_text())
        lock=json.loads((ROOT/'compatibility/hia-link-disjoint-toolchain-lock.json').read_text())
        self.assertEqual(lock['public_parameters'],
            '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
        self.assertEqual(abi['exports'],{catalog.EXPORTS[op]:dict(parameters=[6,1,1,1] if op=='or_equal' else [6,1,1],effects=10) for op in OPERATIONS})
        for operation in OPERATIONS:
            entry=abi['exports'][catalog.EXPORTS[operation]]
            self.assertEqual(sum(2 if kind==6 else 1 for kind in entry['parameters']),5 if operation=='or_equal' else 4)
        self.assertEqual(abi['normalized_nbits_domain'],[0,U32]);self.assertEqual(abi['maximum_required_bytes'],536870912)
        self.assertIsNone(abi['captured_length_policy_cap']);self.assertIsNone(abi['normalized_nbits_policy_cap'])
        self.assertEqual(abi['original_c_return_type'],'bool')
        self.assertTrue(abi['readonly_slices_may_overlap']);self.assertTrue(abi['captured_source_unchanged'])
        self.assertTrue(abi['zero_count_ignores_all_offsets']);self.assertTrue(abi['zero_count_has_no_memory_access'])
        self.assertEqual(abi['zero_count'],dict(equal=1,intersects=0,subset=1,or_equal=1))
        source=(ROOT/'src/linux_bitmap_relations_dynamic_v1.hepta').read_text()
        self.assertNotIn('buffer.store',source);self.assertNotIn('mutbuf',source)

    def test_catalog_is_identical_under_two_actual_python_hash_seeds(self):
        code="""from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);sys.path.insert(0,str(root/'tests'))
import linux_bitmap_relations_dynamic_v1_cases as catalog
h=hashlib.sha256()
for name,iterator in [('ordinary',catalog.cases()),('protected',catalog.protected_cases()),('raw',catalog.raw_pointer_cases()),('retained',catalog.persistent_cases())]:
    h.update(name.encode()+b'\\n')
    for row in iterator:h.update(json.dumps(row,sort_keys=True,separators=(',',':')).encode()+b'\\n')
source=(root/'src/linux_bitmap_relations_dynamic_v1.hepta').read_text()
for name,raw,case in catalog.variants(source):
    h.update(json.dumps([name,hashlib.sha256(raw.encode()).hexdigest(),case],sort_keys=True,separators=(',',':')).encode()+b'\\n')
print(h.hexdigest())
"""
        outputs=[]
        for seed in ('1','937'):
            result=subprocess.run([sys.executable,'-S','-B','-c',code,str(ROOT)],check=True,
                env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'PYTHONHASHSEED':seed,'PYTHONNOUSERSITE':'1'},
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
            self.assertEqual(result.stderr,b'');self.assertRegex(result.stdout.decode(),r'^[0-9a-f]{64}\n$')
            outputs.append(result.stdout)
        self.assertEqual(outputs[0],outputs[1])


if __name__=='__main__':unittest.main()
