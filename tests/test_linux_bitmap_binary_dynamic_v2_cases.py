#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent word-state, per-bit truth tables and unsigned-domain binary tests."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_binary_dynamic_v2_cases as catalog
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
OPERATIONS=('and','or','xor','andnot')


def independent_admission(lengths,raw,right):
    assert len(lengths)==2
    assert all(type(value) is int and 0<=value<=MASK for value in (*lengths,raw,right))
    count=raw%4294967296
    words,remainder=divmod(count,64)
    required=8*(words+(remainder!=0))
    if count==0:admitted=True
    else:admitted=(lengths[0]>=required and lengths[1]>=required and right+required<=lengths[1])
    return dict(admitted=admitted,normalized_nbits=count,computed_extent_bytes=required,
        required_bytes=required if admitted else None,no_access=not admitted or count==0)


def independent_word_model(row):
    roots=[bytes.fromhex(value) for value in row['roots_hex']];views=row['views']
    assert row['operation'] in OPERATIONS and len(roots)==len(views)==2
    for index,view in enumerate(views):
        assert set(view)=={'root','offset','length'} and all(type(value) is int for value in view.values())
        assert view['root']==index and 0<=view['offset']<=len(roots[index])
        assert 0<=view['length']<=len(roots[index])-view['offset']
    shape=independent_admission([view['length'] for view in views],row['nbits'],row['right_offset'])
    destination=bytearray(roots[0]);nonzero=False
    if shape['admitted']:
        operation=row['operation'];count=shape['normalized_nbits']
        for index in range(shape['required_bytes']//8):
            left=views[1]['offset']+8*index;right=left+row['right_offset']
            a=int.from_bytes(roots[1][left:left+8],'little');b=int.from_bytes(roots[1][right:right+8],'little')
            if operation=='and':word=a&b
            elif operation=='andnot':word=a&(MASK-b)
            elif operation=='or':word=a|b
            else:word=a^b
            if operation in ('and','andnot') and count-index*64<64:
                word%=1<<(count-index*64)
            nonzero=nonzero or bool(word)
            offset=views[0]['offset']+8*index;destination[offset:offset+8]=word.to_bytes(8,'little')
    c_admitted=(shape['admitted'] and row['right_offset']<=views[1]['length'] and row['right_offset']%8==0)
    result=(int(nonzero) if row['operation'] in ('and','andnot') else 0) if shape['admitted'] else BAD
    c_result=bool(nonzero) if c_admitted and row['operation'] in ('and','andnot') else None
    return dict(return_u64=result,roots_after_hex=[destination.hex(),roots[1].hex()],
        original_c_admitted=c_admitted,expected_c_return=c_result,**shape)


def bit_truth(operation,left,right):
    a,b=bool(left),bool(right)
    if operation=='and':return a and b
    if operation=='or':return a or b
    if operation=='xor':return a!=b
    if operation=='andnot':return a and not b
    raise AssertionError(operation)


class DynamicBinaryIndependentCases(unittest.TestCase):
    def checked(self,row):
        expected=independent_word_model(row);actual=catalog.model(row)
        self.assertEqual(actual,expected,row['id'])
        self.assertIs(type(actual['return_u64']),int)
        if expected['original_c_admitted'] and row['operation'] in ('and','andnot'):
            self.assertIs(type(actual['expected_c_return']),bool)
        else:self.assertIsNone(actual['expected_c_return'])
        self.assertEqual(expected['roots_after_hex'][1],row['roots_hex'][1])
        return expected

    def test_literal_boolean_padding_and_true_void_results(self):
        pair=b'\xFE'*8+b'\xFE'*8
        expected={'and':(0,bytes(8),False),'andnot':(0,bytes(8),False),
                  'or':(0,b'\xFE'*8,None),'xor':(0,bytes(8),None)}
        for operation,(status,active,c_result) in expected.items():
            row=catalog.case('literal-padding/'+operation,operation,1,right_offset=8,pair=pair)
            wanted=self.checked(row)
            self.assertEqual(wanted['return_u64'],status);self.assertIs(wanted['expected_c_return'],c_result)
            self.assertEqual(wanted['roots_after_hex'][0],(active+b'\xA5'*8).hex())
        for operation,payload,c_result in (('and',b'\x24'*8+bytes(8),True),
            ('andnot',b'\x81'*8+b'\x01'+bytes(7),True),('or',b'\xBD'*16,None),('xor',b'\x99'*16,None)):
            row=catalog.case('literal65/'+operation,operation,65,pair=b'\xA5'*16+b'\x3C'*16)
            wanted=self.checked(row);self.assertEqual(wanted['roots_after_hex'][0],payload.hex())
            self.assertIs(wanted['expected_c_return'],c_result)

    def test_complete_catalog_matches_independent_word_state(self):
        counts={};ids=set()
        for name,iterator in (('ordinary',catalog.cases()),('protected',catalog.protected_cases())):
            count=0
            for row in iterator:
                self.checked(row);self.assertNotIn(row['id'],ids);ids.add(row['id']);count+=1
            counts[name]=count
        self.assertEqual(counts,dict(ordinary=6292,protected=464))

    def test_all_byte_pairs_match_independent_per_bit_truth_tables(self):
        for operation in OPERATIONS:
            for a in range(256):
                for b in range(256):
                    row=catalog.case('all-byte-pairs',operation,8,right_offset=8,
                        pair=bytes([a])+bytes(7)+bytes([b])+bytes(7))
                    expected=sum(int(bit_truth(operation,(a>>bit)&1,(b>>bit)&1))<<bit for bit in range(8))
                    actual=catalog.model(row)
                    self.assertEqual(actual['roots_after_hex'][0],(bytes([expected])+bytes(7)+b'\xA5'*8).hex())
                    self.assertEqual(actual['return_u64'],int(expected!=0) if operation in ('and','andnot') else 0)
                    if operation in ('and','andnot'):self.assertIs(actual['expected_c_return'],bool(expected))
                    else:self.assertIsNone(actual['expected_c_return'])
        for operation in ('and','andnot'):
            for count in range(1,8):
                for a in range(16):
                    for b in range(16):
                        a_byte=0xF0|a;b_byte=0xF0|b
                        row=catalog.case('small-domain-partial',operation,count,right_offset=8,
                            pair=bytes([a_byte])+b'\xFF'*7+bytes([b_byte])+b'\xCC'*7)
                        expected=sum(int(bit_truth(operation,(a_byte>>bit)&1,(b_byte>>bit)&1))<<bit for bit in range(count))
                        self.assertEqual(self.checked(row)['roots_after_hex'][0],(bytes([expected])+bytes(7)+b'\xA5'*8).hex())

    def test_size_t_geometry_has_no_unsigned32_rounding_wrap(self):
        for count,required in ((0,0),(1,8),(64,8),(65,16),(0xFFFFFF80,536870896),
                               (0xFFFFFFBF,536870904),(0xFFFFFFC0,536870904),
                               (0xFFFFFFC1,536870912),(U32,536870912)):
            self.assertEqual(independent_admission((MASK,MASK),count,0)['required_bytes'],required)
            self.assertEqual(catalog.admission((MASK,MASK),count,0),independent_admission((MASK,MASK),count,0))
        for count in range(0xFFFFFFC1,0x100000000):
            for operation in OPERATIONS:
                for high in (0,1<<32,1<<63,MASK&~U32):
                    row=catalog.case('nonwrapped-refusal/'+str((operation,count,high)),operation,count|high,
                        destination=b'\xD7',pair=b'\x93',right_offset=0,lengths=(0,0))
                    wanted=self.checked(row);self.assertEqual(wanted['return_u64'],BAD)
                    self.assertEqual(wanted['computed_extent_bytes'],536870912)
                    self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        for count in range(65536):
            self.assertEqual(catalog.admission((8192,16384),count,8192),
                             independent_admission((8192,16384),count,8192))

    def test_low32_count_and_full64_right_offset_are_distinct(self):
        for low in (0,1,63,64,65,32768,32769,65537,0xFFFFFFC0,0xFFFFFFC1,U32):
            for high in (0,1<<32,1<<63,MASK&~U32):
                for right in (0,1,8,64,1<<32,1<<63,MASK):
                    self.assertEqual(catalog.admission((8192,16384),high|low,right),
                                     independent_admission((8192,16384),low,right))
        for operation in OPERATIONS:
            for right in (1<<32,(1<<32)+8,1<<63,MASK):
                row=catalog.case('wide-right/'+str((operation,right)),operation,1,right_offset=right)
                wanted=self.checked(row);self.assertEqual(wanted['return_u64'],BAD)
                self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        for right in (0,1,8,MASK-8,MASK-7,MASK):
            wanted=independent_admission((MASK,MASK),1,right)
            self.assertEqual(catalog.admission((MASK,MASK),1,right),wanted)
            self.assertEqual(wanted['admitted'],right<=MASK-8)

    def test_zero_hia_ignores_offset_but_c_requires_a_real_aligned_pointer(self):
        for operation in OPERATIONS:
            for count in (0,1<<32,1<<63,MASK&~U32):
                for right in (0,1,7,8,15,16,17,1<<32,1<<63,MASK):
                    row=catalog.case('zero/'+str((operation,count,right)),operation,count,
                        destination=b'\xD3'*9,pair=b'\x6B'*16,right_offset=right,lengths=(0,16))
                    wanted=self.checked(row);self.assertEqual(wanted['return_u64'],0)
                    self.assertEqual(wanted['roots_after_hex'],row['roots_hex']);self.assertTrue(wanted['no_access'])
                    self.assertEqual(wanted['original_c_admitted'],right in (0,8,16))
                    if wanted['original_c_admitted'] and operation in ('and','andnot'):
                        self.assertIs(wanted['expected_c_return'],False)
                    else:self.assertIsNone(wanted['expected_c_return'])
        for lengths in ((0,0),(1<<63,MASK),(MASK,MASK)):
            self.assertTrue(catalog.admission(lengths,0,MASK)['admitted'])

    def test_every_short_full_word_extent_refuses_before_all_stores(self):
        for operation in OPERATIONS:
            for count in (1,63,64,65,127,128,129,32769):
                required=independent_admission((MASK,MASK),count,0)['required_bytes']
                for role in (0,1):
                    for length in sorted({0,1,required-1,required,required+1,2*required-1,2*required}):
                        lengths=[2*required+8,2*required+8];lengths[role]=length
                        row=catalog.case('extent/'+str((operation,count,role,length)),operation,count,
                            destination=b'\xD3'*(2*required+8),pair=b'\x6B'*(2*required+8),
                            right_offset=required,lengths=tuple(lengths))
                        wanted=self.checked(row);refused=length<(required if role==0 else 2*required)
                        self.assertEqual(not wanted['admitted'],refused)
                        if refused:self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])

    def test_uncapped_positive_extents_and_all_eight_one_mib_payloads(self):
        for operation in OPERATIONS:
            for count,length in ((32769,4104),(65537,8200),(8388607,1048576),(8388608,1048576)):
                row=catalog.case('uncapped/'+str((operation,count)),operation,count,right_offset=length,
                    destination=b'\xD7'*(length+9),pair=b'\xAA'*length+b'\xCC'*length+b'\x63'*9)
                wanted=self.checked(row);self.assertTrue(wanted['admitted']);self.assertTrue(wanted['original_c_admitted'])
                value={'and':0x88,'or':0xEE,'xor':0x66,'andnot':0x22}[operation]
                expected=bytearray([value])*length
                if operation in ('and','andnot'):
                    byte_count,remainder=divmod(count,8)
                    if remainder:
                        expected[byte_count]&=(1<<remainder)-1;byte_count+=1
                    expected[byte_count:]=bytes(length-byte_count)
                self.assertEqual(wanted['roots_after_hex'][0],(bytes(expected)+b'\xD7'*9).hex())
                self.assertEqual(wanted['required_bytes'],length)
        actual=[row for row in catalog.cases() if row['id'].startswith('one-mib/')]
        self.assertEqual(len(actual),8)
        self.assertEqual({(r['operation'],r['nbits']) for r in actual},
                         {(op,n) for op in OPERATIONS for n in (8388607,8388608)})

    def test_overlapping_readonly_slices_and_every_owner_offset_pair(self):
        for operation in OPERATIONS:
            for dst_offset in range(8):
                for pair_offset in range(8):
                    for right in (0,1,7,8,15,16):
                        row=catalog.case('alias/'+str((operation,dst_offset,pair_offset,right)),operation,65,
                            destination=b'\xD3'*40,pair=bytes(range(64)),right_offset=right,
                            offsets=(dst_offset,pair_offset),lengths=(24,48))
                        wanted=self.checked(row);before=bytes.fromhex(row['roots_hex'][0]);after=bytes.fromhex(wanted['roots_after_hex'][0])
                        self.assertEqual(after[:dst_offset],before[:dst_offset]);self.assertEqual(after[dst_offset+16:],before[dst_offset+16:])
                        self.assertEqual(wanted['original_c_admitted'],right%8==0)
                        if right==0 and operation in ('xor','andnot'):
                            self.assertEqual(after[dst_offset:dst_offset+16],bytes(16))

    def test_all_raw_null_cases_are_metadata_only_without_accidental_access(self):
        rows=list(catalog.raw_pointer_cases());self.assertEqual(len(rows),6268)
        self.assertEqual(len({row['id'] for row in rows}),6268)
        admitted=refused=0
        for row in rows:
            shape=independent_admission(row['lengths'],row['nbits'],row['right_offset'])
            self.assertEqual({key:row[key] for key in shape},shape)
            self.assertTrue(shape['no_access'])
            self.assertFalse(shape['admitted'] and shape['computed_extent_bytes']>0)
            self.assertEqual(row['expected_return'],0 if shape['admitted'] else BAD)
            admitted+=shape['admitted'];refused+=not shape['admitted']
        self.assertGreater(admitted,0);self.assertGreater(refused,0)
        self.assertTrue(any(max(row['lengths'])>=1<<63 and row['admitted'] for row in rows))
        self.assertTrue(any(row['right_offset']==MASK and row['admitted'] for row in rows))
        self.assertTrue(all(not row['admitted'] for row in rows if row['normalized_nbits']>=0xFFFFFFC1))

    def test_retained_sequence_accounts_for_all_caller_assignments(self):
        rows=list(catalog.persistent_cases());self.assertEqual(len(rows),14)
        previous=None;changes=transitions=0
        for row in rows:
            if previous is not None:
                expected=[bytearray.fromhex(raw) for raw in previous];transitions+=1
                for update in row['caller_updates']:
                    self.assertEqual(set(update),{'root','offset','value'})
                    expected[update['root']][update['offset']]=update['value'];changes+=1
                self.assertEqual([value.hex() for value in expected],row['roots_hex'])
            previous=self.checked(row)['roots_after_hex']
        self.assertEqual((transitions,changes),(13,5))
        self.assertEqual(bytes.fromhex(previous[0])[8207],0x48)
        self.assertEqual(bytes.fromhex(previous[1])[16415],0x73)

    def test_eight_safe_wrong_modules_have_literal_distinguishing_states(self):
        source=(ROOT/'src/linux_bitmap_binary_dynamic_v2.hepta').read_text()
        rows=list(catalog.variants(source));self.assertEqual(len(rows),8)
        expected={
            'legacy-capture-cap':(BAD,b'\xA5'*4104),
            'legacy-count-cap':(BAD,b'\xA5'*4104),
            'size-wrap32':(0,b'\xA5'*16),
            'and-keeps-padding':(1,b'\xFE'*8+b'\xA5'*8),
            'or-uses-and':(0,b'\x24'*16),
            'xor-uses-or':(0,b'\xBD'*16),
            'andnot-uses-and':(1,b'\x24'*8+bytes(8)),
            'drops-boolean-result':(0,b'\x24'*8+bytes(8)),
        }
        self.assertEqual({name for name,_,_ in rows},set(expected))
        self.assertEqual(len({hashlib.sha256(raw.encode()).hexdigest() for _,raw,_ in rows}),8)
        for name,changed,witness in rows:
            correct=self.checked(witness);wrong=catalog.incorrect_outcome(name,witness);status,destination=expected[name]
            self.assertEqual((wrong['return_u64'],wrong['roots_after_hex']),
                             (status,[destination.hex(),witness['roots_hex'][1]]),name)
            self.assertNotEqual((correct['return_u64'],correct['roots_after_hex']),
                                (status,[destination.hex(),witness['roots_hex'][1]]),name)
            self.assertNotEqual(changed,source);self.assertEqual(changed.count('\nfn '),4)
            if name=='size-wrap32':
                self.assertEqual(wrong['computed_extent_bytes'],0)
                self.assertEqual(correct['computed_extent_bytes'],536870912)
                self.assertFalse(correct['original_c_admitted'])
            if name=='drops-boolean-result':
                self.assertIs(correct['expected_c_return'],True)
                self.assertEqual(correct['return_u64'],1)

    def test_public_six_word_abi_and_full_unsigned_contract_are_exact(self):
        abi=json.loads((ROOT/'compatibility/native-linux-bitmap-binary-dynamic-v2-abi.json').read_text())
        lock=json.loads((ROOT/'compatibility/hia-link-disjoint-toolchain-lock.json').read_text())
        self.assertEqual(lock['public_parameters'],
            '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
        self.assertEqual(abi['exports'],{catalog.EXPORTS[op]:dict(parameters=[6,1,1,7],effects=14) for op in OPERATIONS})
        for entry in abi['exports'].values():
            self.assertEqual(sum(2 if kind in (6,7) else 1 for kind in entry['parameters']),6)
        self.assertEqual(abi['normalized_nbits_domain'],[0,U32])
        self.assertIsNone(abi['captured_length_policy_cap']);self.assertIsNone(abi['normalized_nbits_policy_cap'])
        self.assertEqual(abi['maximum_required_bytes'],536870912)
        self.assertEqual(abi['original_c_return_types'],{'and':'bool','or':'void','xor':'void','andnot':'bool'})
        self.assertEqual(abi['public_parameters'],['pair:readbuf','raw_nbits:u64','raw_right_offset:u64','destination:mutbuf'])
        self.assertTrue(abi['readonly_slices_may_overlap']);self.assertTrue(abi['destination_disjoint_from_pair'])

    def test_catalog_is_identical_under_two_actual_python_hash_seeds(self):
        code="""from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);sys.path.insert(0,str(root/'tests'))
import linux_bitmap_binary_dynamic_v2_cases as catalog
h=hashlib.sha256()
for name,iterator in [('ordinary',catalog.cases()),('protected',catalog.protected_cases()),('raw',catalog.raw_pointer_cases()),('retained',catalog.persistent_cases())]:
    h.update(name.encode()+b'\\n')
    for row in iterator:h.update(json.dumps(row,sort_keys=True,separators=(',',':')).encode()+b'\\n')
source=(root/'src/linux_bitmap_binary_dynamic_v2.hepta').read_text()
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
