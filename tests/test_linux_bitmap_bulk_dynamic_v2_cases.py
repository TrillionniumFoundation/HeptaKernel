#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer-state and boundary tests for runtime-count bitmap bulk."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_bulk_dynamic_v2_cases as catalog
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
OPERATIONS=('zero','fill','copy')

def independent_admission(operation,lengths,raw):
    assert operation in OPERATIONS and len(lengths)==2
    assert all(type(value) is int and 0<=value<=MASK for value in (*lengths,raw))
    count=raw%4294967296
    required=0 if count>4294967232 else (count//64+bool(count%64))*8
    admitted=lengths[0]>=required
    if operation=='copy':admitted=admitted and lengths[1]>=required
    return dict(admitted=admitted,normalized_nbits=count,computed_extent_bytes=required,
        required_bytes=required if admitted else None,no_access=not admitted or required==0)

def independent_integer_model(row):
    roots=[bytes.fromhex(value) for value in row['roots_hex']];views=row['views']
    assert len(roots)==len(views)==2
    for index,view in enumerate(views):
        assert set(view)=={'root','offset','length'} and all(type(value) is int for value in view.values())
        assert view['root']==index and 0<=view['offset']<=len(roots[index])
        assert 0<=view['length']<=len(roots[index])-view['offset']
    shape=independent_admission(row['operation'],[view['length'] for view in views],row['nbits'])
    result=roots[0]
    if shape['admitted'] and shape['required_bytes']:
        width=shape['required_bytes']*8;mask=(1<<width)-1;at=8*views[0]['offset']
        if row['operation']=='copy':payload=(int.from_bytes(roots[1],'little')>>(8*views[1]['offset']))&mask
        else:payload=mask if row['operation']=='fill' else 0
        value=(int.from_bytes(roots[0],'little')&~(mask<<at))|(payload<<at)
        result=value.to_bytes(len(roots[0]),'little')
    return dict(return_u64=0 if shape['admitted'] else BAD,roots_after_hex=[result.hex(),roots[1].hex()],
        original_c_admitted=shape['admitted'],**shape)


class DynamicBulkIndependentCases(unittest.TestCase):
    def checked(self,row):
        wanted=independent_integer_model(row)
        self.assertEqual(catalog.model(row),wanted,row['id'])
        self.assertEqual(wanted['roots_after_hex'][1],row['roots_hex'][1])
        return wanted

    def test_literal_whole_word_operations_and_tail_preservation(self):
        for operation,prefix in (('zero',bytes(8)),('fill',b'\xFF'*8),('copy',bytes(range(8)))):
            row=catalog.case('literal/'+operation,operation,1)
            wanted=self.checked(row)
            self.assertEqual(wanted['return_u64'],0)
            self.assertEqual(wanted['roots_after_hex'][0],(prefix+b'\xA5'*8).hex())
            self.assertEqual(wanted['computed_extent_bytes'],8)
        for operation in OPERATIONS:
            row=catalog.case('literal-zero/'+operation,operation,0,destination=b'\xD7'*23,source=b'\x93'*19)
            self.assertEqual(self.checked(row)['roots_after_hex'],row['roots_hex'])

    def test_complete_catalog_matches_independent_integer_state(self):
        counts={};ids=set()
        for name,iterator in (('ordinary',catalog.cases()),('protected',catalog.protected_cases())):
            count=0
            for row in iterator:
                self.checked(row);self.assertNotIn(row['id'],ids);ids.add(row['id']);count+=1
            counts[name]=count
        self.assertEqual(counts,dict(ordinary=4146,protected=309))

    def test_all_63_wrapped_counts_are_successful_no_access(self):
        for operation in OPERATIONS:
            for count in range(4294967233,4294967296):
                for high in (0,1<<32,1<<63,MASK&~U32):
                    row=catalog.case('wrapped/'+str((operation,count,high)),operation,count|high,
                        destination=b'\xD7',source=b'\x93',lengths=(0,0))
                    wanted=self.checked(row)
                    self.assertEqual(wanted['return_u64'],0);self.assertEqual(wanted['computed_extent_bytes'],0)
                    self.assertTrue(wanted['no_access']);self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        for count,required in ((0,0),(1,8),(64,8),(65,16),(0xFFFFFF80,536870896),
                               (0xFFFFFFBF,536870904),(0xFFFFFFC0,536870904)):
            for operation in OPERATIONS:
                wanted=independent_admission(operation,(MASK,MASK),count)
                self.assertEqual(catalog.admission(operation,(MASK,MASK),count),wanted)
                self.assertEqual(wanted['required_bytes'],required)

    def test_all_first_65536_counts_and_high_carriers_have_independent_geometry(self):
        for count in range(65536):
            for operation in OPERATIONS:
                expected=independent_admission(operation,(8192,8192),count)
                self.assertEqual(catalog.admission(operation,(8192,8192),count),expected)
        for operation in OPERATIONS:
            for low in (0,1,63,64,65,32768,32769,65537,0xFFFFFFC0,0xFFFFFFC1,U32):
                for high in (0,1<<32,1<<63,MASK&~U32):
                    lengths=(8192,8192)
                    self.assertEqual(catalog.admission(operation,lengths,high|low),
                                     independent_admission(operation,lengths,low))

    def test_every_short_required_extent_refuses_before_all_stores(self):
        for operation in OPERATIONS:
            for count in (1,63,64,65,127,128,129,32769):
                required=independent_admission(operation,(MASK,MASK),count)['required_bytes']
                for role in (0,1):
                    for length in sorted({0,1,required-1,required,required+1}):
                        lengths=[required+8,required+8];lengths[role]=length
                        row=catalog.case('extent/'+str((operation,count,role,length)),operation,count,
                            destination=b'\xD3'*(required+8),source=b'\x6B'*(required+8),lengths=tuple(lengths))
                        wanted=self.checked(row)
                        refused=length<required and (role==0 or operation=='copy')
                        self.assertEqual(wanted['return_u64'],BAD if refused else 0)
                        if refused:self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
                        if role==1 and operation!='copy':self.assertTrue(wanted['admitted'])

    def test_old_policy_caps_are_absent_and_one_mib_padding_is_real(self):
        for operation in OPERATIONS:
            for count,length in ((32769,4104),(65537,8200),(8388607,1048576),(8388608,1048576)):
                source=(bytes(range(256))*((length+255)//256))[:length]
                row=catalog.case('uncapped/'+str((operation,count)),operation,count,
                    destination=b'\xD7'*(length+9),source=source+b'\x63'*9)
                wanted=self.checked(row);self.assertTrue(wanted['admitted'])
                expected=source if operation=='copy' else bytes([255 if operation=='fill' else 0])*length
                self.assertEqual(wanted['roots_after_hex'][0],(expected+b'\xD7'*9).hex())
                self.assertEqual(wanted['required_bytes'],length)
            zero=catalog.case('uncapped-empty/'+operation,operation,0,destination=b'\xD7'*4097,source=b'\x93'*8193)
            self.assertEqual(self.checked(zero)['return_u64'],0)
            source_only=catalog.case('legacy-control-dst-only/'+operation,operation,0,destination=b'\xD7',source=b'\x93'*8193)
            self.assertEqual(catalog.model(source_only,variant='legacy-capture-cap')['return_u64'],0)

    def test_every_capture_offset_pair_preserves_whole_owners(self):
        for operation in OPERATIONS:
            for destination_offset in range(8):
                for source_offset in range(8):
                    row=catalog.case('offset/'+str((operation,destination_offset,source_offset)),operation,65,
                        destination=b'\xD3'*40,source=bytes(range(40)),offsets=(destination_offset,source_offset),lengths=(24,24))
                    wanted=self.checked(row);before=bytes.fromhex(row['roots_hex'][0]);after=bytes.fromhex(wanted['roots_after_hex'][0])
                    self.assertEqual(after[:destination_offset],before[:destination_offset])
                    self.assertEqual(after[destination_offset+16:],before[destination_offset+16:])
                    if operation=='copy':self.assertEqual(after[destination_offset:destination_offset+16],bytes(range(source_offset,source_offset+16)))

    def test_raw_null_cases_are_exact_metadata_refusal_or_zero_extent(self):
        rows=list(catalog.raw_pointer_cases());self.assertEqual(len(rows),1033)
        self.assertEqual(len({row['id'] for row in rows}),1033);admitted=refused=0
        for row in rows:
            shape=independent_admission(row['operation'],row['lengths'],row['nbits'])
            self.assertEqual({key:row[key] for key in shape},shape)
            self.assertTrue(shape['no_access'])
            self.assertFalse(shape['admitted'] and shape['computed_extent_bytes']>0)
            self.assertEqual(row['expected_return'],0 if shape['admitted'] else BAD)
            admitted+=shape['admitted'];refused+=not shape['admitted']
        self.assertGreater(admitted,0);self.assertGreater(refused,0)
        self.assertTrue(any(max(row['lengths'])>=1<<63 and row['admitted'] for row in rows))
        self.assertTrue(any(row['nbits']==MASK and row['admitted'] for row in rows))
        for operation in OPERATIONS:
            for count in (0,0xFFFFFFC1,U32,MASK):
                self.assertEqual(catalog.admission(operation,(MASK,MASK),count)['required_bytes'],0)

    def test_retained_sequence_accounts_for_every_caller_assignment(self):
        rows=list(catalog.persistent_cases());self.assertEqual(len(rows),12)
        previous=None;changes=transitions=0
        for row in rows:
            if previous is not None:
                expected=[bytearray.fromhex(raw) for raw in previous];transitions+=1
                for update in row['caller_updates']:
                    self.assertEqual(set(update),{'root','offset','value'})
                    expected[update['root']][update['offset']]=update['value'];changes+=1
                self.assertEqual([value.hex() for value in expected],row['roots_hex'])
            previous=self.checked(row)['roots_after_hex']
        self.assertEqual((transitions,changes),(11,5))
        self.assertEqual(bytes.fromhex(previous[0])[-1],0x48)
        self.assertEqual(bytes.fromhex(previous[1])[16],0x73)

    def test_eight_safe_wrong_modules_have_literal_distinguishing_results(self):
        source=(ROOT/'src/linux_bitmap_bulk_dynamic_v2.hepta').read_text()
        rows=list(catalog.variants(source));self.assertEqual(len(rows),8)
        expected={
            'legacy-capture-cap':(BAD,b'\xA5'*4097),
            'legacy-count-cap':(BAD,b'\xA5'*4104),
            'wide-alignment':(BAD,b'\xA5'*16),
            'byte-rounding':(0,bytes(1)+b'\xA5'*15),
            'skips-last-byte':(0,bytes(7)+b'\xA5'*9),
            'fill-clears':(0,bytes(8)+b'\xA5'*8),
            'copy-writes-zero':(0,bytes(8)+b'\xA5'*8),
            'returns-one':(1,bytes(8)+b'\xA5'*8),
        }
        self.assertEqual({name for name,_,_ in rows},set(expected))
        self.assertEqual(len({hashlib.sha256(raw.encode()).hexdigest() for _,raw,_ in rows}),8)
        for name,changed,witness in rows:
            wanted=self.checked(witness);wrong=catalog.incorrect_outcome(name,witness)
            status,bitmap=expected[name]
            self.assertEqual((wrong['return_u64'],wrong['roots_after_hex']),
                             (status,[bitmap.hex(),witness['roots_hex'][1]]),name)
            self.assertNotEqual((wanted['return_u64'],wanted['roots_after_hex']),
                                (status,[bitmap.hex(),witness['roots_hex'][1]]),name)
            self.assertNotEqual(changed,source)
            self.assertEqual(changed.count('\nfn '),source.count('\nfn '))
            if name=='wide-alignment':
                self.assertEqual(changed.count('start_word_mask:u64 = const() {"value":18446744073709551552}'),3)
                self.assertEqual(changed.count('start_wrapped:u64 = int.cast(start_padded)'),3)
                self.assertEqual(wrong['computed_extent_bytes'],536870912)

    def test_public_export_widths_and_copy_argument_order_match_locked_abi(self):
        abi=json.loads((ROOT/'compatibility/native-linux-bitmap-bulk-dynamic-v2-abi.json').read_text())
        lock=json.loads((ROOT/'compatibility/hia-link-disjoint-toolchain-lock.json').read_text())
        self.assertEqual(lock['public_parameters'],
            '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
        self.assertEqual(abi['exports'],{
            'native_linux_bitmap_zero64_v2':dict(parameters=[7,1],effects=12),
            'native_linux_bitmap_fill64_v2':dict(parameters=[7,1],effects=12),
            'native_linux_bitmap_copy64_v2':dict(parameters=[6,7,1],effects=14)})
        for entry in abi['exports'].values():
            self.assertLessEqual(sum(2 if kind in (6,7) else 1 for kind in entry['parameters']),6)
        self.assertEqual(abi['normalized_nbits_domain'],[0,U32])
        self.assertIsNone(abi['captured_length_policy_cap'])
        self.assertIsNone(abi['normalized_nbits_policy_cap'])
        self.assertEqual(abi['maximum_required_bytes'],536870904)

    def test_catalog_is_identical_under_two_actual_python_hash_seeds(self):
        code="""from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);sys.path.insert(0,str(root/'tests'))
import linux_bitmap_bulk_dynamic_v2_cases as catalog
h=hashlib.sha256()
for name,iterator in [('ordinary',catalog.cases()),('protected',catalog.protected_cases()),('raw',catalog.raw_pointer_cases()),('retained',catalog.persistent_cases())]:
    h.update(name.encode()+b'\\n')
    for row in iterator:h.update(json.dumps(row,sort_keys=True,separators=(',',':')).encode()+b'\\n')
source=(root/'src/linux_bitmap_bulk_dynamic_v2.hepta').read_text()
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
