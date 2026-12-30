#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte/bit complement state, owner identities and unsigned geometry."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,unittest
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_complement_dynamic_v2_cases as catalog
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
OPERATIONS=('complement','inplace')


def independent_admission(operation,lengths,raw):
    assert operation in OPERATIONS and len(lengths)==2
    assert all(type(value) is int and 0<=value<=MASK for value in (*lengths,raw))
    count=raw&U32;words,tail=divmod(count,64);required=8*(words+(tail!=0))
    admitted=required<=lengths[0] and (operation=='inplace' or required<=lengths[1])
    return dict(admitted=admitted,normalized_nbits=count,computed_extent_bytes=required,
        required_bytes=required if admitted else None,no_access=not admitted or required==0)


def independent_byte_model(row):
    roots=[bytes.fromhex(raw) for raw in row['roots_hex']];views=row['views'];operation=row['operation']
    assert len(roots)==len(views)==2 and operation in OPERATIONS
    for index,view in enumerate(views):
        assert set(view)=={'root','offset','length'} and all(type(v) is int for v in view.values())
        assert view['root']==index and 0<=view['offset']<=len(roots[index]) and 0<=view['length']<=len(roots[index])-view['offset']
    shape=independent_admission(operation,[v['length'] for v in views],row['nbits'])
    destination=bytearray(roots[0])
    if shape['admitted']:
        active=0 if operation=='inplace' else 1
        start=views[active]['offset'];target=views[0]['offset'];length=shape['required_bytes']
        for offset in range(length):destination[target+offset]=255-roots[active][start+offset]
    return dict(return_u64=0 if shape['admitted'] else BAD,roots_after_hex=[destination.hex(),roots[1].hex()],
        original_c_admitted=shape['admitted'],**shape)


class DynamicComplementIndependentCases(unittest.TestCase):
    def checked(self,row):
        expected=independent_byte_model(row);actual=catalog.model(row)
        self.assertEqual(actual,expected,row['id']);self.assertIs(type(actual['return_u64']),int)
        self.assertEqual(actual['roots_after_hex'][1],row['roots_hex'][1])
        before=bytes.fromhex(row['roots_hex'][0]);after=bytes.fromhex(actual['roots_after_hex'][0])
        if expected['admitted']:
            start=row['views'][0]['offset'];end=start+expected['required_bytes']
            self.assertEqual(before[:start],after[:start]);self.assertEqual(before[end:],after[end:])
        else:self.assertEqual(before,after)
        return expected

    def test_all_byte_values_and_counts_invert_full_words_including_padding(self):
        for operation in OPERATIONS:
            for value in range(256):
                inverted=sum(int(not(value&(1<<bit)))<<bit for bit in range(8))
                for count in range(66):
                    row=catalog.case('all-byte-counts',operation,count,destination=bytes([value])*24,source=bytes([value])*24)
                    expected=self.checked(row);size=8*((count+63)//64)
                    self.assertEqual(expected['roots_after_hex'][0],(bytes([inverted])*size+bytes([value])*(24-size)).hex())
                    self.assertEqual(expected['return_u64'],0)
        row=catalog.case('literal-partial',nbits=1,source=bytes(range(16)))
        self.assertEqual(self.checked(row)['roots_after_hex'][0],(bytes(range(255,247,-1))+b'\xA5'*8).hex())

    def test_complete_catalog_matches_independent_byte_state(self):
        counts={};seen=set()
        for group,rows in (('ordinary',catalog.cases()),('protected',catalog.protected_cases())):
            count=0
            for row in rows:self.checked(row);self.assertNotIn(row['id'],seen);seen.add(row['id']);count+=1
            counts[group]=count
        self.assertEqual(counts,dict(ordinary=6348,protected=206))

    def test_full_u32_word_count_has_no_alignment_wrap(self):
        for operation in OPERATIONS:
            for count,size in ((0,0),(1,8),(64,8),(65,16),(0xFFFFFF80,536870896),
                               (0xFFFFFFBF,536870904),(0xFFFFFFC0,536870904),(0xFFFFFFC1,536870912),(U32,536870912)):
                result=independent_admission(operation,(MASK,MASK),count)
                self.assertEqual(result['required_bytes'],size)
                self.assertEqual(catalog.admission(operation,(MASK,MASK),count),result)
            for count in range(0xFFFFFFC1,0x100000000):
                row=catalog.case('max-refusal',operation,count,destination=b'',source=b'')
                result=self.checked(row);self.assertEqual(result['return_u64'],BAD)
                self.assertEqual(result['computed_extent_bytes'],536870912)
            for count in range(65536):
                self.assertEqual(catalog.admission(operation,(8192,8192),count),independent_admission(operation,(8192,8192),count))

    def test_low32_scalars_and_full64_capture_lengths(self):
        for operation in OPERATIONS:
            for low in (0,1,63,64,65,32769,65537,0xFFFFFFC0,0xFFFFFFC1,U32):
                for high in (0,1<<32,1<<63,MASK&~U32):
                    for lengths in ((0,0),(7,8),(8,0),(4097,8193),(536870904,536870912),(1<<63,MASK),(MASK,1<<63)):
                        self.assertEqual(catalog.admission(operation,lengths,high|low),independent_admission(operation,lengths,low))
        for operation in OPERATIONS:
            for length in (0,1<<63,MASK):
                result=catalog.admission(operation,(length,0),1<<32)
                self.assertTrue(result['admitted']);self.assertTrue(result['no_access']);self.assertEqual(result['required_bytes'],0)

    def test_all_used_whole_word_extents_precede_mutation(self):
        for operation in OPERATIONS:
            for count in (1,63,64,65,127,128,129,32769):
                size=8*((count+63)//64)
                for role in (0,1):
                    for length in sorted({0,1,size-1,size,size+1}):
                        lengths=[size+8,size+8];lengths[role]=length
                        row=catalog.case('short/'+str((operation,count,role,length)),operation,count,
                            destination=b'\xD3'*(size+8),source=b'\x6B'*(size+8),lengths=tuple(lengths))
                        result=self.checked(row);refused=length<size and (role==0 or operation=='complement')
                        self.assertEqual(not result['admitted'],refused)
                        if refused:self.assertEqual(result['roots_after_hex'],row['roots_hex'])

    def test_inplace_ignores_spectator_extent_and_payload(self):
        for count in (1,63,64,65,129):
            size=8*((count+63)//64);destination=bytes(range(48))
            wanted=bytes(255-value for value in destination[:size])+destination[size:]
            for spectator in (b'',b'\0',b'\xFF'*64,bytes(range(64))):
                for length in (0,len(spectator)):
                    row=catalog.case('spectator',operation='inplace',nbits=count,destination=destination,
                        source=spectator,lengths=(48,length))
                    result=self.checked(row);self.assertEqual(result['roots_after_hex'],[wanted.hex(),spectator.hex()])
            self.assertTrue(catalog.admission('inplace',(size,0),count)['admitted'])
            self.assertFalse(catalog.admission('complement',(size,0),count)['admitted'])
        for source_length in (0,7,MASK):
            self.assertEqual(catalog.admission('inplace',(8,source_length),1),independent_admission('inplace',(8,0),1))

    def test_unaligned_source_and_destination_views_preserve_complete_roots(self):
        for operation in OPERATIONS:
            for destination_offset in range(8):
                for source_offset in range(8):
                    for count in (0,1,64,65,129):
                        row=catalog.case('unaligned',operation,count,destination=bytes(range(48)),source=bytes(range(64,112)),
                            offsets=(destination_offset,source_offset),lengths=(32,32))
                        result=self.checked(row);self.assertTrue(result['original_c_admitted'])
                        size=8*((count+63)//64);active=0 if operation=='inplace' else 1
                        raw=bytes.fromhex(row['roots_hex'][active]);origin=row['views'][active]['offset']
                        output=bytes.fromhex(result['roots_after_hex'][0])
                        self.assertEqual(output[destination_offset:destination_offset+size],bytes(255-v for v in raw[origin:origin+size]))

    def test_uncapped_positive_counts_and_all_four_one_mib_cases(self):
        found=[]
        for row in catalog.cases():
            if row['id'].startswith('one-mib/'):
                result=self.checked(row);found.append((row['operation'],row['nbits']))
                self.assertEqual(result['required_bytes'],1048576);self.assertTrue(result['original_c_admitted'])
        self.assertEqual(set(found),{(op,count) for op in OPERATIONS for count in (8388607,8388608)})
        self.assertEqual(len(found),4)
        for operation in OPERATIONS:
            row=catalog.case('above-limits',operation,65537,destination=b'\xD3'*8209,source=b'\x6B'*8209)
            result=self.checked(row);self.assertTrue(result['admitted']);self.assertEqual(result['required_bytes'],8200)
            byte=0x2C if operation=='inplace' else 0x94
            self.assertEqual(result['roots_after_hex'][0],(bytes([byte])*8200+b'\xD3'*9).hex())

    def test_inplace_is_an_involution_on_exact_required_words(self):
        for count in (0,1,7,8,63,64,65,127,129,32769):
            size=8*((count+63)//64);original=bytes((i*31+7)&255 for i in range(size+16))
            row=catalog.case('twice','inplace',count,destination=original,source=b'\x38',offsets=(3,0),lengths=(size,0))
            once=self.checked(row);row['roots_hex']=once['roots_after_hex']
            twice=self.checked(row);self.assertEqual(twice['roots_after_hex'],[original.hex(),'38'])

    def test_raw_null_cases_only_refuse_or_access_no_bytes(self):
        rows=list(catalog.raw_pointer_cases());self.assertEqual(len(rows),791)
        self.assertEqual(len({row['id'] for row in rows}),791);accepted=refused=0
        for row in rows:
            expected=independent_admission(row['operation'],row['lengths'],row['nbits'])
            self.assertEqual({key:row[key] for key in expected},expected)
            self.assertTrue(expected['no_access']);self.assertFalse(expected['admitted'] and expected['computed_extent_bytes']>0)
            self.assertEqual(row['expected_return'],0 if expected['admitted'] else BAD)
            accepted+=expected['admitted'];refused+=not expected['admitted']
        self.assertGreater(accepted,0);self.assertGreater(refused,0)
        self.assertTrue(any(max(row['lengths'])>=1<<63 and row['admitted'] for row in rows))
        self.assertTrue(all(not row['admitted'] for row in rows if row['normalized_nbits']>=0xFFFFFFC1))

    def test_retained_sequence_preserves_all_caller_and_target_transitions(self):
        rows=list(catalog.persistent_cases());self.assertEqual(len(rows),14)
        previous=None;transitions=updates=0
        for row in rows:
            if previous is not None:
                expected=[bytearray.fromhex(raw) for raw in previous];transitions+=1
                for update in row['caller_updates']:
                    self.assertEqual(set(update),{'root','offset','value'})
                    expected[update['root']][update['offset']]=update['value'];updates+=1
                self.assertEqual([raw.hex() for raw in expected],row['roots_hex'])
            previous=self.checked(row)['roots_after_hex']
        self.assertEqual((transitions,updates),(13,5))
        self.assertEqual(bytes.fromhex(previous[0])[8207],0x4A)
        self.assertEqual(bytes.fromhex(previous[1])[0],0xAA)
        self.assertEqual(bytes.fromhex(previous[1])[16],0x73)
        once=self.checked(rows[1]);twice=self.checked(rows[2])
        self.assertEqual(twice['roots_after_hex'],rows[1]['roots_hex'])
        self.assertNotEqual(once['roots_after_hex'],twice['roots_after_hex'])

    def test_eight_safe_incorrect_modules_have_literal_witness_states(self):
        source=(ROOT/'src/linux_bitmap_complement_dynamic_v2.hepta').read_text();rows=list(catalog.variants(source))
        self.assertEqual(len(rows),8)
        full=bytes(range(255,247,-1))+b'\xA5'*8
        expected={'legacy-capture-cap':(BAD,b'\xA5'*4104),'legacy-count-cap':(BAD,b'\xA5'*4104),
            'size-wrap32':(0,b'\xA5'*16),'byte-rounding':(0,b'\xFF'+b'\xA5'*15),
            'skips-last-byte':(0,bytes(range(255,248,-1))+b'\xA5'*9),
            'copy-not-complement':(0,bytes(range(8))+b'\xA5'*8),
            'inplace-clears':(0,bytes(8)+b'\xA5'*8),'returns-one':(1,full)}
        self.assertEqual({name for name,_,_ in rows},set(expected))
        self.assertEqual(len({hashlib.sha256(raw.encode()).hexdigest() for _,raw,_ in rows}),8)
        for name,changed,witness in rows:
            correct=self.checked(witness);wrong=catalog.incorrect_outcome(name,witness);status,destination=expected[name]
            self.assertEqual((wrong['return_u64'],wrong['roots_after_hex']),(status,[destination.hex(),witness['roots_hex'][1]]),name)
            self.assertNotEqual((correct['return_u64'],correct['roots_after_hex']),(status,[destination.hex(),witness['roots_hex'][1]]),name)
            self.assertNotEqual(changed,source);self.assertEqual(changed.count('\nfn '),2)
            if name=='size-wrap32':
                self.assertEqual(wrong['computed_extent_bytes'],0);self.assertEqual(correct['computed_extent_bytes'],536870912)
                self.assertFalse(correct['original_c_admitted'])
            if name=='inplace-clears':self.assertEqual(correct['roots_after_hex'][0],(b'\x5A'*8+b'\xA5'*8).hex())
        self.assertEqual(6348+206+791+14+len(rows),7367)

    def test_exact_public_arities_and_single_inplace_owner(self):
        abi=json.loads((ROOT/'compatibility/native-linux-bitmap-complement-dynamic-v2-abi.json').read_text())
        expected={catalog.EXPORTS['complement']:dict(parameters=[6,7,1],effects=14),
                  catalog.EXPORTS['inplace']:dict(parameters=[7,1],effects=14)}
        self.assertEqual(abi['exports'],expected)
        self.assertEqual([sum(2 if x in (6,7) else 1 for x in expected[catalog.EXPORTS[op]]['parameters']) for op in OPERATIONS],[5,3])
        self.assertEqual(abi['normalized_nbits_domain'],[0,U32]);self.assertEqual(abi['maximum_required_bytes'],536870912)
        self.assertIsNone(abi['captured_length_policy_cap']);self.assertIsNone(abi['normalized_nbits_policy_cap'])
        self.assertEqual(abi['actual_original_c_return_type'],'void')
        self.assertTrue(abi['inplace_single_mutable_owner']);self.assertTrue(abi['distinct_owner_destination_disjoint_from_source'])
        self.assertTrue(abi['all_metadata_refusals_precede_any_access']);self.assertTrue(abi['destination_tail_unchanged'])
        source=(ROOT/'src/linux_bitmap_complement_dynamic_v2.hepta').read_text()
        start=source.index('fn '+catalog.EXPORTS['inplace']+'(');inplace=source[start:]
        self.assertIn('(destination:mutbuf,raw_nbits:u64)',inplace)
        self.assertIn('buffer.load(write_destination,write_at)',inplace)
        self.assertNotIn('readbuf',inplace);self.assertNotIn('source:',inplace)

    def test_catalog_is_identical_under_two_actual_python_hash_seeds(self):
        code="""from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);sys.path.insert(0,str(root/'tests'))
import linux_bitmap_complement_dynamic_v2_cases as catalog
h=hashlib.sha256()
for name,rows in [('ordinary',catalog.cases()),('protected',catalog.protected_cases()),('raw',catalog.raw_pointer_cases()),('retained',catalog.persistent_cases())]:
    h.update(name.encode()+b'\\n')
    for row in rows:h.update(json.dumps(row,sort_keys=True,separators=(',',':')).encode()+b'\\n')
source=(root/'src/linux_bitmap_complement_dynamic_v2.hepta').read_text()
for name,raw,case in catalog.variants(source):
    h.update(json.dumps([name,hashlib.sha256(raw.encode()).hexdigest(),case],sort_keys=True,separators=(',',':')).encode()+b'\\n')
print(h.hexdigest())
"""
        outputs=[]
        for seed in ('1','937'):
            run=subprocess.run([sys.executable,'-S','-B','-c',code,str(ROOT)],check=True,
                env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'PYTHONHASHSEED':seed,'PYTHONNOUSERSITE':'1'},
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
            self.assertEqual(run.stderr,b'');self.assertRegex(run.stdout.decode(),r'^[0-9a-f]{64}\n$');outputs.append(run.stdout)
        self.assertEqual(outputs[0],outputs[1])


if __name__=='__main__':unittest.main()
