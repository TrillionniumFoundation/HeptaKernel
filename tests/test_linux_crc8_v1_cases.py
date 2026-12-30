#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent CRC8 long-division, complete-owner, carrier and returning-control checks.

This file does not load or execute HIA or original C. The two hash-seed child
processes construct only the new Python catalog; the old source campaign is not run.
"""
from copy import deepcopy
from pathlib import Path
import hashlib,json,re,subprocess,sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_crc8_v1_cases as catalog
HASH_SEED_OBSERVATIONS=[]

from functools import lru_cache

MASK=(1<<64)-1
BAD=(-22)&MASK
SCALARS=('raw_polynomial','table_offset','data_offset','nbytes','raw_crc')
ENTRIES={direction:'native_linux_crc8_'+direction+'_v1' for direction in ('populate_msb','populate_lsb')}
ENTRIES['checksum']='native_linux_crc8_v1'


def reverse_byte(value):
    return sum(((value//(2**bit))%2)*(2**(7-bit)) for bit in range(8))


def divide_byte(value,polynomial):
    """Binary long division, independent of Linux's doubling table construction."""
    remainder=value*256
    divisor=256+polynomial
    for place in range(15,7,-1):
        if remainder//(2**place)%2:
            remainder ^= divisor*(2**(place-8))
    assert 0<=remainder<256
    return remainder


@lru_cache(maxsize=512)
def independent_table(polynomial,direction):
    assert type(polynomial) is int and 0<=polynomial<=255 and direction in ('msb','lsb')
    if direction=='msb':return bytes(divide_byte(value,polynomial) for value in range(256))
    return bytes(reverse_byte(divide_byte(reverse_byte(value),reverse_byte(polynomial))) for value in range(256))


def independent_shape(operation,length,fields,*,raw_null=False):
    assert operation in ENTRIES and type(length) is int and 0<=length<=MASK
    assert set(fields)==set(SCALARS)
    assert all(type(value) is int and 0<=value<=MASK for value in fields.values())
    if operation!='checksum':
        admitted=length>=256
        return dict(admitted=admitted,original_c_admitted=admitted and not raw_null,
                    no_access=not admitted,return_if_no_access=BAD if not admitted else None)
    count=fields['nbytes'];table=fields['table_offset'];data=fields['data_offset']
    admitted=(count==0 or (length>=256 and table<=length-256 and data<=length and count<=length-data))
    c_admitted=admitted and not raw_null and table<=length and data<=length
    return dict(admitted=admitted,original_c_admitted=c_admitted,no_access=not admitted or count==0,
                return_if_no_access=(fields['raw_crc']%256 if admitted else BAD) if count==0 or not admitted else None)


def independent_outcome(row,*,crc_override=None):
    assert len(row['roots_hex'])==len(row['views'])==1
    raw=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0]
    assert set(view)=={'root','offset','length'} and view['root']==0
    assert all(type(value) is int for value in view.values())
    assert 0<=view['offset']<=len(raw) and 0<=view['length']<=len(raw)-view['offset']
    fields={key:row[key] for key in SCALARS}
    if crc_override is not None:
        assert row['operation']=='checksum' and type(crc_override) is int and 0<=crc_override<=MASK
        fields['raw_crc']=crc_override
    shape=independent_shape(row['operation'],view['length'],fields)
    after=bytearray(raw);returned=BAD
    if shape['admitted']:
        begin=view['offset']
        if row['operation']=='checksum':
            returned=fields['raw_crc']%256
            if fields['nbytes']:
                table=raw[begin+fields['table_offset']:begin+fields['table_offset']+256]
                data=raw[begin+fields['data_offset']:begin+fields['data_offset']+fields['nbytes']]
                assert len(table)==256 and len(data)==fields['nbytes']
                for octet in data:returned=table[returned^octet]
        else:
            direction=row['operation'].removeprefix('populate_')
            after[begin:begin+256]=independent_table(fields['raw_polynomial']%256,direction)
            returned=0
    c_return=returned if row['operation']=='checksum' and shape['original_c_admitted'] else None
    return dict(return_u64=returned,roots_after_hex=[after.hex()],admitted=shape['admitted'],
                original_c_admitted=shape['original_c_admitted'],original_c_return=c_return)



def functions(source):
    result={match.group(1):match.group(0) for match in re.finditer(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n',source,re.M|re.S)}
    assert set(result)==set(ENTRIES.values())
    assert source.split('\n',2)[2]==''.join(result.values())
    return result


def assert_complete_cfg(test,parsed):
    for name,body in parsed.items():
        blocks={};current=None
        for line in body.splitlines()[1:-1]:
            if line.startswith('block '):
                current=re.fullmatch(r'block ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)',line).group(1)
                test.assertNotIn(current,blocks);blocks[current]=[]
            else:
                test.assertIsNotNone(current);blocks[current].append(line)
        edges={}
        for label,lines in blocks.items():
            last=lines[-1]
            if last.startswith('  branch '):
                match=re.fullmatch(r'  branch [A-Za-z_][A-Za-z_0-9]* ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\) ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)',last)
                test.assertIsNotNone(match);edges[label]=set(match.groups())
            elif last.startswith('  jump '):
                match=re.fullmatch(r'  jump ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)',last)
                test.assertIsNotNone(match);edges[label]={match.group(1)}
            else:
                test.assertRegex(last,r'^  ret\([A-Za-z_][A-Za-z_0-9]*\)$');edges[label]=set()
            test.assertLessEqual(edges[label],set(blocks));test.assertNotIn('start',edges[label])
        pending=['start'];seen=set()
        while pending:
            label=pending.pop()
            if label not in seen:seen.add(label);pending.extend(edges[label]-seen)
        test.assertEqual(seen,set(blocks),name)


def independent_wrong(name,witness):
    result=independent_outcome(witness)
    if name in ('msb-feedback-bit','lsb-feedback-bit'):
        owner=bytes.fromhex(witness['roots_hex'][0]);at=witness['views'][0]['offset']
        result['roots_after_hex']=[(owner[:at]+bytes(256)+owner[at+256:]).hex()]
    elif name=='populate-returns-one':result['return_u64']=1
    elif name=='checksum-return-plus-u32':result['return_u64']+=1<<32
    elif name=='checksum-or-index':
        owner=bytes.fromhex(witness['roots_hex'][0]);start=witness['views'][0]['offset']
        table=owner[start+witness['table_offset']:start+witness['table_offset']+256]
        data=owner[start+witness['data_offset']:start+witness['data_offset']+witness['nbytes']]
        value=witness['raw_crc']%256
        for byte in data:value=table[value|byte]
        result['return_u64']=value
    elif name=='checksum-first-byte-only':
        changed=deepcopy(witness);changed['nbytes']=min(1,changed['nbytes'])
        result['return_u64']=independent_outcome(changed)['return_u64']
    else:
        field={'checksum-low32-count':'nbytes','checksum-low32-table-offset':'table_offset',
               'checksum-low32-data-offset':'data_offset'}[name]
        changed=deepcopy(witness);changed[field]%=1<<32
        result['return_u64']=independent_outcome(changed)['return_u64']
    return result



class IndependentCases(unittest.TestCase):
    def check_row(self,row,*,crc_override=None):
        expected=independent_outcome(row,crc_override=crc_override)
        actual=catalog.model(row,crc_override=crc_override)
        for key,value in expected.items():
            self.assertEqual(actual[key],value,(row['id'],key))
        self.assertIs(type(actual['return_u64']),int)
        self.assertIs(type(actual['admitted']),bool)
        self.assertIs(type(actual['original_c_admitted']),bool)
        if row['operation']!='checksum' or not actual['original_c_admitted']:
            self.assertIsNone(actual['original_c_return'])
        else:
            self.assertIs(type(actual['original_c_return']),int)
            self.assertTrue(0<=actual['original_c_return']<256)
        return actual

    def test_long_division_model_has_independent_known_outputs(self):
        self.assertEqual(independent_table(0,'msb'),bytes(256))
        self.assertEqual(independent_table(0,'lsb'),bytes(256))
        self.assertEqual(independent_table(1,'msb'),bytes(range(256)))
        self.assertEqual(independent_table(128,'lsb'),bytes(range(256)))
        self.assertEqual(independent_table(7,'msb')[:16],bytes.fromhex('00070e091c1b1215383f363124232a2d'))
        lookup=independent_table(7,'msb')
        row=catalog.case('known/check',root=lookup+b'123456789',nbytes=9)
        self.assertEqual(independent_outcome(row)['return_u64'],0xF4)
        self.assertEqual(self.check_row(row)['return_u64'],0xF4)
        identity=bytes(range(256))
        row=catalog.case('known/xor',root=identity+b'\x80\x01\xFE',nbytes=3,raw_crc=0x1A7)
        self.assertEqual(self.check_row(row)['return_u64'],0xA7^0x80^1^0xFE)

    def test_all_polynomials_all_table_entries_and_full_owner_suffix(self):
        compared=0
        for direction in ('msb','lsb'):
            for polynomial in range(256):
                offset=polynomial%8;length=256+polynomial%5
                raw=bytes((index*29+polynomial*7+13)%256 for index in range(offset+length+11))
                row=catalog.case(f'independent/{direction}/{polynomial}','populate_'+direction,
                    root=raw,view_offset=offset,view_length=length,raw_polynomial=polynomial,
                    table_offset=MASK,data_offset=MASK,nbytes=MASK,raw_crc=MASK)
                observed=self.check_row(row);after=bytes.fromhex(observed['roots_after_hex'][0])
                self.assertEqual(after[:offset],raw[:offset]);self.assertEqual(after[offset+256:],raw[offset+256:])
                self.assertEqual(after[offset:offset+256],independent_table(polynomial,direction))
                self.assertEqual(observed['return_u64'],0);self.assertIsNone(observed['original_c_return'])
                compared+=256
        self.assertEqual(compared,131072)

    def test_polynomial_and_initial_raw_high_bits_are_low8_only(self):
        for direction in ('msb','lsb'):
            for low in (0,1,7,127,128,213,255):
                for high in (0,1<<8,1<<32,1<<63,MASK&~255):
                    row=catalog.case(f'carrier/{direction}/{high}/{low}','populate_'+direction,
                        root=b'\xA6'*269,view_offset=5,view_length=257,raw_polynomial=high|low)
                    observed=self.check_row(row)
                    self.assertEqual(bytes.fromhex(observed['roots_after_hex'][0])[5:261],independent_table(low,direction))
        lookup=bytes(range(256))
        for low in range(256):
            for high in (1<<32,1<<63,MASK&~255):
                row=catalog.case(f'crc-carrier/{high}/{low}',root=lookup+b'\x80',nbytes=1,raw_crc=high|low)
                self.assertEqual(self.check_row(row)['return_u64'],low^128)

    def test_empty_checksum_has_no_table_requirement_but_C_pointers_stay_captured(self):
        for length in (0,1,255,256,257):
            for table_at,data_at in ((0,0),(length,length),(length+1,0),(0,length+1),(1<<32,1<<63),(MASK,MASK)):
                row=catalog.case(f'empty-independent/{length}/{table_at}/{data_at}',root=b'\xF7'*length,
                    table_offset=table_at,data_offset=data_at,nbytes=0,raw_crc=MASK)
                observed=self.check_row(row)
                self.assertTrue(observed['admitted']);self.assertTrue(observed['no_access'])
                self.assertEqual(observed['return_u64'],255);self.assertEqual(observed['roots_after_hex'],row['roots_hex'])
                self.assertIs(observed['original_c_admitted'],table_at<=length and data_at<=length)
                if not observed['original_c_admitted']:self.assertIsNone(observed['original_c_return'])

    def test_full_u64_admission_uses_nonwrapping_subtraction_checks(self):
        metadata=(0,1,255,256,257,1<<32,(1<<32)+256,1<<63,MASK-255,MASK)
        for length in (0,1,255,256,257,4097,1<<32,1<<63,MASK):
            for operation in ENTRIES:
                for value in metadata:
                    fields=dict(raw_polynomial=MASK,table_offset=value,data_offset=value,nbytes=value,raw_crc=MASK)
                    expected=independent_shape(operation,length,fields)
                    observed=catalog.admission(operation,length,**fields)
                    self.assertIs(observed['admitted'],expected['admitted'])
                    self.assertIs(observed['no_access'],expected['no_access'])
        for changed in ('table_offset','data_offset','nbytes'):
            for high in (1<<32,1<<63,MASK-511):
                values=dict(table_offset=0,data_offset=256,nbytes=1)
                values[changed]+=high
                row=catalog.case(f'full64-independent/{changed}/{high}',root=bytes(range(256))+b'\x07',**values)
                observed=self.check_row(row)
                self.assertFalse(observed['admitted']);self.assertTrue(observed['no_access'])
                self.assertEqual(observed['return_u64'],BAD);self.assertEqual(observed['roots_after_hex'],row['roots_hex'])

    def test_all_short_population_views_refuse_before_any_changed_byte(self):
        for operation in ('populate_msb','populate_lsb'):
            for length in range(256):
                owner=b'\x7A'*7+bytes((i*11+23)%256 for i in range(300))+b'\xE8'*9
                row=catalog.case(f'short-independent/{operation}/{length}',operation,root=owner,view_offset=7,view_length=length)
                observed=self.check_row(row)
                self.assertEqual(observed['return_u64'],BAD);self.assertFalse(observed['admitted'])
                self.assertFalse(observed['original_c_admitted']);self.assertIsNone(observed['original_c_return'])
                self.assertEqual(observed['roots_after_hex'],row['roots_hex'])

    def test_readonly_exact_partial_and_byte_unaligned_aliases(self):
        aliases=0
        for lookup in (bytes(range(256)),bytes(reversed(range(256))),independent_table(0x31,'msb')):
            for offset in (0,1,3,7):
                owner=b'\xA5'*offset+lookup+b'\xDE\xAD\xBE\xEF'+b'\x91'*9
                for table_at in (0,1,4):
                    for data_at in (0,1,127,255,256):
                        for count in (0,1,min(4,260-data_at)):
                            row=catalog.case(f'alias-independent/{aliases}',root=owner,view_offset=offset,view_length=260,
                                table_offset=table_at,data_offset=data_at,nbytes=count,raw_crc=0x1AB)
                            observed=self.check_row(row)
                            self.assertEqual(observed['roots_after_hex'],row['roots_hex'])
                            self.assertTrue(observed['admitted']);self.assertTrue(observed['original_c_admitted'])
                            aliases+=1
        self.assertEqual(aliases,540)

    def test_exact_scalar_types_entry_shape_and_carry_contract(self):
        good=catalog.case('typed',root=bytes(range(256))+b'\x03',nbytes=1)
        for key in SCALARS:
            for value in (True,False,-1,MASK+1,1.0,'1',None):
                row=deepcopy(good);row[key]=value
                with self.assertRaises((ValueError,TypeError,AssertionError)):catalog.model(row)
        for value in (True,False,-1,MASK+1,1.0,'1',None):
            with self.assertRaises((ValueError,TypeError,AssertionError)):catalog.admission('checksum',value)
        for field,value in (('root',1),('offset',258),('length',258)):
            row=deepcopy(good);row['views'][0][field]=value
            with self.assertRaises((ValueError,TypeError,AssertionError)):catalog.model(row)
        row=deepcopy(good);row['entry']=ENTRIES['populate_msb']
        with self.assertRaises(ValueError):catalog.model(row)
        row=deepcopy(good);row['crc_from_previous']=True
        with self.assertRaises(ValueError):catalog.model(row)
        self.assertEqual(self.check_row(row,crc_override=0x17)['return_u64'],0x17^3)
        row=catalog.case('invalid-carry','populate_msb');row['crc_from_previous']=True
        with self.assertRaises(ValueError):catalog.model(row,crc_override=7)
        row=deepcopy(good);row['crc_from_previous']=1
        with self.assertRaises(ValueError):catalog.model(row,crc_override=7)

    def test_complete_ordinary_and_protected_catalog_against_long_division(self):
        ordinary=list(catalog.cases());protected=list(catalog.protected_cases())
        self.assertEqual((len(ordinary),len(protected)),(5134,61))
        labels=[row['id'] for row in ordinary+protected]
        self.assertEqual(len(labels),len(set(labels)))
        c_counts=[]
        for rows in (ordinary,protected):
            calls=0
            for row in rows:
                self.assertEqual(row['id'],row['label']);self.assertEqual(row['entry'],ENTRIES[row['operation']])
                observed=self.check_row(row);calls+=observed['original_c_admitted']
                if row['operation']=='checksum':self.assertEqual(observed['roots_after_hex'],row['roots_hex'])
            c_counts.append(calls)
        self.assertEqual(c_counts,[5103,28])
        for operation in ('populate_msb','populate_lsb'):
            selected=[r for r in ordinary if r['id'].startswith('polynomial/'+operation+'/')]
            self.assertEqual([r['raw_polynomial'] for r in selected],list(range(256)))
            self.assertEqual({r['views'][0]['offset'] for r in selected},set(range(8)))
        for direction,poly in (('msb',7),('lsb',0xAB),('msb',0x31),('lsb',0x8C)):
            selected=[r for r in ordinary if r['id'].startswith(f'initial/{direction}/{poly}/')]
            self.assertEqual(len(selected),1024);self.assertEqual({r['raw_crc']%256 for r in selected},set(range(256)))
            self.assertEqual({r['nbytes'] for r in selected},{0,1,2,9})
        self.assertEqual(sum(r['nbytes']==65537 for r in ordinary),4)
        self.assertEqual(sum(r['id'].startswith('alias/') for r in ordinary),360)
        self.assertTrue(any(r['views'][0]['length']>8192 for r in ordinary if r['operation']!='checksum'))

    def test_raw_null_metadata_has_no_access_and_never_a_C_entry(self):
        rows=list(catalog.raw_pointer_cases());self.assertEqual(len(rows),190)
        labels=[r['id'] for r in rows];self.assertEqual(len(labels),len(set(labels)))
        accepted=0
        for row in rows:
            self.assertIs(row['null_pointer'],True);self.assertNotIn('roots_hex',row);self.assertNotIn('views',row)
            self.assertEqual(len(row['lengths']),1);self.assertEqual(row['entry'],ENTRIES[row['operation']])
            fields={key:row[key] for key in SCALARS}
            expected=independent_shape(row['operation'],row['lengths'][0],fields,raw_null=True)
            self.assertTrue(expected['no_access']);self.assertIs(row['no_access'],True)
            self.assertIs(row['original_c_admitted'],False)
            self.assertIs(row['admitted'],expected['admitted'])
            self.assertEqual(row['expected_return'],expected['return_if_no_access'])
            accepted+=row['admitted']
        self.assertEqual(accepted,36)
        self.assertTrue(any(r['lengths'][0]==MASK and r['admitted'] for r in rows))
        self.assertTrue(any(r['nbytes']==MASK and not r['admitted'] for r in rows))

    def test_retained_roots_caller_assignments_and_two_independent_carry_histories(self):
        rows=catalog.persistent_cases();self.assertEqual(len(rows),20)
        states={'HIA':None,'C':None};carries={'HIA':None,'C':None}
        transitions=assignments=c_calls=0;diverged=[];crossed_populate=False;rejoined=False;forced_last_byte=False
        for index,row in enumerate(rows):
            self.assertEqual(row['retained_step'],index)
            updates=row['caller_updates'];assignments+=len(updates)
            for side in ('HIA','C'):
                before=bytes.fromhex(row['roots_hex'][0]) if states[side] is None else states[side]
                if states[side] is not None:
                    changed=bytearray(before)
                    for update in updates:
                        self.assertEqual(set(update),{'root','offset','value'});self.assertEqual(update['root'],0)
                        self.assertIs(type(update['offset']),int);self.assertIs(type(update['value']),int)
                        self.assertTrue(0<=update['offset']<len(changed) and 0<=update['value']<256)
                        changed[update['offset']]=update['value']
                    before=bytes(changed)
                side_row=deepcopy(row);side_row['roots_hex']=[before.hex()]
                if side=='HIA':self.assertEqual(before.hex(),row['roots_hex'][0])
                previous=carries[side]
                override=previous if row['crc_from_previous'] else None
                if row['crc_from_previous']:self.assertIs(type(previous),int)
                expected=independent_outcome(side_row,crc_override=override)
                actual=self.check_row(side_row,crc_override=override)
                if side=='HIA':
                    states[side]=bytes.fromhex(actual['roots_after_hex'][0])
                    if row['operation']=='checksum' and actual['admitted']:carries[side]=actual['return_u64']
                else:
                    c_calls+=actual['original_c_admitted']
                    if actual['original_c_admitted']:
                        states[side]=bytes.fromhex(expected['roots_after_hex'][0])
                        if row['operation']=='checksum':carries[side]=expected['original_c_return']
                    else:states[side]=before
                if row['operation'].startswith('populate_') or not (actual['admitted'] if side=='HIA' else actual['original_c_admitted']):
                    self.assertEqual(carries[side],previous)
            self.assertEqual(states['HIA'],states['C'])
            if index:transitions+=1
            if carries['HIA']!=carries['C']:
                diverged.append(index)
                if row['operation'].startswith('populate_'):crossed_populate=True
            if index==2:
                self.assertNotEqual(carries['HIA'],carries['C'])
                self.assertEqual(carries['HIA'],carries['C']^255)
            if index==12:
                self.assertEqual(carries['HIA'],carries['C']);rejoined=True
            if index==15:
                self.assertEqual(carries['HIA'],0xA7);self.assertEqual(carries['C'],0xA7);forced_last_byte=True
        self.assertEqual((transitions,assignments,c_calls),(19,4,15))
        self.assertEqual(diverged,list(range(2,12)))
        self.assertTrue(crossed_populate and rejoined and forced_last_byte)

    def test_returning_mutants_preserve_ffi_cfg_and_distinguish_complete_outcomes(self):
        source=(ROOT/'src/linux_crc8_v1.hepta').read_text()
        self.assertEqual(len(source.encode()),10549)
        self.assertEqual(hashlib.sha256(source.encode()).hexdigest(),'fb1bd4d8f33e53264598cb1b645ff119331410e1a640517112527fbc58a284b9')
        originals=functions(source);all_variants=list(catalog.variants(source))
        names=[row[0] for row in all_variants]
        self.assertEqual(names,['msb-feedback-bit','lsb-feedback-bit','populate-returns-one',
            'checksum-return-plus-u32','checksum-or-index','checksum-first-byte-only',
            'checksum-low32-count','checksum-low32-table-offset','checksum-low32-data-offset'])
        self.assertEqual(len({changed for name,changed,row in all_variants}),9)
        c_calls=0
        for name,changed,row in all_variants:
            changed_functions=functions(changed)
            self.assertEqual(set(changed_functions),set(originals))
            differing=[entry for entry in originals if originals[entry]!=changed_functions[entry]]
            self.assertEqual(differing,[row['entry']])
            for entry in originals:
                self.assertEqual(originals[entry].splitlines()[0],changed_functions[entry].splitlines()[0])
            assert_complete_cfg(self,changed_functions)
            actual=catalog.incorrect_outcome(name,row);expected=independent_wrong(name,row)
            correct=independent_outcome(row);c_calls+=correct['original_c_admitted']
            self.assertEqual(actual['return_u64'],expected['return_u64'],name)
            self.assertEqual(actual['roots_after_hex'],expected['roots_after_hex'],name)
            self.assertNotEqual((expected['return_u64'],expected['roots_after_hex']),
                                (correct['return_u64'],correct['roots_after_hex']),name)
            self.assertIs(type(actual['return_u64']),int)
            self.assertEqual(actual['original_c_admitted'],correct['original_c_admitted'])
            self.assertEqual(actual['original_c_return'],correct['original_c_return'])
            if name=='checksum-return-plus-u32':self.assertEqual(actual['return_u64'],4294967540)
            if name.startswith('checksum-low32-'):
                self.assertEqual(correct['return_u64'],BAD);self.assertEqual(actual['return_u64'],7)
                self.assertFalse(correct['original_c_admitted'])
        self.assertEqual(c_calls,6)

    def test_abi_keeps_real_byte_void_types_and_six_word_ceiling(self):
        abi=json.loads((ROOT/'compatibility/native-linux-crc8-v1-abi.json').read_bytes())
        expected={ENTRIES['populate_msb']:dict(parameters=[7,1],effects=14),
                  ENTRIES['populate_lsb']:dict(parameters=[7,1],effects=14),
                  ENTRIES['checksum']:dict(parameters=[6,1,1,1,1],effects=10)}
        self.assertEqual(abi['exports'],expected)
        self.assertEqual([sum(2 if typ in (6,7) else 1 for typ in expected[name]['parameters'])
                          for name in ENTRIES.values()],[3,3,6])
        self.assertEqual(catalog.EXPORTS,ENTRIES);self.assertEqual(catalog.SCALAR_FIELDS,SCALARS)
        self.assertEqual(abi['original_populate_return'],'void')
        self.assertEqual(abi['original_checksum_return'],'unsigned char8')
        self.assertEqual(abi['hia_byte_alignment'],1);self.assertEqual(abi['original_c_byte_alignment'],1)
        self.assertEqual(abi['nbytes_domain'],[0,MASK]);self.assertEqual(abi['offset_domain'],[0,MASK])
        self.assertIsNone(abi['captured_length_policy_cap']);self.assertIsNone(abi['logical_count_policy_cap'])
        self.assertFalse(abi['native_ILP32_executed']);self.assertFalse(abi['default_runtime_integrated'])
        self.assertEqual(abi['full_linux_acceptance'],'HOLD')

    def test_complete_corpus_order_is_stable_under_two_real_hash_seeds(self):
        script='''import hashlib,json,sys
sys.path.insert(0,ROOT)
def guard(event,args):
    if event.startswith(('subprocess.','ctypes.','socket.')) or event in ('os.system','os.exec','os.fork','os.posix_spawn'):
        raise RuntimeError('Pure catalog child forbids execution: '+event)
sys.addaudithook(guard)
import linux_crc8_v1_cases as c
digest=hashlib.sha256();counts={}
for label,rows in [('ordinary',c.cases()),('protected',c.protected_cases()),('retained',c.persistent_cases()),('raw',c.raw_pointer_cases())]:
    counts[label]=0
    for row in rows:
        digest.update((json.dumps([label,row],sort_keys=True,separators=(',',':'))+'\\n').encode());counts[label]+=1
print(json.dumps(dict(digest=digest.hexdigest(),counts=counts,hash_probe=hash('independent-crc8-catalog')),sort_keys=True))
'''.replace('ROOT',repr(str(ROOT/'tests')))
        observations=[]
        for seed in ('0','70019'):
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONHASHSEED':seed}
            argv=[sys.executable,'-S','-B','-P','-c',script]
            process=subprocess.run(argv,cwd=ROOT,env=env,capture_output=True,timeout=60,check=False)
            record=dict(argv=argv,cwd=str(ROOT),environment=env,exit_code=process.returncode,
                        stdout_utf8=process.stdout.decode(),stderr_utf8=process.stderr.decode())
            HASH_SEED_OBSERVATIONS.append(record)
            self.assertEqual(process.returncode,0,record);self.assertEqual(process.stderr,b'')
            observations.append(json.loads(process.stdout))
        self.assertEqual(observations[0]['digest'],observations[1]['digest'])
        self.assertNotEqual(observations[0]['hash_probe'],observations[1]['hash_probe'])
        for row in observations:self.assertEqual(row['counts'],dict(ordinary=5134,protected=61,retained=20,raw=190))


if __name__=='__main__':unittest.main()
