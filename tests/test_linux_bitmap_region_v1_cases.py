#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent per-bit region oracle and literal Linux boundary witnesses."""
from pathlib import Path
import hashlib,json,os,re,subprocess,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_region_v1_cases as catalog
M64=(1<<64)-1
M32=(1<<32)-1
EINVAL=(-22)&M64
EBUSY=(-16)&M64
ENOMEM=(-12)&M64


def independent_shape(operation,length,raw_argument,raw_order):
    assert operation in ('find_free','allocate','release')
    assert all(type(v) is int and 0<=v<=M64 for v in (length,raw_argument,raw_order))
    argument=raw_argument%4294967296;order=raw_order%4294967296
    result=dict(admitted=False,argument=argument,order=order,span=None,scan_end=None,required_bytes=None,
                no_access=False,refusal_stage=None)
    if length>4096:result['refusal_stage']='capture-cap';return result
    if order>=32:result['refusal_stage']='order';return result
    if argument>32768:result['refusal_stage']='argument';return result
    width=2**order
    terminal=(argument//width)*width if operation=='find_free' else argument+width
    result.update(span=width,scan_end=terminal)
    if terminal>32768:result['refusal_stage']='range-end';return result
    required=0 if terminal==0 else ((terminal-1)//64+1)*8
    result['required_bytes']=required
    if length<required:result['refusal_stage']='whole-word-extent';return result
    result.update(admitted=True,no_access=terminal==0)
    return result


def independent_model(row):
    assert len(row['roots_hex'])==len(row['views'])==1
    root=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0]
    assert set(view)=={'root','offset','length'} and all(type(v) is int for v in view.values())
    assert view['root']==0 and 0<=view['offset']<=len(root) and 0<=view['length']<=len(root)-view['offset']
    shape=independent_shape(row['operation'],view['length'],row['argument'],row['order'])
    state=bytearray(root);status=EINVAL;candidates=0;selected=None;origin=view['offset']
    def get(bit):return (state[origin+bit//8]//(2**(bit%8)))%2
    def put(bit,value):
        at=origin+bit//8;factor=2**(bit%8);old=(state[at]//factor)%2
        state[at]+=(value-old)*factor
    if shape['admitted']:
        width=shape['span'];argument=shape['argument']
        if row['operation']=='find_free':
            status=ENOMEM
            for block in range(argument//width):
                start=block*width;candidates+=1
                if all(get(bit)==0 for bit in range(start,start+width)):
                    selected=status=start
                    for bit in range(start,start+width):put(bit,1)
                    break
        elif row['operation']=='allocate':
            if any(get(bit) for bit in range(argument,argument+width)):status=EBUSY
            else:
                selected=argument;status=0
                for bit in range(argument,argument+width):put(bit,1)
        else:
            selected=argument;status=0
            for bit in range(argument,argument+width):put(bit,0)
    return dict(return_u64=status,roots_after_hex=[state.hex()],admitted=shape['admitted'],
        original_c_admitted=shape['admitted'],shape=shape,scan_candidates=candidates,selected=selected,
        original_c_return_kind='void' if row['operation']=='release' else 'int')


def state_with_bits(row,ones=(),zeros=()):
    state=bytearray.fromhex(row['roots_hex'][0]);origin=row['views'][0]['offset']
    for bit in ones:state[origin+bit//8]|=1<<(bit%8)
    for bit in zeros:state[origin+bit//8]&=255^(1<<(bit%8))
    return [state.hex()]


class IndependentRegionCases(unittest.TestCase):
    def check(self,row,status,roots):
        own=independent_model(row)
        self.assertEqual((own['return_u64'],own['roots_after_hex']),(status,roots))
        self.assertEqual(catalog.model(row),own)
        return own

    def test_literal_allocate_find_release_and_busy_outputs(self):
        row=catalog.case('first','find_free',bytes(8),8,2)
        first=self.check(row,0,['0f'+'00'*7])
        row=catalog.case('second','find_free',bytes.fromhex(first['roots_after_hex'][0]),8,2)
        second=self.check(row,4,['ff'+'00'*7])
        row=catalog.case('full','find_free',bytes.fromhex(second['roots_after_hex'][0]),8,2)
        self.check(row,ENOMEM,row['roots_hex'])
        row=catalog.case('busy','allocate',b'\x02'+bytes(7),0,2)
        self.check(row,EBUSY,row['roots_hex'])
        row=catalog.case('release-zero','release',bytes(8),0,2)
        self.check(row,0,row['roots_hex'])

    def test_find_alignment_and_unaligned_requested_positions(self):
        row=catalog.case('aligned-search','find_free',b'\x11'+bytes(7),16,2)
        result=self.check(row,8,['110f'+'00'*6]);self.assertEqual(result['scan_candidates'],3)
        row=catalog.case('unaligned-allocate','allocate',bytes(8),3,2)
        self.check(row,0,['78'+'00'*7])
        row=catalog.case('unaligned-release','release',b'\x78'+bytes(7),4,1)
        self.check(row,0,['48'+'00'*7])
        row=catalog.case('cross-word','allocate',bytes(16),63,1)
        self.check(row,0,['00'*7+'8001'+'00'*7])
        row=catalog.case('cross-word-release','release',b'\xff'*16,63,1)
        self.check(row,0,['ff'*7+'7ffe'+'ff'*7])

    def test_find_requires_only_complete_scannable_regions(self):
        for bits in (0,1,7,63):
            row=catalog.case('no-region','find_free',b'',bits,6)
            result=self.check(row,ENOMEM,['']);self.assertTrue(result['shape']['no_access'])
            self.assertEqual(result['shape']['required_bytes'],0)
        for bits in (65,127):
            row=catalog.case('truncated-tail','find_free',bytes(8),bits,6)
            self.check(row,0,['ff'*8])
            row=catalog.case('full-prefix','find_free',b'\xff'*8,bits,6)
            self.check(row,ENOMEM,row['roots_hex'])
        row=catalog.case('whole-word-short','find_free',bytes(7),64,6)
        self.check(row,EINVAL,row['roots_hex'])

    def test_nonzero_uint32_lengths_allow_order31_empty_find_and_refuse_order32(self):
        for order in (16,17,30,31):
            for bits in (0,1,32767,32768):
                row=catalog.case('large-empty','find_free',b'',bits,order)
                result=self.check(row,ENOMEM,['']);self.assertEqual(result['scan_candidates'],0)
                self.assertEqual(result['shape']['span'],1<<order)
            for operation in ('allocate','release'):
                row=catalog.case('range-end',''+operation,bytes(4096),0,order)
                result=self.check(row,EINVAL,row['roots_hex']);self.assertEqual(result['shape']['refusal_stage'],'range-end')
        for order in (32,63,0x80000000,M32):
            for operation in ('find_free','allocate','release'):
                row=catalog.case('invalid-order',operation,b'',0,order)
                result=self.check(row,EINVAL,['']);self.assertEqual(result['shape']['refusal_stage'],'order')

    def test_every_byte_and_small_order_against_individual_bit_operations(self):
        visited=set()
        for operation in ('find_free','allocate','release'):
            for value in range(256):
                for order in range(4):
                    argument=8 if operation=='find_free' else (value+order)%9
                    row=catalog.case('independent-domain',operation,bytes([value])+b'\xA5'*15,argument,order)
                    self.assertEqual(catalog.model(row),independent_model(row))
                    visited.add((operation,value,order))
        self.assertEqual(len(visited),3072)

    def test_all_allocated_catalog_cases_match_independent_state_and_shape(self):
        ordinary=list(catalog.cases());protected=list(catalog.protected_cases())
        self.assertEqual((len(ordinary),len(protected)),(5068,100))
        ids=set()
        for row in ordinary+protected:
            self.assertNotIn(row['id'],ids);ids.add(row['id'])
            with self.subTest(case=row['id']):self.assertEqual(catalog.model(row),independent_model(row))
        self.assertTrue(any(r['operation']=='find_free' and r['order']==31 for r in ordinary))
        self.assertTrue(any(r['views'][0]['length']==4097 for r in ordinary))

    def test_independent_low32_argument_and_order_carriers(self):
        for operation,arg,order in (('find_free',65,6),('allocate',65,1),('release',65,1)):
            base=catalog.case('base',operation,b'\x80'*16,arg,order);want=independent_model(base)
            for high in (1<<32,1<<63,M64&~M32):
                for argument,raw_order in ((high|arg,order),(arg,high|order),(high|arg,high|order)):
                    row=catalog.case('carrier',operation,b'\x80'*16,argument,raw_order)
                    self.assertEqual(catalog.model(row),want);self.assertEqual(independent_model(row),want)
        row=catalog.case('normalized-order31','find_free',b'',32768,(1<<63)|31)
        self.check(row,ENOMEM,[''])

    def test_atomic_refusals_whole_words_capture_cap_and_full_root_tails(self):
        for operation in ('find_free','allocate','release'):
            for length,argument,order,stage in ((4097,0,0,'capture-cap'),(4097,M32,M32,'capture-cap'),
                    (0,M32,M32,'order'),(0,32769,0,'argument')):
                row=catalog.case('refusal',operation,b'\xA5'*4097,argument,order,length=length)
                result=self.check(row,EINVAL,row['roots_hex']);self.assertEqual(result['shape']['refusal_stage'],stage)
        row=catalog.case('short-busy','allocate',b'\xff'*24,63,1,length=8)
        result=self.check(row,EINVAL,row['roots_hex']);self.assertEqual(result['shape']['refusal_stage'],'whole-word-extent')
        row=catalog.case('unaligned-owner','allocate',b'\xD9'*5+bytes(16)+b'\xA7'*9,63,1,offset=5,length=16)
        result=self.check(row,0,state_with_bits(row,ones=(63,64)))
        output=bytes.fromhex(result['roots_after_hex'][0]);self.assertEqual(output[:5],b'\xD9'*5);self.assertEqual(output[21:],b'\xA7'*9)
        row=catalog.case('maximum-find','find_free',bytes(4096),32768,15)
        self.check(row,0,['ff'*4096])
        row=catalog.case('maximum-release','release',b'\xff'*4096,32767,0)
        self.check(row,0,['ff'*4095+'7f'])
        row=catalog.case('beyond-limit','allocate',bytes(4096),1,15)
        self.check(row,EINVAL,row['roots_hex'])

    def test_all_raw_pointer_cases_refuse_or_find_no_complete_region(self):
        rows=list(catalog.raw_pointer_cases());self.assertEqual(len(rows),1119);accepted=0
        for row in rows:
            shape=independent_shape(row['operation'],row['length'],row['argument'],row['order'])
            self.assertEqual(shape,catalog.admission(row['operation'],row['length'],row['argument'],row['order']))
            if shape['admitted']:
                accepted+=1;self.assertTrue(shape['no_access']);self.assertEqual(shape['required_bytes'],0)
                self.assertEqual(row['operation'],'find_free');self.assertEqual(row['expected_return'],ENOMEM)
            else:self.assertEqual(row['expected_return'],EINVAL)
        self.assertGreater(accepted,0)
        self.assertTrue(any(r['order']==31 and r['expected_return']==ENOMEM for r in rows))
        self.assertTrue(any(r['length']>=1<<63 for r in rows))
        self.assertTrue(any(r['argument']>M32 for r in rows));self.assertTrue(any(r['order']>M32 for r in rows))

    def test_retained_sequence_is_exact_after_update_before_chain(self):
        rows=catalog.persistent_cases();self.assertEqual(len(rows),12);prior=None;assignments=0
        for row in rows:
            if prior is not None:
                state=[bytearray.fromhex(x) for x in prior]
                for update in row['caller_updates']:
                    self.assertEqual(set(update),{'root','offset','value'})
                    self.assertEqual(update['root'],0);self.assertEqual(update['offset'],2)
                    state[0][2]=update['value'];assignments+=1
                self.assertEqual(row['roots_hex'],[x.hex() for x in state])
            result=independent_model(row);self.assertEqual(catalog.model(row),result);prior=result['roots_after_hex']
        self.assertEqual(assignments,2)
        self.assertEqual(independent_model(rows[-1])['return_u64'],ENOMEM)
        self.assertEqual(rows[0]['roots_hex'],['00'*24])

    def test_seven_incorrect_witnesses_have_literal_distinct_results(self):
        source=(ROOT/'src/linux_bitmap_region_v1.hepta').read_text();variants=list(catalog.variants(source))
        self.assertEqual(tuple(name for name,_,_ in variants),(
            'find-does-not-allocate','find-ignores-alignment','allocate-ignores-busy','release-clears-from-zero',
            'raw-argument','raw-order','no-space-as-busy'))
        for name,text,row in variants:
            with self.subTest(variant=name):
                self.assertNotEqual(source,text)
                self.assertEqual(re.findall(r'^fn ([^ (]+)',source,re.M),re.findall(r'^fn ([^ (]+)',text,re.M))
                self.assertEqual(re.findall(r'^block ([^ (]+)',source,re.M),re.findall(r'^block ([^ (]+)',text,re.M))
                correct=independent_model(row);self.assertTrue(correct['original_c_admitted'])
                if name=='find-does-not-allocate':status,roots=0,row['roots_hex']
                elif name=='find-ignores-alignment':status,roots=5,state_with_bits(row,ones=range(5,9))
                elif name=='allocate-ignores-busy':status,roots=0,state_with_bits(row,ones=range(4))
                elif name=='release-clears-from-zero':status,roots=0,state_with_bits(row,zeros=(0,1))
                elif name in ('raw-argument','raw-order'):status,roots=EINVAL,row['roots_hex']
                else:status,roots=EBUSY,row['roots_hex']
                wrong=catalog.incorrect_outcome(name,row)
                self.assertEqual((wrong['return_u64'],wrong['roots_after_hex']),(status,roots))
                self.assertNotEqual((correct['return_u64'],correct['roots_after_hex']),(status,roots))

    def test_complete_ordered_catalog_and_variants_are_hash_seed_independent(self):
        script=r'''
from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);sys.path.insert(0,str(root/'tests'))
import linux_bitmap_region_v1_cases as c
source=(root/'src/linux_bitmap_region_v1.hepta').read_text()
payload=dict(ordinary=list(c.cases()),protected=list(c.protected_cases()),raw=list(c.raw_pointer_cases()),
 retained=c.persistent_cases(),wrong=[dict(name=n,source=s,witness=w) for n,s,w in c.variants(source)])
raw=json.dumps(payload,sort_keys=True,separators=(',',':')).encode()
print(json.dumps(dict(probe=hash('region-active-hash-seed'),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),sort_keys=True))
'''
        results=[]
        with tempfile.TemporaryDirectory(prefix='region-independent-hash-seeds-') as temporary:
            for seed in ('1','937'):
                env={k:v for k,v in os.environ.items() if not k.startswith('PYTHON')};env['PYTHONHASHSEED']=seed
                completed=subprocess.run([sys.executable,'-S','-B','-c',script,str(ROOT)],cwd=temporary,env=env,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30)
                self.assertEqual(completed.stderr,b'');results.append(json.loads(completed.stdout))
        self.assertNotEqual(results[0]['probe'],results[1]['probe'])
        self.assertEqual((results[0]['bytes'],results[0]['sha256']),(results[1]['bytes'],results[1]['sha256']))

if __name__=='__main__':unittest.main()
