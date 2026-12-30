#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent regex decimal parsing and sets of individual bitmap bits."""
from pathlib import Path
from collections import Counter
import hashlib,json,os,re,subprocess,sys,tempfile,unittest
if not __debug__ or sys.flags.optimize:raise SystemExit('Model qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_parselist_v1_cases as catalog
M64=18446744073709551615
M32=4294967295
EINVAL=(-22)&M64
ERANGE=(-34)&M64
EOVERFLOW=(-75)&M64
DELIMITERS=b'\t\n\v\f\r \xa0,'
NUMBER=re.compile(rb'N|[0-9]+')

class InvalidRegion(Exception):
    def __init__(self,value):self.value=value

def independent_model(row):
    raw_bits=row['nbits'];assert type(raw_bits) is int and 0<=raw_bits<=M64
    bits=raw_bits%4294967296;required=(0 if not bits else 8*((bits-1)//64+1))
    originals=[bytes.fromhex(raw) for raw in row['roots_hex']]
    assert len(originals)==len(row['views'])==2
    for role,view in enumerate(row['views']):
        assert set(view)=={'root','offset','length'} and all(type(v) is int for v in view.values())
        assert view['root']==role and 0<=view['offset']<=len(originals[role])
        assert 0<=view['length']<=len(originals[role])-view['offset']
    text_view,map_view=row['views'];text=originals[0][text_view['offset']:text_view['offset']+text_view['length']]
    nul=text.find(b'\0');state=bytearray(originals[1]);regions=steps=wrapped=0;status=EINVAL
    admitted=text_view['length']<=4096 and map_view['length']<=4096 and bits<=32768 and required<=map_view['length'] and nul>=0
    def number(at):
        token=NUMBER.match(text,at)
        if token is None:raise InvalidRegion(EINVAL)
        digits=token.group();value=(bits-1)%4294967296 if digits==b'N' else int(digits)
        if value>M32:raise InvalidRegion(EOVERFLOW)
        return value,token.end()
    if admitted:
        text=text[:nul+1];selected=set();position=0;status=0
        try:
            while position is not None:
                while text[position] in DELIMITERS:position+=1
                if text[position] in (0,10):break
                if text[position:position+3].lower()==b'all':
                    first,last=0,(bits-1)%4294967296;position+=3
                else:
                    first,position=number(position)
                    if text[position] in DELIMITERS or text[position]==0:last=first
                    elif text[position]==45:last,position=number(position+1)
                    else:raise InvalidRegion(EINVAL)
                if text[position] in DELIMITERS or text[position]==0:
                    used=stride=(last+1)%4294967296
                    if text[position] in (0,10):position=None
                else:
                    if text[position]!=58:raise InvalidRegion(EINVAL)
                    used,position=number(position+1)
                    if text[position]!=47:raise InvalidRegion(EINVAL)
                    stride,position=number(position+1)
                if first>last or stride==0 or used>stride:raise InvalidRegion(EINVAL)
                if last>=bits:raise InvalidRegion(ERANGE)
                regions+=1
                descending=stride>M32-last
                starts=range(first,-1,-(4294967296-stride)) if descending else range(first,last+1,stride)
                cardinality=len(starts);assert cardinality<=32768
                steps+=cardinality;wrapped+=cardinality-1 if descending else 0
                for at in starts:selected.update(range(at,at+min(last-at+1,used)))
        except InvalidRegion as error:status=error.value
        start=map_view['offset'];state[start:start+required]=bytes(required)
        for bit in selected:state[start+bit//8]|=1<<(bit%8)
    return dict(return_u64=status,roots_after_hex=[originals[0].hex(),state.hex()],admitted=admitted,
        original_c_admitted=admitted,normalized_bits=bits,required_bytes=required if admitted else None,
        nul_offset=nul if admitted else None,committed_regions=regions,group_steps=steps,wrapped_group_steps=wrapped)

def literal_state(row,selected):
    output=bytearray.fromhex(row['roots_hex'][1]);view=row['views'][1]
    bits=row['nbits']%4294967296;needed=((bits+63)//64)*8
    output[view['offset']:view['offset']+needed]=bytes(needed)
    for bit in selected:output[view['offset']+bit//8]|=1<<(bit%8)
    return [row['roots_hex'][0],output.hex()]

class IndependentParselistCases(unittest.TestCase):
    def literal(self,text,bits,status,selected,**kwargs):
        row=catalog.case('literal',text,bits,**kwargs);value=catalog.model(row)
        self.assertTrue(value['admitted']);self.assertEqual(value['return_u64'],status)
        self.assertEqual(value['roots_after_hex'],literal_state(row,selected))
        self.assertEqual(value,independent_model(row))
        return value

    def test_literal_original_outputs(self):
        for text,bits,status,selected in (
            (b'\0',128,0,()),(b', ,\t\0',128,0,()),(b'0\0',128,0,(0,)),
            (b'63\0',65,0,(63,)),(b'ALL\0',65,0,range(65)),
            (b'N\0',65,0,(64,)),(b'0-N\0',65,0,range(65)),
            (b'9-38:4/10\0',64,0,(*range(9,13),*range(19,23),*range(29,33))),
            (b'0-7:1/2\0',65,0,(0,2,4,6)),(b'0:1/2\0',65,EINVAL,()),
            (b'all:0/1\0',65,0,()),(b'N-N:N/N\0',65,0,(64,)),
            (b'n\0',65,EINVAL,()),(b'+1\0',65,EINVAL,()),(b'7-0\0',65,EINVAL,())):
            with self.subTest(text=text,bits=bits):self.literal(text,bits,status,selected)

    def test_newline_depends_on_original_control_flow(self):
        for text,selected in ((b'\n1\0',(1,)),(b'\n\n1\n6\0',(1,)),
            (b'1\n6\0',(1,)),(b'0-0\n1\0',(0,)),(b'0-0:1/1\n1\0',(0,1)),
            (b'0-7:1/2\n6\0',(0,2,4,6)),(b'0-0:1/1\n\n2\0',(0,2))):
            with self.subTest(text=text):self.literal(text,65,0,selected)

    def test_partial_errors_keep_completed_regions_and_group_writes(self):
        for text,status,selected,committed in ((b'1,3,65\0',ERANGE,(1,3),2),
            (b'0-7:1/2x\0',EINVAL,(0,2,4,6),1),
            (b'1,0-7:1/2x\0',EINVAL,(0,1,2,4,6),2),
            (b'1,4294967296\0',EOVERFLOW,(1,),1),
            (b'1,allx\0',EINVAL,(1,),1)):
            with self.subTest(text=text):
                value=self.literal(text,65,status,selected);self.assertEqual(value['committed_regions'],committed)

    def test_bits_zero_and_uint32_maximum_preserve_error_precedence(self):
        for text,status in ((b'\0',0),(b',\n\0',0),(b'N\0',EINVAL),(b'all\0',EINVAL),
            (b'0\0',ERANGE),(b'all:0/1\0',ERANGE),(b'0-7:2/0\0',EINVAL),
            (b'0-7:3/2\0',EINVAL),(b'0-7:1/2\0',ERANGE)):
            with self.subTest(text=text):self.literal(text,0,status,())
        self.literal(b'4294967295\0',128,EINVAL,())
        self.literal(b'4294967294\0',128,ERANGE,())
        for number in (b'4294967296',b'18446744073709551615',b'18446744073709551616',b'9'*1000):
            self.literal(number+b'\0',128,EOVERFLOW,())

    def test_uint32_group_decrease_and_zero_used_regions(self):
        value=self.literal(b'64-64:1/4294967295\0',128,0,range(65))
        self.assertEqual((value['group_steps'],value['wrapped_group_steps']),(65,64))
        value=self.literal(b'64-70:3/4294967294\0',128,0,range(67))
        self.assertEqual((value['group_steps'],value['wrapped_group_steps']),(33,32))
        value=self.literal(b'64-64:0/4294967295\0',128,0,())
        self.assertEqual((value['group_steps'],value['wrapped_group_steps']),(65,64))
        value=self.literal(b'32767-32767:0/4294967295\0',32768,0,(),output=b'\xD5'*4096)
        self.assertEqual((value['group_steps'],value['wrapped_group_steps']),(32768,32767))

    def test_all_256_single_byte_classifications_have_literal_results(self):
        for byte in range(256):
            if byte==0 or byte in DELIMITERS:status,selected=0,()
            elif 48<=byte<=57:status,selected=0,(byte-48,)
            elif byte==78:status,selected=0,(127,)
            else:status,selected=EINVAL,()
            with self.subTest(byte=byte):self.literal(bytes((byte,0)),128,status,selected)

    def test_every_catalog_state_matches_regex_and_bit_set_oracle(self):
        counts=Counter();ids=set();domain=set();statuses=set()
        for group,rows in (('ordinary',catalog.cases()),('protected',catalog.protected_cases()),('retained',catalog.persistent_cases())):
            for row in rows:
                self.assertNotIn(row['id'],ids);ids.add(row['id']);counts[group]+=1
                observed=catalog.model(row);self.assertEqual(observed,independent_model(row),row['id'])
                self.assertEqual(observed['roots_after_hex'][0],row['roots_hex'][0]);statuses.add(observed['return_u64'])
                if not observed['admitted']:self.assertEqual(observed['roots_after_hex'],row['roots_hex'])
                if row['id'].startswith('byte-grammar/'):
                    _,byte,position=row['id'].split('/');domain.add((int(byte),int(position)))
        self.assertEqual(counts,dict(ordinary=2951,protected=154,retained=10))
        self.assertEqual(domain,{(byte,position) for byte in range(256) for position in range(7)})
        self.assertEqual(statuses,{0,EINVAL,ERANGE,EOVERFLOW})

    def test_complete_word_zeroing_and_all_admission_refusals(self):
        row=catalog.case('whole-word',b'PRE\0TAIL',65,text_offset=3,text_length=1,
                         output=b'Q'*27,output_offset=4,output_length=16)
        actual=catalog.model(row);self.assertEqual(actual,independent_model(row))
        self.assertEqual(bytes.fromhex(actual['roots_after_hex'][1]),b'Q'*4+bytes(16)+b'Q'*7)
        refused=(catalog.case('no-nul',b'0\0',65,text_length=1),
            catalog.case('short-map',b'0\0',65,output=b'\xA5'*15),
            catalog.case('source-cap',b'\0'+b'x'*4096,0),
            catalog.case('map-cap',b'\0',0,output=b'\xA5'*4097),
            catalog.case('bits-cap',b'\0',32769,output=b'\xA5'*4096),
            catalog.case('negative-int',b'\0',M32,output=b'\xA5'*4096),
            catalog.case('empty-input',b'',0))
        for row in refused:
            with self.subTest(id=row['id']):
                actual=catalog.model(row);self.assertFalse(actual['admitted']);self.assertEqual(actual,independent_model(row))
                self.assertEqual(actual['return_u64'],EINVAL);self.assertEqual(actual['roots_after_hex'],row['roots_hex'])

    def test_full_width_count_carrier_narrows_to_original_int(self):
        for high in (0,1<<32,1<<63,M64&~M32):
            self.literal(b'all\0',high|65,0,range(65))
            self.literal(b'\0',high,0,())
        for low in (32769,1<<31,M32):
            row=catalog.case('range',b'all\0',(1<<32)|low,output=b'\xA5'*4096)
            self.assertFalse(catalog.model(row)['admitted']);self.assertEqual(catalog.model(row),independent_model(row))

    def test_raw_null_metadata_never_requires_a_text_load_or_destination_store(self):
        ids=set();large_text=large_map=high_bits=False
        for row in catalog.raw_pointer_cases():
            self.assertNotIn(row['id'],ids);ids.add(row['id'])
            self.assertNotIn('roots_hex',row);self.assertNotIn('views',row)
            self.assertTrue(all(type(row[name]) is int and 0<=row[name]<=M64 for name in ('text_length','output_length','nbits')))
            bits=row['nbits']%4294967296;words=0 if not bits else (bits-1)//64+1
            metadata=row['text_length']<=4096 and row['output_length']<=4096 and bits<=32768 and words*8<=row['output_length']
            self.assertTrue(not metadata or row['text_length']==0)
            self.assertEqual(row['expected_return'],EINVAL)
            large_text|=row['text_length']>=1<<63;large_map|=row['output_length']>=1<<63;high_bits|=row['nbits']>M32
        self.assertEqual(len(ids),158);self.assertTrue(large_text and large_map and high_bits)

    def test_retained_roots_apply_all_explicit_caller_updates(self):
        previous=None;transitions=assignments=0;roles=set()
        for row in catalog.persistent_cases():
            if previous is not None:
                before=[bytearray.fromhex(text) for text in previous]
                for update in row['caller_updates']:
                    self.assertEqual(set(update),{'root','offset','value'})
                    before[update['root']][update['offset']]=update['value'];assignments+=1;roles.add(update['root'])
                self.assertEqual([raw.hex() for raw in before],row['roots_hex']);transitions+=1
            previous=independent_model(row)['roots_after_hex']
        self.assertEqual(transitions,9);self.assertGreater(assignments,0);self.assertEqual(roles,{0})

    def test_seven_safe_incorrect_subjects_have_literal_state_or_status_witnesses(self):
        source=(ROOT/'src/linux_bitmap_parselist_v1.hepta').read_text();variants=list(catalog.variants(source))
        self.assertEqual(tuple(name for name,_,_ in variants),(
            'skips-initial-zero','no-u32-group-wrap','leading-newline-stops','requires-group-delimiter',
            'raw-bits','format-error-as-range','accepts-2pow32'))
        for name,text,row in variants:
            with self.subTest(variant=name):
                self.assertNotEqual(source,text)
                self.assertEqual(re.findall(r'^fn ([^ (]+)',text,re.M),re.findall(r'^fn ([^ (]+)',source,re.M))
                self.assertEqual(re.findall(r'^block ([^ (]+)',text,re.M),re.findall(r'^block ([^ (]+)',source,re.M))
                correct=independent_model(row);self.assertTrue(correct['original_c_admitted'])
                if name=='skips-initial-zero':status,roots=0,row['roots_hex']
                elif name=='no-u32-group-wrap':status,roots=0,literal_state(row,(64,))
                elif name=='leading-newline-stops':status,roots=0,literal_state(row,())
                elif name=='requires-group-delimiter':status,roots=EINVAL,literal_state(row,())
                elif name=='raw-bits':status,roots=EINVAL,row['roots_hex']
                elif name=='format-error-as-range':status,roots=ERANGE,row['roots_hex']
                elif name=='accepts-2pow32':status,roots=0,literal_state(row,(0,))
                observed=catalog.incorrect_outcome(name,row)
                self.assertEqual((observed['return_u64'],observed['roots_after_hex']),(status,roots))
                self.assertNotEqual((correct['return_u64'],correct['roots_after_hex']),(status,roots))

    def test_ordered_complete_catalog_is_stable_under_two_active_hash_seeds(self):
        script=r'''
from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);sys.path.insert(0,str(root/'tests'))
import linux_bitmap_parselist_v1_cases as catalog
source=(root/'src/linux_bitmap_parselist_v1.hepta').read_text()
payload=dict(ordinary=list(catalog.cases()),protected=list(catalog.protected_cases()),
             raw=list(catalog.raw_pointer_cases()),retained=list(catalog.persistent_cases()),
             incorrect=[dict(name=name,source=text,witness=row) for name,text,row in catalog.variants(source)])
encoded=json.dumps(payload,separators=(',',':'),sort_keys=True).encode()
print(json.dumps(dict(probe=hash('parselist-active-hash-seed'),bytes=len(encoded),sha256=hashlib.sha256(encoded).hexdigest()),sort_keys=True))
'''
        results=[]
        with tempfile.TemporaryDirectory(prefix='parselist-model-hash-seeds-') as directory:
            for seed in ('1','937'):
                env={key:value for key,value in os.environ.items() if not key.startswith('PYTHON')}
                env['PYTHONHASHSEED']=seed
                completed=subprocess.run([sys.executable,'-S','-B','-c',script,str(ROOT)],cwd=directory,env=env,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30)
                self.assertEqual(completed.stderr,b'');results.append(json.loads(completed.stdout))
        self.assertNotEqual(results[0]['probe'],results[1]['probe'])
        self.assertEqual((results[0]['bytes'],results[0]['sha256']),(results[1]['bytes'],results[1]['sha256']))


if __name__=='__main__':unittest.main()
