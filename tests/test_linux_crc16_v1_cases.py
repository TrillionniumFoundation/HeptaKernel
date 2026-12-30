#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent CRC16 models, memory contracts and safe returning witnesses."""
from copy import deepcopy
from pathlib import Path
import ast,hashlib,inspect,json,os,re,subprocess,sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import linux_crc16_v1_cases as catalog

MASK=(1<<64)-1
BAD=MASK-21
SOURCE_SHA='54648b51fe42ad0a4368bf07003226a663f8e400634230bc64fda131ec9622d9'

def u64(value):
    if type(value) is not int or not 0<=value<=MASK:
        raise ValueError('Exact u64 metadata required')
    return value

def reflect(value,width):
    return int(format(value,'0'+str(width)+'b')[::-1],2)

REVERSE_BYTE=tuple(reflect(value,8) for value in range(256))

def checksum(data,raw_crc,*,polynomial=0x18005,steps=8,or_byte=False):
    """Normal-order polynomial long division, without the catalog's lookup table."""
    state=reflect(u64(raw_crc)&65535,16)
    for byte in data:
        operand=REVERSE_BYTE[byte]<<8
        dividend=((state|operand) if or_byte else (state^operand))<<steps
        while dividend.bit_length()>16:
            dividend^=polynomial<<(dividend.bit_length()-17)
        state=dividend
    return reflect(state,16)

def expected(row,*,crc_override=None):
    if row['operation']!='checksum' or row['entry']!='native_linux_crc16_v1':
        raise ValueError('CRC16 checksum entry required')
    if type(row['id']) is not str or not row['id'] or row['id']!=row['label']:
        raise ValueError('Stable case identity required')
    if len(row['roots_hex'])!=1 or len(row['views'])!=1:
        raise ValueError('One captured owner/view required')
    owner=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0]
    if set(view)!={'root','offset','length'}:
        raise ValueError('Exact view geometry required')
    for value in view.values():u64(value)
    if view['root']!=0 or view['offset']>len(owner) or view['length']>len(owner)-view['offset']:
        raise ValueError('View escapes complete owner')
    count=u64(row['nbytes']);raw_crc=u64(row['raw_crc']);carry=row.get('crc_from_previous',False)
    if type(carry) is not bool or (carry and crc_override is None):
        raise ValueError('Previous actual checksum required')
    if crc_override is not None:raw_crc=u64(crc_override)
    admitted=count<=view['length']
    value=checksum(owner[view['offset']:view['offset']+count],raw_crc) if admitted else BAD
    return dict(return_u64=value,roots_after_hex=[owner.hex()],admitted=admitted,
        no_access=not admitted or count==0,normalized_crc=raw_crc&65535,
        original_c_admitted=admitted,original_c_return=value if admitted else None,effective_raw_crc=raw_crc)

def wrong_expected(name,witness):
    result=deepcopy(expected(witness));view=witness['views'][0]
    owner=bytes.fromhex(witness['roots_hex'][0]);data=owner[view['offset']:view['offset']+witness['nbytes']]
    initial=witness['raw_crc']
    if name=='checksum-return-plus-u32':result['return_u64']+=1<<32
    elif name=='checksum-low8-initial':result['return_u64']=checksum(data,initial&255)
    elif name=='checksum-low8-result':result['return_u64']&=255
    elif name=='checksum-wrong-polynomial':result['return_u64']=checksum(data,initial,polynomial=0x1C005)
    elif name=='checksum-seven-bit-steps':result['return_u64']=checksum(data,initial,steps=7)
    elif name=='checksum-or-byte':result['return_u64']=checksum(data,initial,or_byte=True)
    elif name=='checksum-first-byte-only':result['return_u64']=checksum(data[:1],initial)
    elif name=='checksum-reject-exact-extent':result['return_u64']=BAD
    elif name=='checksum-low32-count':
        row=deepcopy(witness);row['nbytes']&=(1<<32)-1;result['return_u64']=expected(row)['return_u64']
    else:raise ValueError('Unknown CRC16 incorrect control')
    return result

def retained_history(rows,model):
    """Each side owns its state; only an admitted real-return expectation updates it."""
    previous={'hia':None,'original_c':None};owners={'hia':None,'original_c':None};observed=[]
    for index,spec in enumerate(rows):
        before={};after={};arguments={};results={}
        for side in ('hia','original_c'):
            if owners[side] is None:owners[side]=[bytes.fromhex(raw) for raw in spec['roots_hex']]
            changed=[bytearray(raw) for raw in owners[side]]
            for update in spec.get('caller_updates',[]):
                root,offset,value=update['root'],update['offset'],update['value']
                if type(root) is not int or root!=0 or type(offset) is not int or not 0<=offset<len(changed[0]):
                    raise ValueError('Invalid caller update geometry')
                if type(value) is not int or not 0<=value<=255:raise ValueError('Invalid caller update byte')
                changed[0][offset]=value
            row=deepcopy(spec);row['roots_hex']=[bytes(raw).hex() for raw in changed]
            if side=='hia' and row['roots_hex']!=spec['roots_hex']:
                raise ValueError('Catalog history does not preserve caller-owned bytes')
            override=previous[side] if spec.get('crc_from_previous',False) else None
            before[side]=previous[side];result=model(row,crc_override=override)
            arguments[side]=result['effective_raw_crc'];results[side]=result
            called=result['admitted'] if side=='hia' else result['original_c_admitted']
            if called:
                previous[side]=result['return_u64'] if side=='hia' else result['original_c_return']
            owners[side]=[bytes.fromhex(raw) for raw in result['roots_after_hex']];after[side]=previous[side]
        observed.append(dict(index=index,before=before,after=after,arguments=arguments,results=results))
    return observed


class IndependentCases(unittest.TestCase):
    def test_known_vectors_and_low16_initial_carriers(self):
        for message,initial,want in [(b'123456789',0,0xBB3D),(b'123456789',0xFFFF,0x4B37),
                                     (b'',MASK,65535),(b'',1<<63,0)]:
            self.assertEqual(checksum(message,initial),want)
            self.assertEqual(catalog.checksum(message,initial),want)
        for low in (0,1,255,256,32768,0xA55A,65535):
            for high in (0,1<<16,1<<32,1<<63,MASK&~65535):
                self.assertEqual(catalog.checksum(b'\0\xFF\x81',high|low),checksum(b'\0\xFF\x81',low))

    def test_model_uses_independent_polynomial_division_and_every_original_table_entry(self):
        tree=ast.parse(inspect.getsource(checksum))
        names={node.id for node in ast.walk(tree) if isinstance(node,ast.Name)}
        self.assertTrue(names.isdisjoint({'catalog','TABLE','table_entry','_serial'}))
        source=(ROOT/'tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c').read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(),'e2916771fef3d5a2bc6ae18740dffb2ded44e1e08e117a9c7d4b8bd27cd45fda')
        body=re.search(rb'static const u16 crc16_table\[256\] = \{(.*?)\};',source,re.S).group(1)
        original=tuple(int(value,16) for value in re.findall(rb'0x[0-9A-Fa-f]{4}',body))
        self.assertEqual(len(original),256)
        self.assertEqual(tuple(checksum(bytes([byte]),0) for byte in range(256)),original)
        self.assertEqual(catalog.TABLE,original)

    def test_all_ordinary_and_protected_rows_match_independent_full_state(self):
        ordinary=list(catalog.cases());protected=list(catalog.protected_cases())
        identities=[]
        for row in ordinary+protected:
            before=deepcopy(row);want=expected(row);actual=catalog.model(row)
            self.assertEqual(actual,want,row['id']);self.assertEqual(row,before)
            self.assertIs(type(actual['return_u64']),int)
            self.assertEqual(actual['roots_after_hex'],row['roots_hex'])
            self.assertEqual(actual['original_c_return'],actual['return_u64'] if actual['admitted'] else None)
            identities.append(row['id'])
        self.assertEqual(len(identities),len(set(identities)))
        self.assertGreater(len(ordinary),4000);self.assertGreater(len(protected),50)

    def test_every_byte_initial_basis_and_byte_alignment_are_real_catalog_cases(self):
        rows=list(catalog.cases());table={int(row['id'].split('/')[1]):row for row in rows if row['id'].startswith('table/')}
        self.assertEqual(set(table),set(range(256)))
        for byte,row in table.items():
            view=row['views'][0];owner=bytes.fromhex(row['roots_hex'][0])
            self.assertEqual(owner[view['offset']:view['offset']+view['length']],bytes([byte]))
            self.assertEqual(row['nbytes'],1);self.assertEqual(row['raw_crc'],0)
        basis={int(row['id'].split('/')[1]) for row in rows if row['id'].startswith('initial-bit/')}
        self.assertEqual(basis,set(range(16)))
        self.assertEqual({row['views'][0]['offset']%8 for row in rows},set(range(8)))

    def test_full_width_extents_zero_and_policy_cap_regressions(self):
        for length in (0,1,255,256,4097,8193,(1<<32)-1,1<<32,1<<63,MASK):
            for count in (0,1,length,min(MASK,length+1),1<<32,1<<63,MASK):
                shape=catalog.admission('checksum',length,count,MASK)
                self.assertEqual(shape,dict(admitted=count<=length,no_access=count==0 or count>length,normalized_crc=65535))
        for count in (1<<32,(1<<32)+1,1<<63,MASK):
            row=catalog.case('full-count',root=b'\x07',nbytes=count,raw_crc=0x1234)
            self.assertEqual(catalog.model(row)['return_u64'],BAD)
        rows=list(catalog.cases())
        for length in (4097,8193,65536,65537):
            self.assertTrue(any(row['views'][0]['length']==row['nbytes']==length and expected(row)['admitted'] for row in rows))

    def test_only_captured_view_bytes_influence_checksum_and_no_owner_bytes_change(self):
        original=bytes(range(31));row=catalog.case('surroundings',root=original,view_offset=7,view_length=9,nbytes=9,raw_crc=0x9ABC)
        want=expected(row)['return_u64']
        for at in (0,6,16,30):
            changed=bytearray(original);changed[at]^=0xFF
            other=catalog.case('outside',root=changed,view_offset=7,view_length=9,nbytes=9,raw_crc=0x9ABC)
            self.assertEqual(catalog.model(other)['return_u64'],want)
            self.assertEqual(catalog.model(other)['roots_after_hex'],[changed.hex()])
        short=catalog.case('short-view',root=original,view_offset=7,view_length=8,nbytes=9)
        self.assertEqual(catalog.model(short)['return_u64'],BAD)
        self.assertEqual(catalog.model(short)['roots_after_hex'],[original.hex()])

    def test_raw_null_cases_are_entirely_metadata_only_and_skip_original_c(self):
        rows=list(catalog.raw_pointer_cases());self.assertGreater(len(rows),100)
        self.assertEqual(len({row['id'] for row in rows}),len(rows))
        for row in rows:
            length,=row['lengths'];count=u64(row['nbytes']);initial=u64(row['raw_crc']);u64(length)
            self.assertTrue(row['null_pointer']);self.assertTrue(row['no_access'])
            self.assertFalse(row['original_c_admitted']);self.assertNotIn('roots_hex',row)
            self.assertEqual(row['admitted'],count<=length)
            self.assertTrue(count==0 or count>length)
            self.assertEqual(row['normalized_crc'],initial&65535)
            self.assertEqual(row['expected_return'],initial&65535 if count==0 else BAD)
        self.assertTrue(any(row['lengths']==[MASK] and row['nbytes']==0 for row in rows))
        self.assertTrue(any(row['lengths']==[0] and row['nbytes']==MASK for row in rows))

    def test_retained_roots_and_each_sides_crc_follow_exact_caller_updates(self):
        rows=catalog.persistent_cases();self.assertEqual(len(rows),20)
        independent=retained_history(rows,expected);actual=retained_history(rows,catalog.model)
        self.assertEqual(actual,independent)
        self.assertEqual(sum(len(row['caller_updates']) for row in rows),4)
        self.assertEqual([row['retained_step'] for row in rows],list(range(20)))
        refusals=0
        for row,observed in zip(rows,actual,strict=True):
            self.assertEqual(observed['after']['hia'],observed['after']['original_c'])
            if not observed['results']['hia']['admitted']:
                self.assertEqual(observed['before'],observed['after']);refusals+=1
            if row['crc_from_previous']:
                self.assertEqual(observed['arguments'],observed['before'])
            else:
                self.assertEqual(observed['arguments'],dict(hia=row['raw_crc'],original_c=row['raw_crc']))
        self.assertEqual(refusals,4)
        self.assertEqual(actual[12]['after'],dict(hia=65535,original_c=65535))
        self.assertGreater(len({(row['views'][0]['offset'],row['views'][0]['length']) for row in rows}),5)

    def test_retained_override_is_explicit_and_validated_without_fabricating_carry(self):
        row=catalog.case('carry',root=b'123456789',nbytes=9,raw_crc=MASK);row['crc_from_previous']=True
        with self.assertRaises(ValueError):catalog.model(row)
        for carry in (0,1,65535,1<<32,MASK):
            self.assertEqual(catalog.model(row,crc_override=carry),expected(row,crc_override=carry))
        for carry in (True,-1,1<<64,1.0,'1'):
            with self.assertRaises(ValueError):catalog.model(row,crc_override=carry)
        row['crc_from_previous']=1
        with self.assertRaises(ValueError):catalog.model(row,crc_override=1)

    def test_exact_metadata_types_and_escaped_physical_views_are_refused(self):
        row=catalog.case('valid',root=b'\x01\x02',nbytes=1)
        for field in ('nbytes','raw_crc'):
            for value in (True,-1,1<<64,1.0,'1'):
                changed=deepcopy(row);changed[field]=value
                with self.assertRaises(ValueError):catalog.model(changed)
        for field in ('root','offset','length'):
            for value in (True,-1,1<<64,1.0,'1'):
                changed=deepcopy(row);changed['views'][0][field]=value
                with self.assertRaises(ValueError):catalog.model(changed)
        for view in (dict(root=1,offset=0,length=1),dict(root=0,offset=3,length=0),
                     dict(root=0,offset=1,length=2),dict(root=0,offset=0,length=2,extra=0)):
            changed=deepcopy(row);changed['views']=[view]
            with self.assertRaises(ValueError):catalog.model(changed)
        changed=deepcopy(row);changed['entry']='native_linux_crc8_v1'
        with self.assertRaises(ValueError):catalog.model(changed)

    def test_protected_catalog_places_the_logical_end_at_the_owner_end(self):
        rows=list(catalog.protected_cases());admitted=refused=0
        for row in rows:
            owner=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0]
            self.assertEqual(view['offset']+view['length'],len(owner))
            result=expected(row)
            admitted+=result['admitted'];refused+=not result['admitted']
        self.assertGreater(admitted,20);self.assertGreater(refused,20)
        self.assertTrue(any(row['nbytes']==row['views'][0]['length']==8193 for row in rows))

    def test_all_nine_returning_variants_have_distinct_independent_witnesses(self):
        source=(ROOT/'src/linux_crc16_v1.hepta').read_text();variants=list(catalog.variants(source))
        self.assertEqual(len(variants),9);self.assertEqual(len({name for name,_,_ in variants}),9)
        self.assertEqual(len({hashlib.sha256(text.encode()).hexdigest() for _,text,_ in variants}),9)
        expected_names={'checksum-return-plus-u32','checksum-low8-initial','checksum-low8-result','checksum-wrong-polynomial',
            'checksum-seven-bit-steps','checksum-or-byte','checksum-first-byte-only','checksum-reject-exact-extent','checksum-low32-count'}
        self.assertEqual({name for name,_,_ in variants},expected_names)
        for name,text,witness in variants:
            self.assertNotEqual(text,source);self.assertEqual(text.count('\nfn '),1)
            self.assertEqual(text.count('buffer.load('),1);self.assertNotIn('buffer.store',text)
            good=expected(witness);bad=wrong_expected(name,witness)
            self.assertEqual(catalog.incorrect_outcome(name,witness),bad,name)
            self.assertNotEqual(bad['return_u64'],good['return_u64'],name)
            self.assertEqual(bad['roots_after_hex'],good['roots_after_hex'])
            for field in ('original_c_admitted','original_c_return','admitted','no_access'):
                self.assertEqual(bad[field],good[field],(name,field))
            if name=='checksum-return-plus-u32':
                self.assertEqual(bad['return_u64'],4295015229)
                self.assertEqual(bad['return_u64']&((1<<32)-1),good['return_u64'])
            blocks={};current=None
            for line in text.splitlines():
                if line.startswith('block '):current=line[6:line.index('(')];blocks[current]=[]
                elif current is not None and line!='end':blocks[current].append(line.strip())
            edges={label:([] if lines[-1].startswith('ret(') else re.findall(r'\b([A-Za-z_]\w*)\(',lines[-1]))
                   for label,lines in blocks.items()}
            reached=set();pending=['start']
            while pending:
                label=pending.pop()
                if label not in reached:reached.add(label);pending.extend(edges[label])
            self.assertEqual(reached,set(blocks));self.assertEqual(len(blocks),8)

    def test_original_hia_abi_license_and_linux_function_are_preserved(self):
        source=(ROOT/'src/linux_crc16_v1.hepta').read_bytes();self.assertEqual(len(source),2724)
        self.assertEqual(hashlib.sha256(source).hexdigest(),SOURCE_SHA)
        abi=json.loads((ROOT/'compatibility/native-linux-crc16-v1-abi.json').read_bytes())
        self.assertEqual(abi['source_sha256'],SOURCE_SHA)
        self.assertEqual(abi['exports'],{'native_linux_crc16_v1':dict(parameters=[6,1,1],effects=10)})
        self.assertEqual(abi['physical_argument_words'],4);self.assertEqual(abi['success_domain'],[0,65535])
        self.assertEqual(abi['nbytes_domain'],[0,MASK]);self.assertEqual(abi['refusal_u64'],BAD)
        self.assertIsNone(abi['captured_length_policy_cap']);self.assertIsNone(abi['logical_count_policy_cap'])
        header=(ROOT/'tests/linux_reference/crc16_v1_locked/include/linux/crc16.h').read_bytes()
        self.assertEqual(hashlib.sha256(header).hexdigest(),'2640c4c08fd1740522014dd862d56e5e88281c7a9225b69eb2eccc37f61cf5e6')
        self.assertEqual((ROOT/'src/linux_crc16_v1.LICENSE').read_bytes(),header[:header.index(b'#ifndef')])
        original=(ROOT/'tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c').read_bytes()
        self.assertEqual(original[2548:2679],b'u16 crc16(u16 crc, const u8 *p, size_t len)\n{\n\twhile (len--)\n\t\tcrc = (crc >> 8) ^ crc16_table[(crc & 0xff) ^ *p++];\n\treturn crc;\n}\n')

    def test_catalog_order_is_identical_under_two_actual_python_hash_seeds(self):
        results=[]
        for argv,env in seed_invocations():
            completed=subprocess.run(argv,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=False)
            self.assertEqual(completed.returncode,0,completed.stderr.decode(errors='replace'))
            self.assertEqual(completed.stderr,b'');results.append(json.loads(completed.stdout))
        self.assertEqual([r['seed'] for r in results],['17','913'])
        self.assertNotEqual(results[0]['hash_probe'],results[1]['hash_probe'])
        self.assertEqual(results[0]['catalog_sha256'],results[1]['catalog_sha256'])
        self.assertEqual(results[0]['counts'],results[1]['counts'])


def seed_invocations():
    code="""import hashlib,json,os,sys
from pathlib import Path
assert sys.flags.no_site and sys.flags.safe_path and sys.dont_write_bytecode and not sys.flags.ignore_environment
root=Path(__ROOT__);sys.path.insert(0,str(root/'tests'))
import linux_crc16_v1_cases as c
h=hashlib.sha256();counts={}
for name,items in [('ordinary',c.cases()),('protected',c.protected_cases()),('retained',c.persistent_cases()),('raw',c.raw_pointer_cases())]:
 count=0
 for row in items:
  h.update((json.dumps([name,row],sort_keys=True,separators=(',',':'))+'\\n').encode());count+=1
 counts[name]=count
for name,text,witness in c.variants((root/'src/linux_crc16_v1.hepta').read_text()):
 h.update((json.dumps([name,hashlib.sha256(text.encode()).hexdigest(),witness],sort_keys=True,separators=(',',':'))+'\\n').encode())
print(json.dumps(dict(seed=os.environ['PYTHONHASHSEED'],hash_probe=hash('crc16-seed-proof'),catalog_sha256=h.hexdigest(),counts=counts),sort_keys=True))
""".replace('__ROOT__',repr(str(ROOT)))
    return [([sys.executable,'-P','-S','-B','-c',code],dict(PATH=os.defpath,PYTHONHASHSEED=seed)) for seed in ('17','913')]


if __name__=='__main__':unittest.main()
