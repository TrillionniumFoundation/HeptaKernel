#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent individual-bit remap, exact capture admission and public ABI tests."""
from pathlib import Path
import copy,hashlib,json,os,re,subprocess,sys,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_bitmap_remap_v1_cases as catalog
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK

def independent_admission(dst_length,pool_length,raw_count,packed):
    assert all(type(value) is int and 0<=value<=MASK for value in (dst_length,pool_length,raw_count,packed))
    count=raw_count%4294967296
    offsets=[(packed//(65536**index))%65536 for index in range(3)]
    reserved=packed//(65536**3)
    result=dict(admitted=False,normalized_nbits=count,offsets=offsets,reserved_bits=reserved,
        required_bytes=None,no_access=True,refusal_stage=None)
    if dst_length>4096:result['refusal_stage']='destination-cap';return result
    if pool_length>12288:result['refusal_stage']='pool-cap';return result
    if reserved:result['refusal_stage']='reserved-offset-bits';return result
    if count>32768:result['refusal_stage']='count';return result
    required=(count//64+(count%64!=0))*8
    if required>dst_length:result['refusal_stage']='destination-extent';return result
    for name,offset in zip(('source','old','new'),offsets,strict=True):
        if offset>pool_length:result['refusal_stage']=name+'-offset';return result
        if offset+required>pool_length:result['refusal_stage']=name+'-extent';return result
    result.update(admitted=True,required_bytes=required,no_access=count==0)
    return result

def individual_bit_model(row):
    assert row['operation']=='remap'
    roots=[bytes.fromhex(value) for value in row['roots_hex']];views=row['views']
    assert len(roots)==len(views)==2
    for role,view in enumerate(views):
        assert set(view)=={'root','offset','length'} and all(type(value) is int for value in view.values())
        assert view['root']==role and 0<=view['offset']<=len(roots[role])
        assert 0<=view['length']<=len(roots[role])-view['offset']
    shape=independent_admission(views[0]['length'],views[1]['length'],row['nbits'],row['packed_offsets'])
    state=bytearray(roots[0]);source_bits=mapped=identity=collisions=0
    def read(role,bit):
        address=views[1]['offset']+shape['offsets'][role]+bit//8
        return (roots[1][address]//(2**(bit%8)))%2
    def destination(bit):return (state[views[0]['offset']+bit//8]//(2**(bit%8)))%2
    def assign(bit,value):
        address=views[0]['offset']+bit//8;factor=2**(bit%8)
        state[address]+=(value-(state[address]//factor)%2)*factor
    if shape['admitted'] and shape['normalized_nbits']:
        count=shape['normalized_nbits'];selected_new=[bit for bit in range(count) if read(2,bit)]
        for bit in range(shape['required_bytes']*8):assign(bit,0)
        preceding_old=0
        for bit in range(count):
            present_old=read(1,bit)
            if read(0,bit):
                source_bits+=1
                if present_old and selected_new:
                    target=selected_new[preceding_old%len(selected_new)];mapped+=1
                else:target=bit;identity+=1
                collisions+=destination(target);assign(target,1)
            preceding_old+=present_old
    return dict(return_u64=0 if shape['admitted'] else BAD,roots_after_hex=[state.hex(),roots[1].hex()],
        original_c_admitted=shape['admitted'] and all(offset%8==shape['offsets'][0]%8 for offset in shape['offsets']),
        source_set_bits=source_bits,remapped_source_bits=mapped,identity_source_bits=identity,
        destination_collisions=collisions,**shape)

def selected_bytes(size,positions):
    raw=bytearray(size)
    for position in positions:raw[position//8]|=1<<(position%8)
    return bytes(raw)

class BitmapRemapIndependentCases(unittest.TestCase):
    def checked(self,row):
        wanted=individual_bit_model(row)
        self.assertEqual(catalog.model(row),wanted,row['id'])
        self.assertEqual(wanted['roots_after_hex'][1:],row['roots_hex'][1:])
        return wanted

    def test_literal_rank_modulo_identity_collisions_and_full_word_clearing(self):
        row=catalog.case('literal-default')
        wanted=self.checked(row)
        self.assertEqual(wanted['roots_after_hex'][0],(b'\x82'+bytes(7)+b'\xA5'*8).hex())
        self.assertEqual([wanted[k] for k in ('source_set_bits','remapped_source_bits','identity_source_bits','destination_collisions')],[4,2,2,2])
        row=catalog.case('literal-modulo',source=b'\x95'+bytes(7),old=b'\x95'+bytes(7),new=b'\x42'+bytes(7))
        wanted=self.checked(row)
        self.assertEqual(wanted['roots_after_hex'][0],(b'\x42'+bytes(7)+b'\xA5'*8).hex())
        self.assertEqual(wanted['remapped_source_bits'],4);self.assertEqual(wanted['destination_collisions'],2)
        for name,kwargs in (('empty-new',dict(new=bytes(16))),('outside-old',dict(old=bytes(16)))):
            wanted=self.checked(catalog.case(name,**kwargs))
            self.assertEqual(wanted['roots_after_hex'][0],(b'\x93'+bytes(7)+b'\xA5'*8).hex())
            self.assertEqual(wanted['identity_source_bits'],4)
        wanted=self.checked(catalog.case('empty-source',source=bytes(16)))
        self.assertEqual(wanted['roots_after_hex'][0],(bytes(8)+b'\xA5'*8).hex())


    def test_logical_tail_exclusion_and_full_word_zero_are_distinct(self):
        row=catalog.case('ignored-source-padding',1,source=b'\x80'+b'\xFF'*7,old=b'\xFF'*8,new=b'\xFF'*8)
        wanted=self.checked(row)
        self.assertEqual(wanted['source_set_bits'],0)
        self.assertEqual(wanted['roots_after_hex'][0],(bytes(8)+b'\xA5'*8).hex())
        for count in (63,64,65):
            row=catalog.case('literal-boundary/'+str(count),count,source=selected_bytes(16,(62,63,64)),
                old=bytes(16),new=b'\xFF'*16,destination=b'\xD7'*24)
            wanted=self.checked(row);required=(count//64+(count%64!=0))*8
            selected=[bit for bit in (62,63,64) if bit<count]
            self.assertEqual(wanted['roots_after_hex'][0],(selected_bytes(required,selected)+b'\xD7'*(24-required)).hex())
        row=catalog.case('new-padding-has-no-weight',1,source=b'\x01'+bytes(7),old=b'\x01'+bytes(7),new=b'\x80'+bytes(7))
        wanted=self.checked(row)
        self.assertEqual(wanted['roots_after_hex'][0],(b'\x01'+bytes(7)+b'\xA5'*8).hex())
        self.assertEqual(wanted['identity_source_bits'],1)


    def test_complete_four_bit_and_byte_source_domains_and_full_catalog(self):
        domain=set();bytes_domain=set();ordinary=list(catalog.cases());protected=list(catalog.protected_cases())
        self.assertEqual((len(ordinary),len(protected)),(6497,78))
        for row in ordinary+protected:
            self.checked(row)
            if row['id'].startswith('four-bit-domain/'):
                domain.add(tuple(map(int,row['id'].split('/')[1:])))
            if row['id'].startswith('byte-source/'):
                bytes_domain.add(tuple(map(int,row['id'].split('/')[1:])))
        self.assertEqual(domain,{(source,old,new) for source in range(16) for old in range(16) for new in range(16)})
        self.assertEqual(bytes_domain,{(source,index) for source in range(256) for index in range(5)})
        self.assertEqual(len({row['id'] for row in ordinary+protected}),6575)

    def test_every_short_destination_and_logical_pool_range_refuses_atomically(self):
        for count in (1,63,64,65,127,128,129):
            required=(count//64+(count%64!=0))*8
            rows=[catalog.case('short-destination/'+str(count),count,source=bytes(range(32)),
                old=b'\x5B'*32,new=b'\xA6'*32,destination=b'\xDB'*32,lengths=(required-1,96))]
            for role in range(3):
                offsets=[0,32,64];offsets[role]=96-required+1
                rows.append(catalog.case('short-pool-range/'+str((count,role)),count,pool=b'\x93'*96,
                    destination=b'\xDB'*32,offsets=tuple(offsets)))
                offsets[role]=97
                rows.append(catalog.case('outside-pool/'+str((count,role)),count,pool=b'\x93'*96,
                    destination=b'\xDB'*32,offsets=tuple(offsets)))
            for row in rows:
                wanted=self.checked(row);self.assertEqual(wanted['return_u64'],BAD)
                self.assertEqual(wanted['roots_after_hex'],row['roots_hex']);self.assertEqual(wanted['source_set_bits'],0)
        for role,limit in ((0,4096),(1,12288)):
            roots=[b'\xD7'*16,b'\x93'*48];roots[role]=b'\xC3'*(limit+1)
            row=catalog.case('cap-before-zero/'+str(role),1<<32,destination=roots[0],pool=roots[1],offsets=(0,0,0))
            wanted=self.checked(row);self.assertEqual(wanted['return_u64'],BAD)
            self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])

    def test_packed_offsets_reserved_bits_and_zero_metadata_boundaries(self):
        for role in range(3):
            for offset in (0,1,7,8,23,24,25,65535):
                offsets=[0,0,0];offsets[role]=offset
                row=catalog.case('zero-offset/'+str((role,offset)),0,pool=b'\x93'*24,offsets=tuple(offsets),destination=b'\xA5')
                wanted=self.checked(row)
                self.assertEqual(wanted['offsets'],offsets)
                self.assertEqual(wanted['return_u64'],0 if offset<=24 else BAD)
                self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        for high in (1<<48,1<<63,0xFFFF<<48):
            row=catalog.case('reserved/'+str(high),0,pool=b'\x93'*24,
                packed_offsets=catalog.pack_offsets(0,8,16)|high)
            wanted=self.checked(row)
            self.assertEqual(wanted['return_u64'],BAD);self.assertEqual(wanted['refusal_stage'],'reserved-offset-bits')
            self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        self.assertEqual(catalog.pack_offsets(0x1234,0x5678,0x9ABC),0x9ABC56781234)
        packed=catalog.pack_offsets(0x1234,0x5678,0x9ABC)
        shape=independent_admission(0,12288,0,packed)
        self.assertEqual(shape['offsets'],[0x1234,0x5678,0x9ABC]);self.assertEqual(shape['refusal_stage'],'old-offset')

    def test_unsigned_low32_zero_and_maximum_domain(self):
        baseline=self.checked(catalog.case('low',8))
        for high in (1<<32,1<<63,MASK&~U32):
            row=catalog.case('carrier/'+str(high),high|8)
            self.assertEqual(self.checked(row),baseline)
            row=catalog.case('normalized-zero/'+str(high),high,destination=b'\xFA',pool=b'\xBC',offsets=(0,0,0),lengths=(0,0))
            wanted=self.checked(row);self.assertEqual(wanted['return_u64'],0);self.assertTrue(wanted['no_access'])
            self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        for count in (32769,U32,MASK):
            row=catalog.case('count-refusal/'+str(count),count)
            wanted=self.checked(row);self.assertEqual(wanted['return_u64'],BAD)
            self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        row=catalog.case('maximum-literal',32768,source=selected_bytes(4096,(0,16384,32767)),
            old=b'\xFF'*4096,new=b'\x93'*4096,destination=b'\xDA'*4096)
        wanted=self.checked(row)
        self.assertEqual(wanted['roots_after_hex'][0],selected_bytes(4096,(0,32767)).hex())
        self.assertEqual((wanted['source_set_bits'],wanted['remapped_source_bits'],wanted['destination_collisions']),(3,3,1))
        self.assertEqual(wanted['offsets'],[0,4096,8192]);self.assertEqual(row['views'][1]['length'],12288)

    def test_readonly_pool_aliases_and_capture_offsets_preserve_complete_roots(self):
        for offsets,eligible in (((0,0,0),True),((0,8,16),True),((1,9,17),True),((7,15,23),True),
                                 ((0,1,2),False),((0,8,1),False),((32,16,0),True)):
            for count in (0,8,65):
                for pool_offset in (0,1,7):
                    pool=b'\xED'*pool_offset+bytes((i*37+0x63)&255 for i in range(64))+b'\xC3'*9
                    row=catalog.case('alias/'+str((offsets,count,pool_offset)),count,pool=pool,
                        destination=b'\xC7'*3+b'\xA5'*32+b'\xDB'*9,offsets=offsets,view_offsets=(3,pool_offset),lengths=(32,64))
                    wanted=self.checked(row);self.assertTrue(wanted['admitted'])
                    self.assertEqual(wanted['original_c_admitted'],eligible)
                    self.assertEqual(wanted['roots_after_hex'][1],row['roots_hex'][1])
                    before=bytes.fromhex(row['roots_hex'][0]);after=bytes.fromhex(wanted['roots_after_hex'][0])
                    self.assertEqual(after[:3],before[:3]);self.assertEqual(after[3+wanted['required_bytes']:],before[3+wanted['required_bytes']:])

    def test_all_raw_metadata_rows_are_refusal_or_normalized_zero(self):
        rows=list(catalog.raw_pointer_cases());self.assertEqual(len(rows),2486)
        self.assertEqual(len({row['id'] for row in rows}),2486);counts={True:0,False:0}
        for row in rows:
            shape=independent_admission(*row['lengths'],row['nbits'],row['packed_offsets']);counts[shape['admitted']]+=1
            self.assertEqual({key:row[key] for key in shape},shape)
            self.assertTrue(shape['no_access']);self.assertFalse(shape['admitted'] and shape['normalized_nbits']!=0)
            self.assertEqual(row['expected_return'],0 if shape['admitted'] else BAD)
        self.assertGreater(counts[True],0);self.assertGreater(counts[False],0)
        self.assertTrue(any(max(row['lengths'])>=1<<63 for row in rows))
        self.assertTrue(any(row['nbits']>=1<<32 and row['admitted'] for row in rows))
        self.assertTrue(any(row['packed_offsets']>=1<<63 for row in rows))

    def test_retained_roots_and_independent_skipped_c_state_continue(self):
        rows=list(catalog.persistent_cases());self.assertEqual(len(rows),12)
        previous=None;c_previous=None;updates=0;transitions=0;diverged=[]
        for index,row in enumerate(rows):
            if previous is None:
                c_before=[bytearray.fromhex(raw) for raw in row['roots_hex']]
            else:
                before=[bytearray.fromhex(raw) for raw in previous]
                c_before=[bytearray.fromhex(raw) for raw in c_previous];transitions+=1
                for change in row['caller_updates']:
                    self.assertEqual(set(change),{'root','offset','value'})
                    before[change['root']][change['offset']]=change['value']
                    c_before[change['root']][change['offset']]=change['value'];updates+=1
                self.assertEqual([bytes(raw).hex() for raw in before],row['roots_hex'])
            wanted=self.checked(row);previous=wanted['roots_after_hex']
            c_row=copy.deepcopy(row);c_row['roots_hex']=[bytes(raw).hex() for raw in c_before]
            c_wanted=individual_bit_model(c_row)
            c_previous=c_wanted['roots_after_hex'] if c_wanted['original_c_admitted'] else c_row['roots_hex']
            self.assertEqual(c_previous[1],previous[1])
            if previous[0]!=c_previous[0]:diverged.append(index)
            if index==6:
                self.assertTrue(wanted['admitted']);self.assertFalse(wanted['original_c_admitted'])
                self.assertEqual(wanted['offsets'],[0,33,64]);self.assertEqual(wanted['required_bytes'],16)
                self.assertEqual(c_previous,c_row['roots_hex'])
            if index==7:
                self.assertEqual(wanted['required_bytes'],8)
                self.assertEqual(bytes.fromhex(previous[0])[:8],bytes.fromhex(c_previous[0])[:8])
                self.assertNotEqual(bytes.fromhex(previous[0])[8:16],bytes.fromhex(c_previous[0])[8:16])
        self.assertEqual((transitions,updates),(11,7));self.assertEqual(diverged,list(range(6,12)))
        self.assertEqual(bytes.fromhex(previous[0])[-1],0x42)
        self.assertEqual(bytes.fromhex(c_previous[0])[-1],0x42)

    def test_public_metadata_and_empty_path_precede_all_private_variants(self):
        rows=[catalog.case('public-cap',0,destination=b'\xA5'*4097),
              catalog.case('public-reserved',0,packed_offsets=1<<48),
              catalog.case('public-offset',0,pool=b'\x93'*8,offsets=(9,0,0)),
              catalog.case('public-count',32769),
              catalog.case('public-zero',1<<32,pool=b'\x93'*8,offsets=(8,8,8),lengths=(0,8))]
        for row in rows:
            wanted=self.checked(row)
            for variant in catalog.VARIANTS:
                self.assertEqual(catalog.model(row,variant=variant),wanted,(row['id'],variant))
            self.assertEqual(wanted['roots_after_hex'],row['roots_hex'])
        self.assertEqual(self.checked(rows[-1])['return_u64'],0)

    def test_public_abi_fits_original_six_words_and_loans_stay_in_one_block(self):
        abi=json.loads((ROOT/'compatibility/native-linux-bitmap-remap-v1-abi.json').read_text())
        lock=json.loads((ROOT/'compatibility/hia-link-disjoint-toolchain-lock.json').read_text())
        self.assertEqual(lock['public_parameters'],
            '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
        exports=abi['exports'];self.assertEqual(set(exports),{'native_linux_bitmap_remap64_v1'})
        kinds=exports['native_linux_bitmap_remap64_v1']['parameters'];self.assertEqual(kinds,[7,6,1,1])
        self.assertEqual(sum(2 if kind in (6,7) else 1 for kind in kinds),6)
        self.assertEqual(abi['physical_abi_words'],6)
        self.assertGreater(sum(2 if kind in (6,7) else 1 for kind in [7,6,6,6,1]),6)
        source=(ROOT/'src/linux_bitmap_remap_v1.hepta').read_text()
        public=source[:source.index('fn bitmap_remap_engine(')]
        self.assertIn('fn native_linux_bitmap_remap64_v1(destination:mutbuf,pool:readbuf,raw_nbits:u64,packed_offsets:u64)',public)
        blocks=dict(re.findall(r'^block (\w+)\([^\n]*\)\n(.*?)(?=^block |^end\s*$)',public,re.M|re.S))
        loan_blocks={name for name,text in blocks.items() if 'borrow.read_range(' in text or 'loan.end(' in text}
        self.assertEqual(loan_blocks,{'capture_invoke'})
        invoked=blocks['capture_invoke'];self.assertEqual(invoked.count('borrow.read_range('),3)
        self.assertEqual(re.findall(r'loan.end\(([^)]+)\)',invoked),
            ['capture_invoke_new','capture_invoke_old','capture_invoke_source'])
        self.assertIn('capture_invoke_new,capture_invoke_raw_nbits) {"function":"bitmap_remap_engine"}',invoked)
        self.assertEqual(blocks['capture_zero'].strip(),
            'capture_zero_value:u64 = const() {"value":0}\n  ret(capture_zero_value)')
        self.assertNotRegex(public,r'buffer\.(?:load|store)\(')


    def test_seven_safe_incorrect_modules_have_literal_distinguishing_witnesses(self):
        source=(ROOT/'src/linux_bitmap_remap_v1.hepta').read_text()
        variants=list(catalog.variants(source));self.assertEqual(len(variants),7)
        expected={
            'skips-initial-zero':(0,b'\xA5'*16),
            'identity-instead-of-remap':(0,b'\x01'+bytes(7)+b'\xA5'*8),
            'swaps-old-new':(0,b'\x01'+bytes(7)+b'\xA5'*8),
            'raw-nbits':(BAD,b'\xA5'*16),
            'scans-padding':(0,b'\x80'+bytes(7)+b'\xA5'*8),
            'returns-one':(1,b'\x80'+bytes(7)+b'\xA5'*8),
            'shifts-source-position':(0,b'\x02'+bytes(7)+b'\xA5'*8),
        }
        marker='fn native_linux_bitmap_bitremap32_v1('
        providers=source[source.index(marker):]
        public=source[:source.index('fn bitmap_remap_engine(')]
        self.assertEqual({name for name,_,_ in variants},set(expected))
        self.assertEqual(len({hashlib.sha256(raw.encode()).hexdigest() for _,raw,_ in variants}),7)
        for name,raw,witness in variants:
            correct=self.checked(witness);incorrect=catalog.incorrect_outcome(name,witness)
            status,bitmap=expected[name]
            wanted_roots=[bitmap.hex(),*witness['roots_hex'][1:]]
            self.assertEqual((incorrect['return_u64'],incorrect['roots_after_hex']),(status,wanted_roots),name)
            self.assertNotEqual((correct['return_u64'],correct['roots_after_hex']),(status,wanted_roots),name)
            self.assertNotEqual(raw,source);self.assertEqual(raw[raw.index(marker):],providers)
            self.assertEqual(raw[:raw.index('fn bitmap_remap_engine(')],public)

    def test_catalog_is_identical_under_two_real_python_hash_seeds(self):
        code="""from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);sys.path.insert(0,str(root/'tests'))
import linux_bitmap_remap_v1_cases as catalog
rows=[list(catalog.cases()),list(catalog.protected_cases()),list(catalog.raw_pointer_cases()),list(catalog.persistent_cases())]
source=(root/'src/linux_bitmap_remap_v1.hepta').read_text()
rows.append([(name,hashlib.sha256(raw.encode()).hexdigest(),case) for name,raw,case in catalog.variants(source)])
print(hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest())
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
