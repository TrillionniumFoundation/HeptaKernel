#!/usr/bin/env python3
"""Independent per-word bitmap stores and binary-digit weight, then saved reader."""
import copy, gzip, hashlib, io, json, struct, sys, tarfile
from collections import Counter
from pathlib import Path
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
denied=[]
def no_execution(event,arguments):
    if event=='subprocess.Popen' or event.startswith('ctypes.') or event in {
        'os.system','os.exec','os.posix_spawn','os.spawn','os.fork','os.forkpty','mmap.__new__'}:
        denied.append(event)
        raise RuntimeError('Independent saved readback forbids execution: '+event)
sys.addaudithook(no_execution)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def document(path):return json.loads(Path(path).read_bytes())
def bound(row):
    assert identity(row['path'])=={key:row[key] for key in ('path','bytes','sha256')}
    return Path(row['path'])
def metadata(pair_length,output_length,raw_count,right):
    assert all(type(value) is int and 0<=value<=MASK for value in (pair_length,output_length,raw_count,right))
    if pair_length>8192 or output_length>4096:return False
    count=raw_count%4294967296
    if count==0:return True
    if count>32768:return False
    required=8*((count+63)//64)
    return required<=output_length and required<=pair_length and right<=pair_length-required
def expected(case):
    assert case['operation'] in ('or','xor')
    assert all(type(case[key]) is int and 0<=case[key]<=MASK for key in ('nbits','right'))
    roots=[bytes.fromhex(text) for text in case['roots_hex']]
    assert len(roots)==len(case['views'])==2
    for index,view in enumerate(case['views']):
        assert set(view)=={'root','offset','length'} and all(type(v) is int for v in view.values())
        assert view['root']==index and 0<=view['offset']<=len(roots[index])
        assert 0<=view['length']<=len(roots[index])-view['offset']
    pair,output=case['views'];state=bytearray(roots[1]);count=case['nbits']%4294967296
    admitted=metadata(pair['length'],output['length'],case['nbits'],case['right'])
    required=(8*((count+63)//64) if count else 0) if admitted else None
    weight=None
    if admitted:
        weight=0
        for at in range(0,required,8):
            left=int.from_bytes(roots[0][pair['offset']+at:pair['offset']+at+8],'little')
            right=int.from_bytes(roots[0][pair['offset']+case['right']+at:pair['offset']+case['right']+at+8],'little')
            word=(left|right) if case['operation']=='or' else (left^right)
            state[output['offset']+at:output['offset']+at+8]=word.to_bytes(8,'little')
            binary=format(word,'064b')
            logical=min(count-at*8,64)
            assert 1<=logical<=64
            weight+=binary[-logical:].count('1')
    c_admitted=admitted and case['right']<=pair['length'] and case['right']%8==0
    return dict(return_u64=weight if admitted else BAD,weight=weight,roots_after_hex=[roots[0].hex(),state.hex()],
                admitted=admitted,required_bytes=required,original_c_admitted=c_admitted)
def incorrect_expected(name,case):
    changed=copy.deepcopy(case)
    if name=='or-uses-xor':changed['operation']='xor'
    elif name=='xor-uses-or':changed['operation']='or'
    elif name=='truncates-right-offset':changed['right']%=4294967296
    elif name=='counts-padding':changed['nbits']=64*((changed['nbits']%4294967296+63)//64)
    elif name!='returns-boolean-weight':raise AssertionError(name)
    result=expected(changed)
    if name=='returns-boolean-weight':result['return_u64']=result['weight']=int(result['weight']>0)
    return result
def raw_expected(case):
    admitted=metadata(case['pair_length'],case['output_length'],case['nbits'],case['right'])
    assert not admitted or case['nbits']%4294967296==0
    result=0 if admitted else BAD
    assert result==case['expected_return']
    return dict(return_u64=result,weight=0 if admitted else None,roots_after_hex=[],admitted=admitted,
                required_bytes=0 if admitted else None,original_c_admitted=False)


def sections(path):
    raw = Path(path).read_bytes(); head = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    assert head[0][:7] == b'\x7fELF\x02\x01\x01' and head[1:4] == (3, 62, 1) and head[11] == 64
    assert 0 < head[13] < head[12] and head[6] + 64 * head[12] <= len(raw)
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, head[6] + 64 * index) for index in range(head[12])]
    names = rows[head[13]]; strings = raw[names[4]:names[4] + names[5]]
    result = {strings[row[0]:].split(b'\0', 1)[0].decode(): row for row in rows}
    assert len(result) == len(rows)
    return raw, result

def text_section(path):
    raw, rows = sections(path); row = rows['.text']
    return row[3], raw[row[4]:row[4] + row[5]]

def executable(path):
    raw = Path(path).read_bytes(); _, code = text_section(path)
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(code), text_sha256=sha(code), seals=15)

def check_C_ELF(path):
    raw, rows = sections(path)
    def content(name):
        row = rows[name]; return raw[row[4]:row[4] + row[5]]
    names, symbols = content('.dynstr'), content('.dynsym'); exported = set()
    assert len(symbols) % 24 == 0 and rows['.dynsym'][9] == 24
    for offset in range(0, len(symbols), 24):
        at, info, other, section, value, length = struct.unpack_from('<IBBHQQ', symbols, offset)
        name = names[at:].split(b'\0', 1)[0].decode()
        if name:
            assert section != 0
            if info >> 4 in (1, 2) and info & 15 == 2 and other & 3 == 0: exported.add(name)
    assert exported == {'oracle_bitmap_weighted_or', 'oracle_bitmap_weighted_xor'}
    dynamic = content('.dynamic'); assert len(dynamic) % 16 == 0
    assert all(struct.unpack_from('<qQ', dynamic, offset)[0] != 1 for offset in range(0, len(dynamic), 16))
    return sorted(exported)

def check_artifacts(report):
    output = Path(report['output'])
    actual = {str(path.relative_to(output)):path for path in output.rglob('*')
              if path.is_file() and path != output / 'report.json'}
    assert set(actual) == set(report['output_files'])
    for name,path in actual.items():
        row = report['output_files'][name]; expected_identity = identity(path)
        if 'mode' in row: expected_identity['mode'] = path.stat().st_mode & 0o777
        assert expected_identity == row

def check_sources(report, root, subdirectory='source-inputs'):
    for name, row in report['source_inputs'].items():
        assert bound(row) == root / name
        copied = Path(report['output']) / subdirectory / name
        assert copied.read_bytes() == (root / name).read_bytes()
        assert copied.stat().st_mode & 0o777 == (root / name).stat().st_mode & 0o777

def update_roots(roots, updates):
    copied = [bytearray.fromhex(raw) for raw in roots]
    for update in updates:
        assert set(update) == {'root', 'offset', 'value'} and all(type(value) is int for value in update.values())
        assert 0 <= update['root'] < len(copied) and 0 <= update['offset'] < len(copied[update['root']]) and 0 <= update['value'] <= 255
        copied[update['root']][update['offset']] = update['value']
    return [raw.hex() for raw in copied]

def check_continuation(before, previous_after, updates):
    expected_memory = copy.deepcopy(previous_after)
    for update in updates:
        target = expected_memory['roots'][update['root']]
        assert target['role'] == update['root'] and 0 <= update['offset'] < target['logical_bytes']
        raw = bytearray.fromhex(target['complete_hex'])
        raw[target['description']['offset'] + target['logical_offset'] + update['offset']] = update['value']
        target['complete_hex'] = raw.hex()
    assert before == expected_memory

HIA_EXPORTS={operation:'native_linux_bitmap_weighted_'+operation+'64_v1' for operation in ('or','xor')}
C_EXPORTS={operation:'oracle_bitmap_weighted_'+operation for operation in ('or','xor')}
def check_memory(memory,case,logical_roots,generation,protected,c_side,raw=False):
    assert set(memory)=={'allocation_index','c_reference','raw_null','roots'}
    assert type(memory['allocation_index']) is int and memory['allocation_index']==generation
    assert memory['c_reference'] is c_side and memory['raw_null'] is raw
    assert len(memory['roots'])==len(logical_roots)==(0 if raw else 2)
    addresses,spans={},[]
    for role,(saved,encoded) in enumerate(zip(memory['roots'],logical_roots,strict=True)):
        logical=bytes.fromhex(encoded);desc=saved['description']
        assert set(saved)=={'role','description','logical_offset','logical_bytes','complete_hex'}
        assert type(saved['role']) is int and saved['role']==role
        assert type(saved['logical_bytes']) is int and saved['logical_bytes']==len(logical)
        assert logical.hex()==encoded
        assert set(desc)=={'base','body_address','offset','length','bytes','protected','readonly_mapping','exact_root_end_prot_none'}
        assert all(type(desc[key]) is int for key in ('base','body_address','offset','length','bytes'))
        extra=7 if c_side else 0;length=len(logical)+extra
        offset=64+(generation*3+role*5)%16;size=offset+length+64
        if protected:
            size=((length+64+4095)//4096)*4096;offset=size-length
            assert desc['base']%4096==0
        base=desc['base'];body=base+offset
        assert 0<base<base+size<1<<64
        assert all(base+size<=other or other_end<=base for other,other_end in spans)
        assert desc['bytes']==size and desc['offset']==offset and desc['length']==length and desc['body_address']==body
        assert desc['protected'] is protected and desc['exact_root_end_prot_none'] is protected
        assert desc['readonly_mapping'] is (protected and role==0)
        pad=(-body-case['views'][role]['offset'])%8 if c_side else 0
        assert type(saved['logical_offset']) is int and saved['logical_offset']==pad
        complete=bytes([0x91+role])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected:complete+=bytes([0xB1+role])*64
        assert saved['complete_hex']==complete.hex() and len(complete)==size
        addresses[role]=body+pad;spans.append((base,base+size))
    return addresses,spans

def arguments(case,addresses,c_side=False,raw=False,called=True):
    if raw:
        assert not c_side and not addresses
        return [0,case['pair_length'],case['nbits'],case['right'],0,case['output_length']]
    pair=addresses[0]+case['views'][0]['offset'];destination=addresses[1]+case['views'][1]['offset']
    if c_side:
        if not called:return None
        assert pair%8==destination%8==case['right']%8==0 and case['right']<=case['views'][0]['length']
        return [destination,pair,pair+case['right'],case['nbits']%4294967296]
    return [pair,case['views'][0]['length'],case['nbits'],case['right'],destination,case['views'][1]['length']]

def projection(case,correct,hia_argv):
    if not correct['admitted']:return 'bounded-refusal'
    if case['right']>case['views'][0]['length']:return 'right-outside-capture'
    if case['right']%8:return 'unaligned-right-offset'
    return 'aligned-c-projection' if hia_argv[0]%8 or hia_argv[4]%8 else 'equally-aligned-disjoint-copy'

def inspect_part(path,plans,bindings):
    part=document(path);assert part['status']=='PASS'
    protected=part['protected'];assert type(protected) is bool
    counts=Counter();hia_ops=Counter({operation:0 for operation in HIA_EXPORTS});c_ops=hia_ops.copy()
    retained=None;generation=None;c_state=None;wrong=[];domain={operation:set() for operation in HIA_EXPORTS}
    output=Path(part['output'])
    assert bound(part['observations'])==output/'observations.jsonl.gz'
    assert bound(part['events'])==output/'events.jsonl'
    with gzip.open(output/'observations.jsonl.gz','rt') as observations,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            row=json.loads(next(observations));case=spec['case'];group=spec['group'];raw=group=='raw-pointer'
            operation=case['operation']
            assert set(row)=={'index','spec','c_before_roots_hex','hia','original_c','c_projection'}
            assert type(row['index']) is int and row['index']==index and row['spec']==spec
            correct=raw_expected(case) if raw else expected(case)
            wanted=incorrect_expected(spec['variant'],case) if group=='incorrect' else correct
            h_before=[] if raw else case['roots_hex']
            if group=='persistent':
                if retained is None:generation=index;c_state=list(case['roots_hex'])
                else:c_state=update_roots(c_state,case['caller_updates'])
                c_before=c_state
            else:c_before=None if raw else list(case['roots_hex'])
            assert row['c_before_roots_hex']==c_before
            allocated=generation if group=='persistent' else index
            c_after=None
            if raw:assert row['original_c'] is row['c_projection'] is None
            else:
                assert c_before[0]==h_before[0] and len(bytes.fromhex(c_before[1]))==len(bytes.fromhex(h_before[1]))
                c_case=copy.deepcopy(case);c_case['roots_hex']=c_before
                c_after=expected(c_case)['roots_after_hex'] if correct['original_c_admitted'] else c_before
            if group=='incorrect':
                assert (wanted['return_u64'],wanted['roots_after_hex'])!=(correct['return_u64'],correct['roots_after_hex'])
                wrong.append(dict(variant=spec['variant'],correct_return=correct['return_u64'],actual_return=wanted['return_u64'],
                                  correct_output_sha256=sha(bytes.fromhex(correct['roots_after_hex'][1])),
                                  actual_output_sha256=sha(bytes.fromhex(wanted['roots_after_hex'][1]))))
            spans={}
            for side in ('hia','original_c'):
                c_side=side=='original_c';observed=row[side]
                if raw and c_side:assert observed is None;continue
                assert set(observed)=={'called','argv','before','after','value','library_before','library_after'}
                called=correct['original_c_admitted'] if c_side else True
                assert observed['called'] is called
                assert observed['library_before']==observed['library_after']==bindings['original_c' if c_side else spec['variant']]
                before=c_before if c_side else h_before;after=c_after if c_side else wanted['roots_after_hex']
                addresses,spans[side]=check_memory(observed['before'],case,before,allocated,protected,c_side,raw)
                after_addresses,after_spans=check_memory(observed['after'],case,after,allocated,protected,c_side,raw)
                assert addresses==after_addresses and spans[side]==after_spans
                argv=arguments(case,addresses,c_side,raw,called)
                result=(correct['weight'] if called else None) if c_side else wanted['return_u64']
                if called:
                    assert type(observed['argv']) is list and observed['argv']==argv
                    assert all(type(value) is int and 0<=value<=MASK for value in argv)
                    assert type(observed['value']) is int and 0<=observed['value']<=(U32 if c_side else MASK) and observed['value']==result
                    entry=C_EXPORTS[operation] if c_side else HIA_EXPORTS[operation]
                    assert json.loads(next(events))==dict(index=index,side=side,event='attempt',entry=entry,argv=argv)
                    assert json.loads(next(events))==dict(index=index,side=side,event='return',entry=entry,value=result)
                    counts[side+'_calls']+=1;counts['ffi_events']+=2
                    if c_side:assert argv[2]-argv[1]==case['right']
                else:assert observed['argv'] is observed['value'] is None and observed['before']==observed['after']
                if group=='persistent' and retained is not None:
                    check_continuation(observed['before'],retained[side]['after'],case['caller_updates'])
            called=not raw and row['original_c']['called']
            if not raw:
                assert all(end<=other or other_end<=start for start,end in spans['hia'] for other,other_end in spans['original_c'])
                assert row['c_projection']==projection(case,correct,row['hia']['argv'])
                counts['unaligned_hia_pair_calls']+=row['hia']['argv'][0]%8!=0
                counts['unaligned_hia_destination_calls']+=row['hia']['argv'][4]%8!=0
                counts['aligned_c_projection_calls']+=called and row['c_projection']=='aligned-c-projection'
                if called and group!='incorrect':
                    assert row['hia']['value']==row['original_c']['value'];counts['actual_C_and_HIA_return_comparisons']+=1
                if protected and called:
                    for role,name in ((0,'pair'),(1,'destination')):
                        saved=row['original_c']['before']['roots'][role]
                        counts['c_logical_'+name+'_end_at_guard_calls']+=saved['logical_offset']+saved['logical_bytes']==saved['description']['length']
                if group!='incorrect' and correct['admitted'] and correct['required_bytes']:
                    at=case['views'][1]['offset'];size=correct['required_bytes'];bits=case['nbits']%4294967296
                    stored=int.from_bytes(bytes.fromhex(correct['roots_after_hex'][1])[at:at+size],'little')
                    counts['stored_nonzero_padding_hia_calls']+=stored>>bits!=0
                    counts['stored_nonzero_padding_c_calls']+=called and stored>>bits!=0
            alias=not raw and correct['admitted'] and case['nbits']%4294967296!=0 and case['right']<correct['required_bytes']
            counts['readonly_alias_hia_calls']+=alias;counts['readonly_alias_c_calls']+=called and alias
            counts['exact_alias_hia_calls']+=alias and case['right']==0
            counts['partial_alias_hia_calls']+=alias and case['right']!=0
            counts['exact_alias_c_calls']+=called and alias and case['right']==0
            counts['partial_alias_c_calls']+=called and alias and case['right']!=0
            counts['maximum_correct_weight']=max(counts['maximum_correct_weight'],correct['weight'] or 0)
            counts['original_c_skips']+=not called
            counts['low32_count_carriers']+=case['nbits']>U32;counts['full64_right_carriers']+=case['right']>U32
            counts['group/'+group]+=1;hia_ops[operation]+=1;c_ops[operation]+=called
            if not called:counts['c_skip/'+('raw' if raw else row['c_projection'])]+=1
            if group=='persistent':
                if retained is not None:
                    counts['persistent_transitions']+=1;counts['persistent_caller_byte_assignments']+=len(case['caller_updates'])
                counts['retained_independent_c_destination_inputs']+=c_before[1]!=case['roots_hex'][1]
                retained=row;c_state=c_after
            if case['id'].startswith('byte-pairs/'):
                fields=case['id'].split('/');assert fields[1]==operation
                domain[operation].add(tuple(map(int,fields[2:])))
                counts['byte_pair_calls/'+operation]+=1
        assert observations.read()==events.read()==''
    for side in ('hia','original_c'):
        assert part[side+'_calls']==part[side+'_attempts']==part[side+'_returns']==counts[side+'_calls']
    for name in ('aligned_c_projection_calls','unaligned_hia_pair_calls','unaligned_hia_destination_calls',
                 'readonly_alias_hia_calls','readonly_alias_c_calls'):
        assert part[name]==counts[name]
    for name,group in (('persistent_calls','persistent'),('raw_pointer_calls','raw-pointer'),('incorrect_calls','incorrect')):
        counts[name]=counts['group/'+group];assert part[name]==counts[name]
    assert part['hia_by_operation']==dict(hia_ops) and part['c_by_operation']==dict(c_ops)
    if not protected:
        for pairs in domain.values():assert pairs=={(a,b) for a in range(256) for b in range(256)}
    return dict(part=identity(path),counts=dict(counts),hia_by_operation=dict(hia_ops),c_by_operation=dict(c_ops),
                actual_compiled_incorrect_variants=wrong,actual_byte_pair_cardinality={name:len(values) for name,values in domain.items()})

def check_reference(reference,root):
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==88 and reference['source_preflight']['file_count']==37
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    for key,value in dict(CONFIG_64BIT=1,CONFIG_ARCH_HAS_FAST_MULTIPLIER='undefined',generic_arch_hweight=True,
        byteorder='little',unsigned_int_bits=32,unsigned_long_bits=64,pointer_bits=64,maximum_bitmap_bytes=4096,
        maximum_readonly_pair_bytes=8192,admitted_nbits=[0,32768],caller_word_alignment=8,
        original_definition_bytes=2626,original_definitions=9,original_selected_bytes=4269,unchanged_regions=21).items():
        assert configuration[key]==value
    assert reference['signatures']=={name:dict(parameters=['ulong-pointer','const-ulong-pointer','const-ulong-pointer','unsigned-int32'],
                                            result='unsigned-int32') for name in C_EXPORTS.values()}
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-bitmap-weighted-binary-v1-linux-source-lock.json'
    assert preflight['lock']['sha256']=='88e9f92c5e70c2f8d3ccc617d2d6dfc1afde0d14c21ae03a3df8544ebede3d0a'
    assert len(preflight['files'])==37 and len(preflight['source_locks'])==2
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==21
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes()
        raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==4269
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'bitmap-weighted-binary-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-DCONFIG_64BIT=1','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER',
                '-fno-strict-aliasing','-fno-strict-overflow','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands'])==2
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes()
    check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))

def saved_readback(root,build_path,native_path,replay_path):
    build,native,replay=map(document,(build_path,native_path,replay_path))
    assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
    assert native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    assert build['hia_compiler_processes']==18 and build['native_prelink_calls']==len(build['builds'])==6
    assert len(build['source_inputs'])==127
    check_sources(build,root);check_artifacts(build);check_artifacts(native)
    sys.path.insert(0,str(root/'tests'))
    import linux_bitmap_weighted_binary_v1_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases():yield dict(group='protected',variant='correct',case=case)
            for case in catalog.raw_pointer_cases():yield dict(group='raw-pointer',variant='correct',case=case)
        else:
            for case in catalog.cases():yield dict(group='ordinary',variant='correct',case=case)
            for case in catalog.persistent_cases():yield dict(group='persistent',variant='correct',case=case)
            for name,source,case in catalog.variants((root/'src/linux_bitmap_weighted_binary_v1.hepta').read_text()):
                yield dict(group='incorrect',variant=name,case=case)
    details,bindings={},{}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for entry in item['artifacts'].values():bound(entry)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']=={name:dict(effects=14,parameters=[6,1,1,7]) for name in HIA_EXPORTS.values()} and len(item['stack'])==2
    assert len({row['file_sha256'] for row in bindings.values()})==6
    correct_source=(root/'src/linux_bitmap_weighted_binary_v1.hepta').read_bytes()
    assert sha(correct_source)=='4b6cb5353fc0d296d15f654c7c8e274190a06c7bfeb6733993f1222117bba252'
    assert bound(details['correct']['source']).read_bytes()==correct_source
    for name,text,_ in catalog.variants(correct_source.decode()):assert bound(details[name]['source']).read_bytes()==text.encode()
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert all(0<value<=65536 for entries in stacks.values() for value in entries.values())
    reference=document(bound(native['reference_report']));bindings['original_c']=check_reference(reference,root)
    counts,parts,wrong=Counter(),[],[];hia_ops=Counter();c_ops=Counter()
    for index,kind in enumerate(('ordinary','protected')):
        path=bound(native[kind+'_report']);part=document(path)
        assert part['source_inputs']==build['source_inputs'] and part['build_report']==native['build_report']
        assert part['reference_report']==native['reference_report'] and part['protected'] is (kind=='protected')
        expected_path=Path(native['output'])/('ordinary/report.json' if kind=='ordinary' else 'protected/observed/report.json')
        assert path==expected_path
        check_sources(part,root);check_artifacts(part)
        names=set(details)|{'original_c'} if kind=='ordinary' else {'correct','original_c'}
        assert set(part['libraries'])==names
        for name,library in part['libraries'].items():
            assert library['binding']==bindings[name]
            assert library['sealed_path'].startswith('/proc/self/fd/') and library['sealed_path'].rsplit('/',1)[1].isdigit()
            assert type(library['text_base']) is int and 0<library['text_base']<1<<64
            assert library['file']==(reference['library'] if name=='original_c' else details[name]['library'])
            assert library['exports']==sorted(C_EXPORTS.values() if name=='original_c' else HIA_EXPORTS.values())
        result=inspect_part(path,plans(kind=='protected'),bindings);parts.append(result)
        maximum=max(counts['maximum_correct_weight'],result['counts']['maximum_correct_weight'])
        counts.update(result['counts']);counts['maximum_correct_weight']=maximum
        hia_ops.update(result['hia_by_operation']);c_ops.update(result['c_by_operation'])
        wrong.extend(result['actual_compiled_incorrect_variants'])
        saved=replay['parts'][index];assert saved['status']=='PASS'
        assert all(result['counts'].get(key,0)==value for key,value in saved['counts'].items())
        assert saved['hia_by_operation']==result['hia_by_operation'] and saved['c_by_operation']==result['c_by_operation']
        assert len(saved['saved_observation_controls'])==(24 if index==0 else 6)
        assert saved['persistent_sequences']==(1 if index==0 else 0)
    assert counts['hia_calls']==134375 and counts['original_c_calls']==132655 and counts['ffi_events']==534060
    assert counts['group/ordinary']==134084 and counts['group/protected']==84 and counts['group/raw-pointer']==192
    assert counts['group/persistent']==10 and counts['persistent_transitions']==9 and counts['persistent_caller_byte_assignments']==2
    assert counts['maximum_correct_weight']==32768
    assert len(wrong)==counts['group/incorrect']==5
    assert native['hia_by_operation']==dict(hia_ops) and native['c_by_operation']==dict(c_ops)
    for side in ('hia','original_c'):
        assert native[side+'_calls']==native[side+'_attempts']==native[side+'_returns']==counts[side+'_calls']
    assert native['protected_hia_calls']==276 and native['protected_original_c_calls']==44
    assert native['subject_library_loads']==7 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
    for name in ('aligned_c_projection_calls','unaligned_hia_pair_calls','unaligned_hia_destination_calls',
                 'readonly_alias_hia_calls','readonly_alias_c_calls'):
        assert native[name]==counts[name]
    process=document(bound(native['protected_process']))
    assert Path(native['protected_process']['path'])==Path(native['output'])/'protected/process.json'
    assert process['exit']==0 and process['error'] is None and process['process_group_stopped'] is True
    assert process['timeout_seconds']==300 and process['report_path']==native['protected_report']['path']
    assert bound(process['stderr']).read_bytes()==b'' and document(bound(process['stdout']))['status']=='PASS'
    runtime_python=bound(part['runtime']['python'])
    assert part['runtime']['byteorder']=='little' and part['runtime']['platform']=='linux' and part['runtime']['machine']=='x86_64'
    assert all(part['runtime'][key]==8 for key in ('pointer_bytes','size_t_bytes','ulong_bytes')) and part['runtime']['int_bytes']==4
    assert process['argv']==[str(runtime_python),'-I','-S','-B',
        str(root/'tests/test_linux_bitmap_weighted_binary_v1_native.py'),'--protected',str(build_path),
        '--reference-report',native['reference_report']['path'],'--output',str(Path(native['output'])/'protected/observed')]
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['replayed_hia_calls']==134375 and replay['replayed_original_c_calls']==132655
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==18 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
    assert all(audit[key]==0 for key in ('new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'))
    bound(audit['decoder']);bound(audit['decoder_source'])
    assert audit['event_log']==replay['execution_audit_journal']
    assert [json.loads(line) for line in bound(audit['event_log']).read_text().splitlines()]==audit['static_decoder_events']
    decodes=Counter()
    for row in audit['static_decoder_events']:
        assert row['allowed'] is True and row['event']=='subprocess.Popen' and row['executable']==audit['decoder']
        assert row['cwd'] is None and row['environment'] is None and len(row['matching_subjects'])==1
        name=row['matching_subjects'][0];base,code=text_section(details[name]['library']['path'])
        assert row['text_base']==base and row['text_bytes']==len(code) and row['text_sha256']==sha(code)
        assert row['argv'][:-1]==[audit['decoder']['path'],'-D','-z','-w','-b','binary','-m','i386:x86-64','-M','intel',
                                  '--insn-width=16','--adjust-vma='+str(base)]
        assert Path(row['argv'][-1]).name=='text.bin' and Path(row['argv'][-1]).parent.name.startswith('hepta-boot-stack-')
        decodes[name]+=1
    assert decodes==Counter({name:3 for name in details})
    assert not denied
    return dict(schema='heptakernel.bitmap-weighted-binary-native-independent-readback.v1',status='PASS',
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=127,reference_source_inputs=88,complete_original_C_files=37,unchanged_original_C_regions=21,
        original_C_selected_bytes=4269,original_C_function_bytes=2626,original_C_functions=9,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=dict(counts),parts=parts,
        hia_by_operation=dict(hia_ops),c_by_operation=dict(c_ops),actual_compiled_incorrect_variants=wrong,stack_required_bytes=stacks,
        replay_static_decoders=dict(decodes),replay_rejected_attempts=0,
        saved_observation_controls=[part['saved_observation_controls'] for part in replay['parts']],
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        raw_C_pointer_calls=0,native_access_order_equivalence_claimed=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)

def archive_readback(root,destination,receipt):
    manifest=document(destination/'manifest.json');archive=destination/'raw-evidence.tar.xz'
    assert manifest['status']=='ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs']==127
    descriptor=document(destination/'archive-parts.json')
    assert descriptor['schema']=='heptakernel.exact-archive-parts.v1' and descriptor['archive_name']==archive.name
    assert len(descriptor['parts'])==3
    pieces=[];position=0
    for index,row in enumerate(descriptor['parts'],1):
        assert row['name']==f'raw-evidence.tar.xz.part{index:03d}' and row['offset']==position
        part=destination/row['name'];assert part.is_file() and not part.is_symlink()
        data=part.read_bytes();assert len(data)==row['bytes'] and sha(data)==row['sha256']
        pieces.append(data);position+=len(data)
    archive_bytes=b''.join(pieces)
    assert len(archive_bytes)==descriptor['archive_bytes']==manifest['archive']['bytes']==24166316
    assert sha(archive_bytes)==descriptor['archive_sha256']==manifest['archive']['sha256']=='deb61780be1e0bdc15d63eaed2937366413818a05dc5c5ab91aa4d2c27a1f3e3'
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
    assert manifest['qualified_campaign_c_compilations']==2 and manifest['separate_reference_preflight_c_compilations']==2
    assert manifest['preliminary_reference_is_campaign_proof'] is manifest['independent_preflight_is_native_qualification'] is False
    assert all(manifest[key]==0 for key in ('new_compiler_calls','new_subject_calls','new_original_c_calls','new_guest_executions'))
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    named_files={'retention/pack.py':Path('/home/agent/heptakernel-0095-weighted-retain.py'),
                 'retention/receipt.py':Path('/home/agent/heptakernel-0095-weighted-receipt.py')}
    names,logical_bytes,comparisons=set(),0,0
    with tarfile.open(fileobj=io.BytesIO(archive_bytes),mode='r:xz') as retained_archive:
        for member in retained_archive:
            assert member.isfile() and not member.linkname and not member.issparse()
            assert member.name not in names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
            names.add(member.name);raw=retained_archive.extractfile(member).read()
            assert dict(bytes=len(raw),mode=member.mode,sha256=sha(raw))==manifest['files'][member.name]
            logical_bytes+=len(raw);prefix,relative=member.name.split('/',1)
            original=named_files.get(member.name)
            if original is None and prefix in roots:original=roots[prefix]/relative
            assert original is not None,member.name
            assert original.read_bytes()==raw and original.stat().st_mode&0o777==member.mode
            comparisons+=1
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==973
    assert logical_bytes==manifest['logical_bytes']==124676649
    receipt['archive']=dict(path=str(archive),bytes=len(archive_bytes),sha256=sha(archive_bytes),
        published_parts=descriptor['parts'],assembled_in_memory=True,members=len(names),logical_bytes=logical_bytes,
        exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons)

def main():
    assert len(sys.argv)==6,'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root,build_path,native_path,replay_path,destination=[Path(value).resolve() for value in sys.argv[1:]]
    receipt=saved_readback(root,build_path,native_path,replay_path)
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['reader']=identity(__file__)
    receipt['command']=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        *map(str,(root,build_path,native_path,replay_path,destination))]
    output=destination/'independent-readback.json'
    output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=receipt['counts'],archive_members=receipt['archive']['members'],receipt=str(output)),sort_keys=True))

if __name__=='__main__':main()
