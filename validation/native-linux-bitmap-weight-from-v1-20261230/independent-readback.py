#!/usr/bin/env python3
"""Independent word-prefix population counts for original bitmap_weight_from."""
import copy,gzip,hashlib,json,struct,sys,tarfile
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
def prefix_population(data,end):
    result=0
    for offset in range(0,((end+63)//64)*8,8):
        word=int.from_bytes(data[offset:offset+8],'little')
        width=min(64,end-offset*8)
        assert len(data[offset:offset+8])==8 and 1<=width<=64
        result+=format(word,'064b')[-width:].count('1')
    return result
def expected(case,wrong=None):
    assert all(type(case[key]) is int and 0<=case[key]<=MASK for key in ('start','end'))
    roots=[bytes.fromhex(text) for text in case['roots_hex']]
    assert len(roots)==len(case['views'])==1
    view=case['views'][0]
    assert set(view)=={'root','offset','length'} and all(type(value) is int for value in view.values())
    assert view['root']==0 and 0<=view['offset']<=len(roots[0]) and 0<=view['length']<=len(roots[0])-view['offset']
    first=case['start'] if wrong=='raw-start' else case['start']%4294967296
    end=case['end'] if wrong=='raw-end' else case['end']%4294967296
    admitted=False;stage='capture-refusal';value=BAD
    if view['length']<=4096:
        if first>=end:admitted=True;stage='empty';value=0 if wrong=='empty-returns-zero' else end
        elif end>32768:stage='count-refusal'
        elif ((end+63)//64)*8>view['length']:stage='extent-refusal'
        else:
            admitted=True;stage='counted'
            data=roots[0][view['offset']:view['offset']+view['length']]
            upper=((end+63)//64)*64 if wrong=='counts-padding' else end
            lower=0 if wrong=='ignores-start' else first
            value=prefix_population(data,upper)-prefix_population(data,lower)
            if wrong=='returns-boolean':value=int(value>0)
    return dict(return_u64=value,admitted=admitted,stage=stage,roots_after_hex=list(case['roots_hex']),original_c_admitted=admitted)
def raw_expected(case):
    assert all(type(case[key]) is int and 0<=case[key]<=MASK for key in ('length','start','end'))
    first,end=case['start']%4294967296,case['end']%4294967296
    if case['length']>4096:value=BAD;stage='capture-refusal'
    elif first>=end:value=end;stage='empty'
    elif end>32768:value=BAD;stage='count-refusal'
    else:
        assert ((end+63)//64)*8>case['length'];value=BAD;stage='extent-refusal'
    assert value==case['expected_return']
    return dict(return_u64=value,admitted=value!=BAD,stage=stage,roots_after_hex=[],original_c_admitted=False)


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
    assert exported == {'oracle_bitmap_weight_from'}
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

def check_continuation(before, previous_after, updates):
    expected_memory = copy.deepcopy(previous_after)
    for update in updates:
        target = expected_memory['roots'][update['root']]
        assert target['role'] == update['root'] and 0 <= update['offset'] < target['logical_bytes']
        raw = bytearray.fromhex(target['complete_hex'])
        raw[target['description']['offset'] + target['logical_offset'] + update['offset']] = update['value']
        target['complete_hex'] = raw.hex()
    assert before == expected_memory

HIA_EXPORT='native_linux_bitmap_weight_from64_v1'
C_EXPORT='oracle_bitmap_weight_from'
def check_memory(memory,case,logical_roots,generation,protected,c_side,raw=False):
    assert set(memory)=={'allocation_index','c_reference','raw_null','roots'}
    assert type(memory['allocation_index']) is int and memory['allocation_index']==generation
    assert memory['c_reference'] is c_side and memory['raw_null'] is raw
    assert len(memory['roots'])==len(logical_roots)==(0 if raw else 1)
    addresses,spans={},[]
    for role,(saved,encoded) in enumerate(zip(memory['roots'],logical_roots,strict=True)):
        logical=bytes.fromhex(encoded);desc=saved['description']
        assert set(saved)=={'role','description','logical_offset','logical_bytes','complete_hex'}
        assert type(saved['role']) is int and saved['role']==role==0
        assert type(saved['logical_bytes']) is int and saved['logical_bytes']==len(logical)
        assert logical.hex()==encoded
        assert set(desc)=={'base','body_address','offset','length','bytes','protected','readonly_mapping','exact_root_end_prot_none'}
        assert all(type(desc[key]) is int for key in ('base','body_address','offset','length','bytes'))
        extra=7 if c_side else 0;length=len(logical)+extra
        offset=64+(generation*3)%16;size=offset+length+64
        if protected:
            size=((length+64+4095)//4096)*4096;offset=size-length
            assert desc['base']%4096==0
        base=desc['base'];body=base+offset
        assert 0<base<base+size<1<<64
        assert desc['bytes']==size and desc['offset']==offset and desc['length']==length and desc['body_address']==body
        assert desc['protected'] is protected and desc['exact_root_end_prot_none'] is protected
        assert desc['readonly_mapping'] is protected
        pad=(-body-case['views'][0]['offset'])%8 if c_side else 0
        assert type(saved['logical_offset']) is int and saved['logical_offset']==pad
        complete=bytes([0x91])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected:complete+=bytes([0xB1])*64
        assert saved['complete_hex']==complete.hex() and len(complete)==size
        addresses[role]=body+pad;spans.append((base,base+size))
    return addresses,spans
def arguments(case,addresses,c_side=False,raw=False):
    if raw:
        assert not c_side and not addresses
        return [0,case['length'],case['start'],case['end']]
    pointer=addresses[0]+case['views'][0]['offset']
    if c_side:
        assert pointer%8==0
        return [pointer,case['start']%4294967296,case['end']%4294967296]
    return [pointer,case['views'][0]['length'],case['start'],case['end']]
def inspect_part(path,plans,bindings):
    part=document(path);assert part['status']=='PASS'
    protected=part['protected'];assert type(protected) is bool
    counts=Counter();stages=Counter();retained=None;generation=None;wrong=[];domain=set();large_empty=set()
    output=Path(part['output'])
    assert bound(part['observations'])==output/'observations.jsonl.gz'
    assert bound(part['events'])==output/'events.jsonl'
    with gzip.open(output/'observations.jsonl.gz','rt') as observations,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            row=json.loads(next(observations));case=spec['case'];group=spec['group'];raw=group=='raw-pointer'
            assert set(row)=={'index','spec','hia','original_c','c_projection'}
            assert type(row['index']) is int and row['index']==index and row['spec']==spec
            correct=raw_expected(case) if raw else expected(case)
            if raw:correct['stage']='raw-no-access'
            wanted=expected(case,spec['variant']) if group=='incorrect' else correct
            before=[] if raw else case['roots_hex']
            if group=='incorrect':
                assert wanted['return_u64']!=correct['return_u64']
                wrong.append(dict(variant=spec['variant'],correct_return=correct['return_u64'],actual_return=wanted['return_u64']))
            if group=='persistent' and retained is None:generation=index
            allocated=generation if group=='persistent' else index
            if raw:assert row['original_c'] is row['c_projection'] is None
            spans={}
            for side in ('hia','original_c'):
                c_side=side=='original_c';observed=row[side]
                if raw and c_side:assert observed is None;continue
                assert set(observed)=={'called','argv','before','after','value','library_before','library_after'}
                called=correct['original_c_admitted'] if c_side else True
                assert observed['called'] is called
                assert observed['library_before']==observed['library_after']==bindings['original_c' if c_side else spec['variant']]
                after=(correct['roots_after_hex'] if called else before) if c_side else wanted['roots_after_hex']
                assert after==before
                addresses,spans[side]=check_memory(observed['before'],case,before,allocated,protected,c_side,raw)
                after_addresses,after_spans=check_memory(observed['after'],case,after,allocated,protected,c_side,raw)
                assert observed['before']==observed['after'] and addresses==after_addresses and spans[side]==after_spans
                argv=arguments(case,addresses,c_side,raw)
                assert type(observed['argv']) is list and observed['argv']==argv
                assert all(type(value) is int and 0<=value<=MASK for value in argv)
                result=(correct['return_u64'] if called else None) if c_side else wanted['return_u64']
                if result is None:assert observed['value'] is None
                else:assert type(observed['value']) is int and 0<=observed['value']<=MASK and observed['value']==result
                if called:
                    entry=C_EXPORT if c_side else HIA_EXPORT
                    assert json.loads(next(events))==dict(index=index,side=side,event='attempt',entry=entry,argv=argv)
                    assert json.loads(next(events))==dict(index=index,side=side,event='return',entry=entry,value=result)
                    counts[side+'_calls']+=1;counts['ffi_events']+=2
                if group=='persistent' and retained is not None:
                    check_continuation(observed['before'],retained[side]['after'],case['caller_updates'])
            called=not raw and row['original_c']['called']
            if not raw:
                assert all(end<=other or other_end<=start for start,end in spans['hia'] for other,other_end in spans['original_c'])
                projection='aligned-c-projection' if row['hia']['argv'][0]%8 else 'equally-aligned-disjoint-copy'
                assert row['c_projection']==projection and row['original_c']['argv'][0]%8==0
                counts['unaligned_hia_map_calls']+=row['hia']['argv'][0]%8!=0
                counts['aligned_c_projection_calls']+=called and projection=='aligned-c-projection'
                if called:
                    counts['original_c_empty_calls']+=correct['stage']=='empty'
                    counts['original_c_counted_calls']+=correct['stage']=='counted'
                    if group!='incorrect':
                        assert row['hia']['value']==row['original_c']['value'];counts['actual_C_and_HIA_return_comparisons']+=1
                        if correct['stage']=='empty' and row['hia']['value']>32768:large_empty.add(row['hia']['value'])
                    if protected:
                        saved=row['original_c']['before']['roots'][0]
                        counts['c_logical_bitmap_end_at_guard_calls']+=saved['logical_offset']+saved['logical_bytes']==saved['description']['length']
            counts['original_c_skips']+=not called
            counts['low32_start_carriers']+=case['start']>U32;counts['low32_end_carriers']+=case['end']>U32
            counts['group/'+group]+=1;stages[correct['stage']]+=1
            if group=='persistent':
                if retained is not None:
                    counts['persistent_transitions']+=1;counts['persistent_caller_byte_assignments']+=len(case['caller_updates'])
                retained=row
            if case['id'].startswith('byte-domain/'):domain.add(tuple(map(int,case['id'].split('/')[1:])))
        assert observations.read()==events.read()==''
    for side in ('hia','original_c'):
        assert part[side+'_calls']==part[side+'_attempts']==part[side+'_returns']==counts[side+'_calls']
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','original_c_empty_calls','original_c_counted_calls'):
        assert part[name]==counts[name]
    for name,group in (('persistent_calls','persistent'),('raw_pointer_calls','raw-pointer'),('incorrect_calls','incorrect')):
        counts[name]=counts['group/'+group];assert part[name]==counts[name]
    if not protected:
        assert domain=={(byte,first,last) for byte in range(256) for first in range(9) for last in range(9)}
        assert {32769,1<<31,U32}<=large_empty
    return dict(part=identity(path),counts=dict(counts),correct_model_stages=dict(stages),
                actual_compiled_incorrect_variants=wrong,actual_byte_interval_cardinality=len(domain),
                actual_large_empty_returns=sorted(large_empty))


def check_reference(reference,root):
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==92 and reference['source_preflight']['file_count']==41
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    for key,value in dict(CONFIG_64BIT=1,CONFIG_ARCH_HAS_FAST_MULTIPLIER='undefined',generic_arch_hweight=True,
        CONFIG_TRACE_BRANCH_PROFILING='undefined',CONFIG_PROFILE_ALL_BRANCHES='undefined',__CHECKER__='undefined',
        byteorder='little',unsigned_int_bits=32,unsigned_long_bits=64,pointer_bits=64,maximum_bitmap_bytes=4096,
        nonempty_end_max=32768,caller_word_alignment=8,original_inputs_readonly=True,original_definition_bytes=2385,
        original_definitions=8,original_selected_bytes=8490,unchanged_regions=34).items():
        assert configuration[key]==value
    assert reference['signatures']=={C_EXPORT:dict(parameters=['const-ulong-pointer','unsigned-int32','unsigned-int32'],result='unsigned-long64')}

    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-bitmap-weight-from-v1-linux-source-lock.json'
    assert preflight['lock']['sha256']=='f8bc84c2866e63dfd1b2348b164c7df4adbd70cc4ce50fb49b1f1449b766e86b'
    assert len(preflight['files'])==41 and len(preflight['source_locks'])==2
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==34
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes()
        raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==8490
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'bitmap-weight-from-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-DCONFIG_64BIT=1','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER','-UCONFIG_TRACE_BRANCH_PROFILING','-UCONFIG_PROFILE_ALL_BRANCHES','-fno-strict-aliasing','-fno-strict-overflow',
                '-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands'])==2
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes()
    check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))

def failed_build_readback(path,root):
    report=document(path);output=Path(report['output'])
    assert report['status']=='FAIL' and report['subject_calls']==report['guest_executions']==0
    assert report['hia_compiler_processes']==18 and report['native_prelink_calls']==len(report['builds'])==6
    assert len(report['source_inputs'])==130
    for name,row in report['source_inputs'].items():
        snapshot=output/'source-inputs'/name;raw=snapshot.read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    attempts=list(output.rglob('subject.compile-*.stdout'))+list(output.rglob('gate.stdout'))
    assert len(attempts)==19
    failure=output/'returns-boolean/report.json';failed=document(failure)
    assert failed['status']=='FAIL' and failed['subject_calls']==failed['guest_executions']==0
    assert failed['error']=="AssertionError(('subject', 2, b''))"
    for suffix in ('stdout','stderr'):
        assert (output/('returns-boolean/objects/subject.compile-0.'+suffix)).read_bytes()==b''
    source=(root/'src/linux_bitmap_weight_from_v1.hepta').read_bytes()
    assert (output/'source-inputs/src/linux_bitmap_weight_from_v1.hepta').read_bytes()==source
    old_catalog=(output/'source-inputs/tests/linux_bitmap_weight_from_v1_cases.py').read_bytes()
    assert sha(old_catalog)=='6b29eed985a93f15de578acbf34d14c0fe4db2f295adb8e9023c7c864506cabe'
    assert old_catalog!=(root/'tests/linux_bitmap_weight_from_v1_cases.py').read_bytes()
    old_wrong=bound(failed['source']).read_text()
    assert 'boolean_sum:u64 = int.cast(nonzero) {"mode":"wrap"}' in old_wrong
    assert 'finished(boolean_sum)' in old_wrong and 'block boolean_finish' not in old_wrong
    return dict(report=identity(path),status='FAIL',completed_compilers=18,attempted_compilers=19,
                successful_gates=6,failed_compiler_exit=2,failed_stdout_bytes=0,failed_stderr_bytes=0,
                subject_calls=0,scope='Historical diagnostic build only; not final qualification.')

def saved_readback(root,build_path,native_path,replay_path):
    build,native,replay=map(document,(build_path,native_path,replay_path))
    assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
    assert native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    assert build['hia_compiler_processes']==21 and build['native_prelink_calls']==len(build['builds'])==7
    assert len(build['source_inputs'])==130
    check_sources(build,root);check_artifacts(build);check_artifacts(native)
    sys.path.insert(0,str(root/'tests'))
    import linux_bitmap_weight_from_v1_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases():yield dict(group='protected',variant='correct',case=case)
            for case in catalog.raw_pointer_cases():yield dict(group='raw-pointer',variant='correct',case=case)
        else:
            for case in catalog.cases():yield dict(group='ordinary',variant='correct',case=case)
            for case in catalog.persistent_cases():yield dict(group='persistent',variant='correct',case=case)
            for name,source,case in catalog.variants((root/'src/linux_bitmap_weight_from_v1.hepta').read_text()):
                yield dict(group='incorrect',variant=name,case=case)
    details,bindings={},{}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for entry in item['artifacts'].values():bound(entry)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']=={HIA_EXPORT:dict(effects=10,parameters=[6,1,1])} and len(item['stack'])==1
    assert len({row['file_sha256'] for row in bindings.values()})==7
    correct_source=(root/'src/linux_bitmap_weight_from_v1.hepta').read_bytes()
    assert sha(correct_source)=='372c288ee956d0230bf9671050928cbc957f457bac6a45c51762f92936c83e33'
    assert bound(details['correct']['source']).read_bytes()==correct_source
    for name,text,_ in catalog.variants(correct_source.decode()):assert bound(details[name]['source']).read_bytes()==text.encode()
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert max(value for entries in stacks.values() for value in entries.values())==8992<65536
    reference=document(bound(native['reference_report']));bindings['original_c']=check_reference(reference,root)
    counts,parts,wrong=Counter(),[],[]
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
            assert library['exports']==[C_EXPORT if name=='original_c' else HIA_EXPORT]
        result=inspect_part(path,plans(kind=='protected'),bindings);parts.append(result)
        counts.update(result['counts']);wrong.extend(result['actual_compiled_incorrect_variants'])
        saved=replay['parts'][index];assert saved['status']=='PASS'
        assert all(result['counts'].get(key,0)==value for key,value in saved['counts'].items())
        assert saved['correct_model_stages']==result['correct_model_stages']
        assert len(saved['saved_observation_controls'])==(19 if index==0 else 4)
        assert saved['persistent_sequences']==(1 if index==0 else 0)
    assert counts['hia_calls']==25612 and counts['original_c_calls']==24991 and counts['ffi_events']==101206
    assert counts['group/ordinary']==25264 and counts['group/protected']==84 and counts['group/raw-pointer']==248
    assert counts['group/persistent']==10 and counts['persistent_transitions']==9 and counts['persistent_caller_byte_assignments']==9
    assert counts['original_c_empty_calls']==12891 and counts['original_c_counted_calls']==12100
    assert counts['c_logical_bitmap_end_at_guard_calls']==43
    assert len(wrong)==counts['group/incorrect']==6
    for side in ('hia','original_c'):
        assert native[side+'_calls']==native[side+'_attempts']==native[side+'_returns']==counts[side+'_calls']
    assert native['protected_hia_calls']==332 and native['protected_original_c_calls']==57
    assert native['subject_library_loads']==8 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','original_c_empty_calls','original_c_counted_calls'):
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
        str(root/'tests/test_linux_bitmap_weight_from_v1_native.py'),'--protected',str(build_path),
        '--reference-report',native['reference_report']['path'],'--output',str(Path(native['output'])/'protected/observed')]
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['replayed_hia_calls']==25612 and replay['replayed_original_c_calls']==24991
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==21 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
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
    return dict(schema='heptakernel.bitmap-weight-from-native-independent-readback.v1',status='PASS',
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=130,reference_source_inputs=92,complete_original_C_files=41,unchanged_original_C_regions=34,
        original_C_selected_bytes=8490,original_C_function_bytes=2385,original_C_functions=8,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=dict(counts),parts=parts,
        actual_compiled_incorrect_variants=wrong,stack_required_bytes=stacks,
        replay_static_decoders=dict(decodes),replay_rejected_attempts=0,
        saved_observation_controls=[part['saved_observation_controls'] for part in replay['parts']],
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        raw_C_pointer_calls=0,native_access_order_equivalence_claimed=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)

def archive_readback(root,destination,receipt):
    manifest=document(destination/'manifest.json');archive=destination/'raw-evidence.tar.xz'
    assert manifest['status']=='ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs']==130
    assert archive.stat().st_size==manifest['archive']['bytes']==5442004
    assert identity(archive)['sha256']==manifest['archive']['sha256']=='f56f5fc2fa34155a2c16dce82d488b7bdb6f359af0eabbcda331458f8ffdd792'
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
    failed=failed_build_readback(Path(manifest['original_roots']['failed_build'])/'report.json',root)
    assert manifest['historical_failed_hia_compiler_attempts']==failed['attempted_compilers']==19
    assert manifest['historical_failed_hia_compiler_processes']==1
    assert manifest['historical_successful_hia_compiler_processes']==18
    assert manifest['historical_successful_gate_calls']==6
    assert manifest['qualified_hia_compiler_processes']==21 and manifest['qualified_gate_calls']==7
    assert manifest['historical_failed_build_is_qualification'] is False
    assert manifest['total_retained_hia_compiler_attempts']==40 and manifest['total_retained_gate_calls']==13
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    named_files={'retention/pack.py':Path('/home/agent/heptakernel-0095-weight-from-retain.py')}
    names,logical_bytes,comparisons=set(),0,0
    with tarfile.open(archive,'r:xz') as retained_archive:
        for member in retained_archive:
            assert member.isfile() and member.name not in names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
            names.add(member.name);raw=retained_archive.extractfile(member).read()
            assert dict(bytes=len(raw),mode=member.mode,sha256=sha(raw))==manifest['files'][member.name]
            logical_bytes+=len(raw);prefix,relative=member.name.split('/',1)
            original=named_files.get(member.name)
            if original is None and prefix in roots:original=roots[prefix]/relative
            assert original is not None,member.name
            assert original.read_bytes()==raw and original.stat().st_mode&0o777==member.mode
            comparisons+=1
    assert names==set(manifest['files']) and len(names)==manifest['members']==1277
    assert logical_bytes==manifest['logical_bytes']==46049248 and comparisons==1277
    receipt['historical_failed_build']=failed
    receipt['archive']=dict(identity(archive),members=len(names),logical_bytes=logical_bytes,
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
