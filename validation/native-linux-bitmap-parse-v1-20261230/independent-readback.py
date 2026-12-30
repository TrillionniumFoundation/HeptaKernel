#!/usr/bin/env python3
"""Independent saved-parser reader using suffix grammar and original word masks."""
import copy, gzip, hashlib, json, re, struct, sys, tarfile
from collections import Counter
from pathlib import Path

MASK=(1<<64)-1
U32=(1<<32)-1
MAX_EXTENT=(1<<63)-1
BAD=(-22)&MASK
OVERFLOW=(-75)&MASK
SEPARATORS={9,10,11,12,13,32,44,160}
HEX_SUFFIX=re.compile(rb'[0-9a-fA-F]{1,8}$')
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

def metadata(text_length,map_length,raw_bits):
    assert all(type(value) is int and 0<=value<=MASK for value in (text_length,map_length,raw_bits))
    bits=raw_bits&U32
    return text_length<=MAX_EXTENT and map_length<=4096 and bits<=32768 and ((bits+63)//64)*8<=map_length

def nibble(byte):
    if 48<=byte<=57:return byte-48
    if 65<=byte<=70:return byte-55
    if 97<=byte<=102:return byte-87
    return None

def expected(case,wrong=None):
    assert all(type(case[key]) is int and 0<=case[key]<=MASK for key in ('buflen','nmaskbits'))
    roots=[bytes.fromhex(raw) for raw in case['roots_hex']];assert len(roots)==len(case['views'])==2
    for index,view in enumerate(case['views']):
        assert set(view)=={'root','offset','length'} and view['root']==index
        assert all(type(value) is int for value in view.values())
        assert 0<=view['offset']<=len(roots[index]) and 0<=view['length']<=len(roots[index])-view['offset']
    text,map_view=case['views']; state=bytearray(roots[1]);parsed=0;source_end=None;admitted=False
    bits=case['nmaskbits'] if wrong=='keeps-raw-nmaskbits' else case['nmaskbits']&U32
    count=case['buflen']&U32
    def finish(status,stage):
        return dict(status=status,roots_after_hex=[roots[0].hex(),state.hex()],parsed_chunks=parsed,
                    source_end=source_end,stage=stage,original_c_admitted=admitted)
    if not metadata(text['length'],map_view['length'],case['nmaskbits']) or bits>32768:
        return finish(BAD,'metadata-refusal')
    captured=roots[0][text['offset']:text['offset']+min(count,text['length'])]
    for position,byte in enumerate(captured):
        if byte in (0,10):source_end=position;break
    if source_end is None:
        if count>text['length']:return finish(BAD,'source-refusal')
        source_end=count
    admitted=True;cursor=source_end;limit=(bits+31)//32
    separators=(SEPARATORS-{160})|{255} if wrong=='ascii-space-only' else SEPARATORS
    while True:
        while cursor and captured[cursor-1] in separators:cursor-=1
        if cursor==0:break
        if parsed==limit:return finish(OVERFLOW,'chunk-overflow')
        matched=HEX_SUFFIX.search(captured[:cursor])
        if matched is None:return finish(BAD,'invalid-digit')
        token=matched.group();left=matched.start()
        if left and captured[left-1] not in separators:
            if len(token)<8:return finish(BAD,'invalid-digit')
            if nibble(captured[left-1]) is not None:return finish(OVERFLOW,'ninth-hex-overflow')
            if wrong=='rejects-ninth-nonhex':return finish(BAD,'invalid-ninth')
            left-=1
        value=sum(nibble(byte)*(16**index) for index,byte in enumerate(reversed(token)))
        assert 0<=value<=U32
        at=map_view['offset']+(0 if wrong=='overwrites-first-chunk' else parsed*4)
        assert at+4<=map_view['offset']+map_view['length']
        state[at:at+4]=value.to_bytes(4,'little');parsed+=1;cursor=left
    written=32*parsed
    if written<bits:
        if wrong!='skips-tail-clear':
            first=written//64;last=(bits-1)//64
            for word in range(first,last+1):
                low=max(written-64*word,0);high=min(bits-64*word,64)
                clearing=((1<<high)-1)^((1<<low)-1)
                at=map_view['offset']+word*8
                assert at+8<=map_view['offset']+map_view['length']
                old=int.from_bytes(state[at:at+8],'little')
                state[at:at+8]=(old&(~clearing&MASK)).to_bytes(8,'little')
    elif wrong!='ignores-final-high-bits':
        for bit in range(bits,written):
            if state[map_view['offset']+bit//8]&(1<<(bit%8)):
                return finish(OVERFLOW,'high-bit-overflow')
    return finish(0,'success')

def raw_expected(case):
    admitted=metadata(case['text_length'],case['map_length'],case['nmaskbits'])
    count=case['buflen']&U32;bits=case['nmaskbits']&U32
    if not admitted:status=BAD
    elif count:
        assert case['text_length']==0
        status=BAD
    else:
        assert bits==0
        status=0
    assert status==case['expected_status']
    return dict(status=status,roots_after_hex=[],parsed_chunks=0,source_end=None,stage='raw-no-access',original_c_admitted=False)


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
    assert exported == {'oracle_bitmap_parse'}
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

HIA_EXPORT = 'native_linux_bitmap_parse64_v1'
C_EXPORT = 'oracle_bitmap_parse'

def check_memory(memory,case,logical_roots,generation,protected,c_side,raw=False):
    assert set(memory)=={'allocation_index','c_reference','raw_null','roots'}
    assert type(memory['allocation_index']) is int and memory['allocation_index']==generation
    assert memory['c_reference'] is c_side and memory['raw_null'] is raw
    assert len(memory['roots'])==len(logical_roots)==(0 if raw else 2)
    addresses,spans={},[]
    for role,(saved,encoded) in enumerate(zip(memory['roots'],logical_roots,strict=True)):
        logical=bytes.fromhex(encoded);desc=saved['description']
        assert set(saved)=={'role','description','logical_offset','logical_bytes','complete_hex'}
        assert saved['role']==role and type(saved['role']) is int
        assert saved['logical_bytes']==len(logical) and type(saved['logical_bytes']) is int
        assert logical.hex()==encoded
        assert set(desc)=={'base','body_address','offset','length','bytes','protected','readonly_mapping','exact_root_end_prot_none'}
        assert all(type(desc[key]) is int for key in ('base','body_address','offset','length','bytes'))
        extra=(1 if role==0 else 7) if c_side else 0
        length=len(logical)+extra
        offset=64+(generation*3+role*5)%16
        size=offset+length+64
        if protected:
            size=((length+64+4095)//4096)*4096;offset=size-length
            assert desc['base']%4096==0
        base=desc['base'];body=base+offset
        assert 0<base<base+size<1<<64
        assert desc['bytes']==size and desc['offset']==offset and desc['length']==length and desc['body_address']==body
        assert desc['protected'] is protected and desc['exact_root_end_prot_none'] is protected
        assert desc['readonly_mapping'] is (protected and role==0)
        pad=(1 if role==0 else (-body-case['views'][1]['offset'])%8) if c_side else 0
        assert type(saved['logical_offset']) is int and saved['logical_offset']==pad
        complete=bytes([0x91+role])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected:complete+=bytes([0xB1+role])*64
        assert saved['complete_hex']==complete.hex() and len(complete)==size
        assert all(base+size<=other or end<=base for other,end in spans)
        addresses[role]=body+pad;spans.append((base,base+size))
    return addresses,spans

def arguments(case,addresses,c_side=False,raw=False):
    if raw:
        assert not c_side and not addresses
        return [0,case['text_length'],0,case['map_length'],case['buflen'],case['nmaskbits']]
    text=addresses[0]+case['views'][0]['offset'];bitmap=addresses[1]+case['views'][1]['offset']
    if c_side:
        assert bitmap%8==0
        bits=case['nmaskbits']&U32
        return [text,case['buflen']&U32,bitmap,bits if bits<1<<31 else bits-(1<<32)]
    return [text,case['views'][0]['length'],bitmap,case['views'][1]['length'],case['buflen'],case['nmaskbits']]

def inspect_part(path,plans,bindings):
    part=document(path);assert part['status']=='PASS'
    protected=part['protected'];assert type(protected) is bool
    counts=Counter();stages=Counter();retained=None;generation=None;wrong=[];domain=set()
    output=Path(part['output'])
    assert bound(part['observations'])==output/'observations.jsonl.gz'
    assert bound(part['events'])==output/'events.jsonl'
    with gzip.open(output/'observations.jsonl.gz','rt') as observations,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            row=json.loads(next(observations));case=spec['case'];group=spec['group'];raw=group=='raw-pointer'
            assert set(row)=={'index','spec','hia','original_c','c_projection'}
            assert type(row['index']) is int and row['index']==index and row['spec']==spec
            correct=raw_expected(case) if raw else expected(case)
            wanted=expected(case,spec['variant']) if group=='incorrect' else correct
            before=[] if raw else case['roots_hex']
            if group=='incorrect':
                assert (wanted['status'],wanted['roots_after_hex'])!=(correct['status'],correct['roots_after_hex'])
                wrong.append(dict(variant=spec['variant'],correct_status=correct['status'],actual_status=wanted['status'],
                                  correct_roots=correct['roots_after_hex'],actual_roots=wanted['roots_after_hex']))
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
                addresses,spans[side]=check_memory(observed['before'],case,before,allocated,protected,c_side,raw)
                after_addresses,after_spans=check_memory(observed['after'],case,after,allocated,protected,c_side,raw)
                assert addresses==after_addresses and spans[side]==after_spans
                argv=arguments(case,addresses,c_side,raw)
                assert type(observed['argv']) is list and observed['argv']==argv and all(type(v) is int for v in argv)
                if c_side:
                    if called:
                        result=correct['status'] if correct['status']<1<<63 else correct['status']-(1<<64)
                        assert type(observed['value']) is int and -(1<<31)<=observed['value']<1<<31
                        assert observed['value']==result
                    else:
                        result=None;assert observed['value'] is None
                else:
                    result=wanted['status']
                    assert all(0<=v<=MASK for v in argv) and type(observed['value']) is int and 0<=observed['value']<=MASK
                    assert observed['value']==result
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
                projection='aligned-c-projection' if row['hia']['argv'][2]%8 else 'equally-aligned-disjoint-copy'
                assert row['c_projection']==projection and row['original_c']['argv'][2]%8==0
                counts['unaligned_hia_map_calls']+=row['hia']['argv'][2]%8!=0
                counts['aligned_c_projection_calls']+=called and projection=='aligned-c-projection'
                if called:
                    counts['original_c_prefix_calls']+=1
                    counts['original_c_error_calls']+=row['original_c']['value']!=0
                    counts['original_c_partial_error_calls']+=row['original_c']['value']!=0 and correct['roots_after_hex']!=before
                    if group!='incorrect':
                        assert row['hia']['value']==(row['original_c']['value']&MASK)
                        counts['actual_C_and_HIA_status_comparisons']+=1
                    if protected:
                        for role,name in ((0,'text'),(1,'bitmap')):
                            saved=row['original_c']['before']['roots'][role]
                            tail=saved['description']['length']-saved['logical_offset']-saved['logical_bytes']
                            counts['c_logical_'+name+'_end_at_guard_calls']+=tail==0
            counts['original_c_skips']+=not called
            counts['low32_buflen_carriers']+=case['buflen']>U32
            counts['low32_nmaskbits_carriers']+=case['nmaskbits']>U32
            counts['group/'+group]+=1;stages[correct['stage']]+=1
            if group=='persistent':
                if retained is not None:
                    counts['persistent_transitions']+=1
                    counts['persistent_caller_byte_assignments']+=len(case['caller_updates'])
                retained=row
            if case['id'].startswith('byte-domain/'):
                byte,position,bits=map(int,case['id'].split('/')[1:]);domain.add((byte,position,bits))
        assert observations.read()==events.read()==''
    for side in ('hia','original_c'):
        assert part[side+'_calls']==part[side+'_attempts']==part[side+'_returns']==counts[side+'_calls']
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','original_c_error_calls','original_c_partial_error_calls'):
        assert part[name]==counts[name]
    for name,group in (('persistent_calls','persistent'),('raw_pointer_calls','raw-pointer'),('incorrect_calls','incorrect')):
        counts[name]=counts['group/'+group];assert part[name]==counts[name]
    if not protected:
        assert domain=={(byte,position,bits) for byte in range(256) for position in range(5) for bits in (1,32,64)}
    return dict(part=identity(path),counts=dict(counts),correct_model_stages=dict(stages),
                actual_compiled_incorrect_variants=wrong,actual_byte_domain_cardinality=len(domain))

def check_reference(reference,root):
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==87 and reference['source_preflight']['file_count']==33
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    for key,value in dict(CONFIG_64BIT=1,__BIG_ENDIAN='undefined',__LITTLE_ENDIAN='defined',admitted_nmaskbits=[0,32768],
        branch_profiling=False,byteorder='little',caller_bitmap_alignment=8,ctype_space_0xa0=True,
        generic_non_atomic_bitops=True,int_bits=32,maximum_destination_bytes=4096,ninth_nonhex_consumption_preserved=True,
        original_data_tables=1,original_definition_bytes=4575,original_definitions=16,original_selected_bytes=17866,
        strict_aliasing=False,strict_aliasing_flag='-fno-strict-aliasing',strict_overflow=False,
        strict_overflow_flag='-fno-strict-overflow',unchanged_regions=84,unsigned_int_bits=32,unsigned_long_bits=64).items():
        assert configuration[key]==value
    assert reference['signatures']=={C_EXPORT:dict(parameters=['const-char-pointer','unsigned-int32','ulong-pointer','signed-int32'],result='signed-int32')}
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-bitmap-parse-v1-linux-source-lock.json'
    assert preflight['lock']['sha256']=='c5a6f2d896034f402005c8c63ef8064f011fdf7c1b8a5f98f829a81c0bcf6851'
    assert len(preflight['files'])==33 and len(preflight['source_locks'])==8
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==84
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes()
        raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==17866
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'bitmap-parse-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-DCONFIG_64BIT=1','-fno-strict-aliasing','-fno-strict-overflow',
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
    # The failed build never reached final artifact-inventory persistence.
    # Its complete tree is instead checked against the retention manifest below.
    for name,row in report['source_inputs'].items():
        snapshot=output/'source-inputs'/name
        saved=snapshot.read_bytes()
        assert len(saved)==row['bytes'] and sha(saved)==row['sha256']
    attempts=list(output.rglob('subject.compile-*.stdout'))+list(output.rglob('gate.stdout'))
    assert len(attempts)==19
    failure=output/'skips-tail-clear/report.json';failed=document(failure)
    assert failed['status']=='FAIL' and failed['subject_calls']==0
    assert failed['error']=="AssertionError(('subject', 2, b''))"
    for suffix in ('stdout','stderr'):
        assert (output/('skips-tail-clear/objects/subject.compile-0.'+suffix)).read_bytes()==b''
    before=(root/'src/linux_bitmap_parse_v1.hepta').read_text()
    old='  branch needs_clear clear_tail(finish_map,parsed_bits,finish_bits) check_padding(finish_bits,finish_last)'
    assert before.count(old)==1
    old_wrong=bound(failed['source']).read_text()
    assert old_wrong==before.replace(old,'  branch needs_clear success() check_padding(finish_bits,finish_last)',1)
    return dict(report=identity(path),status='FAIL',completed_compilers=18,attempted_compilers=19,
                successful_gates=6,failed_compiler_exit=2,failed_stdout_bytes=0,failed_stderr_bytes=0,
                subject_calls=0,scope='Failed diagnostic build retained separately; not counted as final qualification.')

def main():
    assert len(sys.argv)==6,'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root,build_path,native_path,replay_path,destination=[Path(value).resolve() for value in sys.argv[1:]]
    build,native,replay=map(document,(build_path,native_path,replay_path))
    assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
    assert native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    assert build['hia_compiler_processes']==21 and build['native_prelink_calls']==len(build['builds'])==7
    assert len(build['source_inputs'])==127
    check_sources(build,root);check_artifacts(build);check_artifacts(native)
    sys.path.insert(0,str(root/'tests'))
    import linux_bitmap_parse_v1_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases():yield dict(group='protected',variant='correct',case=case)
            for case in catalog.raw_pointer_cases():yield dict(group='raw-pointer',variant='correct',case=case)
        else:
            for case in catalog.cases():yield dict(group='ordinary',variant='correct',case=case)
            for case in catalog.persistent_cases():yield dict(group='persistent',variant='correct',case=case)
            for name,source,case in catalog.variants((root/'src/linux_bitmap_parse_v1.hepta').read_text()):
                yield dict(group='incorrect',variant=name,case=case)
    details,bindings={},{}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for entry in item['artifacts'].values():bound(entry)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']=={HIA_EXPORT:dict(effects=14,parameters=[6,7,1,1])} and len(item['stack'])==1
    assert len({row['file_sha256'] for row in bindings.values()})==7
    correct_source=(root/'src/linux_bitmap_parse_v1.hepta').read_bytes()
    assert bound(details['correct']['source']).read_bytes()==correct_source
    for name,text,_ in catalog.variants(correct_source.decode()):assert bound(details[name]['source']).read_bytes()==text.encode()
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert max(value for entries in stacks.values() for value in entries.values())==24496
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
        assert len(saved['saved_observation_controls'])==(22 if index==0 else 6)
        assert saved['persistent_sequences']==(1 if index==0 else 0)
    assert counts['hia_calls']==6782 and counts['original_c_calls']==5765 and counts['ffi_events']==25094
    assert counts['group/ordinary']==6163 and counts['group/protected']==103 and counts['group/raw-pointer']==500
    assert counts['group/persistent']==10 and counts['persistent_transitions']==9 and counts['persistent_caller_byte_assignments']==290
    assert counts['original_c_error_calls']==3688 and counts['original_c_partial_error_calls']==1392
    assert len(wrong)==counts['group/incorrect']==6
    for side in ('hia','original_c'):
        assert native[side+'_calls']==native[side+'_attempts']==native[side+'_returns']==counts[side+'_calls']
    assert native['protected_hia_calls']==603 and native['protected_original_c_calls']==88
    assert native['subject_library_loads']==8 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','original_c_error_calls','original_c_partial_error_calls'):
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
        str(root/'tests/test_linux_bitmap_parse_v1_native.py'),'--protected',str(build_path),
        '--reference-report',native['reference_report']['path'],'--output',str(Path(native['output'])/'protected/observed')]
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['replayed_hia_calls']==6782 and replay['replayed_original_c_calls']==5765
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
    manifest=document(destination/'manifest.json');archive=destination/'raw-evidence.tar.xz'
    assert manifest['status']=='ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs']==127
    assert archive.stat().st_size==manifest['archive']['bytes']==5606840
    assert identity(archive)['sha256']==manifest['archive']['sha256']=='fdc806288ed893bff747bee2a972cf58ce15ffc11297f4cf5c841a43e620980e'
    failed=failed_build_readback(Path(manifest['original_roots']['failed_build'])/'report.json',root)
    assert manifest['historical_failed_hia_compiler_attempts']==failed['attempted_compilers']==19
    assert manifest['qualified_hia_compiler_processes']==21 and manifest['qualified_gate_calls']==7
    assert manifest['historical_failed_build_is_qualification'] is False
    assert manifest['total_retained_hia_compiler_attempts']==40 and manifest['total_retained_gate_calls']==13
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    named_files={'retention/pack.py':Path('/tmp/heptakernel-0095-bitmap-parse-retain.py')}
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
    assert names==set(manifest['files']) and len(names)==manifest['members']==1257
    assert logical_bytes==manifest['logical_bytes']==38238879 and comparisons==1257
    assert not denied
    receipt=dict(schema='heptakernel.bitmap-parse-native-independent-readback.v1',status='PASS',reader=identity(__file__),
        command=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
                 *map(str,(root,build_path,native_path,replay_path,destination))],
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=127,reference_source_inputs=87,complete_original_C_files=33,unchanged_original_C_regions=84,
        original_C_selected_bytes=17866,original_C_function_bytes=4575,original_C_functions=16,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=dict(counts),parts=parts,
        actual_compiled_incorrect_variants=wrong,stack_required_bytes=stacks,
        historical_failed_build=failed,replay_static_decoders=dict(decodes),replay_rejected_attempts=0,
        saved_observation_controls=[part['saved_observation_controls'] for part in replay['parts']],
        archive=dict(identity(archive),members=len(names),logical_bytes=logical_bytes,
                     exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons),
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        raw_C_pointer_calls=0,native_access_order_equivalence_claimed=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)
    output=destination/'independent-readback.json'
    output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=dict(counts),archive_members=len(names),receipt=str(output)),sort_keys=True))

if __name__=='__main__':main()
