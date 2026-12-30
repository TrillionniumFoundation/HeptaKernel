#!/usr/bin/env python3
"""Read every saved bitmap-remap observation using independent individual-bit semantics."""
import copy, gzip, hashlib, io, json, re, struct, sys, tarfile
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('The independent reader requires assertions')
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
def strict(raw):
    def pairs(items):
        result={}
        for key,value in items:
            assert key not in result,'Duplicate JSON key'
            result[key]=value
        return result
    def invalid(text):raise AssertionError('Non-finite JSON number: '+text)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def document(path):return strict(Path(path).read_bytes())
def bound(row):
    assert identity(row['path'])=={key:row[key] for key in ('path','bytes','sha256')}
    return Path(row['path'])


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

def independent_model(row):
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
    assert exported == set(C_EXPORTS.values())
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



HIA_EXPORTS={'remap':'native_linux_bitmap_remap64_v1'}
C_EXPORTS={'remap':'oracle_bitmap_remap'}

def check_reference(reference,root):
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==94 and reference['source_preflight']['file_count']==41
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    for key,value in dict(CONFIG_64BIT=1,CONFIG_SMP=1,__DISABLE_EXPORTS=1,byteorder='little',unsigned_int_bits=32,int_bits=32,
        unsigned_long_bits=64,pointer_bits=64,capture_limit_each=4096,admitted_nbits=[0,32768],caller_word_alignment=8,
        destination_exclusive=True,readonly_aliases_permitted=True,destination_source_alias_excluded=True,
        generic_find_and_weight=True,CONFIG_ARCH_HAS_FAST_MULTIPLIER='undefined',CONFIG_KASAN='undefined',
        CONFIG_KCSAN='undefined',CONFIG_KCSAN_IGNORE_ATOMICS='undefined',CONFIG_CC_HAS_ASM_INLINE='undefined',
        zero_clears_complete_words=True,logical_tail_excluded_from_ranks=True,atomic_or_concurrent_HIA_equivalence_claimed=False,
        original_definition_bytes=7124,original_definitions=30,original_selected_bytes=22798,
        unchanged_regions=110,original_data_tables=0).items():
        assert configuration[key]==value
    assert reference['signatures']=={'oracle_bitmap_remap':dict(parameters=['ulong-pointer','const-ulong-pointer',
        'const-ulong-pointer','const-ulong-pointer','unsigned-int32'],result='void')}
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-bitmap-remap-v1-linux-source-lock.json'
    assert preflight['lock']['sha256']=='5184ea19bcde7e0e61ff88eaf286f7389d3b30c612d74ca23db658355684a598'
    assert len(preflight['files'])==41 and len(preflight['source_locks'])==6
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==110
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes()
        raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==22798
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'bitmap-remap-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-DCONFIG_64BIT=1','-DCONFIG_SMP=1','-D__DISABLE_EXPORTS=1','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER',
                '-UCONFIG_KASAN','-UCONFIG_KCSAN','-UCONFIG_KCSAN_IGNORE_ATOMICS','-UCONFIG_CC_HAS_ASM_INLINE',
                '-U__SANITIZE_ADDRESS__','-U__SANITIZE_THREAD__','-U__HAVE_ARCH___FFS','-U__HAVE_ARCH_MEMSET',
                '-fno-strict-aliasing','-fno-strict-overflow','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands'])==2
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes()
    check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))


def offsets(case):
    return [(case['packed_offsets']//(65536**index))%65536 for index in range(3)]

def phase(case,role):
    return (case['views'][role]['offset']+(offsets(case)[0] if role else 0))%8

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
        physical_start=base-(4096 if protected else 0);physical_end=base+size+(4096 if protected else 0)
        assert 0<physical_start<physical_end<1<<64
        assert all(physical_end<=other or other_end<=physical_start for other,other_end in spans)
        assert desc['bytes']==size and desc['offset']==offset and desc['length']==length and desc['body_address']==body
        assert desc['protected'] is protected and desc['exact_root_end_prot_none'] is protected
        assert desc['readonly_mapping'] is (protected and role!=0)
        pad=(-body-phase(case,role))%8 if c_side else 0
        assert type(saved['logical_offset']) is int and saved['logical_offset']==pad
        complete=bytes([0x91+role])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected:complete+=bytes([0xB1+role])*64
        assert saved['complete_hex']==complete.hex() and len(complete)==size
        addresses[role]=body+pad;spans.append((physical_start,physical_end))
    return addresses,spans

def raw_expected(case):
    shape=independent_admission(*case['lengths'],case['nbits'],case['packed_offsets'])
    assert shape['no_access'] and (not shape['admitted'] or shape['normalized_nbits']==0)
    status=0 if shape['admitted'] else BAD
    assert case['expected_return']==status
    assert all(case[key]==value for key,value in shape.items())
    return dict(return_u64=status,roots_after_hex=[],original_c_admitted=False,
        source_set_bits=0,remapped_source_bits=0,identity_source_bits=0,destination_collisions=0,**shape)

def wrong_expected(name,case):
    outcomes={
        'skips-initial-zero':(0,b'\xA5'*16),
        'identity-instead-of-remap':(0,b'\x01'+bytes(7)+b'\xA5'*8),
        'swaps-old-new':(0,b'\x01'+bytes(7)+b'\xA5'*8),
        'raw-nbits':(BAD,b'\xA5'*16),
        'scans-padding':(0,b'\x80'+bytes(7)+b'\xA5'*8),
        'returns-one':(1,b'\x80'+bytes(7)+b'\xA5'*8),
        'shifts-source-position':(0,b'\x02'+bytes(7)+b'\xA5'*8),
    }
    status,destination=outcomes[name]
    return dict(return_u64=status,roots_after_hex=[destination.hex(),*case['roots_hex'][1:]])

def c_after_roots(case,before,correct):
    result=list(before)
    if correct['original_c_admitted']:
        destination=bytearray.fromhex(before[0]);start=case['views'][0]['offset'];length=correct['required_bytes']
        expected=bytes.fromhex(correct['roots_after_hex'][0])
        for index in range(start,start+length):destination[index]=expected[index]
        result[0]=destination.hex()
    return result

def stage(correct,raw):
    if raw:return 'raw-empty' if correct['admitted'] else 'raw-refusal'
    if not correct['admitted']:return 'metadata-refusal'
    if not correct['normalized_nbits']:return 'empty'
    if not correct['source_set_bits']:return 'cleared-empty-source'
    return 'remapped' if correct['remapped_source_bits'] else 'identity-source-bits'

def arguments(case,addresses,c_side,raw,called):
    if raw:
        assert not c_side
        return [0,case['lengths'][0],0,case['lengths'][1],case['nbits'],case['packed_offsets']]
    if c_side and not called:return None
    destination=addresses[0]+case['views'][0]['offset']
    pool=addresses[1]+case['views'][1]['offset']
    if c_side:
        pointers=[destination]+[pool+offset for offset in offsets(case)]
        assert all(pointer>0 and pointer%8==0 for pointer in pointers)
        return pointers+[case['nbits']%4294967296]
    return [destination,case['views'][0]['length'],pool,case['views'][1]['length'],case['nbits'],case['packed_offsets']]

def actual_alias_shape(case,correct):
    shape=dict(shared=False,exact=False,partial=False)
    if not correct['admitted']:return shape
    shape['shared']=True;values=offsets(case);length=correct['required_bytes']
    for left in range(3):
        for right in range(left+1,3):
            a,b=values[left],values[right]
            if length and a<b+length and b<a+length:
                shape['exact' if a==b else 'partial']=True
    return shape

def projection(case,correct,argv):
    if not correct['admitted']:return 'c-skipped-bounded-refusal'
    if not correct['original_c_admitted']:return 'c-skipped-incompatible-readonly-phases'
    return 'aligned-c-projection' if argv[0]%8 or (argv[2]+offsets(case)[0])%8 else 'equally-aligned-disjoint-copy'

COUNT_FIELDS=('hia_calls','original_c_calls','raw_pointer_calls','raw_no_access_hia_calls',
    'persistent_calls','incorrect_calls','aligned_c_projection_calls','unaligned_hia_destination_calls',
    'unaligned_hia_pool_calls','shared_read_owner_hia_calls','shared_read_owner_c_calls',
    'readonly_exact_alias_hia_calls','readonly_exact_alias_c_calls','readonly_partial_alias_hia_calls',
    'readonly_partial_alias_c_calls','incompatible_phase_c_skips','allocated_admission_c_skips',
    'no_access_hia_calls','no_access_c_calls','void_c_calls')
CONTROL_NAMES=(('hia-status','void-c-return','destination-byte','source-pool-byte','old-pool-byte','new-pool-byte',
    'unused-pool-byte','destination-tail-byte','destination-padding-bit','original-c-destination-byte',
    'original-c-readonly-byte','owner-prefix-canary','c-alignment-padding','c-unaligned-pointer','hia-full-nbits',
    'c-nbits-normalization','hia-shared-alias-offset','c-shared-alias-pointer','hia-partial-alias-offset',
    'hia-packed-reserved','c-phase-skip-called','c-phase-skip-argv','metadata-refusal-write',
    'metadata-skipped-c-call','cross-side-overlap','sealed-text','retained-address','retained-caller-update',
    'retained-c-state','retained-readonly-update','export-event','void-return-event','full-nbits-event','packed-offset-event'),
    tuple('raw-pointer/'+str(role) for role in range(2))+tuple('raw-length/'+str(role) for role in range(2))+
    ('raw-full-nbits','raw-packed-offsets','raw-empty-status','raw-refusal-status'))

def inspect_part(path,plans,bindings):
    part=document(path);assert part['status']=='PASS'
    protected=part['protected'];assert type(protected) is bool
    counts=Counter();stages=Counter();wrong=[];domain=set();byte_domain=set()
    retained=None;generation=None;previous_expected=None;c_state=None;diverged=[]
    hia_ops={'remap':0};c_ops={'remap':0};output=Path(part['output'])
    assert bound(part['observations'])==output/'observations.jsonl.gz'
    assert bound(part['events'])==output/'events.jsonl'
    with gzip.open(output/'observations.jsonl.gz','rt') as observations,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            row=strict(next(observations));case=spec['case'];group=spec['group'];raw=group=='raw-pointer'
            assert set(row)=={'index','spec','c_before_roots_hex','hia','original_c','c_projection'}
            assert type(row['index']) is int and row['index']==index
            assert json.dumps(row['spec'],sort_keys=True,allow_nan=False)==json.dumps(spec,sort_keys=True,allow_nan=False)
            correct=raw_expected(case) if raw else independent_model(case)
            wanted=wrong_expected(spec['variant'],case) if group=='incorrect' else correct
            before=[] if raw else case['roots_hex']
            if group=='persistent':
                if retained is None:generation=index;c_state=list(before)
                else:
                    assert before==update_roots(previous_expected,case['caller_updates'])
                    c_state=update_roots(c_state,case['caller_updates'])
                    for side in ('hia','original_c'):
                        check_continuation(row[side]['before'],retained[side]['after'],case['caller_updates'])
                c_before=list(c_state)
            else:c_before=None if raw else list(before)
            assert row['c_before_roots_hex']==c_before
            allocation=generation if group=='persistent' else index
            if raw:assert row['original_c'] is row['c_projection'] is None
            if group=='incorrect':
                assert (wanted['return_u64'],wanted['roots_after_hex'])!=(correct['return_u64'],correct['roots_after_hex'])
                wrong.append(dict(variant=spec['variant'],correct_return=correct['return_u64'],actual_return=wanted['return_u64'],
                    correct_destination_sha256=sha(bytes.fromhex(correct['roots_after_hex'][0])),
                    actual_destination_sha256=sha(bytes.fromhex(wanted['roots_after_hex'][0]))))
            spans={}
            for side in ('hia','original_c'):
                c_side=side=='original_c';observed=row[side]
                if raw and c_side:assert observed is None;continue
                assert set(observed)=={'called','argv','before','after','value','library_before','library_after'}
                called=correct['original_c_admitted'] if c_side else True
                assert observed['called'] is called
                assert observed['library_before']==observed['library_after']==bindings['original_c' if c_side else spec['variant']]
                side_before=c_before if c_side else before
                after=c_after_roots(case,c_before,correct) if c_side else wanted['roots_after_hex']
                addresses,spans[side]=check_memory(observed['before'],case,side_before,allocation,protected,c_side,raw)
                after_addresses,after_spans=check_memory(observed['after'],case,after,allocation,protected,c_side,raw)
                assert addresses==after_addresses and spans[side]==after_spans
                argv=arguments(case,addresses,c_side,raw,called)
                if called:
                    assert type(observed['argv']) is list and all(type(value) is int and 0<=value<=MASK for value in observed['argv'])
                    assert observed['argv']==argv
                    result=None if c_side else wanted['return_u64']
                    if c_side:
                        assert observed['value'] is None
                        for a in range(3):
                            for b in range(a+1,3):assert argv[b+1]-argv[a+1]==offsets(case)[b]-offsets(case)[a]
                    else:assert type(observed['value']) is int and observed['value']==result
                    entry=C_EXPORTS['remap'] if c_side else HIA_EXPORTS['remap']
                    attempt,returned=strict(next(events)),strict(next(events))
                    assert type(attempt['index']) is type(returned['index']) is int
                    assert all(type(word) is int for word in attempt['argv'])
                    assert returned['value'] is None or type(returned['value']) is int
                    assert attempt==dict(index=index,side=side,event='attempt',entry=entry,argv=argv)
                    assert returned==dict(index=index,side=side,event='return',entry=entry,value=result)
                    counts['ffi_events']+=2
                else:assert observed['argv'] is observed['value'] is None and observed['before']==observed['after']
                counts[side+'_calls']+=called
            called=correct['original_c_admitted'];hia_ops['remap']+=1;c_ops['remap']+=called
            if not raw:
                assert all(end<=other or other_end<=start for start,end in spans['hia'] for other,other_end in spans['original_c'])
                expected_projection=projection(case,correct,row['hia']['argv'])
                assert row['c_projection']==expected_projection
                counts['unaligned_hia_destination_calls']+=row['hia']['argv'][0]%8!=0
                counts['unaligned_hia_pool_calls']+=row['hia']['argv'][2]%8!=0
                counts['aligned_c_projection_calls']+=called and expected_projection=='aligned-c-projection'
                counts['incompatible_phase_c_skips']+=correct['admitted'] and not called
                counts['allocated_admission_c_skips']+=not correct['admitted']
                shape=actual_alias_shape(case,correct)
                for label,key in (('shared_read_owner','shared'),('readonly_exact_alias','exact'),('readonly_partial_alias','partial')):
                    counts[label+'_hia_calls']+=shape[key];counts[label+'_c_calls']+=called and shape[key]
                counts['maximum_destination_capture']=max(counts['maximum_destination_capture'],case['views'][0]['length'])
                counts['maximum_pool_capture']=max(counts['maximum_pool_capture'],case['views'][1]['length'])
                if called:
                    counts['void_c_calls']+=1
                    if group!='incorrect':assert row['hia']['value']==0
                    if protected:
                        dst,pool=row['original_c']['before']['roots'];required=correct['required_bytes']
                        ends=[dst['logical_offset']+case['views'][0]['offset']+required==dst['description']['length']]
                        ends.extend(pool['logical_offset']+case['views'][1]['offset']+offset+required==pool['description']['length']
                                    for offset in offsets(case))
                        counts['c_all_four_required_view_ends_at_guard_calls']+=all(ends)
                        for role,at_guard in enumerate(ends):counts['c_required_view_end_at_guard/'+str(role)]+=at_guard
            else:
                counts['raw_capture_extent_at_least_2pow63']+=max(case['lengths'])>=1<<63
            counts['raw_pointer_calls']+=raw;counts['raw_no_access_hia_calls']+=raw and correct['admitted']
            counts['persistent_calls']+=group=='persistent';counts['incorrect_calls']+=group=='incorrect'
            counts['original_c_skips']+=not called
            no_access=correct['admitted'] and correct['normalized_nbits']==0
            counts['no_access_hia_calls']+=no_access;counts['no_access_c_calls']+=called and no_access
            counts['low32_nbits_carriers']+=case['nbits']>U32
            counts['reserved_packed_offset_carriers']+=bool(case['packed_offsets']//(65536**3))
            for name in ('source_set_bits','remapped_source_bits','identity_source_bits','destination_collisions'):
                counts['correct_model_'+name]+=correct[name]
            counts['group/'+group]+=1;stages[stage(correct,raw)]+=1
            if group=='persistent':
                if retained is not None:
                    counts['persistent_transitions']+=1;counts['persistent_caller_byte_assignments']+=len(case['caller_updates'])
                retained=row;previous_expected=wanted['roots_after_hex'];c_state=c_after_roots(case,c_before,correct)
                if previous_expected[0]!=c_state[0]:
                    diverged.append(dict(case_id=case['id'],hia_destination_sha256=sha(bytes.fromhex(previous_expected[0])),
                        original_c_destination_sha256=sha(bytes.fromhex(c_state[0])),original_c_called=called))
            if case['id'].startswith('four-bit-domain/'):
                domain.add(tuple(map(int,case['id'].split('/')[1:])));counts['full_four_bit_domain_calls']+=1
            if case['id'].startswith('byte-source/'):
                byte_domain.add(tuple(map(int,case['id'].split('/')[1:])));counts['full_byte_source_domain_calls']+=1
        assert observations.read()==events.read()==''
    for side in ('hia','original_c'):
        assert part[side+'_calls']==part[side+'_attempts']==part[side+'_returns']==counts[side+'_calls']
    for name in COUNT_FIELDS:assert part[name]==counts[name],name
    assert part['hia_by_operation']==hia_ops and part['c_by_operation']==c_ops
    assert part['complete_roots_and_loaded_text_checked_each_call'] is True
    assert part['native_access_order_equivalence_claimed'] is False
    assert part['default_runtime_adopted'] is False and part['full_linux_acceptance']=='HOLD'
    assert part['new_hia_compilers']==part['new_native_gate_calls']==part['guest_executions']==0
    if not protected:
        assert domain=={(source,old,new) for source in range(16) for old in range(16) for new in range(16)}
        assert byte_domain=={(source,pair) for source in range(256) for pair in range(5)}
        assert [row['case_id'] for row in diverged]==['retained/'+str(index) for index in range(6,12)]
        assert diverged[0]['original_c_called'] is False
    return dict(part=identity(path),counts=dict(counts),correct_model_stages=dict(stages),
        hia_by_operation=hia_ops,c_by_operation=c_ops,actual_compiled_incorrect_variants=wrong,
        actual_four_bit_domain_cardinality=len(domain),actual_byte_source_domain_cardinality=len(byte_domain),
        actual_retained_destination_history_divergence=diverged)




def saved_readback(root,build_path,native_path,replay_path):
    build,native,replay=map(document,(build_path,native_path,replay_path))
    assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
    assert native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    assert build['hia_compiler_processes']==24 and build['native_prelink_calls']==len(build['builds'])==8
    assert len(build['source_inputs'])==137
    check_sources(build,root);check_artifacts(build);check_artifacts(native)
    sys.path.insert(0,str(root/'tests'))
    import linux_bitmap_remap_v1_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases():yield dict(group='protected',variant='correct',case=case)
            for case in catalog.raw_pointer_cases():yield dict(group='raw-pointer',variant='correct',case=case)
        else:
            for case in catalog.cases():yield dict(group='ordinary',variant='correct',case=case)
            for case in catalog.persistent_cases():yield dict(group='persistent',variant='correct',case=case)
            for name,source,case in catalog.variants((root/'src/linux_bitmap_remap_v1.hepta').read_text()):
                yield dict(group='incorrect',variant=name,case=case)
    details,bindings={},{}
    expected_exports={entry:dict(effects=14,parameters=[7,6,1,1]) for entry in HIA_EXPORTS.values()}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for entry in item['artifacts'].values():bound(entry)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']==expected_exports and len(item['stack'])==1
    assert len({row['file_sha256'] for row in bindings.values()})==8
    correct_source=(root/'src/linux_bitmap_remap_v1.hepta').read_bytes()
    assert sha(correct_source)=='54708bcfa575eea3309fb60709d12c6cb561023bcc4d97a2fa45d94c362467d1'
    assert bound(details['correct']['source']).read_bytes()==correct_source
    for name,text,_ in catalog.variants(correct_source.decode()):assert bound(details[name]['source']).read_bytes()==text.encode()
    assert set(details)=={'correct',*(name for name,_,_ in catalog.variants(correct_source.decode()))}
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    assert document(public['lock']['path'])['public_parameters']==(
        '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
    assert public['exports']=={'native_linux_bitmap_remap64_v1':dict(parameters=[7,6,1,1],physical_widths=[2,2,1,1],physical_words=6)}
    assert build['hia_compiler_processes_scope']=='Successfully completed modules only; attempted processes are recorded separately'
    attempts=build['compiler_attempts'];assert attempts['scope_completed'] is True and attempts['active'] is False
    assert attempts['attempted_compiler_processes']==build['attempted_compiler_processes']==24
    assert attempts['observation']=='subprocess.Popen audit events for the two original qualified compiler paths'
    journal=bound(attempts['journal']);assert journal==Path(build['output'])/'compiler-attempts.jsonl'
    actual=[strict(line) for line in journal.read_text().splitlines()];expected=[]
    for name in ['correct',*(name for name,_,_ in catalog.variants(correct_source.decode()))]:
        for kind,key in (('subject','compiler'),('subject','compiler'),('gate','core')):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[details[name][key]['path']]))
    assert actual==expected
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert all(0<value<=65536 for entries in stacks.values() for value in entries.values())
    reference=document(bound(native['reference_report']));bindings['original_c']=check_reference(reference,root)
    counts,parts,wrong=Counter(),[],[]
    for index,kind in enumerate(('ordinary','protected')):
        path=bound(native[kind+'_report']);part=document(path)
        assert part['source_inputs']==build['source_inputs'] and part['build_report']==native['build_report']
        assert part['reference_report']==native['reference_report'] and part['protected'] is (kind=='protected')
        expected_path=Path(native['output'])/('ordinary/report.json' if kind=='ordinary' else 'protected/observed/report.json')
        assert path==expected_path
        check_sources(part,root);check_artifacts(part)
        runtime=part['runtime'];bound(runtime['python'])
        assert runtime['byteorder']=='little' and runtime['platform']=='linux' and runtime['machine']=='x86_64'
        assert all(runtime[key]==8 for key in ('pointer_bytes','size_t_bytes','ulong_bytes')) and runtime['int_bytes']==4
        names=set(details)|{'original_c'} if kind=='ordinary' else {'correct','original_c'}
        assert set(part['libraries'])==names
        for name,library in part['libraries'].items():
            assert library['binding']==bindings[name]
            assert library['sealed_path'].startswith('/proc/self/fd/') and library['sealed_path'].rsplit('/',1)[1].isdigit()
            assert type(library['text_base']) is int and 0<library['text_base']<1<<64
            assert library['file']==(reference['library'] if name=='original_c' else details[name]['library'])
            assert library['exports']==list(C_EXPORTS.values() if name=='original_c' else HIA_EXPORTS.values())
        result=inspect_part(path,plans(kind=='protected'),bindings);parts.append(result)
        maxima={key:max(counts[key],result['counts'].get(key,0)) for key in ('maximum_destination_capture','maximum_pool_capture')}
        counts.update(result['counts']);counts.update({key:value-counts[key] for key,value in maxima.items()})
        wrong.extend(result['actual_compiled_incorrect_variants'])
        saved=replay['parts'][index];assert saved['status']=='PASS'
        assert all(result['counts'].get(key,0)==value for key,value in saved['counts'].items())
        assert saved['correct_model_stages']==result['correct_model_stages']
        for key in ('hia_by_operation','c_by_operation'):assert saved[key]==result[key]
        assert saved['saved_observation_controls']==list(CONTROL_NAMES[index])
        assert saved['persistent_sequences']==(1 if index==0 else 0)
        for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert saved[key]==0
    assert counts['hia_calls']==9080 and counts['original_c_calls']==6122 and counts['ffi_events']==30404
    assert counts['group/ordinary']==6497 and counts['group/protected']==78 and counts['group/raw-pointer']==2486
    assert counts['group/persistent']==12 and counts['persistent_transitions']==11 and counts['persistent_caller_byte_assignments']==7
    assert counts['maximum_destination_capture']==4097 and counts['maximum_pool_capture']==12289
    assert len(wrong)==counts['group/incorrect']==7 and counts['full_four_bit_domain_calls']==4096
    assert counts['full_byte_source_domain_calls']==1280
    for side in ('hia','original_c'):
        assert native[side+'_calls']==native[side+'_attempts']==native[side+'_returns']==counts[side+'_calls']
    assert native['protected_hia_calls']==2564 and native['protected_original_c_calls']==23
    assert native['subject_library_loads']==9 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
    for name in COUNT_FIELDS:assert native[name]==counts[name]
    for key in ('hia_by_operation','c_by_operation'):
        assert native[key]=={name:sum(part[key][name] for part in parts) for name in HIA_EXPORTS}
    assert native['new_hia_compilers']==native['new_native_gate_calls']==native['guest_executions']==0
    assert native['default_runtime_adopted'] is False and native['full_linux_acceptance']=='HOLD'
    process=document(bound(native['protected_process']))
    assert Path(native['protected_process']['path'])==Path(native['output'])/'protected/process.json'
    assert process['exit']==0 and process['error'] is None and process['process_group_stopped'] is True
    assert process['timeout_seconds']==300 and process['report_path']==native['protected_report']['path']
    assert bound(process['stderr']).read_bytes()==b'' and document(bound(process['stdout']))['status']=='PASS'
    runtime_python=bound(part['runtime']['python'])
    assert part['runtime']['byteorder']=='little' and part['runtime']['platform']=='linux' and part['runtime']['machine']=='x86_64'
    assert all(part['runtime'][key]==8 for key in ('pointer_bytes','size_t_bytes','ulong_bytes')) and part['runtime']['int_bytes']==4
    assert process['argv']==[str(runtime_python),'-I','-S','-B',
        str(root/'tests/test_linux_bitmap_remap_v1_native.py'),'--protected',str(build_path),
        '--reference-report',native['reference_report']['path'],'--output',str(Path(native['output'])/'protected/observed')]
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['replayed_hia_calls']==9080 and replay['replayed_original_c_calls']==6122
    assert replay['default_runtime_adopted'] is False and replay['full_linux_acceptance']=='HOLD'
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==24 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
    assert all(audit[key]==0 for key in ('new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'))
    bound(audit['decoder']);bound(audit['decoder_source'])
    assert audit['event_log']==replay['execution_audit_journal']
    assert [strict(line) for line in bound(audit['event_log']).read_text().splitlines()]==audit['static_decoder_events']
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
    return dict(schema='heptakernel.bitmap-remap-native-independent-readback.v2',status='PASS',
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        hia_by_operation=native['hia_by_operation'],c_by_operation=native['c_by_operation'],
        source_inputs=137,reference_source_inputs=94,complete_original_C_files=41,unchanged_original_C_regions=110,
        original_C_selected_bytes=22798,original_C_function_bytes=7124,original_C_functions=30,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=dict(counts),parts=parts,
        actual_compiled_incorrect_variants=wrong,stack_required_bytes=stacks,
        public_abi=public,observed_compiler_attempts=actual,
        replay_static_decoders=dict(decodes),replay_rejected_attempts=0,
        saved_observation_controls=[part['saved_observation_controls'] for part in replay['parts']],
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        raw_C_pointer_calls=0,native_access_order_equivalence_claimed=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)

def failed_r1_readback(root):
    folder=Path('/home/agent/heptakernel-0095-remap-build-r1')
    outer=Path('/home/agent/heptakernel-0095-remap-execution-r1/build')
    build=document(folder/'report.json');graph=document(folder/'correct/report.json');process=document(outer/'process.json')
    assert build['status']==graph['status']=='FAIL' and build['builds']=={}
    assert build['hia_compiler_processes']==build['native_prelink_calls']==build['subject_calls']==build['guest_executions']==0
    assert graph['subject_calls']==graph['guest_executions']==0
    assert build['error']==graph['error']=="AssertionError(('subject', 2, b''))"
    assert graph['exports']=={'native_linux_bitmap_remap64_v1':dict(parameters=[7,6,6,6,1],effects=14)}
    assert sum(2 if kind in (6,7) else 1 for kind in graph['exports']['native_linux_bitmap_remap64_v1']['parameters'])==9
    assert len(build['source_inputs'])==137
    for name,row in build['source_inputs'].items():
        saved=folder/'source-inputs'/name;raw=saved.read_bytes()
        assert row['path']==str(root/name) and len(raw)==row['bytes'] and sha(raw)==row['sha256']
    old_source=(folder/'source-inputs/src/linux_bitmap_remap_v1.hepta').read_bytes()
    assert len(old_source)==59155 and sha(old_source)=='e684e38711e78f577d22751ceea6b6724d3ea88aa6e2f4d4572cc9bcf6e09fd1'
    assert graph['source']==dict(path=str(root/'src/linux_bitmap_remap_v1.hepta'),bytes=len(old_source),sha256=sha(old_source))
    objects=folder/'correct/objects'
    assert {p.name for p in objects.iterdir()}=={'subject.hepta','subject.compile-0.stdout','subject.compile-0.stderr'}
    assert (objects/'subject.hepta').read_bytes()==old_source
    assert (objects/'subject.compile-0.stdout').read_bytes()==(objects/'subject.compile-0.stderr').read_bytes()==b''
    assert process['status']=='EXITED' and process['exit']==1 and process['cwd']==str(root)
    assert process['argv']==['/usr/bin/python3','-I','-S','-B',str(root/'tests/test_linux_bitmap_remap_v1_native.py'),
        '--build','--core-compiler',graph['core']['path'],'--disjoint-compiler-dir',str(Path(graph['compiler']['path']).parent),
        '--output',str(folder)]
    trace=(outer/'stderr').read_text();assert "AssertionError: ('subject', 2, b'')" in trace and 'compile_twice' in trace
    assert (outer/'stdout').read_bytes()==b''
    for key in ('core','compiler','helper'):bound(graph[key])
    return dict(build_report=identity(folder/'report.json'),graph_report=identity(folder/'correct/report.json'),
        outer_process=identity(outer/'process.json'),outer_driver=identity(outer/'driver.py'),
        outer_stdout=identity(outer/'stdout'),outer_stderr=identity(outer/'stderr'),
        source_snapshot_files=137,public_physical_words=9,original_public_limit=6,
        actual_subject_compiler_attempts=1,successful_subject_compiles=0,subject_compiler_exit=2,
        subject_compiler_stdout_bytes=0,subject_compiler_stderr_bytes=0,native_gate_calls=0,
        HIA_target_calls=0,original_C_campaign_calls=0,diagnosis='Static inference from bound original public-ABI contract; compiler emitted no textual diagnostic',
        old_zero_counter_scope='Completed modules, not process attempts')

def archive_readback(root,destination,receipt):
    assert sha((destination/'manifest.json').read_bytes())=='c8ad8818072a5846e960a8710b9a6f705c05877eea903e5714b6d71c8cd0faaf'
    manifest=document(destination/'manifest.json');archive=destination/'raw-evidence.tar.xz'
    assert manifest['status']=='ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs']==137
    raw=archive.read_bytes()
    assert len(raw)==manifest['archive']['bytes']==7831592
    assert sha(raw)==manifest['archive']['sha256']=='d2ee0b5d068f5070e0993808579dd6415f3dd845931f1a4a69b2ab3ffb0da207'
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
    assert manifest['qualified_campaign_c_compilations']==2 and manifest['separate_current_reference_preflight_c_compilations']==2
    assert manifest['all_r2_qualified_inputs_unchanged_after_r2_native_build'] is True
    assert manifest['preliminary_reference_is_campaign_proof'] is manifest['independent_preflight_is_native_qualification'] is False
    assert all(manifest[key]==0 for key in ('new_compiler_calls','new_subject_calls','new_original_c_calls','new_guest_executions'))
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    named_files={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    assert manifest['current_r2_hia_compiler_attempts']==24 and manifest['historical_r1_hia_compiler_attempts']==1
    assert manifest['historical_r1_completed_modules']==0 and manifest['total_retained_original_hia_compiler_attempts']==25
    assert manifest['failed_r1_original_compiler_exit']==2 and manifest['historical_r1_is_qualification'] is False
    names,logical_bytes,comparisons=set(),0,0
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as retained_archive:
        for member in retained_archive:
            assert member.isfile() and not member.linkname and not member.issparse()
            assert member.name not in names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
            names.add(member.name);data=retained_archive.extractfile(member).read()
            assert dict(bytes=len(data),mode=member.mode,sha256=sha(data))==manifest['files'][member.name]
            logical_bytes+=len(data);prefix,relative=member.name.split('/',1)
            original=named_files.get(member.name)
            if original is None and prefix in roots:original=roots[prefix]/relative
            assert original is not None,member.name
            assert original.read_bytes()==data and original.stat().st_mode&0o777==member.mode
            comparisons+=1
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==1590
    assert logical_bytes==manifest['logical_bytes']==57914901
    receipt['archive']=dict(path=str(archive),bytes=len(raw),sha256=sha(raw),
        members=len(names),logical_bytes=logical_bytes,exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons)
    receipt['separately_retained_reference_preflight_C_compilations']=2
    receipt['preliminary_reference_is_campaign_proof']=False


def main():
    assert len(sys.argv)==6,'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root,build_path,native_path,replay_path,destination=[Path(value).resolve() for value in sys.argv[1:]]
    assert destination.is_dir()
    receipt=saved_readback(root,build_path,native_path,replay_path)
    receipt['retained_failed_r1']=failed_r1_readback(root)
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['reader']=identity(__file__)
    receipt['command']=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        *map(str,(root,build_path,native_path,replay_path,destination))]
    output=destination/'independent-readback.json'
    output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=receipt['counts'],archive_members=receipt['archive']['members'],receipt=str(output)),sort_keys=True))

if __name__=='__main__':main()


