#!/usr/bin/env python3
"""Read every dynamic bulk observation with independent uint32 and integer-state semantics."""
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


OPERATIONS=('zero','fill','copy')

def independent_admission(operation,lengths,raw):
    assert operation in OPERATIONS and len(lengths)==2
    assert all(type(value) is int and 0<=value<=MASK for value in (*lengths,raw))
    count=raw%4294967296
    required=0 if count>4294967232 else (count//64+bool(count%64))*8
    admitted=lengths[0]>=required
    if operation=='copy':admitted=admitted and lengths[1]>=required
    return dict(admitted=admitted,normalized_nbits=count,computed_extent_bytes=required,
        required_bytes=required if admitted else None,no_access=not admitted or required==0)

def independent_model(row):
    roots=[bytes.fromhex(value) for value in row['roots_hex']];views=row['views']
    assert len(roots)==len(views)==2
    for index,view in enumerate(views):
        assert set(view)=={'root','offset','length'} and all(type(value) is int for value in view.values())
        assert view['root']==index and 0<=view['offset']<=len(roots[index])
        assert 0<=view['length']<=len(roots[index])-view['offset']
    shape=independent_admission(row['operation'],[view['length'] for view in views],row['nbits'])
    result=roots[0]
    if shape['admitted'] and shape['required_bytes']:
        width=shape['required_bytes']*8;mask=(1<<width)-1;at=8*views[0]['offset']
        if row['operation']=='copy':payload=(int.from_bytes(roots[1],'little')>>(8*views[1]['offset']))&mask
        else:payload=mask if row['operation']=='fill' else 0
        value=(int.from_bytes(roots[0],'little')&~(mask<<at))|(payload<<at)
        result=value.to_bytes(len(roots[0]),'little')
    return dict(return_u64=0 if shape['admitted'] else BAD,roots_after_hex=[result.hex(),roots[1].hex()],
        original_c_admitted=shape['admitted'],**shape)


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



HIA_EXPORTS={name:'native_linux_bitmap_'+name+'64_v2' for name in ('zero','fill','copy')}
C_EXPORTS={name:'oracle_bitmap_'+name for name in ('zero','fill','copy')}

def phase(case,role):return case['views'][role]['offset']%8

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

def c_after_roots(case,before,correct):
    result=list(before)
    if correct['original_c_admitted']:
        destination=bytearray.fromhex(before[0]);start=case['views'][0]['offset'];length=correct['required_bytes']
        expected=bytes.fromhex(correct['roots_after_hex'][0])
        for index in range(start,start+length):destination[index]=expected[index]
        result[0]=destination.hex()
    return result

def check_reference(reference,root):
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==75 and reference['source_preflight']['file_count']==23
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    for key,value in dict(CONFIG_64BIT=1,__HAVE_ARCH_MEMCPY='undefined',__HAVE_ARCH_MEMSET='undefined',byteorder='little',
        unsigned_long_bits=64,unsigned_int_bits=32,pointer_bits=64,caller_word_alignment=8,
        prototype_count='Dynamic unsigned int low32',normalized_nbits_domain=[0,U32],
        maximum_required_bytes=536870904,captured_length_policy_cap=None,original_source_readonly=True,
        source_destination_disjoint=True,destination_exclusive=True,original_C_returns='void',
        generic_memcpy_and_memset=True,compile_time_constant_specialization_qualified=False,
        dynamic_small_const_nbits=False,bitmap_size_expression_bits=32,
        every_physical_buffer_size_exhaustively_tested=False,original_definitions=5,unchanged_regions=13,
        original_selected_bytes=1460,original_definition_bytes=882,
        strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow').items():
        assert configuration[key]==value,(key,configuration[key],value)
    assert reference['signatures']=={C_EXPORTS[op]:dict(result='void',parameters=
        ['ulong-pointer','const-ulong-pointer','unsigned-int32'] if op=='copy' else ['ulong-pointer','unsigned-int32'])
        for op in OPERATIONS}
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-bitmap-bulk-dynamic-v2-linux-source-lock.json'
    assert preflight['lock']['sha256']=='ba5af6f7b1105523d82a8bb6845bf8d1148257660dc3651a0fcf06302ade6c7d'
    assert len(preflight['files'])==23 and len(preflight['source_locks'])==3
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==13
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==1460
    assert b'sizeof(bitmap_size((unsigned int)0)) == 4' in unit
    assert b'bitmap_size((unsigned int)0xffffffc1U) == 0U' in unit
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'bitmap-bulk-dynamic-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-DCONFIG_64BIT=1','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
                '-U__HAVE_ARCH_MEMCPY','-U__HAVE_ARCH_MEMSET','-U__CHECKER__','-U__ASSEMBLY__','-U__ASSEMBLER__',
                '-fno-strict-aliasing','-fno-strict-overflow','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands'])==2
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes();check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))

def raw_expected(case):
    shape=independent_admission(case['operation'],case['lengths'],case['nbits'])
    assert shape['no_access'] and (not shape['admitted'] or shape['computed_extent_bytes']==0)
    status=0 if shape['admitted'] else BAD;assert case['expected_return']==status
    assert all(case[key]==value for key,value in shape.items())
    return dict(return_u64=status,roots_after_hex=[],original_c_admitted=False,**shape)

def wrong_expected(name,case):
    outcomes={
        'legacy-capture-cap':(BAD,b'\xA5'*4097),'legacy-count-cap':(BAD,b'\xA5'*4104),
        'wide-alignment':(BAD,b'\xA5'*16),'byte-rounding':(0,bytes(1)+b'\xA5'*15),
        'skips-last-byte':(0,bytes(7)+b'\xA5'*9),'fill-clears':(0,bytes(8)+b'\xA5'*8),
        'copy-writes-zero':(0,bytes(8)+b'\xA5'*8),'returns-one':(1,bytes(8)+b'\xA5'*8)}
    status,destination=outcomes[name]
    return dict(return_u64=status,roots_after_hex=[destination.hex(),case['roots_hex'][1]])

def arguments(case,addresses,c_side,raw,called):
    copying=case['operation']=='copy'
    if raw:
        assert not c_side
        return ([0,case['lengths'][1]] if copying else [])+[0,case['lengths'][0],case['nbits']]
    if c_side and not called:return None
    dst=addresses[0]+case['views'][0]['offset'];src=addresses[1]+case['views'][1]['offset']
    if c_side:
        assert dst>0 and dst%8==0 and (not copying or src>0 and src%8==0)
        return [dst]+([src] if copying else [])+[case['nbits']%4294967296]
    return ([src,case['views'][1]['length']] if copying else [])+[dst,case['views'][0]['length'],case['nbits']]

def projection(case,correct,argv):
    if not correct['admitted']:return 'extent-refusal'
    active=(0,2) if case['operation']=='copy' else (0,)
    return 'aligned-c-projection' if any(argv[index]%8 for index in active) else 'equally-aligned-disjoint-bulk'

def stage(case,correct,raw):
    if raw:return 'raw-zero-extent' if correct['admitted'] else 'raw-refusal'
    if not correct['admitted']:return 'extent-refusal'
    if not correct['required_bytes']:return 'wrapped-zero-extent' if correct['normalized_nbits'] else 'zero-count'
    return case['operation']



COUNT_FIELDS=('hia_calls','original_c_calls','raw_pointer_calls','raw_no_access_hia_calls',
    'persistent_calls','incorrect_calls','aligned_c_projection_calls','unaligned_hia_destination_calls',
    'unaligned_hia_source_calls','allocated_admission_c_skips','no_access_hia_calls','no_access_c_calls',
    'wrapped_zero_extent_hia_calls','wrapped_zero_extent_c_calls','unused_source_hia_calls','void_c_calls',
    'one_mib_hia_calls','one_mib_c_calls')
CONTROL_NAMES=(('hia-status','void-c-return','destination-byte','source-byte','unused-source-byte',
    'destination-tail-byte','destination-padding-bit','destination-last-byte','wrapped-zero-write',
    'original-c-destination-byte','original-c-source-byte','original-c-unused-source-byte',
    'owner-prefix-canary','c-alignment-padding','c-unaligned-pointer','hia-full-nbits','c-nbits-normalization',
    'hia-copy-argument-order','c-copy-source-pointer','hia-single-length','metadata-refusal-write',
    'metadata-skipped-c-call','metadata-skipped-c-argv','cross-side-overlap','sealed-text','retained-address',
    'retained-caller-update','retained-c-state','retained-readonly-update','export-event','void-return-event',
    'full-nbits-event','copy-source-event'),
    ('raw-copy-source-pointer','raw-copy-source-length','raw-copy-destination-pointer','raw-copy-destination-length',
    'raw-copy-full-nbits','raw-zero-pointer','raw-zero-length','raw-zero-full-nbits','raw-fill-pointer',
    'raw-fill-length','raw-fill-full-nbits','raw-empty-status','raw-refusal-status'))

def inspect_part(path,plans,bindings):
    part=document(path);assert part['status']=='PASS'
    protected=part['protected'];assert type(protected) is bool
    counts=Counter();stages=Counter();wrong=[];wrapped_domain=set();large_cases=[]
    retained=None;generation=None;previous_expected=None;c_state=None
    hia_ops={name:0 for name in OPERATIONS};c_ops=dict(hia_ops);output=Path(part['output'])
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
                    else:assert type(observed['value']) is int and observed['value']==result
                    entry=C_EXPORTS[case['operation']] if c_side else HIA_EXPORTS[case['operation']]
                    attempt,returned=strict(next(events)),strict(next(events))
                    assert type(attempt['index']) is type(returned['index']) is int
                    assert all(type(word) is int for word in attempt['argv'])
                    assert returned['value'] is None or type(returned['value']) is int
                    assert attempt==dict(index=index,side=side,event='attempt',entry=entry,argv=argv)
                    assert returned==dict(index=index,side=side,event='return',entry=entry,value=result)
                    counts['ffi_events']+=2
                else:assert observed['argv'] is observed['value'] is None and observed['before']==observed['after']
                counts[side+'_calls']+=called
            called=correct['original_c_admitted'];op=case['operation'];copying=op=='copy'
            hia_ops[op]+=1;c_ops[op]+=called
            zero=correct['admitted'] and correct['required_bytes']==0
            wrapped=zero and correct['normalized_nbits']!=0
            if not raw:
                assert all(end<=other or other_end<=start for start,end in spans['hia'] for other,other_end in spans['original_c'])
                expected_projection=projection(case,correct,row['hia']['argv'])
                assert row['c_projection']==expected_projection
                counts['unaligned_hia_destination_calls']+=row['hia']['argv'][2 if copying else 0]%8!=0
                counts['unaligned_hia_source_calls']+=copying and row['hia']['argv'][0]%8!=0
                counts['aligned_c_projection_calls']+=called and expected_projection=='aligned-c-projection'
                counts['allocated_admission_c_skips']+=not correct['admitted']
                counts['unused_source_hia_calls']+=not copying
                for role,name in enumerate(('destination','source')):
                    counts['maximum_'+name+'_capture']=max(counts['maximum_'+name+'_capture'],case['views'][role]['length'])
                if called:
                    counts['void_c_calls']+=1
                    if group!='incorrect':assert row['hia']['value']==0
                    if protected:
                        active=(0,1) if copying else (0,);ends=[]
                        for role in active:
                            memory=row['original_c']['before']['roots'][role]
                            end=memory['logical_offset']+case['views'][role]['offset']+correct['required_bytes']
                            at_guard=end==memory['description']['length'];ends.append(at_guard)
                            counts['c_required_end_at_guard/'+str(role)]+=at_guard
                        counts['c_all_active_required_ends_at_guard_calls']+=all(ends)
                large=correct['admitted'] and correct['required_bytes']==1048576
                counts['one_mib_hia_calls']+=large;counts['one_mib_c_calls']+=called and large
                if large:
                    assert called and group=='ordinary' and spec['variant']=='correct'
                    large_cases.append(dict(case_id=case['id'],operation=op,nbits=case['nbits'],
                        actual_destination_sha256=sha(bytes.fromhex(wanted['roots_after_hex'][0])),
                        readonly_source_sha256=sha(bytes.fromhex(before[1])),captured_bytes=[view['length'] for view in case['views']]))
                if wrapped and case['id'].startswith('protected/wrapped-zero/'):
                    assert called and protected and before==['','']
                    wrapped_domain.add((op,correct['normalized_nbits']))
                if correct['admitted']:
                    counts['destination_capture_above_4096_calls']+=case['views'][0]['length']>4096
                    counts['normalized_count_above_32768_calls']+=correct['normalized_nbits']>32768
            else:counts['raw_capture_extent_at_least_2pow63']+=max(case['lengths'])>=1<<63
            counts['raw_pointer_calls']+=raw;counts['raw_no_access_hia_calls']+=raw and zero
            counts['persistent_calls']+=group=='persistent';counts['incorrect_calls']+=group=='incorrect'
            counts['original_c_skips']+=not called
            counts['no_access_hia_calls']+=zero;counts['no_access_c_calls']+=called and zero
            counts['wrapped_zero_extent_hia_calls']+=wrapped;counts['wrapped_zero_extent_c_calls']+=called and wrapped
            counts['low32_nbits_carriers']+=case['nbits']>U32
            counts['group/'+group]+=1;stages[stage(case,correct,raw)]+=1
            if group=='persistent':
                if retained is not None:
                    counts['persistent_transitions']+=1;counts['persistent_caller_byte_assignments']+=len(case['caller_updates'])
                retained=row;previous_expected=wanted['roots_after_hex'];c_state=c_after_roots(case,c_before,correct)
                assert c_state==previous_expected
        assert observations.read()==events.read()==''
    for side in ('hia','original_c'):
        assert part[side+'_calls']==part[side+'_attempts']==part[side+'_returns']==counts[side+'_calls']
    for name in COUNT_FIELDS:assert part[name]==counts[name],name
    assert part['hia_by_operation']==hia_ops and part['c_by_operation']==c_ops
    assert part['complete_roots_and_loaded_text_checked_each_call'] is True
    assert part['native_access_order_equivalence_claimed'] is False
    assert part['default_runtime_adopted'] is False and part['full_linux_acceptance']=='HOLD'
    assert part['new_hia_compilers']==part['new_native_gate_calls']==part['guest_executions']==0
    if protected:assert wrapped_domain=={(op,count) for op in OPERATIONS for count in range(0xFFFFFFC1,1<<32)}
    else:
        assert {(row['operation'],row['nbits']) for row in large_cases}=={(op,count) for op in OPERATIONS for count in (8388607,8388608)}
        assert len(large_cases)==6
    return dict(part=identity(path),counts=dict(counts),correct_model_stages=dict(stages),
        hia_by_operation=hia_ops,c_by_operation=c_ops,actual_compiled_incorrect_variants=wrong,
        actual_full_wrap_domain_cardinality=len(wrapped_domain),actual_one_mib_cases=large_cases)


def saved_readback(root,build_path,native_path,replay_path):
    build,native,replay=map(document,(build_path,native_path,replay_path))
    assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
    assert native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    assert build['hia_compiler_processes']==27 and build['native_prelink_calls']==len(build['builds'])==9
    assert len(build['source_inputs'])==114
    check_sources(build,root);check_artifacts(build);check_artifacts(native)
    sys.path.insert(0,str(root/'tests'))
    import linux_bitmap_bulk_dynamic_v2_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases():yield dict(group='protected',variant='correct',case=case)
            for case in catalog.raw_pointer_cases():yield dict(group='raw-pointer',variant='correct',case=case)
        else:
            for case in catalog.cases():yield dict(group='ordinary',variant='correct',case=case)
            for case in catalog.persistent_cases():yield dict(group='persistent',variant='correct',case=case)
            for name,source,case in catalog.variants((root/'src/linux_bitmap_bulk_dynamic_v2.hepta').read_text()):
                yield dict(group='incorrect',variant=name,case=case)
    details,bindings={},{}
    expected_exports={entry:dict(effects=14 if op=='copy' else 12,parameters=[6,7,1] if op=='copy' else [7,1]) for op,entry in HIA_EXPORTS.items()}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for entry in item['artifacts'].values():bound(entry)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']==expected_exports and len(item['stack'])==3
    assert len({row['file_sha256'] for row in bindings.values()})==9
    correct_source=(root/'src/linux_bitmap_bulk_dynamic_v2.hepta').read_bytes()
    assert sha(correct_source)=='ac245ef9ba25e1c2d55722436d4600abd2a2ef8554c7b2badaef4255bd611fbb'
    assert bound(details['correct']['source']).read_bytes()==correct_source
    for name,text,_ in catalog.variants(correct_source.decode()):assert bound(details[name]['source']).read_bytes()==text.encode()
    assert set(details)=={'correct',*(name for name,_,_ in catalog.variants(correct_source.decode()))}
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    assert document(public['lock']['path'])['public_parameters']==(
        '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
    assert public['exports']=={HIA_EXPORTS[op]:dict(parameters=[6,7,1] if op=='copy' else [7,1],physical_widths=[2,2,1] if op=='copy' else [2,1],physical_words=5 if op=='copy' else 3) for op in OPERATIONS}
    assert build['hia_compiler_processes_scope']=='Successfully completed modules only; attempted processes are recorded separately'
    attempts=build['compiler_attempts'];assert attempts['scope_completed'] is True and attempts['active'] is False
    assert attempts['attempted_compiler_processes']==build['attempted_compiler_processes']==27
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
        maxima={key:max(counts[key],result['counts'].get(key,0)) for key in ('maximum_destination_capture','maximum_source_capture')}
        counts.update(result['counts']);counts.update({key:value-counts[key] for key,value in maxima.items()})
        wrong.extend(result['actual_compiled_incorrect_variants'])
        saved=replay['parts'][index];assert saved['status']=='PASS'
        assert all(result['counts'].get(key,0)==value for key,value in saved['counts'].items())
        assert saved['correct_model_stages']==result['correct_model_stages']
        for key in ('hia_by_operation','c_by_operation'):assert saved[key]==result[key]
        assert saved['saved_observation_controls']==list(CONTROL_NAMES[index])
        assert saved['persistent_sequences']==(1 if index==0 else 0)
        for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert saved[key]==0
    assert counts['hia_calls']==5508 and counts['original_c_calls']==4274 and counts['ffi_events']==19564
    assert counts['group/ordinary']==4146 and counts['group/protected']==309 and counts['group/raw-pointer']==1033
    assert counts['group/persistent']==12 and counts['persistent_transitions']==11 and counts['persistent_caller_byte_assignments']==5
    assert counts['maximum_destination_capture']==1048584 and counts['maximum_source_capture']==1048584
    assert len(wrong)==counts['group/incorrect']==8 and counts['one_mib_hia_calls']==counts['one_mib_c_calls']==6
    for side in ('hia','original_c'):
        assert native[side+'_calls']==native[side+'_attempts']==native[side+'_returns']==counts[side+'_calls']
    assert native['protected_hia_calls']==1342 and native['protected_original_c_calls']==257
    assert native['subject_library_loads']==10 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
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
        str(root/'tests/test_linux_bitmap_bulk_dynamic_v2_native.py'),'--protected',str(build_path),
        '--reference-report',native['reference_report']['path'],'--output',str(Path(native['output'])/'protected/observed')]
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['replayed_hia_calls']==5508 and replay['replayed_original_c_calls']==4274
    assert replay['default_runtime_adopted'] is False and replay['full_linux_acceptance']=='HOLD'
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==27 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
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
    return dict(schema='heptakernel.bitmap-bulk-dynamic-native-independent-readback.v2',status='PASS',
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        hia_by_operation=native['hia_by_operation'],c_by_operation=native['c_by_operation'],
        source_inputs=114,reference_source_inputs=75,complete_original_C_files=23,unchanged_original_C_regions=13,
        original_C_selected_bytes=1460,original_C_function_bytes=882,original_C_functions=5,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=dict(counts),parts=parts,
        actual_compiled_incorrect_variants=wrong,stack_required_bytes=stacks,
        public_abi=public,observed_compiler_attempts=actual,
        replay_static_decoders=dict(decodes),replay_rejected_attempts=0,
        saved_observation_controls=[part['saved_observation_controls'] for part in replay['parts']],
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        raw_C_pointer_calls=0,native_access_order_equivalence_claimed=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)

def preparation_readback(root):
    failed=Path('/home/agent/heptakernel-0095-bulk-dynamic-v2-reference-r1')
    report=document(failed/'report.json')
    assert report['status']=='FAIL' and report['original_c_compiler_attempts']==1 and report['original_c_compilations']==0
    assert report['compiler_driver_processes_started']==len(report['commands'])==6
    assert report['original_c_calls']==report['hia_calls']==report['library_loads']==report['guest_executions']==0
    assert len(report['source_inputs'])==75
    for name,row in report['source_inputs'].items():
        saved=failed/'inputs'/name;raw=saved.read_bytes()
        assert row['path']==str(root/name) and row['bytes']==len(raw) and row['sha256']==sha(raw)
        assert row['mode']==saved.stat().st_mode&0o777
    source=bound(report['source']).read_bytes()
    assert source.count(b'_Static_assert(!small_const_nbits(nbits), "wrapper count must be dynamic");')==3
    assert not (failed/'reference-1.so').exists() and not (failed/'reference-2.so').exists()
    commands=report['commands'];assert [row['compilation'] for row in commands]==[False]*5+[True]
    assert [row['exit'] for row in commands]==[0]*5+[1]
    for row in commands:
        assert row['started'] is True and row['process_group_stopped'] is True
        bound(row['stdout']);bound(row['stderr'])
    diagnostics=bound(commands[-1]['stderr']).read_text()
    assert diagnostics.count('error: expression in static assertion is not constant')==3
    current_path=Path('/home/agent/heptakernel-0095-bulk-dynamic-v2-reference-r2/report.json')
    current=document(current_path);check_reference(current,root)
    new_source=bound(current['source']).read_bytes()
    removed=b'    _Static_assert(!small_const_nbits(nbits), "wrapper count must be dynamic");\n'
    assert source.replace(removed,b'')==new_source
    assert report['regions']==current['regions'] and report['source_preflight']==current['source_preflight']
    audit_path=Path('/home/agent/heptakernel-0095-bulk-dynamic-v2-reference-preflight-r2/verify-receipt.json')
    audit=document(audit_path);assert audit['status']=='PASS_FILE_ONLY_REFERENCE_VERIFICATION'
    assert audit['reference_report']==identity(current_path) and audit['rejected_attempts']==[]
    assert audit['new_compilers']==audit['new_static_decoders']==audit['new_library_loads']==audit['new_target_calls']==0
    return dict(failed_first_build=identity(failed/'report.json'),failed_C_compile_attempts=1,
        failed_C_successful_compilations=0,failed_C_target_calls=0,failed_HIA_calls=0,
        actual_compile_failure_diagnostics=identity(commands[-1]['stderr']['path']),
        separately_completed_preliminary_build=identity(current_path),separate_preliminary_C_compilations=2,
        preliminary_file_only_audit=identity(audit_path),all_original_regions_and_original_source_locks_unchanged=True,
        correction='Removed only the three invalid runtime-parameter wrapper-body static assertions',
        preliminary_reference_is_campaign_proof=False)

def archive_readback(root,destination,receipt):
    assert sha((destination/'manifest.json').read_bytes())=='9c9b8040d529de619337d22b92ecdf2f7e2a97b5e5f4a35c13e58690ea189a6c'
    manifest=document(destination/'manifest.json');archive=destination/'raw-evidence.tar.xz'
    assert manifest['status']=='ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs']==114
    raw=archive.read_bytes()
    assert len(raw)==manifest['archive']['bytes']==5314836
    assert sha(raw)==manifest['archive']['sha256']=='a8ca031f818521b85ac1c17c8058b8fa1ce4fe94b727735c1681a2ad7c15e8cd'
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
    assert manifest['qualified_campaign_c_compilations']==2 and manifest['separate_current_reference_preflight_c_compilations']==2
    assert manifest['all_qualified_inputs_unchanged_after_first_native_build'] is True
    assert manifest['preliminary_reference_is_campaign_proof'] is manifest['independent_preflight_is_native_qualification'] is False
    assert all(manifest[key]==0 for key in ('new_compiler_calls','new_subject_calls','new_original_c_calls','new_guest_executions'))
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    named_files={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    assert manifest['historical_failed_c_compile_attempts']==1 and manifest['historical_failed_c_completed_compilations']==0
    assert manifest['historical_failed_preflight_gcc_driver_processes']==6
    assert manifest['qualified_campaign_gcc_driver_processes']==manifest['separate_successful_preflight_gcc_driver_processes']==7
    assert manifest['total_retained_c_compile_attempts']==5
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
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==1203
    assert logical_bytes==manifest['logical_bytes']==132046114
    receipt['archive']=dict(path=str(archive),bytes=len(raw),sha256=sha(raw),
        members=len(names),logical_bytes=logical_bytes,exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons)
    receipt['separately_retained_reference_preflight_C_compilations']=2
    receipt['preliminary_reference_is_campaign_proof']=False


def main():
    assert len(sys.argv)==6,'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root,build_path,native_path,replay_path,destination=[Path(value).resolve() for value in sys.argv[1:]]
    assert destination.is_dir()
    receipt=saved_readback(root,build_path,native_path,replay_path)
    receipt['reference_preparation_history']=preparation_readback(root)
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['reader']=identity(__file__)
    receipt['command']=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        *map(str,(root,build_path,native_path,replay_path,destination))]
    output=destination/'independent-readback.json';output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=receipt['counts'],archive_members=receipt['archive']['members'],receipt=str(output)),sort_keys=True))

if __name__=='__main__':main()

