#!/usr/bin/env python3
"""Read every saved bitmap-parselist observation using independent regex and bit-set semantics."""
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
        extra=7 if c_side and role==1 else 0;length=len(logical)+extra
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
        assert desc['readonly_mapping'] is (protected and role==0)
        pad=(-body-case['views'][role]['offset'])%8 if c_side and role==1 else 0
        assert type(saved['logical_offset']) is int and saved['logical_offset']==pad
        complete=bytes([0x91+role])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected:complete+=bytes([0xB1+role])*64
        assert saved['complete_hex']==complete.hex() and len(complete)==size
        addresses[role]=body+pad;spans.append((physical_start,physical_end))
    return addresses,spans

HIA_EXPORTS={'parse':'native_linux_bitmap_parselist64_v1'}
C_EXPORTS={'parse':'oracle_bitmap_parselist'}

def metadata(text_length,map_length,raw_bits):
    assert all(type(value) is int and 0<=value<=MASK for value in (text_length,map_length,raw_bits))
    bits=raw_bits%4294967296
    return text_length<=4096 and map_length<=4096 and bits<=32768 and 8*((bits+63)//64)<=map_length

def raw_expected(case):
    assert not metadata(case['text_length'],case['output_length'],case['nbits']) or case['text_length']==0
    assert case['expected_return']==EINVAL
    return dict(return_u64=EINVAL,roots_after_hex=[],admitted=False,original_c_admitted=False,
        normalized_bits=case['nbits']%4294967296,required_bytes=None,nul_offset=None,
        committed_regions=0,group_steps=0,wrapped_group_steps=0)

def wrong_expected(name,case):
    if name=='skips-initial-zero':status,roots=0,case['roots_hex']
    elif name=='no-u32-group-wrap':status,roots=0,literal_state(case,(64,))
    elif name=='leading-newline-stops':status,roots=0,literal_state(case,())
    elif name=='requires-group-delimiter':status,roots=EINVAL,literal_state(case,())
    elif name=='raw-bits':status,roots=EINVAL,case['roots_hex']
    elif name=='format-error-as-range':status,roots=ERANGE,case['roots_hex']
    elif name=='accepts-2pow32':status,roots=0,literal_state(case,(0,))
    else:raise AssertionError('Unrecognized incorrect variant: '+name)
    return dict(return_u64=status,roots_after_hex=roots)

def arguments(case,addresses,c_side,raw):
    if raw:
        assert not c_side
        return [0,case['text_length'],0,case['output_length'],case['nbits']]
    text=addresses[0]+case['views'][0]['offset'];bitmap=addresses[1]+case['views'][1]['offset']
    if c_side:
        assert text>0 and bitmap>0 and bitmap%8==0
        bits=case['nbits']%4294967296
        return [text,bitmap,bits if bits<1<<31 else bits-4294967296]
    return [text,case['views'][0]['length'],bitmap,case['views'][1]['length'],case['nbits']]

def stage(case,correct,raw):
    if raw:return 'raw-preflight-refusal'
    if not metadata(case['views'][0]['length'],case['views'][1]['length'],case['nbits']):return 'metadata-refusal'
    if not correct['admitted']:return 'missing-captured-nul'
    return {0:'success',EINVAL:'parse-einval',ERANGE:'parse-erange',EOVERFLOW:'parse-eoverflow'}[correct['return_u64']]


def inspect_part(path,plans,bindings):
    part=document(path);assert part['status']=='PASS'
    protected=part['protected'];assert type(protected) is bool
    counts=Counter();stages=Counter();wrong=[];domain=set();retained=None;generation=None;previous_expected=None
    output=Path(part['output'])
    assert bound(part['observations'])==output/'observations.jsonl.gz'
    assert bound(part['events'])==output/'events.jsonl'
    with gzip.open(output/'observations.jsonl.gz','rt') as observations,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            row=strict(next(observations));case=spec['case'];group=spec['group'];raw=group=='raw-pointer'
            assert set(row)=={'index','spec','hia','original_c','c_projection'}
            assert type(row['index']) is int and row['index']==index
            assert json.dumps(row['spec'],sort_keys=True,allow_nan=False)==json.dumps(spec,sort_keys=True,allow_nan=False)
            correct=raw_expected(case) if raw else independent_model(case)
            wanted=wrong_expected(spec['variant'],case) if group=='incorrect' else correct
            before=[] if raw else case['roots_hex']
            if group=='persistent':
                if retained is None:generation=index
                else:
                    assert before==update_roots(previous_expected,case['caller_updates'])
                    for side in ('hia','original_c'):
                        check_continuation(row[side]['before'],retained[side]['after'],case['caller_updates'])
            allocation=generation if group=='persistent' else index
            if raw:assert row['original_c'] is row['c_projection'] is None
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
                after=(correct['roots_after_hex'] if called else before) if c_side else wanted['roots_after_hex']
                addresses,spans[side]=check_memory(observed['before'],case,before,allocation,protected,c_side,raw)
                after_addresses,after_spans=check_memory(observed['after'],case,after,allocation,protected,c_side,raw)
                assert addresses==after_addresses and spans[side]==after_spans
                argv=arguments(case,addresses,c_side,raw)
                assert type(observed['argv']) is list and all(type(value) is int for value in observed['argv'])
                assert observed['argv']==argv
                if not c_side:assert all(0<=value<=MASK for value in argv)
                if called:
                    result=correct['return_u64'] if c_side else wanted['return_u64']
                    if c_side:result=result if result<1<<63 else result-(1<<64)
                    assert type(observed['value']) is int and observed['value']==result
                    assert -(1<<31)<=result<1<<31 if c_side else 0<=result<=MASK
                    entry=C_EXPORTS['parse'] if c_side else HIA_EXPORTS['parse']
                    assert strict(next(events))==dict(index=index,side=side,event='attempt',entry=entry,argv=argv)
                    assert strict(next(events))==dict(index=index,side=side,event='return',entry=entry,value=result)
                    counts['ffi_events']+=2
                else:assert observed['value'] is None and observed['before']==observed['after']
                counts[side+'_calls']+=called
            called=correct['original_c_admitted']
            if not raw:
                assert all(end<=other or other_end<=start for start,end in spans['hia'] for other,other_end in spans['original_c'])
                projection='aligned-c-projection' if row['hia']['argv'][2]%8 else 'equally-aligned-disjoint-copy'
                assert row['c_projection']==projection
                counts['unaligned_hia_map_calls']+=row['hia']['argv'][2]%8!=0
                counts['aligned_c_projection_calls']+=called and projection=='aligned-c-projection'
                if called:
                    counts['original_c_error_calls']+=row['original_c']['value']!=0
                    counts['original_c_state_changed_error_calls']+=row['original_c']['value']!=0 and correct['roots_after_hex']!=before
                    counts['original_c_region_preserving_error_calls']+=row['original_c']['value']!=0 and correct['committed_regions']>0
                    if spec['variant']=='correct':assert row['hia']['value']==row['original_c']['value']&MASK
                    if protected:
                        for role,name in ((0,'text'),(1,'bitmap')):
                            memory=row['original_c']['before']['roots'][role]
                            counts['c_logical_'+name+'_end_at_guard_calls']+=memory['logical_offset']+memory['logical_bytes']==memory['description']['length']
                counts['maximum_text_capture']=max(counts['maximum_text_capture'],case['views'][0]['length'])
                counts['maximum_bitmap_capture']=max(counts['maximum_bitmap_capture'],case['views'][1]['length'])
            else:
                counts['raw_text_extent_at_least_2pow63']+=case['text_length']>=1<<63
                counts['raw_bitmap_extent_at_least_2pow63']+=case['output_length']>=1<<63
            counts['raw_pointer_calls']+=raw;counts['persistent_calls']+=group=='persistent'
            counts['incorrect_calls']+=group=='incorrect';counts['original_c_skips']+=not called
            counts['low32_nbits_carriers']+=case['nbits']>U32
            for key in ('committed_regions','group_steps','wrapped_group_steps'):
                counts['correct_model_'+key]+=correct[key]
            counts['correct_model_wrapped_group_cases']+=correct['wrapped_group_steps']>0
            counts['group/'+group]+=1;stages[stage(case,correct,raw)]+=1
            if group=='persistent':
                if retained is not None:
                    counts['persistent_transitions']+=1;counts['persistent_caller_byte_assignments']+=len(case['caller_updates'])
                retained=row;previous_expected=wanted['roots_after_hex']
            if case['id'].startswith('byte-grammar/'):
                domain.add(tuple(map(int,case['id'].split('/')[1:])))
                counts['byte_grammar_calls']+=1
        assert observations.read()==events.read()==''
    for side in ('hia','original_c'):
        assert part[side+'_calls']==part[side+'_attempts']==part[side+'_returns']==counts[side+'_calls']
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','persistent_calls','raw_pointer_calls','incorrect_calls',
                 'original_c_error_calls','original_c_state_changed_error_calls','original_c_region_preserving_error_calls'):
        assert part[name]==counts[name]
    assert part['complete_roots_and_loaded_text_checked_each_call'] is True
    assert part['native_access_order_equivalence_claimed'] is False
    assert part['default_runtime_adopted'] is False and part['full_linux_acceptance']=='HOLD'
    assert part['new_hia_compilers']==part['new_native_gate_calls']==part['guest_executions']==0
    if not protected:assert domain=={(byte,position) for byte in range(256) for position in range(7)}
    return dict(part=identity(path),counts=dict(counts),correct_model_stages=dict(stages),
        actual_compiled_incorrect_variants=wrong,actual_byte_grammar_cardinality=len(domain))

def check_reference(reference,root):
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==82 and reference['source_preflight']['file_count']==32
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    for key,value in dict(CONFIG_64BIT=1,byteorder='little',unsigned_int_bits=32,unsigned_long_bits=64,
        pointer_bits=64,text_capture_limit=4096,map_capture_limit=4096,admitted_nbits=[0,32768],
        caller_word_alignment=8,source_text_alignment=1,requires_captured_NUL_before_first_destination_store=True,
        generic_bitmap_set=True,generic_memset=True,generic_strncasecmp=True,uint32_group_iteration_wrap_preserved=True,
        original_C_returns='signed-int32',original_source_readonly=True,source_destination_disjoint=True,
        original_definition_bytes=5923,original_definitions=22,original_selected_bytes=20068,
        unchanged_regions=107,original_data_tables=1).items():
        assert configuration[key]==value
    assert reference['signatures']=={'oracle_bitmap_parselist':dict(
        parameters=['const-char-pointer','ulong-pointer','signed-int32'],result='signed-int32')}
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-bitmap-parselist-v1-linux-source-lock.json'
    assert preflight['lock']['sha256']=='7f5a32d7c4fb3d49eafee26d077fb1405b3deec02e9a71f22ed6f4ef03a0fe2d'
    assert len(preflight['files'])==32 and len(preflight['source_locks'])==3
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==107
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes()
        raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==20068
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'bitmap-parselist-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-DCONFIG_64BIT=1','-U__HAVE_ARCH_STRNCASECMP','-U__HAVE_ARCH_MEMSET',
                '-fno-strict-aliasing','-fno-strict-overflow','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands'])==2
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes()
    check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))


CONTROL_NAMES=(
    ('hia-status','original-c-return','signed-int32-extension','text-root-byte','bitmap-root-byte',
     'partial-error-write-erased','committed-region-erased','bitmap-tail-byte','c-text-byte','c-alignment-padding',
     'c-unaligned-pointer','hia-full-nbits','c-nbits-normalization','skipped-c-call','admitted-parse-error-skipped',
     'missing-nul-clears','wrapped-low-bits-erased','leading-newline-stops','plain-newline-continues',
     'grouped-newline-stops','zero-bit-error-order','decimal-overflow-accepted','distinct-root-overlap',
     'cross-side-overlap','sealed-text','retained-address','retained-caller-update','retained-c-state'),
    ('raw-text-pointer','raw-bitmap-pointer','raw-text-length','raw-map-length','raw-nbits'))

def saved_readback(root,build_path,native_path,replay_path):
    build,native,replay=map(document,(build_path,native_path,replay_path))
    assert build['status']=='COMPILED' and native['status']==replay['status']=='PASS'
    assert native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    assert build['hia_compiler_processes']==24 and build['native_prelink_calls']==len(build['builds'])==8
    assert len(build['source_inputs'])==122
    check_sources(build,root);check_artifacts(build);check_artifacts(native)
    sys.path.insert(0,str(root/'tests'))
    import linux_bitmap_parselist_v1_cases as catalog
    def plans(protected):
        if protected:
            for case in catalog.protected_cases():yield dict(group='protected',variant='correct',case=case)
            for case in catalog.raw_pointer_cases():yield dict(group='raw-pointer',variant='correct',case=case)
        else:
            for case in catalog.cases():yield dict(group='ordinary',variant='correct',case=case)
            for case in catalog.persistent_cases():yield dict(group='persistent',variant='correct',case=case)
            for name,source,case in catalog.variants((root/'src/linux_bitmap_parselist_v1.hepta').read_text()):
                yield dict(group='incorrect',variant=name,case=case)
    details,bindings={},{}
    expected_exports={HIA_EXPORTS['parse']:dict(effects=14,parameters=[6,7,1])}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for entry in item['artifacts'].values():bound(entry)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']==expected_exports and len(item['stack'])==1
    assert len({row['file_sha256'] for row in bindings.values()})==8
    correct_source=(root/'src/linux_bitmap_parselist_v1.hepta').read_bytes()
    assert sha(correct_source)=='65965c39f8168f60f628ee535484ffab7eb88fef8db84799df03d7ac7d58d148'
    assert bound(details['correct']['source']).read_bytes()==correct_source
    for name,text,_ in catalog.variants(correct_source.decode()):assert bound(details[name]['source']).read_bytes()==text.encode()
    assert set(details)=={'correct',*(name for name,_,_ in catalog.variants(correct_source.decode()))}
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
        names=set(details)|{'original_c'} if kind=='ordinary' else {'correct','original_c'}
        assert set(part['libraries'])==names
        for name,library in part['libraries'].items():
            assert library['binding']==bindings[name]
            assert library['sealed_path'].startswith('/proc/self/fd/') and library['sealed_path'].rsplit('/',1)[1].isdigit()
            assert type(library['text_base']) is int and 0<library['text_base']<1<<64
            assert library['file']==(reference['library'] if name=='original_c' else details[name]['library'])
            assert library['exports']==list(C_EXPORTS.values() if name=='original_c' else HIA_EXPORTS.values())
        result=inspect_part(path,plans(kind=='protected'),bindings);parts.append(result)
        maxima={key:max(counts[key],result['counts'].get(key,0)) for key in ('maximum_text_capture','maximum_bitmap_capture')}
        counts.update(result['counts']);counts.update({key:value-counts[key] for key,value in maxima.items()})
        wrong.extend(result['actual_compiled_incorrect_variants'])
        saved=replay['parts'][index];assert saved['status']=='PASS'
        assert all(result['counts'].get(key,0)==value for key,value in saved['counts'].items())
        assert saved['correct_model_stages']==result['correct_model_stages']
        assert saved['saved_observation_controls']==list(CONTROL_NAMES[index])
        assert saved['persistent_sequences']==(1 if index==0 else 0)
        for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert saved[key]==0
    assert counts['hia_calls']==3280 and counts['original_c_calls']==2730 and counts['ffi_events']==12020
    assert counts['group/ordinary']==2951 and counts['group/protected']==154 and counts['group/raw-pointer']==158
    assert counts['group/persistent']==10 and counts['persistent_transitions']==9
    assert counts['maximum_text_capture']==counts['maximum_bitmap_capture']==4097
    assert len(wrong)==counts['group/incorrect']==7 and counts['byte_grammar_calls']==1792
    for side in ('hia','original_c'):
        assert native[side+'_calls']==native[side+'_attempts']==native[side+'_returns']==counts[side+'_calls']
    assert native['protected_hia_calls']==312 and native['protected_original_c_calls']==60
    assert native['subject_library_loads']==9 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
    for name in ('aligned_c_projection_calls','unaligned_hia_map_calls','original_c_error_calls',
                 'original_c_state_changed_error_calls','original_c_region_preserving_error_calls',
                 'persistent_calls','raw_pointer_calls','incorrect_calls'):
        assert native[name]==counts[name]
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
        str(root/'tests/test_linux_bitmap_parselist_v1_native.py'),'--protected',str(build_path),
        '--reference-report',native['reference_report']['path'],'--output',str(Path(native['output'])/'protected/observed')]
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['replayed_hia_calls']==3280 and replay['replayed_original_c_calls']==2730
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
    return dict(schema='heptakernel.bitmap-parselist-native-independent-readback.v1',status='PASS',
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=122,reference_source_inputs=82,complete_original_C_files=32,unchanged_original_C_regions=107,
        original_C_selected_bytes=20068,original_C_function_bytes=5923,original_C_functions=22,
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
    assert manifest['status']=='ARCHIVE_READBACK_PASS' and manifest['bound_source_inputs']==122
    raw=archive.read_bytes()
    assert len(raw)==manifest['archive']['bytes']==5091032
    assert sha(raw)==manifest['archive']['sha256']=='42b6cb63f3d7f87afba68c46c9a6b1111fc80ac7f591ceef19b700e08ac1bb9c'
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
    assert manifest['qualified_campaign_c_compilations']==2 and manifest['separate_current_reference_preflight_c_compilations']==2
    assert manifest['historical_harness_preflight_precedes_ci_filter_revision'] is True
    assert manifest['preliminary_reference_is_campaign_proof'] is manifest['independent_preflight_is_native_qualification'] is False
    assert all(manifest[key]==0 for key in ('new_compiler_calls','new_subject_calls','new_original_c_calls','new_guest_executions'))
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    named_files={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    assert named_files=={'retention/pack.py':Path('/tmp/heptakernel-0095-parselist-retain.py'),
        'retention/receipt.py':Path('/tmp/heptakernel-0095-parselist-receipt.py'),
        'retention/readme-template.md':Path('/tmp/heptakernel-0095-parselist-readme-template.md'),
        'source-checkpoint/remote-parselist-source.tar.gz':Path('/workspace/scratch/0095a5ad5451/heptakernel-recovery/remote-parselist-source.tar.gz')}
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
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==1263
    assert logical_bytes==manifest['logical_bytes']==35715788
    receipt['archive']=dict(path=str(archive),bytes=len(raw),sha256=sha(raw),
        members=len(names),logical_bytes=logical_bytes,exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons)
    receipt['historical_harness_preflight_precedes_ci_filter_revision']=True
    receipt['historical_harness_preflight_used_as_final_build_inputs']=False
    receipt['separately_retained_reference_preflight_C_compilations']=2
    receipt['preliminary_reference_is_campaign_proof']=False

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

