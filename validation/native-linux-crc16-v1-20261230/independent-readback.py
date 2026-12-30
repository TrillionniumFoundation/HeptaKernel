#!/usr/bin/env python3
"""Independently read saved CRC16 readonly-owner observations; no target execution."""
import copy, gzip, hashlib, io, json, math, re, struct, sys, tarfile
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('The independent reader requires assertions')
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
denied=[]
def no_execution(event,arguments):
    if event=='subprocess.Popen' or event.startswith(('ctypes.','socket.')) or event in {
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





from copy import deepcopy
from types import SimpleNamespace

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

SCALARS=("nbytes","raw_crc")
ENTRIES={"checksum":"native_linux_crc16_v1"}
independent_outcome=expected
independent_wrong=wrong_expected

def independent_shape(operation,length,fields,*,raw_null=False):
    assert operation=='checksum' and set(fields)==set(SCALARS)
    u64(length)
    for value in fields.values():u64(value)
    count=fields['nbytes'];admitted=count<=length;no_access=count==0 or not admitted
    return dict(admitted=admitted,original_c_admitted=admitted and not raw_null,no_access=no_access,
                return_if_no_access=(fields['raw_crc']&65535 if admitted else BAD) if no_access else None)


SCHEMA='heptakernel.linux-crc16-native.v1'
C_EXPORTS={'checksum':'oracle_crc16'}
C_SIGNATURES={'oracle_crc16':dict(parameters=['unsigned-short16','const-void-pointer','unsigned-size_t64'],result='unsigned-short16')}
CATALOG_SHA='39ce358eacccaf679994188187e611d055faa6b9da96304da96d407af7512c35'
SOURCE_SHA='54648b51fe42ad0a4368bf07003226a663f8e400634230bc64fda131ec9622d9'
REVIEW_SHA='d40cc9520f56175f651efe061f55ff101cc50a59c05cb0f60d733ede66068203'

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def unsigned(value):assert type(value) is int and 0<=value<=MASK
def crc_states(value):
    assert type(value) is dict and set(value)=={'hia','original_c'}
    assert all(x is None or type(x) is int and 0<=x<65536 for x in value.values())
def crc_argument(case,state):
    if case.get('crc_from_previous',False):
        assert case['operation']=='checksum' and type(state) is int and 0<=state<65536
        return state
    unsigned(case['raw_crc']);return case['raw_crc']
def declared_signature(case,side):
    assert case['operation']=='checksum' and side in ('hia','original_c')
    if side=='original_c':return C_SIGNATURES['oracle_crc16']
    return dict(parameters=['void-pointer']+['unsigned-int64']*3,result='unsigned-int64')
def check_return(value,case,side):
    assert case['operation']=='checksum'
    if side=='hia':unsigned(value)
    else:assert side=='original_c' and type(value) is int and 0<=value<65536
def raw_expected(case):
    assert case['null_pointer'] is True and len(case['lengths'])==1
    fields={key:case[key] for key in SCALARS}
    shape=independent_shape(case['operation'],case['lengths'][0],fields,raw_null=True)
    assert shape['no_access'] and shape['original_c_admitted'] is False
    assert type(case['expected_return']) is int and case['expected_return']==shape['return_if_no_access']
    return dict(return_u64=shape['return_if_no_access'],roots_after_hex=[],admitted=shape['admitted'],original_c_admitted=False,original_c_return=None)
def expected_sides(spec,carries,c_before):
    case=spec['case'];crc_states(carries)
    if spec['group']=='raw-pointer':
        assert c_before is None and carries==dict(hia=None,original_c=None)
        correct=raw_expected(case);return correct,correct,None
    hcrc=crc_argument(case,carries['hia']) if case['operation']=='checksum' else None
    correct=independent_outcome(case,crc_override=hcrc)
    wanted=correct if spec['variant']=='correct' else independent_wrong(spec['variant'],case)
    ccase=deepcopy(case);ccase['roots_hex']=c_before
    ccrc=crc_argument(case,carries['original_c']) if case['operation']=='checksum' else None
    cexpected=independent_outcome(ccase,crc_override=ccrc)
    return wanted,correct,cexpected
def actual_arguments(case,base,side,crc,*,raw=False,called=True):
    for field in SCALARS:unsigned(case[field])
    if side=='original_c' and not called:return None
    if raw:ptr=0;length=case['lengths'][0]
    else:
        view=case['views'][0];ptr=base+view['offset'];length=view['length']
        unsigned(ptr);assert ptr>0
    if side=='hia':return [ptr,length,case['nbytes'],crc]
    assert not raw and case['nbytes']<=length
    return [crc&65535,ptr,case['nbytes']]
def complete_memory(memory,case,roots,allocation_index,protected,side,*,raw=False):
    assert type(memory) is dict and set(memory)=={'allocation_index','c_reference','raw_null','roots'}
    assert type(memory['allocation_index']) is int and memory['allocation_index']==allocation_index
    assert memory['c_reference'] is (side=='original_c') and memory['raw_null'] is raw
    if raw:
        assert memory['roots']==[] and roots==[];return 0,None
    assert type(memory['roots']) is list and len(memory['roots'])==len(roots)==1
    row=memory['roots'][0];logical=bytes.fromhex(roots[0]);d=row['description']
    assert set(row)=={'role','description','logical_offset','logical_bytes','complete_hex'}
    assert type(row['role']) is int and row['role']==0 and type(row['logical_offset']) is int and row['logical_offset']==0
    assert type(row['logical_bytes']) is int and row['logical_bytes']==len(logical)
    assert set(d)=={'base','body_address','offset','length','bytes','protected','readonly_mapping','exact_root_end_prot_none'}
    for key in ('base','body_address','offset','length','bytes'):unsigned(d[key])
    assert d['base']>0 and d['length']==len(logical)
    assert d['protected'] is protected and d['exact_root_end_prot_none'] is protected
    assert d['readonly_mapping'] is (protected and case['operation']=='checksum')
    if protected:
        size=((len(logical)+63)//4096+1)*4096;prefix=size-len(logical);suffix=b''
        assert d['base']%4096==0
        span=(d['base']-4096,d['base']+size+4096)
    else:
        prefix=64+(allocation_index*3)%16;suffix=bytes([0xb1])*64;size=prefix+len(logical)+64
        span=(d['base'],d['base']+size)
    assert d['offset']==prefix and d['bytes']==size and d['body_address']==d['base']+prefix
    assert row['complete_hex']==(bytes([0x91])*prefix+logical+suffix).hex()
    return d['body_address'],span
def memory_body(memory):
    assert not memory['raw_null'] and len(memory['roots'])==1
    row=memory['roots'][0];raw=bytes.fromhex(row['complete_hex']);d=row['description']
    return [raw[d['offset']:d['offset']+row['logical_bytes']].hex()]
def carry_after(spec,before,row,correct):
    after=deepcopy(before);case=spec['case']
    if spec['group']=='persistent' and case['operation']=='checksum':
        if correct['admitted']:
            check_return(row['hia']['value'],case,'original_c');after['hia']=row['hia']['value']
        if row['original_c']['called']:after['original_c']=row['original_c']['value']
    crc_states(after);return after
def check_transition(previous,current,case):
    assert previous['allocation_index']==current['allocation_index']
    expected=deepcopy(previous)
    for change in case.get('caller_updates',[]):
        assert set(change)=={'root','offset','value'} and change['root']==0
        assert type(change['offset']) is int and type(change['value']) is int and 0<=change['value']<256
        root=expected['roots'][0];assert 0<=change['offset']<root['logical_bytes']
        raw=bytearray.fromhex(root['complete_hex']);raw[root['description']['offset']+change['offset']]=change['value'];root['complete_hex']=raw.hex()
    assert canonical(expected)==canonical(current),'Retained owner continuity or caller assignment differs'
def check_row(row,spec,index,bindings,c_before,carries,allocation_index,protected,previous=None):
    assert set(row)=={'index','spec','c_before_roots_hex','crc_state_before','crc_state_after','hia','original_c','c_transport'}
    assert type(row['index']) is int and row['index']==index and canonical(row['spec'])==canonical(spec)
    crc_states(row['crc_state_before']);crc_states(row['crc_state_after'])
    assert canonical(row['crc_state_before'])==canonical(carries)
    assert canonical(row['c_before_roots_hex'])==canonical(c_before)
    wanted,correct,cwanted=expected_sides(spec,carries,c_before);case=spec['case'];raw=spec['group']=='raw-pointer'
    spans={}
    for side in ('hia','original_c'):
        if raw and side=='original_c':assert row[side] is None;continue
        call=row[side];is_c=side=='original_c';called=not is_c or cwanted['original_c_admitted']
        assert set(call)=={'called','entry','signature','argv','before','after','value','library_before','library_after'}
        assert call['called'] is called
        assert call['entry']==(C_EXPORTS[case['operation']] if is_c else ENTRIES[case['operation']])
        assert canonical(call['signature'])==canonical(declared_signature(case,side))
        before=[] if raw else c_before if is_c else case['roots_hex']
        after=[] if raw else (cwanted['roots_after_hex'] if called else c_before) if is_c else wanted['roots_after_hex']
        base,span=complete_memory(call['before'],case,before,allocation_index,protected,side,raw=raw)
        afterbase,afterspan=complete_memory(call['after'],case,after,allocation_index,protected,side,raw=raw)
        assert base==afterbase and span==afterspan;spans[side]=span
        crc=crc_argument(case,carries[side]) if case['operation']=='checksum' else None
        argv=actual_arguments(case,base,side,crc,raw=raw,called=called)
        assert canonical(call['argv'])==canonical(argv)
        if called:
            assert type(call['argv']) is list
            for word in call['argv']:unsigned(word)
            check_return(call['value'],case,side)
            assert canonical(call['value'])==canonical(cwanted['original_c_return'] if is_c else wanted['return_u64'])
        else:assert call['value'] is None and call['argv'] is None
        assert canonical(call['before'])==canonical(call['after']),'Readonly complete owner changed'
        expected_binding=bindings['original_c' if is_c else spec['variant']]
        assert canonical(call['library_before'])==canonical(expected_binding)==canonical(call['library_after'])
        if previous is not None:check_transition(previous[side]['after'],call['before'],case)
    if not raw:
        h,c=spans['hia'],spans['original_c'];assert h[1]<=c[0] or c[1]<=h[0]
        transport='readonly-byte-view' if cwanted['original_c_admitted'] else 'metadata-refusal'
        assert row['c_transport']==transport
    else:assert row['c_transport'] is None
    assert canonical(row['crc_state_after'])==canonical(carry_after(spec,carries,row,correct))
    if spec['variant']!='correct':
        assert canonical((wanted['return_u64'],wanted['roots_after_hex']))!=canonical((correct['return_u64'],correct['roots_after_hex']))
    return wanted,correct,cwanted
def expected_events(row,side):
    call=row[side];case=row['spec']['case']
    assert call is not None and call['called']
    check_return(call['value'],case,side)
    base=dict(index=row['index'],side=side,entry=call['entry'],signature=declared_signature(case,side))
    return [dict(base,event='attempt',argv=call['argv']),dict(base,event='return',value=call['value'])]
def check_events(events,row,side):
    actual=[strict(next(events)),strict(next(events))]
    assert canonical(actual)==canonical(expected_events(row,side))
    return actual

OBSERVATION_KEYS=('hia_calls','original_c_calls','raw_pointer_calls','raw_admitted_no_access_hia_calls',
    'persistent_calls','incorrect_calls','u16_c_calls','zero_u16_c_calls','above_byte_c_calls',
    'metadata_c_skips','no_access_hia_calls','no_access_c_calls','carry_consuming_hia_calls','carry_consuming_c_calls',
    'carry_state_divergent_calls','carry_inputs_divergent_calls','long_message_hia_calls','long_message_c_calls')

def used_ranges(case,correct):
    return [(0,case['nbytes'])] if correct['admitted'] and case['nbytes'] else []

def update_roots(roots,changes):
    raw=[bytearray.fromhex(value) for value in roots]
    for change in changes:
        assert set(change)=={'root','offset','value'} and all(type(v) is int for v in change.values())
        assert change['root']==0 and 0<=change['offset']<len(raw[0]) and 0<=change['value']<256
        raw[0][change['offset']]=change['value']
    return [bytes(value).hex() for value in raw]
def classify(row,correct):
    spec=row['spec'];case=spec['case'];raw=spec['group']=='raw-pointer'
    called=row['original_c'] is not None and row['original_c']['called']
    counts=Counter({key:0 for key in OBSERVATION_KEYS})
    flags=dict(hia_calls=True,original_c_calls=called,raw_pointer_calls=raw,
       raw_admitted_no_access_hia_calls=raw and correct['admitted'],persistent_calls=spec['group']=='persistent',
       incorrect_calls=spec['group']=='incorrect',u16_c_calls=called,
       zero_u16_c_calls=called and row['original_c']['value']==0,
       above_byte_c_calls=called and row['original_c']['value']>255,
       metadata_c_skips=not raw and row['c_transport']=='metadata-refusal',
       no_access_hia_calls=spec['variant']=='correct' and (not correct['admitted'] or case['nbytes']==0),
       no_access_c_calls=called and case['nbytes']==0,
       carry_consuming_hia_calls=case.get('crc_from_previous',False),
       carry_consuming_c_calls=case.get('crc_from_previous',False) and called,
       carry_state_divergent_calls=spec['group']=='persistent' and row['crc_state_before']['hia']!=row['crc_state_before']['original_c'],
       carry_inputs_divergent_calls=case.get('crc_from_previous',False) and called and row['hia']['argv'][-1]&65535!=row['original_c']['argv'][0],
       long_message_hia_calls=spec['variant']=='correct' and correct['admitted'] and case['nbytes']>=65536)
    flags['long_message_c_calls']=flags['long_message_hia_calls'] and called
    for key,value in flags.items():counts[key]=int(value)
    return counts
def correct_stage(spec,correct):
    if spec['group']=='raw-pointer':return 'raw-empty-checksum' if correct['admitted'] else 'raw-refusal'
    if not correct['admitted']:return 'metadata-refusal'
    if spec['case']['operation']=='checksum' and spec['case']['nbytes']==0:return 'empty-checksum'
    return spec['case']['operation']
def require(condition,message):
    if not condition:raise AssertionError(message)
def exact_json(value):return canonical(value).decode()
def verify_events(events,row,side):
    if row[side] is not None and row[side]['called']:check_events(events,row,side)
def verify_row(row,spec,index,libraries,c_before,carries,*,protected):
    first=index-spec['case']['retained_step'] if spec['group']=='persistent' else index
    wanted,correct,cwanted=check_row(row,spec,index,libraries,c_before,carries,first,protected)
    return correct,wanted,cwanted
def verify_retained_transition(previous,row,case):
    assert canonical(row['crc_state_before'])==canonical(previous['crc_state_after'])
    for side in ('hia','original_c'):check_transition(previous[side]['after'],row[side]['before'],case)


def corpus(root):
    import importlib.util
    path=root/'tests/linux_crc16_v1_cases.py';source=(root/'src/linux_crc16_v1.hepta').read_text()
    assert sha(path.read_bytes())==CATALOG_SHA and sha(source.encode())==SOURCE_SHA
    module_spec=importlib.util.spec_from_file_location('crc16_independent_catalog',path)
    module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
    assert tuple(module.SCALAR_FIELDS)==SCALARS and module.EXPORTS==ENTRIES
    ordinary=list(module.cases());protected=list(module.protected_cases());retained=list(module.persistent_cases());raw=list(module.raw_pointer_cases())
    wrong=list(module.variants(source));assert [len(x) for x in (ordinary,protected,retained,raw,wrong)]==[4577,69,20,240,9]
    variants={'correct':source};variants.update((name,text) for name,text,_ in wrong)
    plans={False:[dict(group='ordinary',variant='correct',case=c) for c in ordinary]+[dict(group='persistent',variant='correct',case=c) for c in retained]+
             [dict(group='incorrect',variant=name,case=c) for name,_,c in wrong],
           True:[dict(group='protected',variant='correct',case=c) for c in protected]+[dict(group='raw-pointer',variant='correct',case=c) for c in raw]}
    assert len(plans[False])==4606 and len(plans[True])==309
    assert all(type(c['retained_step']) is int and c['retained_step']==i for i,c in enumerate(retained))
    assert len(set(c['id'] for c in ordinary))==4577
    return plans,variants,dict(ordinary=4577,protected=69,retained=20,raw_null=240,incorrect=9,
      ordinary_plan_sha256=sha(canonical(plans[False])),protected_plan_sha256=sha(canonical(plans[True])),
      source=identity(root/'src/linux_crc16_v1.hepta'),catalog=identity(path))

def inspect_part(path,plans,bindings,details,reference,root):
    part=document(path);output=Path(part['output']);protected=part['protected']
    assert type(protected) is bool and Path(path)==output/'report.json' and part['status']=='PASS' and part['schema']==SCHEMA+'.part'
    check_artifacts(part);check_sources(part,root)
    assert bound(part['observations'])==output/'observations.jsonl.gz' and bound(part['events'])==output/'events.jsonl'
    expected_libraries=({'correct'} if protected else set(details))|{'original_c'}
    assert set(part['libraries'])==expected_libraries and part['subject_library_loads']==len(expected_libraries)-1 and part['original_c_library_loads']==1
    for name,library in part['libraries'].items():
        assert set(library)=={'binding','exports','file','sealed_path','text_base'}
        assert canonical(library['binding'])==canonical(bindings[name])
        assert library['file']==(reference['library'] if name=='original_c' else details[name]['library'])
        assert library['exports']==list(C_EXPORTS.values() if name=='original_c' else ENTRIES.values())
        assert re.fullmatch(r'/proc/self/fd/[0-9]+',library['sealed_path']) and type(library['text_base']) is int and 0<library['text_base']<=MASK
    runtime=part['runtime'];bound(runtime['python'])
    assert runtime['platform']=='linux' and runtime['machine'] in ('x86_64','amd64') and runtime['byteorder']=='little'
    assert all(type(runtime[k]) is int and runtime[k]==8 for k in ('pointer_bytes','size_t_bytes','ulong_bytes'))
    assert runtime['int_bytes']==4 and runtime['ushort_bytes']==2
    counts=Counter();stages=Counter();ops={side:{op:0 for op in ENTRIES} for side in ('hia','original_c')}
    checksums={side:set() for side in ops};initial_crcs={side:set() for side in ops}
    retained=None;c_state=None;carries=dict(hia=None,original_c=None);first=None;candidates={};retained_rows=[];wrong_rows=[];events_read=0
    with gzip.open(output/'observations.jsonl.gz','rt') as journal,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            case=spec['case'];persistent=spec['group']=='persistent';raw=spec['group']=='raw-pointer'
            row=strict(next(journal));previous=retained if persistent else None
            if persistent:
                if first is None:
                    assert not case['caller_updates'];first=index;c_state=case['roots_hex'][:]
                else:c_state=update_roots(c_state,case['caller_updates'])
                c_before=c_state;before_carry=deepcopy(carries);allocation_index=first
            else:c_before=None if raw else case['roots_hex'][:];before_carry=dict(hia=None,original_c=None);allocation_index=index
            wanted,correct,cwanted=check_row(row,spec,index,bindings,c_before,before_carry,allocation_index,protected,previous)
            called=row['original_c'] is not None and row['original_c']['called']
            counts.update(classify(row,correct));counts['original_c_skips']+=not called
            counts['group/'+spec['group']]+=1;stages[correct_stage(spec,correct)]+=1
            for field in SCALARS:counts['above_u32/'+field]+=case[field]>(1<<32)-1
            counts['above_u16/raw_crc']+=case['raw_crc']>65535
            for side in ('hia','original_c'):
                observation=row[side]
                if observation is None or not observation['called']:continue
                check_events(events,row,side);events_read+=2;ops[side][case['operation']]+=1
                if spec['variant']=='correct' and correct['admitted']:
                    checksums[side].add(observation['value'])
                    initial_crcs[side].add(observation['argv'][-1]&65535 if side=='hia' else observation['argv'][0])
                if protected and not raw and spec['variant']=='correct':
                    spans=used_ranges(case,correct)
                    if spans:
                        end=observation['before']['roots'][0]['description']['length'];offset=case['views'][0]['offset']
                        at_guard=[offset+span[1]==end for span in spans]
                        counts[side+'_all_active_ends_at_guard_calls']+=all(at_guard)
                        for role,flag in enumerate(at_guard):counts[side+'_active_end_at_guard/'+str(role)]+=flag
            if persistent:
                if previous is not None:
                    counts['persistent_transitions']+=1;counts['persistent_caller_byte_assignments']+=len(case['caller_updates'])
                if not correct['admitted']:
                    assert canonical(row['crc_state_before'])==canonical(row['crc_state_after'])
                    counts['persistent_refusals_preserving_carry']+=all(v is not None for v in before_carry.values())
                if case['operation']=='checksum' and correct['admitted'] and not called:counts['persistent_hia_only_carry_updates']+=1
                retained_rows.append(dict(index=index,step=case['retained_step'],operation=case['operation'],view=case['views'][0],
                    updates=case['caller_updates'],crc_from_previous=case['crc_from_previous'],before=before_carry,after=row['crc_state_after'],
                    hia_argv=row['hia']['argv'],hia_return=row['hia']['value'],c_called=called,c_argv=row['original_c']['argv'],c_return=row['original_c']['value'],
                    hia_memory_sha256=sha(canonical(row['hia']['after'])),c_memory_sha256=sha(canonical(row['original_c']['after']))))
                retained=row;carries=deepcopy(row['crc_state_after']);c_state=memory_body(row['original_c']['after'])
            if spec['variant']!='correct':wrong_rows.append(dict(name=spec['variant'],index=index,label=case['label'],hia_return=row['hia']['value'],correct_return=correct['return_u64'],
                 called_C=called,C_return=None if not called else row['original_c']['value'],state_changed_from_correct=wanted['roots_after_hex']!=correct['roots_after_hex']))
            collect_control_candidates(candidates,row,spec,index,c_before,before_carry,previous,correct,wanted,called)
        assert journal.read()=='' and events.read()==''
    for key in OBSERVATION_KEYS:assert type(part[key]) is int and part[key]==counts[key]
    assert part['hia_by_operation']==ops['hia'] and part['c_by_operation']==ops['original_c']
    for side in ops:assert part[side+'_attempts']==part[side+'_returns']==counts[side+'_calls']
    assert part['complete_roots_and_loaded_text_checked_each_call'] is part['independent_actual_crc_states'] is True
    assert part['native_access_order_equivalence_claimed'] is part['default_runtime_adopted'] is False and part['full_linux_acceptance']=='HOLD'
    assert part['new_hia_compilers']==part['new_native_gate_calls']==part['guest_executions']==0
    controls=saved_controls(candidates,bindings,protected=protected)
    assert len(controls)==(14 if protected else 63)
    return dict(counts=dict(counts),correct_model_stages=dict(stages),hia_by_operation=ops['hia'],c_by_operation=ops['original_c'],
       checksum_returns={side:sorted(v) for side,v in checksums.items()},initial_crc_values={side:sorted(v) for side,v in initial_crcs.items()},
       persistent_sequences=int(first is not None),events=events_read,retained_continuations=retained_rows,incorrect_observations=wrong_rows,independently_rejected_saved_controls=controls)


def read_original_table(path,root):
    original=(root/'tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c').read_bytes()
    assert sha(original)=='e2916771fef3d5a2bc6ae18740dffb2ded44e1e08e117a9c7d4b8bd27cd45fda'
    body=re.search(rb'static const u16 crc16_table\[256\] = \{(.*?)\};',original,re.S).group(1)
    values=[int(value,16) for value in re.findall(rb'0x[0-9A-Fa-f]{4}',body)]
    assert len(values)==256
    expected=b''.join(value.to_bytes(2,'little') for value in values)
    raw,sec=sections(path);header=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
    rows=[struct.unpack_from('<IIQQQQIIQQ',raw,header[6]+64*i) for i in range(header[12])]
    symbols=sec['.symtab'];names_row=rows[symbols[6]];names=raw[names_row[4]:names_row[4]+names_row[5]]
    assert symbols[9]==24 and symbols[5]%24==0
    matches=[]
    for at in range(symbols[4],symbols[4]+symbols[5],24):
        item=struct.unpack_from('<IBBHQQ',raw,at)
        if names[item[0]:].split(b'\0',1)[0]==b'crc16_table':matches.append(item)
    assert len(matches)==1
    _,info,other,index,address,length=matches[0]
    assert info>>4==0 and info&15==1 and other&3==0 and length==512
    section=rows[index];assert section==sec['.rodata'] and section[2]&2 and not section[2]&5
    offset=section[4]+address-section[3]
    assert section[3]<=address and address+length<=section[3]+section[5]
    assert raw[offset:offset+length]==expected
    assert header[9]==56
    mappings=[]
    for i in range(header[10]):
        kind,flags,file_at,vaddr,paddr,file_n,mem_n,align=struct.unpack_from('<IIQQQQQQ',raw,header[5]+56*i)
        if kind==1 and vaddr<=address and address+length<=vaddr+mem_n:
            assert flags==4 and vaddr+file_n>=address+length and file_at+(address-vaddr)==offset
            assert file_at+file_n<=len(raw)
            mappings.append(dict(index=i,flags=flags,address=vaddr,file_offset=file_at,file_bytes=file_n,memory_bytes=mem_n))
    assert len(mappings)==1
    return dict(name='crc16_table',local=True,section='.rodata',address=address,bytes=512,entries=256,unsigned_element_bits=16,
        byte_order='little',sha256=sha(expected),allocated=True,writable=False,executable=False,load_mapping=mappings[0])

def check_reference(reference,root):
    import ast
    assert reference['schema']=='heptakernel.linux-crc16-reference.v1' and reference['status']=='BUILT'
    assert reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==64 and reference['source_preflight']['file_count']==14
    check_sources(reference,root,'inputs');check_artifacts(reference)
    for name,row in reference['source_inputs'].items():assert (root/name).stat().st_mode&0o777==row['mode']
    lock_path=root/'compatibility/native-linux-crc16-v1-linux-source-lock.json'
    assert sha(lock_path.read_bytes())=='73d5c784b061cccbe91443ea68cb8b1afcea7d358c9ab35c65a36465e0068611'
    lock=document(lock_path);config=reference['configuration']
    assert config==dict(**lock['profile'],original_definitions=1,unchanged_regions=13,original_selected_bytes=4334,original_definition_bytes=131,
       strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow')
    assert reference['exports']==list(C_EXPORTS.values()) and reference['signatures']==C_SIGNATURES
    initial=lock['initial_source_lock'];raw=initial['utf8'].encode()
    assert len(raw)==4575 and sha(raw)==initial['sha256']=='9f14c70f199b99fc7c8681270c428e1b103dc9dc26811ac6c7894e9d86c49497'
    original= strict(raw)
    assert lock['files'][:2]==original['files'] and lock['definitions'][-3:]==original['definitions']
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert preflight['repository']=='torvalds/linux' and bound(preflight['lock'])==lock_path
    assert preflight['initial_source_lock']=={key:value for key,value in initial.items() if key!='utf8'}
    assert len(preflight['files'])==14 and len(preflight['source_locks'])==1
    for name,row in preflight['files'].items():
        path=bound(row);raw=path.read_bytes();assert path==root/name
        assert row['git_blob']==hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert row['mode']==path.stat().st_mode&0o777 and row['commit']==preflight['commit']
        assert row['repository']==('torvalds/linux' if '/crc16_v1_locked/' in name else 'gregkh/linux')
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and row['mode']==(root/name).stat().st_mode&0o777
        assert document(root/name)['repository']=='gregkh/linux'
    unit_path=bound(reference['source']);unit=unit_path.read_bytes();assert unit_path==Path(reference['output'])/'crc16-reference.c'
    assert len(reference['regions'])==13 and sum(r['bytes'] for r in reference['regions'])==4334
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert [(r['name'],r['bytes']) for r in reference['regions'][-3:]]==[('crc16_table',2120),('crc16',131),('crc16_prototype',45)]
    helper=ast.parse((root/'tests/linux_crc16_v1_reference.py').read_bytes());literal={}
    for node in helper.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('PREAMBLE','WRAPPERS','FLAGS'):
            literal[node.targets[0].id]=ast.literal_eval(node.value)
    assert set(literal)=={'PREAMBLE','WRAPPERS','FLAGS'};exact=bytearray(literal['PREAMBLE'])
    for row in lock['definitions']:
        exact.extend(('\n/* Exact original region: '+row['name']+' */\n').encode());exact.extend(row['text'].encode());exact.extend(b'\n')
    exact.extend(literal['WRAPPERS']);assert bytes(exact)==unit
    assert b'u16 oracle_crc16(u16 crc, const u8 *data, size_t nbytes)' in unit
    assert initial['published_commit']=='bb3ef698756328f20f4e58a2573062888767c13d'
    assert [r['count'] for r in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text();assert row['exact_set'] is True and row['inputs']=={'crc16-reference.c':reference['source']}
        assert row['tokens']==[str(unit_path)] and str(unit_path) in dep
    output=Path(reference['output']);compiler=bound(reference['compiler'])
    assert reference['environment']==dict(LANG='C',LC_ALL='C',PATH='/usr/bin:/bin',TMPDIR=str(output/'temporary'))
    roles=('cc1','as','collect2','ld');assert set(reference['toolchain'])==set(roles)
    expected=[('compiler-version',[str(compiler),'--version'],False)]
    for role in roles:
        tool=bound(reference['toolchain'][role]);spelling=(output/('locate-'+role+'.stdout')).read_text().strip()
        assert (Path(spelling).resolve() if '/' in spelling else Path('/usr/bin',spelling).resolve())==tool
        expected.append(('locate-'+role,[str(compiler),'-print-prog-name='+role],False))
    for index in (1,2):expected.append(('compile-'+str(index),[str(compiler),*literal['FLAGS'],'-MF',str(output/('reference-'+str(index)+'.d')),
       '-MT','reference.so','-o',str(output/('reference-'+str(index)+'.so')),str(unit_path)],True))
    for row,(label,argv,compilation) in zip(reference['commands'],expected,strict=True):
        assert row['label']==label and row['argv']==argv and row['compilation'] is compilation
        assert row['started'] is row['process_group_stopped'] is True and row['exit']==0 and row['error'] is None
        assert row['cwd']==str(output) and row['environment']==reference['environment'] and row['timeout_seconds']==60
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    libraries=[bound(row['file']) for row in reference['libraries']];assert len(libraries)==2 and libraries[0].read_bytes()==libraries[1].read_bytes()
    for path,row in zip(libraries,reference['libraries'],strict=True):
        check_C_ELF(path);assert read_original_table(path,root)==row['original_table']
        elf,sec=sections(path);_,text=text_section(path)
        assert row['undefined_symbols']==row['needed_libraries']==[] and row['text_bytes']==len(text) and row['text_sha256']==sha(text)
        dynstr=sec['.dynstr'];names=elf[dynstr[4]:dynstr[4]+dynstr[5]];symbols=sec['.dynsym'];actual={}
        for offset in range(symbols[4],symbols[4]+symbols[5],24):
            at,info,other,section,address,length=struct.unpack_from('<IBBHQQ',elf,offset)
            name=names[at:].split(b'\0',1)[0].decode()
            if name in C_EXPORTS.values():
                assert info&15==2 and other&3==0
                textbase,body=text_section(path);code=body[address-textbase:address-textbase+length]
                assert len(code)==length;actual[name]=dict(address=address,bytes=length,sha256=sha(code))
        assert row['exports']==actual
    assert bound(reference['library'])==libraries[0]
    return executable(libraries[0])

def inspect_build(root,path,variants):
    build=document(path);assert Path(path)==Path(build['output'])/'report.json'
    assert build['schema']==SCHEMA+'.build' and build['status']=='COMPILED'
    assert build['hia_compiler_processes']==30 and build['native_prelink_calls']==len(build['builds'])==10
    assert set(build['builds'])==set(variants) and build['subject_calls']==build['guest_executions']==0 and build['full_linux_acceptance']=='HOLD'
    check_sources(build,root);check_artifacts(build);details={};bindings={}
    exports={ENTRIES['checksum']:dict(effects=10,parameters=[6,1,1])}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for artifact in item['artifacts'].values():bound(artifact)
        assert item['exports']==exports and set(item['stack'])==set(ENTRIES.values())
        assert bound(item['source']).read_bytes()==variants[name].encode()
        output=Path(item['output']);subject=(output/'objects/subject.hepta').read_bytes()
        assert subject==variants[name].encode()
        assert (output/'objects/subject.compile-0.stdout').read_bytes()==(output/'objects/subject.compile-1.stdout').read_bytes()==bound(item['object']).read_bytes()
        for relative in ('objects/subject.compile-0.stderr','objects/subject.compile-1.stderr','admission/gate.stderr','link.stderr'):
            assert (output/relative).read_bytes()==b''
        assert item['prelink']['code']==0 and item['prelink']['seals']==15
        assert item['prelink']['receipt']['loaded_complete_text_unchanged'] is True
        assert item['prelink']['receipt']['undefined_symbols']==[]
        bindings[name]=executable(item['library']['path'])
    assert bound(details['correct']['source'])==root/'src/linux_crc16_v1.hepta'
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    expected={entry:dict(parameters=row['parameters'],physical_widths=[2]+[1]*(len(row['parameters'])-1),physical_words=len(row['parameters'])+1) for entry,row in exports.items()}
    assert public['exports']==expected and sorted(r['physical_words'] for r in expected.values())==[4]
    assert build['hia_compiler_processes_scope']=='Successfully completed modules only; attempted processes are recorded separately'
    attempts=build['compiler_attempts'];assert attempts['scope_completed'] is True and attempts['active'] is False
    assert attempts['attempted_compiler_processes']==build['attempted_compiler_processes']==30
    journal=bound(attempts['journal']);assert journal==Path(build['output'])/'compiler-attempts.jsonl'
    actual=[strict(line) for line in journal.read_text().splitlines()];expected=[]
    for name in variants:
        for kind,key in (('subject','compiler'),('subject','compiler'),('gate','core')):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[details[name][key]['path']]))
    assert canonical(actual)==canonical(expected)
    stacks={name:{entry:row['required_stack_bytes'] for entry,row in item['stack'].items()} for name,item in details.items()}
    assert sum(len(r) for r in stacks.values())==10 and all(type(v) is int and 0<v<=65536 for r in stacks.values() for v in r.values())
    return build,details,bindings,stacks,actual

# Exact pure corruption selectors/mutators; none of the peer validation functions are reused.
catalog=SimpleNamespace(U32=(1<<32)-1,BAD=BAD)
def collect_control_candidates(candidates, row, spec, index, c_before, before_carry, prior, correct, wanted, called):
    case = spec['case']; raw = spec['group'] == 'raw-pointer'; persistent = spec['group'] == 'persistent'

    def keep(key):
        if key not in candidates:
            candidates[key] = dict(row=copy.deepcopy(row), spec=copy.deepcopy(spec), index=index,
                c_before=copy.deepcopy(c_before), carries=copy.deepcopy(before_carry), previous=copy.deepcopy(prior))

    if raw:
        keep('raw-checksum')
        keep('raw-empty' if correct['admitted'] else 'raw-refusal')
        return
    keep('first')
    backed = len(bytes.fromhex(case['roots_hex'][0])) > 0
    if backed:
        keep('backed')
    if spec['variant'] != 'correct':
        if wanted['return_u64'] > catalog.U32 and wanted['return_u64'] != catalog.BAD:
            keep('wide-wrong')
        return
    if not correct['admitted']:
        keep('refusal')
        if backed:
            keep('refusal-backed')
    if called:
        keep('called')
        if backed:
            keep('called-backed')
        keep('nonempty' if case['nbytes'] else 'empty')
        if row['original_c']['value'] > 255:
            keep('high-u16')
    if persistent and prior is not None:
        keep('retained')
        if case['caller_updates']:
            keep('retained-update')
        if case.get('crc_from_previous'):
            keep('carry')
            if called:
                keep('called-carry')
        if not correct['admitted'] and all(value is not None for value in before_carry.values()):
            keep('retained-refusal')

def control_definitions(protected):
    if protected:
        return (
            ('raw-pointer', 'raw-checksum'), ('raw-extent', 'raw-checksum'), ('raw-count', 'raw-checksum'),
            ('raw-crc', 'raw-checksum'), ('raw-arity', 'raw-checksum'), ('raw-empty-return', 'raw-empty'),
            ('raw-refusal-return', 'raw-refusal'), ('raw-fabricated-c', 'raw-empty'),
            ('protected-readonly', 'called'), ('protected-guard-size', 'called'),
            ('protected-readonly-byte', 'nonempty'), ('event-hia-argv', 'raw-checksum'),
            ('event-hia-signature', 'raw-checksum'), ('event-hia-return', 'raw-empty'))
    return (
        ('index-bool', 'first'), ('changed-label', 'first'), ('changed-full-scalar', 'first'),
        ('hia-return', 'first'), ('hia-return-bool', 'first'), ('hia-wide-truncated', 'wide-wrong'),
        ('c-u16-bool', 'called'), ('c-u16-value', 'called'), ('c-u16-wide', 'called'), ('c-u16-none', 'called'),
        ('c-u16-truncated', 'high-u16'), ('hia-entry', 'first'), ('c-entry', 'called'),
        ('hia-signature', 'first'), ('c-signature', 'called'),
        ('hia-pointer', 'first'), ('hia-extent', 'first'), ('hia-count', 'first'), ('hia-crc', 'first'),
        ('c-pointer', 'called'), ('c-count', 'called'), ('c-crc', 'called'), ('c-argument-order', 'called'),
        ('extra-hia-argument', 'first'), ('extra-c-argument', 'called'),
        ('owner-prefix', 'first'), ('owner-body', 'backed'), ('owner-suffix', 'first'), ('c-owner-body', 'called-backed'),
        ('owner-logical-offset', 'first'), ('owner-allocation-generation', 'first'), ('cross-side-overlap', 'called'),
        ('checksum-readonly-byte', 'nonempty'), ('refusal-write', 'refusal-backed'),
        ('refusal-c-called', 'refusal'), ('refusal-c-argv', 'refusal'), ('refusal-c-value', 'refusal'),
        ('loaded-text', 'first'), ('c-loaded-text', 'called'), ('c-before-projection', 'called-backed'),
        ('retained-owner-relocated', 'retained'), ('retained-c-owner-relocated', 'retained'), ('retained-caller-update', 'retained-update'),
        ('carry-before-type', 'carry'), ('carry-after-type', 'carry'), ('carry-after-value', 'carry'),
        ('carry-hia-argument', 'carry'), ('carry-c-argument', 'called-carry'),
        ('refusal-overwrite-hia-carry', 'retained-refusal'), ('refusal-overwrite-c-carry', 'retained-refusal'),
        ('event-hia-argv', 'first'), ('event-hia-signature', 'first'), ('event-hia-return', 'first'),
        ('event-hia-return-bool', 'first'), ('event-c-argv', 'called'), ('event-c-signature', 'called'),
        ('event-c-u16-value', 'called'), ('event-c-u16-bool', 'called'), ('event-c-u16-wide', 'called'),
        ('event-c-u16-none', 'called'), ('event-c-u16-truncated', 'high-u16'),
        ('event-wide-hia-truncated', 'wide-wrong'), ('event-carry-c-argument', 'called-carry'))

def change_memory_byte(row, side, when, position):
    root = row[side][when]['roots'][0]; raw = bytearray.fromhex(root['complete_hex'])
    at = position(root)
    require(type(at) is int and 0 <= at < len(raw), 'Saved control byte escapes the complete owner')
    raw[at] ^= 1; root['complete_hex'] = raw.hex()

def shift_saved_owner(row, side, delta):
    for when in ('before', 'after'):
        desc = row[side][when]['roots'][0]['description']
        desc['base'] += delta; desc['body_address'] += delta
    if row[side]['argv'] is not None:
        row[side]['argv'][1 if side == 'original_c' else 0] += delta

def saved_controls(candidates, libraries, *, protected):
    rejected = []
    for name, key in control_definitions(protected):
        require(key in candidates, 'Missing saved-control witness: ' + key)
        context = candidates[key]; original = context['row']; row = copy.deepcopy(original)
        spec, index = context['spec'], context['index']; case = spec['case']; event_control = name.startswith('event-')
        if event_control:
            side = 'original_c' if name.startswith('event-c-') or name == 'event-carry-c-argument' else 'hia'
            observed = original[side]
            require(observed is not None and observed['called'], 'Event control requires an actual call')
            attempted = dict(index=index, side=side, entry=observed['entry'], signature=copy.deepcopy(observed['signature']), event='attempt', argv=list(observed['argv']))
            returned = dict(index=index, side=side, entry=observed['entry'], signature=copy.deepcopy(observed['signature']), event='return', value=observed['value'])
            before = [copy.deepcopy(attempted), copy.deepcopy(returned)]
            if name.endswith('-signature'):
                attempted['signature']['result'] = 'changed-result-type'
            elif name in ('event-hia-argv', 'event-c-argv'):
                attempted['argv'][0 if side == 'hia' else 1] ^= 1
            elif name == 'event-carry-c-argument':
                attempted['argv'][0] ^= 1
            elif name in ('event-hia-return-bool', 'event-c-u16-bool'):
                returned['value'] = bool(returned['value'])
            elif name == 'event-c-u16-wide':
                returned['value'] += 65536
            elif name == 'event-c-u16-none':
                returned['value'] = None
            elif name == 'event-c-u16-truncated':
                returned['value'] &= 255
            elif name == 'event-wide-hia-truncated':
                returned['value'] &= catalog.U32
            else:
                returned['value'] ^= 1
            changed = [attempted, returned]
            require(exact_json(before) != exact_json(changed), 'FFI corruption did not change typed observations')
            stream = io.StringIO(exact_json(attempted) + '\n' + exact_json(returned) + '\n')
            try:
                verify_events(stream, original, side)
            except (ValueError, AssertionError, KeyError, IndexError, TypeError) as error:
                rejected.append(dict(name=name, kind='ffi-event', index=index, label=case['label'],
                    original_sha256=sha(exact_json(before).encode()), changed_sha256=sha(exact_json(changed).encode()),
                    rejection=type(error).__name__, message=str(error)))
            else:
                raise ValueError('Changed actual FFI events were admitted: ' + name)
            continue
        if name == 'index-bool':
            row['index'] = bool(row['index'])
        elif name == 'changed-label':
            row['spec']['case']['label'] += '/changed'
        elif name == 'changed-full-scalar':
            row['spec']['case']['raw_crc'] ^= 1 << 63
        elif name in ('hia-return', 'raw-empty-return', 'raw-refusal-return'):
            row['hia']['value'] ^= 1
        elif name == 'hia-return-bool':
            row['hia']['value'] = bool(row['hia']['value'])
        elif name == 'hia-wide-truncated':
            row['hia']['value'] &= catalog.U32
        elif name == 'c-u16-bool':
            row['original_c']['value'] = bool(row['original_c']['value'])
        elif name == 'c-u16-value':
            row['original_c']['value'] ^= 1
        elif name == 'c-u16-wide':
            row['original_c']['value'] += 65536
        elif name == 'c-u16-none':
            row['original_c']['value'] = None
        elif name == 'c-u16-truncated':
            row['original_c']['value'] &= 255
        elif name in ('hia-entry', 'c-entry'):
            row['hia' if name.startswith('hia') else 'original_c']['entry'] += '_changed'
        elif name in ('hia-signature', 'c-signature'):
            row['hia' if name.startswith('hia') else 'original_c']['signature']['result'] = 'changed'
        elif name in ('hia-pointer', 'raw-pointer'):
            row['hia']['argv'][0] ^= 1
        elif name in ('hia-extent', 'raw-extent'):
            row['hia']['argv'][1] ^= 1 << 63
        elif name in ('hia-count', 'raw-count'):
            row['hia']['argv'][2] ^= 1 << 63
        elif name in ('hia-crc', 'raw-crc', 'carry-hia-argument'):
            row['hia']['argv'][3] ^= 1 << 63
        elif name in ('c-crc', 'carry-c-argument'):
            row['original_c']['argv'][0] ^= 1
        elif name == 'c-pointer':
            row['original_c']['argv'][1] ^= 1
        elif name == 'c-count':
            row['original_c']['argv'][2] ^= 1 << 63
        elif name == 'c-argument-order':
            row['original_c']['argv'][0], row['original_c']['argv'][1] = row['original_c']['argv'][1], row['original_c']['argv'][0]
        elif name in ('extra-hia-argument', 'raw-arity'):
            row['hia']['argv'].append(case['raw_crc'])
        elif name == 'extra-c-argument':
            row['original_c']['argv'].append(case['raw_crc'])
        elif name == 'owner-prefix':
            change_memory_byte(row, 'hia', 'after', lambda root:0)
        elif name in ('owner-body', 'checksum-readonly-byte', 'refusal-write', 'protected-readonly-byte'):
            change_memory_byte(row, 'hia', 'after', lambda root:root['description']['offset'])
        elif name == 'owner-suffix':
            change_memory_byte(row, 'hia', 'after', lambda root:root['description']['offset'] + root['logical_bytes'])
        elif name == 'c-owner-body':
            change_memory_byte(row, 'original_c', 'after', lambda root:root['description']['offset'])
        elif name == 'owner-logical-offset':
            row['hia']['after']['roots'][0]['logical_offset'] += 1
        elif name == 'owner-allocation-generation':
            row['hia']['after']['allocation_index'] += 1
        elif name == 'cross-side-overlap':
            delta = row['hia']['before']['roots'][0]['description']['base'] - row['original_c']['before']['roots'][0]['description']['base']
            shift_saved_owner(row, 'original_c', delta)
        elif name == 'refusal-c-called':
            row['original_c']['called'] = True
        elif name == 'refusal-c-argv':
            row['original_c']['argv'] = []
        elif name == 'refusal-c-value':
            row['original_c']['value'] = 0
        elif name in ('loaded-text', 'c-loaded-text'):
            row['original_c' if name.startswith('c-') else 'hia']['library_after']['text_sha256'] = '0' * 64
        elif name == 'c-before-projection':
            value = bytearray.fromhex(row['c_before_roots_hex'][0]); value[0] ^= 1
            row['c_before_roots_hex'][0] = value.hex()
        elif name in ('retained-owner-relocated', 'retained-c-owner-relocated'):
            shift_saved_owner(row, 'original_c' if name.startswith('retained-c-') else 'hia', 1 << 40)
        elif name == 'retained-caller-update':
            change_memory_byte(row, 'hia', 'before', lambda root:root['description']['offset'] + case['caller_updates'][0]['offset'])
        elif name == 'carry-before-type':
            row['crc_state_before']['hia'] = bool(row['crc_state_before']['hia'])
        elif name == 'carry-after-type':
            row['crc_state_after']['hia'] = bool(row['crc_state_after']['hia'])
        elif name == 'carry-after-value':
            row['crc_state_after']['hia'] ^= 1
        elif name == 'refusal-overwrite-hia-carry':
            row['crc_state_after']['hia'] ^= 1
        elif name == 'refusal-overwrite-c-carry':
            row['crc_state_after']['original_c'] ^= 1
        elif name == 'raw-fabricated-c':
            row['original_c'] = {}
        elif name == 'protected-readonly':
            row['hia']['before']['roots'][0]['description']['readonly_mapping'] = False
        elif name == 'protected-guard-size':
            row['hia']['before']['roots'][0]['description']['bytes'] += 4096
        else:
            raise ValueError('Unknown saved control: ' + name)
        require(exact_json(original) != exact_json(row), 'Saved corruption did not change a typed observation: ' + name)
        try:
            verify_row(row, spec, index, libraries, context['c_before'], context['carries'], protected=protected)
            if name.startswith('retained-'):
                require(context['previous'] is not None, 'Retained control lacks its actual predecessor')
                verify_retained_transition(context['previous'], row, case)
        except (ValueError, AssertionError, KeyError, IndexError, TypeError) as error:
            rejected.append(dict(name=name, kind='saved-record', index=index, label=case['label'],
                original_sha256=sha(exact_json(original).encode()), changed_sha256=sha(exact_json(row).encode()),
                rejection=type(error).__name__, message=str(error)))
        else:
            raise ValueError('Changed saved observation was admitted: ' + name)
    require(len({row['name'] for row in rejected}) == len(rejected), 'Duplicate saved corruption control')
    return rejected


def inspect_decoder_audit(replay,details):
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==30 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
    assert all(audit[k]==0 for k in ('new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'))
    bound(audit['decoder']);bound(audit['decoder_source'])
    assert audit['event_log']==replay['execution_audit_journal']
    assert [strict(line) for line in bound(audit['event_log']).read_text().splitlines()]==audit['static_decoder_events']
    groups={}
    for name,item in details.items():
        base,code=text_section(item['library']['path']);key=(base,len(code),sha(code));groups.setdefault(key,[]).append(name)
    decodes=Counter()
    for row in audit['static_decoder_events']:
        assert row['allowed'] is True and row['event']=='subprocess.Popen' and row['executable']==audit['decoder']
        assert row['cwd'] is None and row['environment'] is None
        key=(row['text_base'],row['text_bytes'],row['text_sha256'])
        assert key in groups and sorted(row['matching_subjects'])==sorted(groups[key])
        assert row['argv'][:-1]==[audit['decoder']['path'],'-D','-z','-w','-b','binary','-m','i386:x86-64','-M','intel','--insn-width=16','--adjust-vma='+str(key[0])]
        assert Path(row['argv'][-1]).name=='text.bin' and Path(row['argv'][-1]).parent.name.startswith('hepta-boot-stack-')
        decodes[key]+=1
    assert decodes==Counter({key:3*len(names) for key,names in groups.items()}) and sum(decodes.values())==30
    return [dict(text_base=key[0],text_bytes=key[1],text_sha256=key[2],matching_subjects=sorted(groups[key]),static_decoder_events=n) for key,n in sorted(decodes.items())]

def inspect_execution(root,work,build,native,replay):
    receipts={};launch=work/'crc16-v1-r1-launch-binding.json';assert sha(launch.read_bytes())=='1b426f452945f19f7383664c328103c2ce2315cf08a25290c8060ebba1363b69'
    binding=document(launch);assert binding['status']=='FROZEN_FOR_FIRST_NATIVE' and binding['source_files']==108 and binding['source_bytes']==1197439
    assert binding['preliminary_original_c_pair_is_separate'] is True
    for key in ('new_compilers','new_target_calls','preexisting_hia_calls','preexisting_hia_compilations'):assert binding[key]==0
    for key in ('driver','core_compiler','disjoint_compiler','independent_source_review','ordinary_tools_restoration','preflight_report'):bound(binding[key])
    assert binding['independent_source_review']==identity(work/'crc16-v1-independent-source-review-r1.json')
    assert binding['driver']==identity(root/'tests/test_linux_crc16_v1_native.py')
    python=document(native['ordinary_report']['path'])['runtime']['python'];bound(python)
    base=[python['path'],'-I','-S','-B',str(root/'tests/test_linux_crc16_v1_native.py')]
    suffixes={'build':['--build','--core-compiler',binding['core_compiler']['path'],'--disjoint-compiler-dir',str(Path(binding['disjoint_compiler']['path']).parent)],
      'native':['--run',str(work/'crc16-v1-build-r1/report.json')], 'replay':['--replay',str(work/'crc16-v1-native-r1/report.json')]}
    for phase,report in (('build',build),('native',native),('replay',replay)):
        folder=work/'crc16-v1-execution-r1'/phase;path=folder/'process.json';receipt=document(path);output=work/('crc16-v1-'+phase+'-r1')
        assert receipt['phase']==phase and receipt['exit']==0 and receipt['error'] is None and receipt['process_group_stopped'] is True
        assert type(receipt['pid']) is int and receipt['pid']>0 and receipt['elapsed_seconds']>0
        assert receipt['subject_output']==str(output) and receipt['cwd']==str(root)
        assert receipt['argv']==base+suffixes[phase]+['--output',str(output)]
        assert receipt['timeout_seconds']==(1800 if phase=='build' else 1200)
        assert receipt['environment_overrides']==dict(LANG='C',LC_ALL='C',TMPDIR=str(work/'crc16-v1-native-temporary-r1'))
        assert receipt['report']==identity(output/'report.json') and document(bound(receipt['report']))==report
        for key in ('command','launcher','stdout','stderr'):assert bound(receipt[key]).parent==folder
        assert document(receipt['command']['path'])==receipt['argv']
        assert bound(receipt['stderr']).read_bytes()==b'' and bound(receipt['stdout']).read_bytes()
        assert receipt['preflight_report']==binding['preflight_report'] and receipt['independent_source_review']==binding['independent_source_review'] and receipt['launch_binding']==identity(launch)
        receipts[phase]=dict(process=identity(path),argv=receipt['argv'],elapsed_seconds=receipt['elapsed_seconds'],exit=receipt['exit'],stdout=receipt['stdout'],stderr=receipt['stderr'])
    child_path=bound(native['protected_process']);child=document(child_path)
    assert child_path==Path(native['output'])/'protected/process.json'
    assert child['exit']==0 and child['error'] is None and child['process_group_stopped'] is True and child['timeout_seconds']==900
    assert type(child['pid']) is int and child['pid']>0 and child['report_path']==native['protected_report']['path']
    assert child['argv']==base+['--protected',native['build_report']['path'],'--reference-report',native['reference_report']['path'],'--output',str(Path(child['report_path']).parent)]
    assert bound(child['stderr']).read_bytes()==b'' and bound(child['stdout']).read_bytes()
    receipts['protected_child']=dict(process=identity(child_path),argv=child['argv'],exit=child['exit'],stdout=child['stdout'],stderr=child['stderr'])
    history=work/'crc16-v1-native-preparation-r1/freeze-status-guard-history-r1'
    original=document(history/'report.json')
    assert original['status']=='EXTERNAL_FREEZE_METADATA_GUARD_REJECTED_BEFORE_NATIVE' and original['tool_exit']==1
    assert original['binding_created'] is False and original['new_compilers']==original['new_target_calls']==original['qualification_source_changes']==0
    assert sha((history/'freeze-launch-before.py').read_bytes())==original['before_sha256']
    assert len(list(history.iterdir()))==5
    receipts['pre_native_external_freeze_history']=dict(report=original,files={p.name:identity(p) for p in sorted(history.iterdir())})
    return receipts

def saved_readback(root,work):
    review_path=work/'crc16-v1-independent-source-review-r1.json';assert sha(review_path.read_bytes())==REVIEW_SHA
    review=document(review_path);assert review['status']=='PASS'
    plans,variants,plan_binding=corpus(root)
    build_path=work/'crc16-v1-build-r1/report.json';native_path=work/'crc16-v1-native-r1/report.json';replay_path=work/'crc16-v1-replay-r1/report.json'
    build,details,bindings,stacks,attempts=inspect_build(root,build_path,variants)
    assert len(build['source_inputs'])==108 and sum(r['bytes'] for r in build['source_inputs'].values())==1197439
    assert build['source_inputs']==review['source_inputs']
    native,replay=map(document,(native_path,replay_path))
    assert native['schema']==SCHEMA and replay['schema']==SCHEMA+'.replay' and native['status']==replay['status']=='PASS'
    assert Path(native['output'])==native_path.parent and native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    check_artifacts(native)
    reference_path=bound(native['reference_report']);assert reference_path==native_path.parent/'linux-reference/report.json'
    reference=document(reference_path);bindings['original_c']=check_reference(reference,root)
    results=[];part_reports=[]
    for protected,key,relative in ((False,'ordinary_report','ordinary/report.json'),(True,'protected_report','protected/observed/report.json')):
        path=bound(native[key]);assert path==native_path.parent/relative;part=document(path);part_reports.append(part)
        assert part['protected'] is protected and part['source_inputs']==build['source_inputs']
        assert part['build_report']==native['build_report'] and part['reference_report']==native['reference_report']
        results.append(inspect_part(path,plans[protected],bindings,details,reference,root))
    assert len(replay['parts'])==2
    control_identities=('name','kind','index','label','original_sha256','changed_sha256')
    for actual,saved in zip(results,replay['parts'],strict=True):
        assert saved['status']=='PASS'
        for key in ('counts','correct_model_stages','hia_by_operation','c_by_operation','persistent_sequences','checksum_returns','initial_crc_values'):
            assert canonical(actual[key])==canonical(saved[key]),'Saved aggregate differs: '+key
        controls=actual['independently_rejected_saved_controls'];old=saved['saved_observation_controls']
        assert len(controls)==len(old)
        for independent,recorded in zip(controls,old,strict=True):
            assert {k:independent[k] for k in control_identities}=={k:recorded[k] for k in control_identities}
            assert recorded['rejection'] in ('ValueError','AssertionError','KeyError','IndexError','TypeError') and recorded['message']
        for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert saved[key]==0
    total=Counter()
    for result in results:total.update(result['counts'])
    assert total['hia_calls']==4915 and total['original_c_calls']==4534 and sum(r['events'] for r in results)==18898
    assert total['u16_c_calls']==4534
    for key in OBSERVATION_KEYS:assert type(native[key]) is int and native[key]==total[key]
    for side in ('hia','original_c'):
        assert native[side+'_attempts']==native[side+'_returns']==native[side+'_calls']==total[side+'_calls']
    for key in ('hia_by_operation','c_by_operation'):assert native[key]=={op:sum(r[key][op] for r in results) for op in ENTRIES}
    assert native['protected_hia_calls']==309 and native['protected_original_c_calls']==33
    assert native['subject_library_loads']==11 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
    assert native['new_hia_compilers']==native['new_native_gate_calls']==native['guest_executions']==0
    assert native['default_runtime_adopted'] is False and native['full_linux_acceptance']=='HOLD'
    assert replay['replayed_hia_calls']==4915 and replay['replayed_original_c_calls']==4534 and replay['hia_build_processes']==30
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['full_linux_acceptance']=='HOLD' and replay['default_runtime_adopted'] is False
    decoders=inspect_decoder_audit(replay,details);execution=inspect_execution(root,work,build,native,replay)
    assert total['persistent_calls']==20 and total['persistent_transitions']==19 and total['persistent_caller_byte_assignments']==4
    assert total['carry_state_divergent_calls']==0 and total['carry_inputs_divergent_calls']==0
    assert total['raw_pointer_calls']==240 and total['raw_admitted_no_access_hia_calls']==45 and total['incorrect_calls']==9
    assert len(results[0]['incorrect_observations'])==9 and any(r['hia_return']==4295015229 for r in results[0]['incorrect_observations'])
    assert total['persistent_refusals_preserving_carry']==4
    assert total['carry_consuming_hia_calls']==17 and total['carry_consuming_c_calls']==13
    assert not denied
    return dict(schema='heptakernel.crc16-v1.independent-saved-readback.v1',status='PASS',
       build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),reference_report=identity(reference_path),
       source_review=identity(review_path),qualification_source_inputs=build['source_inputs'],plan=plan_binding,
       counts=dict(total),parts=results,original_C_signatures=C_SIGNATURES,original_C_configuration=reference['configuration'],
       original_C_compilations_read=2,actual_compiler_attempts_read=attempts,stack_proofs_read=stacks,
       stack_proofs_were_saved_original_decoder_results=True,independent_new_stack_decoders=0,
       saved_replay_decoder_events=decoders,processes=execution,
       independent_model='Normal-order polynomial long division per byte using 0x18005 and independent bit reflection; no original table or target interpreter',
       saved_corruption_mutators='Exact five pure functions extracted from the pinned qualification driver; checked by this independent reader, never by its validator',
       independent_validators='Complete byte owners and canaries, distinct physical spans, real typed arguments/returns, per-side actual carry, exact events, source/ELF/compiler bindings',
       full_linux_acceptance='HOLD',new_HIA_calls=0,new_original_C_calls=0,new_compilers=0,new_decoders=0,new_library_loads=0,new_guests=0,rejected_execution_events=denied)

def main():
    assert len(sys.argv)==2
    root=Path('/tmp/heptakernel-0095-review');work=Path('/tmp/heptakernel-0095-native-work-5')
    result=saved_readback(root,work);result['independent_reader']=identity(Path(__file__))
    destination=Path(sys.argv[1]);assert not destination.exists();destination.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],hia_observations=result['counts']['hia_calls'],original_C_observations=result['counts']['original_c_calls'],
       events=sum(p['events'] for p in result['parts']),independently_rejected_saved_controls=sum(len(p['independently_rejected_saved_controls']) for p in result['parts']),
       new_target_calls=0,report=identity(destination)),sort_keys=True))



FINAL_PINS={'README.md': '632d1cf598a6d32085da116279699983f66696c85c30da649780af4f1ab66c8c', 'manifest.json': '71d51fb33690c14f0b448bd94fde6e28e280bfd68eedadf8c3f86903616a26ec', 'receipt.json': '77b08581042ed2e77b8c5ca5a1e1ee88b6718a126469a1b84a9dbbda470e2663', 'parts.json': 'eea9757c5a4f6d8d66c2e8ef145d8ca8fb80e6a47aae76bc67aa1eb1cb4cad6f', 'restore.py': '6a3f7081e797bd96ea1a023abcd4636868d100b42d67c8f832c26aac6810853a', 'assembly-readback.json': '5e9faff3966f34aed5c1edd000e9696136ad2d6f17d7f644c8631c532c7eac03', 'raw-evidence.tar.xz.part-000': '38820d54d969015ada8d525589d577d202d74d003141529e514d874178030bf7', 'raw-evidence.tar.xz.part-001': 'f2553093fd80012e26c2085b4235258cad3d38b3063580bba62895771aebc991'}
FINAL_ARCHIVE_BYTES=10207244
FINAL_ARCHIVE_SHA='63f065c612d9e78fd6f17455d20a07c366e6292ba60128df1abf4bf9cea84f1d'
FINAL_MEMBERS=1884
FINAL_LOGICAL_BYTES=51673821
def mode_bound(row):
    path=bound(row);assert path.is_file() and not path.is_symlink() and path.stat().st_mode&0o777==row['mode'];return path

def mode_identity(path):return dict(identity(path),mode=Path(path).stat().st_mode&0o777)

def short_identity(row):return {key:row[key] for key in ('bytes','sha256','mode')}

def read_archive(destination,manifest):
    archive=destination/'raw-evidence.tar.xz';metadata=manifest['archive'];parts_path=destination/'parts.json'
    parts=document(parts_path);assert parts['schema']=='heptakernel.crc16-v1.archive-parts.v1'
    assert parts['archive_name']==archive.name and parts['archive']==metadata and parts['chunk_size']==8388480
    assert parts['status']=='PARTS_WRITTEN_AND_READ_BACK' and parts['one_logical_archive'] is parts['original_archive_unchanged'] is True
    offset=0;chunks=[]
    for index,row in enumerate(parts['parts']):
        assert row['name']==archive.name+'.part-'+str(index).zfill(3) and row['offset']==offset
        path=destination/row['name'];assert path.is_file() and not path.is_symlink()
        block=path.read_bytes();assert short_identity(mode_identity(path))==short_identity(row)
        assert 0<len(block)<=8388480
        if index<len(parts['parts'])-1:assert len(block)==8388480
        chunks.append(block);offset+=len(block)
    raw=b''.join(chunks);assert len(raw)==metadata['bytes']==offset and sha(raw)==metadata['sha256']
    if archive.exists():assert archive.read_bytes()==raw and archive.stat().st_mode&0o777==metadata['mode']
    for key,name in (('source_manifest','manifest.json'),('restorer','restore.py')):
        assert short_identity(mode_identity(destination/name))==short_identity(parts[key])
    assembly_path=destination/'assembly-readback.json';assembly=document(assembly_path)
    assert assembly['schema']=='heptakernel.crc16-v1.archive-assembly-readback.v1' and assembly['status']=='EXACT_ASSEMBLY_READBACK_PASS'
    assert assembly['byte_for_byte_compared'] is assembly['fresh_archive_reassembly_performed'] is assembly['one_original_logical_archive'] is True
    assert assembly['compared_bytes']==len(raw) and assembly['ordered_part_count']==len(chunks)
    assert mode_bound(assembly['restored_archive']).read_bytes()==raw
    assert short_identity(assembly['restored_archive'])==metadata==short_identity(assembly['original_archive'])
    assert assembly['fresh_location_qualification_restoration_tested'] is assembly['qualification_inputs_modified'] is False
    assert assembly['execution_rejections']==parts['execution_rejections']==[]
    for key in ('new_compilers','new_decoders','new_targets','new_library_loads'):assert assembly[key]==parts[key]==0
    cli=mode_bound(assembly['restoration_cli_receipt']);actual=document(cli)
    assert actual==assembly['restoration_cli_result'] and actual['status']=='PASS_REASSEMBLED_ARCHIVE'
    assert actual['archive']==assembly['restored_archive'] and actual['ordered_parts']==parts['parts'] and actual['reassembled_file_reread'] is True
    process=document(mode_bound(assembly['restoration_process_identity']));assert process==assembly['restoration_process']
    assert process['phase']=='restore' and process['exit']==0 and process['status']=='EXITED' and process['elapsed_seconds']>0
    assert type(process['pid']) is int and process['pid']>0
    command=document(mode_bound(process['command']));assert command['argv']==process['argv'] and command['subject_execution_requested'] is False
    assert str(destination/'restore.py') in process['argv'] and '--parts-dir' in process['argv']
    assert mode_bound(process['stderr']).read_text()==assembly['restoration_stderr']==''
    stdout=mode_bound(process['stdout']).read_text();assert stdout==assembly['restoration_stdout'] and strict(stdout)==actual
    return raw,dict(distribution='ordered-byte-exact-parts',parts_manifest=mode_identity(parts_path),ordered_parts=parts['parts'],
       assembly_receipt=mode_identity(assembly_path),exact_original_CLI_reassembly_verified=True,new_restorer_executions=0)


def inspect_prior_history(work):
    preliminary_path=work/'crc16-v1-reference-r1/report.json'
    preliminary=document(preliminary_path);audit=document(work/'crc16-v1-reference-build-audit-r1/report.json')
    assert preliminary['status']=='BUILT' and audit['status']=='PASS'
    assert preliminary['original_c_compilations']==preliminary['original_c_compiler_attempts']==2
    assert preliminary['compiler_driver_processes_started']==7
    assert audit['completed_original_C_compilations']==2 and len(audit['events'])==7 and audit['rejected']==[]
    for key in ('original_c_calls','hia_calls','library_loads','guest_executions'):assert preliminary[key]==0
    provenance=document(work/'crc16-v1-reference-preflight-r1/report.json')
    model=document(work/'crc16-v1-cases-preflight-r1/report.json')
    assert provenance['status']==model['status']=='PASS' and provenance['tests_run']==17 and model['tests_run']==14
    assert provenance['HIA_calls']==provenance['original_C_calls']==provenance['subject_library_loads']==0
    assert model['HIA_native_calls']==model['original_C_calls']==model['library_loads']==model['source_VM_calls']==0
    assert provenance['failures']==provenance['errors']==model['failures']==model['errors']==[]
    children=model['hash_seed_processes'];assert len(children)==2
    assert {r['observed']['seed'] for r in children}=={'17','913'}
    assert children[0]['observed']['hash_probe']!=children[1]['observed']['hash_probe']
    assert children[0]['observed']['catalog_sha256']==children[1]['observed']['catalog_sha256']
    for row in children:
        assert row['exit']==0 and mode_bound(row['stderr']).read_bytes()==b''
        assert strict(mode_bound(row['stdout']).read_bytes())==row['observed']
    source_failure=document(work/'crc16-v1-reader-preparation-history-r1/historical-tool-terminal.json')
    assert source_failure['exit_code']==1 and source_failure['chunk_id']=='7a63ad'
    assert source_failure['qualification_changes']==source_failure['target_calls']==0
    assert 'ValueError: substring not found' in source_failure['output']
    foundation=document(work/'crc16-v1-reader-foundation-preflight-r1/report.json')
    assert foundation['status']=='PASS' and foundation['synthetic_records_are_native_evidence'] is False
    assert foundation['HIA_calls']==foundation['original_C_calls']==foundation['compiler_calls']==foundation['decoder_calls']==foundation['library_loads']==0
    assert len(foundation['independently_rejected_synthetic_controls']['ordinary'])==63
    assert len(foundation['independently_rejected_synthetic_controls']['protected'])==14
    return dict(preliminary_reference_report=identity(preliminary_path),preliminary_completed_C_compilations=2,
        preliminary_GCC_driver_processes=7,preliminary_target_calls=0,preliminary_reference_is_campaign_proof=False,
        preliminary_C_compile_failures=0,source_creator_failure=identity(work/'crc16-v1-reader-preparation-history-r1/historical-tool-terminal.json'),
        failed_source_creator_executed_reader=False,actual_model_hashseed_processes=2,
        reader_synthetic_foundation=identity(work/'crc16-v1-reader-foundation-preflight-r1/report.json'))

def functions(source):
    rows={m.group(1):m.group(0) for m in re.finditer(r'(?ms)^fn ([A-Za-z0-9_]+)\(.*?^end\n',source)}
    assert set(rows)=={'native_linux_crc16_v1'}
    return rows
def inspect_public_summary(root,work,manifest,summary,result):
    counts=result['counts'];parts=result['parts'];build=document(result['build_report']['path']);reference=document(result['reference_report']['path'])
    assert summary['actual_C_abi']==C_SIGNATURES
    assert summary['observed_counts']==[part['counts'] for part in parts]
    for key in ('correct_model_stages','checksum_returns','initial_crc_values'):
        assert summary[key]==[part[key] for part in parts]
    assert summary['actual_part_records']==[part['counts']['hia_calls'] for part in parts] and summary['actual_part_events']==[part['events'] for part in parts]
    complete_stacks={name:document(row['path'])['stack'] for name,row in build['builds'].items()}
    assert summary['export_stacks']==complete_stacks
    projected_stacks={name:{entry:proof['required_stack_bytes'] for entry,proof in rows.items()} for name,rows in complete_stacks.items()}
    assert projected_stacks==result['stack_proofs_read']
    assert summary['compiler_attempt_receipt']==build['compiler_attempts']
    assert summary['reference_library']==reference['library'] and summary['initial_source_lock']==reference['source_preflight']['initial_source_lock']
    numeric=dict(hia_attempts=4915,hia_returns=4915,original_c_attempts=4534,original_c_returns=4534,
      actual_original_C_unsigned_short_returns=4534,ffi_attempt_return_events=18898,
      correct_hia_calls=4906,deliberately_incorrect_hia_calls=9,actual_wide_incorrect_HIA_return=4295015229,corresponding_original_C_return=47933,
      compiled_subject_modules=10,hia_compiler_attempts=30,hia_compiler_processes=30,hia_compiler_failures=0,native_gate_calls=10,export_stack_proofs=10,
      maximum_export_stack_bytes=8896,stack_policy_bytes=65536,original_functions=1,original_function_bytes=131,exact_original_regions=13,
      exact_original_region_bytes=4334,original_full_files=14,reference_source_inputs=64,original_c_provenance_tests=17,independent_model_tests=14,
      original_static_table_entries=256,original_static_table_bytes=512,source_function_bodies=1,actual_model_hashseed_children=2,
      protected_hia_calls=309,protected_original_C_calls=33,raw_null_hia_calls=240,raw_null_original_C_calls=0,raw_admitted_empty_hia_calls=45,
      persistent_calls=20,persistent_transitions=19,caller_byte_assignments=4,pre_call_carry_state_divergent_calls=0,both_called_different_crc_inputs=0,
      carry_consuming_hia_calls=17,carry_consuming_c_calls=13,long_message_hia_calls=3,long_message_c_calls=3,
      saved_control_count=77,saved_record_controls=61,saved_event_controls=16,
      qualified_campaign_c_compilations=2,separate_reference_preflight_c_compilations=2,total_retained_c_compile_attempts=4,
      qualified_campaign_c_driver_processes=7,separate_preflight_c_driver_processes=7,total_retained_gcc_driver_processes=14,actual_c_compile_failures=0,
      subject_library_loads=11,original_c_library_loads=2,bound_source_inputs=108,bound_source_bytes=1197439,
      preflight_synthetic_hia_records=4915,preflight_synthetic_c_called_records=4534,preflight_synthetic_saved_controls=77,
      preflight_ordinary_allocations_without_targets=20,protected_worker_timeout_seconds=900)
    for key,wanted in numeric.items():assert type(summary[key]) is int and summary[key]==wanted,key
    for key in ('HIA_observed_returns_are_never_masked','actual_C_unsigned_short_values_are_integer_not_boolean',
      'actual_types_checked_before_each_call','all_qualified_inputs_unchanged_during_campaign','complete_backing_owner_and_canaries_before_after_each_call',
      'complete_file_and_loaded_text_before_after_each_call','independent_actual_crc_carries','raw_metadata_is_full_u64',
      'single_readonly_owner_per_side','original_static_table_readonly_ELF_mapping_checked'):
        assert summary[key] is True,key
    for key in ('all_physical_memory_argument_domains_exhaustively_tested','native_access_order_equivalence_claimed','default_runtime_adopted',
      'preliminary_reference_is_campaign_proof','synthetic_preflight_observations_are_target_qualification','historical_completed_preflights_rerun',
      'historical_reports_rewritten','fresh_location_restoration_tested','self_contained_restoration'):
        assert summary[key] is False,key
    assert summary['actual_C_argument_order']==['low16_crc','data_pointer','size_t_count']
    assert summary['full_linux_acceptance']=='HOLD' and summary['receipt_execution_guard']['rejected_attempts']==[]
    for key in ('receipt_new_compilers','receipt_new_decoder_processes','receipt_new_guests','receipt_new_library_loads','receipt_new_target_calls'):assert summary[key]==0
    assert summary['protected_active_end_at_guard_counts']=={k:v for k,v in parts[1]['counts'].items() if '_guard' in k}
    assert summary['source_variants']==manifest['source_variants'] and set(summary['source_variants'])==set(build['builds'])
    correct=functions((root/'src/linux_crc16_v1.hepta').read_text())
    for name,row in summary['source_variants'].items():
        item=document(build['builds'][name]['path']);source=bound(item['source']);parsed=functions(source.read_text())
        assert row['source']==short_identity(mode_identity(source)) and row['library']==item['library'] and row['exports']==item['exports'] and row['functions']==1
        unchanged=sorted(key for key in parsed if parsed[key]==correct[key]);assert row['unchanged_public_functions']==unchanged
        assert len(unchanged)==(1 if name=='correct' else 0)
    retained=[];incorrect={}
    with gzip.open(work/'crc16-v1-native-r1/ordinary/observations.jsonl.gz','rt') as stream:
        for line in stream:
            observed=strict(line);spec=observed['spec']
            if spec['group'] not in ('persistent','incorrect'):continue
            row=dict(index=observed['index'],case={k:v for k,v in spec['case'].items() if k!='roots_hex'},
                crc_state_before=observed['crc_state_before'],crc_state_after=observed['crc_state_after'],
                hia=observed['hia']['value'],hia_args=observed['hia']['argv'],original_c=observed['original_c']['value'],
                original_c_args=observed['original_c']['argv'],original_c_called=observed['original_c']['called'])
            for side in ('hia','original_c'):
                for when in ('before','after'):
                    raw_roots=[bytes.fromhex(r['complete_hex']) for r in observed[side][when]['roots']]
                    row[side+'_complete_roots_'+when]=[dict(bytes=len(raw),sha256=sha(raw)) for raw in raw_roots]
            if spec['group']=='persistent':retained.append(row)
            else:incorrect[spec['variant']]=row
    assert summary['actual_retained_calls']==retained and summary['actual_incorrect_observations']==incorrect
    return dict(derived_summary_numeric_checks=len(numeric),actual_retained_rows_matched=20,actual_wrong_rows_matched=9,all_ten_source_variants_matched=True)

def archive_readback(root,work,destination,result):
    for name,digest in FINAL_PINS.items():assert sha((destination/name).read_bytes())==digest,name
    manifest=document(destination/'manifest.json');summary=document(destination/'receipt.json')
    assert manifest['schema']=='heptakernel.crc16-v1-native-retention.v1' and manifest['status']=='ARCHIVE_READBACK_PASS'
    assert manifest['bound_source_inputs']==108 and manifest['bound_source_bytes']==1197439
    assert summary['schema']=='heptakernel.crc16-v1-native-receipt.v1' and summary['status']=='NATIVE_AND_AUDITED_REPLAY_PASS'
    raw,distribution=read_archive(destination,manifest)
    assert len(raw)==FINAL_ARCHIVE_BYTES and sha(raw)==FINAL_ARCHIVE_SHA
    for key in ('build_report','native_report','replay_report'):
        assert set(manifest[key])=={'bytes','sha256','mode'}
        current=result[key];assert short_identity(mode_identity(current['path']))==manifest[key]==summary[key]
    for key in ('new_compiler_calls','new_decoder_processes','new_subject_calls','new_original_c_calls','new_guest_executions','new_library_loads'):assert manifest[key]==0
    assert manifest['retention_execution_guard']['rejected_attempts']==[]
    assert manifest['full_linux_acceptance']=='HOLD' and manifest['default_runtime_adopted'] is False
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    assert roots['repo']==root
    named={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    names=set();total=0;originals={};member_identities={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as archive:
        for member in archive:
            assert member.isfile() and not member.linkname and not member.issparse()
            assert member.name not in names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
            names.add(member.name);data=archive.extractfile(member).read();row=dict(bytes=len(data),sha256=sha(data),mode=member.mode)
            assert row==manifest['files'][member.name];member_identities[member.name]=row;total+=len(data)
            prefix,relative=member.name.split('/',1);original=named.get(member.name)
            if original is None and prefix in roots:original=roots[prefix]/relative
            assert original is not None and original.is_file() and not original.is_symlink(),member.name
            assert data==original.read_bytes() and original.stat().st_mode&0o777==member.mode,member.name
            originals.setdefault(str(original),set()).add(member.name)
    assert names==set(manifest['files']) and len(names)==manifest['members']==FINAL_MEMBERS
    assert total==manifest['logical_bytes']==FINAL_LOGICAL_BYTES
    assert len([n for n in names if n.startswith('bound-source/')])==108
    for relative,identity_row in result['qualification_source_inputs'].items():assert member_identities['bound-source/'+relative]==short_identity(mode_identity(identity_row['path']))
    for role,key in (('build','build_report'),('native','native_report'),('replay','replay_report')):assert member_identities[role+'/report.json']==manifest[key]
    retention_path=work/'crc16-v1-peer-retention-map-r1.json';retention=document(retention_path)
    assert retention['status']=='FROZEN_FOR_SOLE_ARCHIVE' and len(retention['files'])==233 and str(retention_path) in originals
    for path,row in retention['files'].items():
        assert path==row['path'] and mode_bound(row)==Path(path) and path in originals,path
        assert any(member_identities[name]==short_identity(row) for name in originals[path])
    current=work/'crc16-v1-independent-observations-r1'
    assert {p.name for p in current.iterdir()}=={'reader.py','command.json','stdout.txt','stderr.txt','process.json','report.json'}
    assert sha((current/'reader.py').read_bytes())=='a45a6bf727260f5386d4886edb890727217547ed1cd37aa0695f85f0d55506e8'
    assert sha((current/'report.json').read_bytes())=='cf4a0db0f7ecda4ba01b4c0450dd75548e9f233495f80c57eb231e57fff8b8aa'
    previous=document(current/'report.json');process=document(current/'process.json')
    assert previous['status']=='PASS' and previous['counts']==result['counts'] and previous['parts']==result['parts']
    assert process['exit_code']==0 and process['elapsed_seconds']>0 and process['argv']==document(current/'command.json')
    assert (current/'stderr.txt').read_bytes()==b'' and process['cwd']==str(root)
    assert strict((current/'stdout.txt').read_bytes())['report']==identity(current/'report.json')
    assert mode_bound(summary['independent_observation_readback'])==current/'report.json'
    assert [row['phase'] for row in summary['retention_processes']]==['pack','split','restore','assembly']
    for row in summary['retention_processes']:
        assert row['status']=='EXITED' and row['exit']==0 and row['elapsed_seconds']>0 and type(row['pid']) is int and row['pid']>0
        command=document(mode_bound(row['command']));assert command['argv']==row['argv'] and command['phase']==row['phase']
        assert command['subject_execution_requested'] is False and command['cwd']==row['cwd']==str(root)
        stdout=mode_bound(row['stdout']).read_text();stderr=mode_bound(row['stderr']).read_text();assert stderr=='' and stdout
        assert summary['retention_process_streams'][row['phase']]==dict(stdout=stdout,stderr=stderr)
    published=summary['publication_distribution']
    assert published['ordered_parts_prepared'] is published['one_logical_archive'] is published['exact_reassembly_performed'] is True
    assert published['logical_archive_repacked'] is False and published['chunk_size']==8388480
    assert published['ordered_parts']==distribution['ordered_parts']
    for key,name in (('parts_manifest','parts.json'),('restorer','restore.py'),('assembly_readback','assembly-readback.json')):
        assert mode_bound(published[key])==destination/name
    result['prior_preparation_history']=inspect_prior_history(work)
    result['public_summary_readback']=inspect_public_summary(root,work,manifest,summary,result)
    result['archive_readback']=dict(archive=dict(bytes=len(raw),sha256=sha(raw),mode=manifest['archive']['mode']),manifest=mode_identity(destination/'manifest.json'),
      summary=mode_identity(destination/'receipt.json'),members=len(names),logical_bytes=total,all_members_regular=True,
      exact_member_byte_and_mode_readback=True,all_members_matched_live_originals=True,complete_peer_history_files=233,
      complete_peer_history_map=mode_identity(retention_path),distribution=distribution,actual_first_reader=identity(current/'report.json'),
      portable_fresh_location_qualification_restoration_tested=False,new_target_calls=0,new_compilers=0,new_library_loads=0,new_decoders=0)
    assert not denied

def final_main():
    assert len(sys.argv)==2
    root=Path('/tmp/heptakernel-0095-review');work=Path('/tmp/heptakernel-0095-native-work-5')
    destination=root/'validation/native-linux-crc16-v1-20261230'
    result=saved_readback(root,work);archive_readback(root,work,destination,result)
    result['schema']='heptakernel.crc16-v1.independent-complete-readback.v1';result['independent_reader']=identity(Path(__file__))
    path=Path(sys.argv[1]);assert not path.exists();path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],hia=result['counts']['hia_calls'],original_C=result['counts']['original_c_calls'],
       archive_members=result['archive_readback']['members'],logical_bytes=result['archive_readback']['logical_bytes'],
       new_target_calls=0,report=identity(path)),sort_keys=True))


if __name__=='__main__':final_main()
