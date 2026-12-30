#!/usr/bin/env python3
"""Independently read saved CRC8 byte-owner observations; no target execution."""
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
from functools import lru_cache

MASK=(1<<64)-1
BAD=(-22)&MASK
SCALARS=('raw_polynomial','table_offset','data_offset','nbytes','raw_crc')
ENTRIES={direction:'native_linux_crc8_'+direction+'_v1' for direction in ('populate_msb','populate_lsb')}
ENTRIES['checksum']='native_linux_crc8_v1'


def reverse_byte(value):
    return sum(((value//(2**bit))%2)*(2**(7-bit)) for bit in range(8))


def divide_byte(value,polynomial):
    """Binary long division, independent of Linux's doubling table construction."""
    remainder=value*256
    divisor=256+polynomial
    for place in range(15,7,-1):
        if remainder//(2**place)%2:
            remainder ^= divisor*(2**(place-8))
    assert 0<=remainder<256
    return remainder


@lru_cache(maxsize=512)
def independent_table(polynomial,direction):
    assert type(polynomial) is int and 0<=polynomial<=255 and direction in ('msb','lsb')
    if direction=='msb':return bytes(divide_byte(value,polynomial) for value in range(256))
    return bytes(reverse_byte(divide_byte(reverse_byte(value),reverse_byte(polynomial))) for value in range(256))


def independent_shape(operation,length,fields,*,raw_null=False):
    assert operation in ENTRIES and type(length) is int and 0<=length<=MASK
    assert set(fields)==set(SCALARS)
    assert all(type(value) is int and 0<=value<=MASK for value in fields.values())
    if operation!='checksum':
        admitted=length>=256
        return dict(admitted=admitted,original_c_admitted=admitted and not raw_null,
                    no_access=not admitted,return_if_no_access=BAD if not admitted else None)
    count=fields['nbytes'];table=fields['table_offset'];data=fields['data_offset']
    admitted=(count==0 or (length>=256 and table<=length-256 and data<=length and count<=length-data))
    c_admitted=admitted and not raw_null and table<=length and data<=length
    return dict(admitted=admitted,original_c_admitted=c_admitted,no_access=not admitted or count==0,
                return_if_no_access=(fields['raw_crc']%256 if admitted else BAD) if count==0 or not admitted else None)


def independent_outcome(row,*,crc_override=None):
    assert len(row['roots_hex'])==len(row['views'])==1
    raw=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0]
    assert set(view)=={'root','offset','length'} and view['root']==0
    assert all(type(value) is int for value in view.values())
    assert 0<=view['offset']<=len(raw) and 0<=view['length']<=len(raw)-view['offset']
    fields={key:row[key] for key in SCALARS}
    if crc_override is not None:
        assert row['operation']=='checksum' and type(crc_override) is int and 0<=crc_override<=MASK
        fields['raw_crc']=crc_override
    shape=independent_shape(row['operation'],view['length'],fields)
    after=bytearray(raw);returned=BAD
    if shape['admitted']:
        begin=view['offset']
        if row['operation']=='checksum':
            returned=fields['raw_crc']%256
            if fields['nbytes']:
                table=raw[begin+fields['table_offset']:begin+fields['table_offset']+256]
                data=raw[begin+fields['data_offset']:begin+fields['data_offset']+fields['nbytes']]
                assert len(table)==256 and len(data)==fields['nbytes']
                for octet in data:returned=table[returned^octet]
        else:
            direction=row['operation'].removeprefix('populate_')
            after[begin:begin+256]=independent_table(fields['raw_polynomial']%256,direction)
            returned=0
    c_return=returned if row['operation']=='checksum' and shape['original_c_admitted'] else None
    return dict(return_u64=returned,roots_after_hex=[after.hex()],admitted=shape['admitted'],
                original_c_admitted=shape['original_c_admitted'],original_c_return=c_return)


def functions(source):
    result={match.group(1):match.group(0) for match in re.finditer(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n',source,re.M|re.S)}
    assert set(result)==set(ENTRIES.values())
    assert source.split('\n',2)[2]==''.join(result.values())
    return result


def assert_complete_cfg(test,parsed):
    for name,body in parsed.items():
        blocks={};current=None
        for line in body.splitlines()[1:-1]:
            if line.startswith('block '):
                current=re.fullmatch(r'block ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)',line).group(1)
                test.assertNotIn(current,blocks);blocks[current]=[]
            else:
                test.assertIsNotNone(current);blocks[current].append(line)
        edges={}
        for label,lines in blocks.items():
            last=lines[-1]
            if last.startswith('  branch '):
                match=re.fullmatch(r'  branch [A-Za-z_][A-Za-z_0-9]* ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\) ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)',last)
                test.assertIsNotNone(match);edges[label]=set(match.groups())
            elif last.startswith('  jump '):
                match=re.fullmatch(r'  jump ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)',last)
                test.assertIsNotNone(match);edges[label]={match.group(1)}
            else:
                test.assertRegex(last,r'^  ret\([A-Za-z_][A-Za-z_0-9]*\)$');edges[label]=set()
            test.assertLessEqual(edges[label],set(blocks));test.assertNotIn('start',edges[label])
        pending=['start'];seen=set()
        while pending:
            label=pending.pop()
            if label not in seen:seen.add(label);pending.extend(edges[label]-seen)
        test.assertEqual(seen,set(blocks),name)


def independent_wrong(name,witness):
    result=independent_outcome(witness)
    if name in ('msb-feedback-bit','lsb-feedback-bit'):
        owner=bytes.fromhex(witness['roots_hex'][0]);at=witness['views'][0]['offset']
        result['roots_after_hex']=[(owner[:at]+bytes(256)+owner[at+256:]).hex()]
    elif name=='populate-returns-one':result['return_u64']=1
    elif name=='checksum-return-plus-u32':result['return_u64']+=1<<32
    elif name=='checksum-or-index':
        owner=bytes.fromhex(witness['roots_hex'][0]);start=witness['views'][0]['offset']
        table=owner[start+witness['table_offset']:start+witness['table_offset']+256]
        data=owner[start+witness['data_offset']:start+witness['data_offset']+witness['nbytes']]
        value=witness['raw_crc']%256
        for byte in data:value=table[value|byte]
        result['return_u64']=value
    elif name=='checksum-first-byte-only':
        changed=deepcopy(witness);changed['nbytes']=min(1,changed['nbytes'])
        result['return_u64']=independent_outcome(changed)['return_u64']
    else:
        field={'checksum-low32-count':'nbytes','checksum-low32-table-offset':'table_offset',
               'checksum-low32-data-offset':'data_offset'}[name]
        changed=deepcopy(witness);changed[field]%=1<<32
        result['return_u64']=independent_outcome(changed)['return_u64']
    return result

SCHEMA='heptakernel.linux-crc8-native.v1'
C_EXPORTS={'populate_msb':'oracle_crc8_populate_msb','populate_lsb':'oracle_crc8_populate_lsb','checksum':'oracle_crc8'}
C_SIGNATURES={name:dict(parameters=['void-pointer','unsigned-char8'],result='void') for name in list(C_EXPORTS.values())[:2]}
C_SIGNATURES['oracle_crc8']=dict(parameters=['const-void-pointer','const-void-pointer','unsigned-size_t64','unsigned-char8'],result='unsigned-char8')
CATALOG_SHA='003b05c64657ca619b4d609b31d0b799052b31d68e12ce7a6d09c8caca5f1bc7'
SOURCE_SHA='fb1bd4d8f33e53264598cb1b645ff119331410e1a640517112527fbc58a284b9'
REVIEW_SHA='ccec9ee6b700b7ee35b3248b331a7e6d27ac476338897483a17a727b13d541b0'

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def unsigned(value):assert type(value) is int and 0<=value<=MASK
def crc_states(value):
    assert type(value) is dict and set(value)=={'hia','original_c'}
    assert all(x is None or type(x) is int and 0<=x<256 for x in value.values())
def crc_argument(case,state):
    if case.get('crc_from_previous',False):
        assert case['operation']=='checksum' and type(state) is int and 0<=state<256
        return state
    unsigned(case['raw_crc']);return case['raw_crc']
def declared_signature(case,side):
    if side=='original_c':return C_SIGNATURES[C_EXPORTS[case['operation']]]
    return dict(parameters=['void-pointer']+['unsigned-int64']*(2 if case['operation']!='checksum' else 5),result='unsigned-int64')
def check_return(value,case,side):
    if side=='hia':unsigned(value)
    elif case['operation']!='checksum':assert value is None
    else:assert type(value) is int and 0<=value<256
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
    if case['operation']!='checksum':
        return [ptr,case['raw_polynomial']%256] if side=='original_c' else [ptr,length,case['raw_polynomial']]
    if side=='hia':return [ptr,length,case['table_offset'],case['data_offset'],case['nbytes'],crc]
    assert not raw and case['table_offset']<=length and case['data_offset']<=length
    return [ptr+case['table_offset'],ptr+case['data_offset'],case['nbytes'],crc%256]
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
        expected_binding=bindings['original_c' if is_c else spec['variant']]
        assert canonical(call['library_before'])==canonical(expected_binding)==canonical(call['library_after'])
        if previous is not None:check_transition(previous[side]['after'],call['before'],case)
    if not raw:
        h,c=spans['hia'],spans['original_c'];assert h[1]<=c[0] or c[1]<=h[0]
        transport=('byte-table' if case['operation']!='checksum' else 'shared-byte-pool') if cwanted['original_c_admitted'] else 'metadata-refusal' if not correct['admitted'] else 'zero-count-offset-outside-capture'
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
 'persistent_calls','incorrect_calls','void_c_calls','byte_c_calls','zero_byte_c_calls',
 'metadata_c_skips','zero_offset_c_skips','no_access_hia_calls','no_access_c_calls',
 'exact_alias_hia_calls','exact_alias_c_calls','partial_alias_hia_calls','partial_alias_c_calls',
 'same_start_alias_hia_calls','same_start_alias_c_calls','carry_consuming_hia_calls','carry_consuming_c_calls',
 'carry_state_divergent_calls','carry_inputs_divergent_calls','long_message_hia_calls','long_message_c_calls')

def used_ranges(case,correct):
    if not correct['admitted']:return []
    if case['operation']!='checksum':return [(0,256)]
    if case['nbytes']==0:return []
    return [(case['table_offset'],case['table_offset']+256),(case['data_offset'],case['data_offset']+case['nbytes'])]
def alias_shape(case,correct):
    spans=used_ranges(case,correct)
    if case['operation']!='checksum' or len(spans)!=2:return dict(exact=False,partial=False,same_start=False)
    table,data=spans;overlap=table[0]<data[1] and data[0]<table[1]
    return dict(exact=table==data,partial=overlap and table!=data,same_start=table[0]==data[0])
def update_roots(roots,changes):
    raw=[bytearray.fromhex(value) for value in roots]
    for change in changes:
        assert set(change)=={'root','offset','value'} and all(type(v) is int for v in change.values())
        assert change['root']==0 and 0<=change['offset']<len(raw[0]) and 0<=change['value']<256
        raw[0][change['offset']]=change['value']
    return [bytes(value).hex() for value in raw]
def classify(row,correct):
    spec=row['spec'];case=spec['case'];raw=spec['group']=='raw-pointer'
    called=row['original_c'] is not None and row['original_c']['called'];checksum=case['operation']=='checksum'
    counts=Counter({key:0 for key in OBSERVATION_KEYS})
    flags=dict(hia_calls=True,original_c_calls=called,raw_pointer_calls=raw,
       raw_admitted_no_access_hia_calls=raw and correct['admitted'],persistent_calls=spec['group']=='persistent',
       incorrect_calls=spec['group']=='incorrect',void_c_calls=called and not checksum,byte_c_calls=called and checksum,
       zero_byte_c_calls=called and checksum and row['original_c']['value']==0,
       metadata_c_skips=not raw and row['c_transport']=='metadata-refusal',
       zero_offset_c_skips=not raw and row['c_transport']=='zero-count-offset-outside-capture',
       no_access_hia_calls=spec['variant']=='correct' and (not correct['admitted'] or checksum and case['nbytes']==0),
       no_access_c_calls=called and checksum and case['nbytes']==0,
       carry_consuming_hia_calls=case.get('crc_from_previous',False),
       carry_consuming_c_calls=case.get('crc_from_previous',False) and called,
       carry_state_divergent_calls=spec['group']=='persistent' and row['crc_state_before']['hia']!=row['crc_state_before']['original_c'],
       carry_inputs_divergent_calls=case.get('crc_from_previous',False) and called and row['hia']['argv'][-1]%256!=row['original_c']['argv'][-1],
       long_message_hia_calls=spec['variant']=='correct' and correct['admitted'] and checksum and case['nbytes']>=65536)
    flags['long_message_c_calls']=flags['long_message_hia_calls'] and called
    for key,value in flags.items():counts[key]=int(value)
    if not raw and spec['variant']=='correct':
        for kind,value in alias_shape(case,correct).items():
            counts[kind+'_alias_hia_calls']=int(value);counts[kind+'_alias_c_calls']=int(value and called)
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
    path=root/'tests/linux_crc8_v1_cases.py';source=(root/'src/linux_crc8_v1.hepta').read_text()
    assert sha(path.read_bytes())==CATALOG_SHA and sha(source.encode())==SOURCE_SHA
    module_spec=importlib.util.spec_from_file_location('crc8_independent_catalog',path)
    module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
    assert tuple(module.SCALAR_FIELDS)==SCALARS and module.EXPORTS==ENTRIES
    ordinary=list(module.cases());protected=list(module.protected_cases());retained=list(module.persistent_cases());raw=list(module.raw_pointer_cases())
    wrong=list(module.variants(source));assert [len(x) for x in (ordinary,protected,retained,raw,wrong)]==[5134,61,20,190,9]
    variants={'correct':source};variants.update((name,text) for name,text,_ in wrong)
    plans={False:[dict(group='ordinary',variant='correct',case=c) for c in ordinary]+[dict(group='persistent',variant='correct',case=c) for c in retained]+
             [dict(group='incorrect',variant=name,case=c) for name,_,c in wrong],
           True:[dict(group='protected',variant='correct',case=c) for c in protected]+[dict(group='raw-pointer',variant='correct',case=c) for c in raw]}
    assert len(plans[False])==5163 and len(plans[True])==251
    assert all(type(c['retained_step']) is int and c['retained_step']==i for i,c in enumerate(retained))
    assert len(set(c['id'] for c in ordinary))==5134
    return plans,variants,dict(ordinary=5134,protected=61,retained=20,raw_null=190,incorrect=9,
      ordinary_plan_sha256=sha(canonical(plans[False])),protected_plan_sha256=sha(canonical(plans[True])),
      source=identity(root/'src/linux_crc8_v1.hepta'),catalog=identity(path))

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
    assert runtime['int_bytes']==4 and runtime['ubyte_bytes']==1
    counts=Counter();stages=Counter();ops={side:{op:0 for op in ENTRIES} for side in ('hia','original_c')}
    checksums={side:set() for side in ops};polys={side:{op:set() for op in ENTRIES if op!='checksum'} for side in ops}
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
            for side in ('hia','original_c'):
                observation=row[side]
                if observation is None or not observation['called']:continue
                check_events(events,row,side);events_read+=2;ops[side][case['operation']]+=1
                if spec['variant']=='correct' and correct['admitted']:
                    if case['operation']=='checksum':checksums[side].add(observation['value'])
                    else:polys[side][case['operation']].add(case['raw_polynomial']%256)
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
                if case['operation']!='checksum':
                    assert canonical(row['crc_state_before'])==canonical(row['crc_state_after'])
                    counts['persistent_populate_kept_carry_calls']+=any(v is not None for v in before_carry.values())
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
    assert len(controls)==(17 if protected else 68)
    return dict(counts=dict(counts),correct_model_stages=dict(stages),hia_by_operation=ops['hia'],c_by_operation=ops['original_c'],
       checksum_returns={side:sorted(v) for side,v in checksums.items()},populated_polynomials={side:{op:sorted(v) for op,v in rows.items()} for side,rows in polys.items()},
       persistent_sequences=int(first is not None),events=events_read,retained_continuations=retained_rows,incorrect_observations=wrong_rows,independently_rejected_saved_controls=controls)

def check_reference(reference,root):
    import ast
    assert reference['schema']=='heptakernel.linux-crc8-reference.v1' and reference['status']=='BUILT'
    assert reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==64 and reference['source_preflight']['file_count']==14
    check_sources(reference,root,'inputs');check_artifacts(reference)
    for name,row in reference['source_inputs'].items():assert (root/name).stat().st_mode&0o777==row['mode']
    lock_path=root/'compatibility/native-linux-crc8-v1-linux-source-lock.json'
    assert sha(lock_path.read_bytes())=='a9b614932604dbce5d2098f05883f475bb4b8d133a96cbee10533dbb404c0b40'
    lock=document(lock_path);config=reference['configuration']
    assert config==dict(**lock['profile'],original_definitions=3,unchanged_regions=12,original_selected_bytes=3309,original_definition_bytes=754,
       strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow')
    assert reference['exports']==list(C_EXPORTS.values()) and reference['signatures']==C_SIGNATURES
    initial=lock['initial_source_lock'];raw=initial['utf8'].encode()
    assert len(raw)==3903 and sha(raw)==initial['sha256']=='b08d0cab905b7de71fd7f69196f22a2a247d8b36d6f3ec12b7e8ca88b0a8a01c'
    original= strict(raw)
    assert lock['files'][:2]==original['files'] and lock['definitions'][-4:]==original['definitions']
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert preflight['repository']=='torvalds/linux' and bound(preflight['lock'])==lock_path
    assert preflight['initial_source_lock']=={key:value for key,value in initial.items() if key!='utf8'}
    assert len(preflight['files'])==14 and len(preflight['source_locks'])==1
    for name,row in preflight['files'].items():
        path=bound(row);raw=path.read_bytes();assert path==root/name
        assert row['git_blob']==hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert row['mode']==path.stat().st_mode&0o777 and row['commit']==preflight['commit']
        assert row['repository']==('torvalds/linux' if '/crc8_v1_locked/' in name else 'gregkh/linux')
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and row['mode']==(root/name).stat().st_mode&0o777
        assert document(root/name)['repository']=='gregkh/linux'
    unit_path=bound(reference['source']);unit=unit_path.read_bytes();assert unit_path==Path(reference['output'])/'crc8-reference.c'
    assert len(reference['regions'])==12 and sum(r['bytes'] for r in reference['regions'])==3309
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert [(r['name'],r['bytes']) for r in reference['regions'][-3:]]==[('crc8_populate_msb',285),('crc8_populate_lsb',276),('crc8',193)]
    helper=ast.parse((root/'tests/linux_crc8_v1_reference.py').read_bytes());literal={}
    for node in helper.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ('PREAMBLE','WRAPPERS','FLAGS'):
            literal[node.targets[0].id]=ast.literal_eval(node.value)
    assert set(literal)=={'PREAMBLE','WRAPPERS','FLAGS'};exact=bytearray(literal['PREAMBLE'])
    for row in lock['definitions']:
        exact.extend(('\n/* Exact original region: '+row['name']+' */\n').encode());exact.extend(row['text'].encode());exact.extend(b'\n')
    exact.extend(literal['WRAPPERS']);assert bytes(exact)==unit
    assert b'void oracle_crc8_populate_msb(u8 *table, u8 polynomial)' in unit
    assert b'void oracle_crc8_populate_lsb(u8 *table, u8 polynomial)' in unit
    assert b'u8 oracle_crc8(const u8 *table, const u8 *data, size_t nbytes, u8 crc)' in unit
    assert [r['count'] for r in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text();assert row['exact_set'] is True and row['inputs']=={'crc8-reference.c':reference['source']}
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
        check_C_ELF(path);elf,sec=sections(path);_,text=text_section(path)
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
    exports={entry:dict(effects=14,parameters=[7,1]) for op,entry in ENTRIES.items() if op!='checksum'}
    exports[ENTRIES['checksum']]=dict(effects=10,parameters=[6,1,1,1,1])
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
    assert bound(details['correct']['source'])==root/'src/linux_crc8_v1.hepta'
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    expected={entry:dict(parameters=row['parameters'],physical_widths=[2]+[1]*(len(row['parameters'])-1),physical_words=len(row['parameters'])+1) for entry,row in exports.items()}
    assert public['exports']==expected and sorted(r['physical_words'] for r in expected.values())==[3,3,6]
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
    assert sum(len(r) for r in stacks.values())==30 and all(type(v) is int and 0<v<=65536 for r in stacks.values() for v in r.values())
    return build,details,bindings,stacks,actual

# Only the five pure corruption-selection/mutation functions are reused.
catalog=SimpleNamespace(U32=(1<<32)-1,BAD=BAD)
def collect_control_candidates(candidates, row, spec, index, c_before, before_carry, prior, correct, wanted, called):
    case = spec['case']; raw = spec['group'] == 'raw-pointer'; persistent = spec['group'] == 'persistent'
    def keep(key):
        if key not in candidates:
            candidates[key] = dict(row=copy.deepcopy(row), spec=copy.deepcopy(spec), index=index,
                c_before=copy.deepcopy(c_before), carries=copy.deepcopy(before_carry), previous=copy.deepcopy(prior))
    if raw:
        keep('raw-populate' if case['operation'].startswith('populate_') else 'raw-checksum')
        keep('raw-empty' if correct['admitted'] else 'raw-refusal')
        return
    keep('first')
    if spec['variant'] != 'correct':
        if wanted['return_u64'] > catalog.U32 and wanted['return_u64'] != catalog.BAD: keep('wide-wrong')
        return
    if not correct['admitted']: keep('refusal')
    if row['c_transport'] == 'zero-count-offset-outside-capture': keep('zero-outside')
    if called:
        keep('called')
        if case['operation'].startswith('populate_'): keep('populate')
        else:
            keep('checksum')
            if case['nbytes']: keep('nonempty')
            else: keep('empty')
            if alias_shape(case, correct)['partial']: keep('partial')
            if alias_shape(case, correct)['exact']: keep('exact')
    if persistent and prior is not None:
        keep('retained')
        if case['caller_updates']: keep('retained-update')
        if case.get('crc_from_previous'): keep('carry')
        if case.get('crc_from_previous') and called and row['hia']['argv'][-1] % 256 != row['original_c']['argv'][-1]: keep('carry-divergent')
        if case['operation'].startswith('populate_') and any(v is not None for v in before_carry.values()): keep('carry-populate')

def control_definitions(protected):
    if protected:
        return (
            ('raw-pointer', 'raw-checksum'), ('raw-extent', 'raw-checksum'), ('raw-polynomial', 'raw-populate'),
            ('raw-table-offset', 'raw-checksum'), ('raw-data-offset', 'raw-checksum'), ('raw-count', 'raw-checksum'),
            ('raw-crc', 'raw-checksum'), ('raw-populate-arity', 'raw-populate'), ('raw-empty-return', 'raw-empty'),
            ('raw-refusal-return', 'raw-refusal'), ('raw-fabricated-c', 'raw-empty'),
            ('protected-readonly', 'checksum'), ('protected-writable', 'populate'), ('protected-guard-size', 'called'),
            ('event-hia-argv', 'raw-checksum'), ('event-hia-signature', 'raw-checksum'), ('event-hia-return', 'raw-empty'))
    return (
        ('index-bool', 'first'), ('changed-label', 'first'), ('changed-unused-scalar', 'populate'),
        ('hia-return', 'first'), ('hia-return-bool', 'first'), ('hia-wide-truncated', 'wide-wrong'),
        ('c-void-integer', 'populate'), ('c-byte-bool', 'checksum'), ('c-byte-value', 'checksum'), ('c-byte-wide', 'checksum'),
        ('hia-entry', 'first'), ('c-entry', 'called'), ('hia-signature', 'first'), ('c-signature', 'called'),
        ('hia-pointer', 'first'), ('hia-extent', 'first'), ('hia-polynomial', 'populate'),
        ('hia-table-offset', 'checksum'), ('hia-data-offset', 'checksum'), ('hia-count', 'checksum'), ('hia-crc', 'checksum'),
        ('c-polynomial', 'populate'), ('c-table-pointer', 'checksum'), ('c-data-pointer', 'checksum'), ('c-count', 'checksum'), ('c-crc', 'checksum'),
        ('populate-extra-hia-argument', 'populate'), ('populate-extra-c-argument', 'populate'),
        ('owner-prefix', 'first'), ('owner-body', 'first'), ('owner-suffix', 'first'), ('c-owner-body', 'called'),
        ('owner-logical-offset', 'first'), ('owner-allocation-generation', 'first'), ('cross-side-overlap', 'called'),
        ('checksum-readonly-byte', 'nonempty'), ('alias-exact-pointer', 'exact'), ('alias-partial-pointer', 'partial'),
        ('refusal-write', 'refusal'), ('refusal-c-called', 'refusal'), ('refusal-c-argv', 'refusal'),
        ('zero-outside-c-called', 'zero-outside'), ('zero-outside-c-argv', 'zero-outside'), ('zero-outside-c-value', 'zero-outside'),
        ('loaded-text', 'first'), ('c-loaded-text', 'called'), ('c-before-projection', 'called'),
        ('retained-owner-relocated', 'retained'), ('retained-c-owner-relocated', 'retained'), ('retained-caller-update', 'retained-update'),
        ('carry-before-type', 'carry'), ('carry-after-type', 'carry'), ('carry-hia-argument', 'carry'), ('carry-c-argument', 'carry'),
        ('carry-copy-hia-to-c', 'carry-divergent'), ('carry-copy-c-to-hia', 'carry-divergent'), ('carry-populate-overwrite', 'carry-populate'),
        ('event-hia-argv', 'first'), ('event-hia-signature', 'first'), ('event-hia-return', 'first'),
        ('event-hia-return-bool', 'first'), ('event-c-argv', 'called'), ('event-c-signature', 'called'),
        ('event-c-void', 'populate'), ('event-c-byte-bool', 'checksum'), ('event-c-byte-wide', 'checksum'),
        ('event-wide-hia-truncated', 'wide-wrong'), ('event-carry-c-argument', 'carry-divergent'))

def change_memory_byte(row, side, when, position):
    root = row[side][when]['roots'][0]; raw = bytearray.fromhex(root['complete_hex'])
    at = position(root)
    require(type(at) is int and 0 <= at < len(raw), 'Saved control byte escapes the complete owner')
    raw[at] ^= 1; root['complete_hex'] = raw.hex()

def shift_saved_owner(row, side, delta):
    for when in ('before', 'after'):
        desc = row[side][when]['roots'][0]['description']; desc['base'] += delta; desc['body_address'] += delta
    count = 2 if side == 'original_c' and row['spec']['case']['operation'] == 'checksum' else 1
    if row[side]['argv'] is not None:
        for index in range(count): row[side]['argv'][index] += delta

def saved_controls(candidates, libraries, *, protected):
    rejected = []
    for name, key in control_definitions(protected):
        require(key in candidates, 'Missing saved-control witness: ' + key)
        context = candidates[key]; original = context['row']; row = copy.deepcopy(original)
        spec, index = context['spec'], context['index']; case = spec['case']; event_control = name.startswith('event-')
        if event_control:
            side = 'original_c' if name.startswith('event-c-') or name == 'event-carry-c-argument' else 'hia'
            observed = original[side]; require(observed is not None and observed['called'], 'Event control requires an actual call')
            attempted = dict(index=index, side=side, entry=observed['entry'], signature=copy.deepcopy(observed['signature']), event='attempt', argv=list(observed['argv']))
            returned = dict(index=index, side=side, entry=observed['entry'], signature=copy.deepcopy(observed['signature']), event='return', value=observed['value'])
            before = [copy.deepcopy(attempted), copy.deepcopy(returned)]
            if name.endswith('-signature'): attempted['signature']['result'] = 'changed-result-type'
            elif name in ('event-hia-argv', 'event-c-argv'): attempted['argv'][0] ^= 1
            elif name == 'event-carry-c-argument': attempted['argv'][-1] ^= 1
            elif name in ('event-hia-return-bool', 'event-c-byte-bool'): returned['value'] = bool(returned['value'])
            elif name == 'event-c-void': returned['value'] = 0
            elif name == 'event-c-byte-wide': returned['value'] += 256
            elif name == 'event-wide-hia-truncated': returned['value'] &= catalog.U32
            else: returned['value'] ^= 1
            changed = [attempted, returned]
            require(exact_json(before) != exact_json(changed), 'FFI corruption did not change typed observations')
            stream = io.StringIO(exact_json(attempted) + '\n' + exact_json(returned) + '\n')
            try: verify_events(stream, original, side)
            except (ValueError, AssertionError, KeyError, IndexError, TypeError) as error:
                rejected.append(dict(name=name, kind='ffi-event', index=index, label=case['label'],
                    original_sha256=sha(exact_json(before).encode()), changed_sha256=sha(exact_json(changed).encode()),
                    rejection=type(error).__name__, message=str(error)))
            else: raise ValueError('Changed actual FFI events were admitted: ' + name)
            continue
        if name == 'index-bool': row['index'] = bool(row['index'])
        elif name == 'changed-label': row['spec']['case']['label'] += '/changed'
        elif name == 'changed-unused-scalar': row['spec']['case']['data_offset'] ^= 1 << 63
        elif name in ('hia-return', 'raw-empty-return', 'raw-refusal-return'): row['hia']['value'] ^= 1
        elif name == 'hia-return-bool': row['hia']['value'] = bool(row['hia']['value'])
        elif name == 'hia-wide-truncated': row['hia']['value'] &= catalog.U32
        elif name == 'c-void-integer': row['original_c']['value'] = 0
        elif name == 'c-byte-bool': row['original_c']['value'] = bool(row['original_c']['value'])
        elif name == 'c-byte-value': row['original_c']['value'] ^= 1
        elif name == 'c-byte-wide': row['original_c']['value'] += 256
        elif name in ('hia-entry', 'c-entry'): row['hia' if name.startswith('hia') else 'original_c']['entry'] += '_changed'
        elif name in ('hia-signature', 'c-signature'): row['hia' if name.startswith('hia') else 'original_c']['signature']['result'] = 'changed'
        elif name in ('hia-pointer', 'raw-pointer'): row['hia']['argv'][0] ^= 1
        elif name in ('hia-extent', 'raw-extent'): row['hia']['argv'][1] ^= 1 << 63
        elif name in ('hia-polynomial', 'raw-polynomial'): row['hia']['argv'][2] ^= 1 << 63
        elif name in ('hia-table-offset', 'raw-table-offset'): row['hia']['argv'][2] ^= 1 << 63
        elif name in ('hia-data-offset', 'raw-data-offset'): row['hia']['argv'][3] ^= 1 << 63
        elif name in ('hia-count', 'raw-count'): row['hia']['argv'][4] ^= 1 << 63
        elif name in ('hia-crc', 'raw-crc', 'carry-hia-argument'): row['hia']['argv'][-1] ^= 1 << 63
        elif name in ('c-polynomial', 'c-crc', 'carry-c-argument'): row['original_c']['argv'][-1] ^= 1
        elif name == 'c-count': row['original_c']['argv'][2] ^= 1 << 63
        elif name == 'c-table-pointer': row['original_c']['argv'][0] += 1
        elif name in ('c-data-pointer', 'alias-exact-pointer', 'alias-partial-pointer'): row['original_c']['argv'][1] += 1
        elif name in ('populate-extra-hia-argument', 'raw-populate-arity'): row['hia']['argv'].append(case['raw_crc'])
        elif name == 'populate-extra-c-argument': row['original_c']['argv'].append(case['raw_crc'])
        elif name == 'owner-prefix': change_memory_byte(row, 'hia', 'after', lambda root:0)
        elif name in ('owner-body', 'checksum-readonly-byte', 'refusal-write'): change_memory_byte(row, 'hia', 'after', lambda root:root['description']['offset'])
        elif name == 'owner-suffix': change_memory_byte(row, 'hia', 'after', lambda root:root['description']['offset'] + root['logical_bytes'])
        elif name == 'c-owner-body': change_memory_byte(row, 'original_c', 'after', lambda root:root['description']['offset'])
        elif name == 'owner-logical-offset': row['hia']['after']['roots'][0]['logical_offset'] += 1
        elif name == 'owner-allocation-generation': row['hia']['after']['allocation_index'] += 1
        elif name == 'cross-side-overlap':
            delta = row['hia']['before']['roots'][0]['description']['base'] - row['original_c']['before']['roots'][0]['description']['base']
            shift_saved_owner(row, 'original_c', delta)
        elif name in ('refusal-c-called', 'zero-outside-c-called'): row['original_c']['called'] = True
        elif name in ('refusal-c-argv', 'zero-outside-c-argv'): row['original_c']['argv'] = []
        elif name == 'zero-outside-c-value': row['original_c']['value'] = 0
        elif name in ('loaded-text', 'c-loaded-text'): row['original_c' if name.startswith('c-') else 'hia']['library_after']['text_sha256'] = '0' * 64
        elif name == 'c-before-projection':
            value = bytearray.fromhex(row['c_before_roots_hex'][0]); value[0] ^= 1; row['c_before_roots_hex'][0] = value.hex()
        elif name in ('retained-owner-relocated', 'retained-c-owner-relocated'):
            shift_saved_owner(row, 'original_c' if name.startswith('retained-c-') else 'hia', 1 << 40)
        elif name == 'retained-caller-update':
            change_memory_byte(row, 'hia', 'before', lambda root:root['description']['offset'] + case['caller_updates'][0]['offset'])
        elif name == 'carry-before-type': row['crc_state_before']['hia'] = bool(row['crc_state_before']['hia'])
        elif name == 'carry-after-type': row['crc_state_after']['hia'] = bool(row['crc_state_after']['hia'])
        elif name == 'carry-copy-hia-to-c': row['crc_state_before']['original_c'] = row['crc_state_before']['hia']
        elif name == 'carry-copy-c-to-hia': row['crc_state_before']['hia'] = row['crc_state_before']['original_c']
        elif name == 'carry-populate-overwrite': row['crc_state_after']['hia'] ^= 1
        elif name == 'raw-fabricated-c': row['original_c'] = {}
        elif name == 'protected-readonly': row['hia']['before']['roots'][0]['description']['readonly_mapping'] = False
        elif name == 'protected-writable': row['hia']['before']['roots'][0]['description']['readonly_mapping'] = True
        elif name == 'protected-guard-size': row['hia']['before']['roots'][0]['description']['bytes'] += 4096
        else: raise ValueError('Unknown saved control: ' + name)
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
        else: raise ValueError('Changed saved observation was admitted: ' + name)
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
    receipts={};launch=work/'crc8-v1-r1-launch-binding.json';assert sha(launch.read_bytes())=='75caf547c03240bbe2d156126d444973d4bbea19296b9c2acf17f53121c644cf'
    binding=document(launch);assert binding['status']=='FROZEN_FOR_FIRST_NATIVE' and binding['source_files']==108 and binding['source_bytes']==1225154
    assert binding['preliminary_original_c_pair_is_separate'] is True
    for key in ('new_compilers','new_target_calls','preexisting_hia_calls','preexisting_hia_compilations'):assert binding[key]==0
    for key in ('driver','core_compiler','disjoint_compiler','independent_source_review','ordinary_tools_restoration','preflight_report'):bound(binding[key])
    python=document(native['ordinary_report']['path'])['runtime']['python'];bound(python)
    base=[python['path'],'-I','-S','-B',str(root/'tests/test_linux_crc8_v1_native.py')]
    suffixes={'build':['--build','--core-compiler',binding['core_compiler']['path'],'--disjoint-compiler-dir',str(Path(binding['disjoint_compiler']['path']).parent)],
      'native':['--run',str(work/'crc8-v1-build-r1/report.json')], 'replay':['--replay',str(work/'crc8-v1-native-r1/report.json')]}
    for phase,report in (('build',build),('native',native),('replay',replay)):
        folder=work/'crc8-v1-execution-r1'/phase;path=folder/'process.json';receipt=document(path);output=work/('crc8-v1-'+phase+'-r1')
        assert receipt['phase']==phase and receipt['exit']==0 and receipt['error'] is None and receipt['process_group_stopped'] is True
        assert type(receipt['pid']) is int and receipt['pid']>0 and receipt['elapsed_seconds']>0
        assert receipt['subject_output']==str(output) and receipt['cwd']==str(root)
        assert receipt['argv']==base+suffixes[phase]+['--output',str(output)]
        assert receipt['timeout_seconds']==(1800 if phase=='build' else 1200)
        assert receipt['environment_overrides']==dict(LANG='C',LC_ALL='C',TMPDIR=str(work/'crc8-v1-native-temporary-r1'))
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
    return receipts

def saved_readback(root,work):
    review_path=work/'crc8-v1-independent-source-review-r1.json';assert sha(review_path.read_bytes())==REVIEW_SHA
    review=document(review_path);assert review['status']=='CLEAR_SOURCE_REVIEW'
    plans,variants,plan_binding=corpus(root)
    build_path=work/'crc8-v1-build-r1/report.json';native_path=work/'crc8-v1-native-r1/report.json';replay_path=work/'crc8-v1-replay-r1/report.json'
    build,details,bindings,stacks,attempts=inspect_build(root,build_path,variants)
    assert len(build['source_inputs'])==108 and sum(r['bytes'] for r in build['source_inputs'].values())==1225154
    assert build['source_inputs']==review['qualification_source_inputs']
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
        for key in ('counts','correct_model_stages','hia_by_operation','c_by_operation','persistent_sequences','checksum_returns','populated_polynomials'):
            assert canonical(actual[key])==canonical(saved[key]),'Saved aggregate differs: '+key
        controls=actual['independently_rejected_saved_controls'];old=saved['saved_observation_controls']
        assert len(controls)==len(old)
        for independent,recorded in zip(controls,old,strict=True):
            assert {k:independent[k] for k in control_identities}=={k:recorded[k] for k in control_identities}
            assert recorded['rejection'] in ('ValueError','AssertionError','KeyError','IndexError','TypeError') and recorded['message']
        for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert saved[key]==0
    total=Counter()
    for result in results:total.update(result['counts'])
    assert total['hia_calls']==5414 and total['original_c_calls']==5152 and sum(r['events'] for r in results)==21132
    assert total['void_c_calls']==581 and total['byte_c_calls']==4571
    for key in OBSERVATION_KEYS:assert type(native[key]) is int and native[key]==total[key]
    for side in ('hia','original_c'):
        assert native[side+'_attempts']==native[side+'_returns']==native[side+'_calls']==total[side+'_calls']
    for key in ('hia_by_operation','c_by_operation'):assert native[key]=={op:sum(r[key][op] for r in results) for op in ENTRIES}
    assert native['protected_hia_calls']==251 and native['protected_original_c_calls']==28
    assert native['subject_library_loads']==11 and native['original_c_library_loads']==2 and native['original_c_compilations']==2
    assert native['new_hia_compilers']==native['new_native_gate_calls']==native['guest_executions']==0
    assert native['default_runtime_adopted'] is False and native['full_linux_acceptance']=='HOLD'
    assert replay['replayed_hia_calls']==5414 and replay['replayed_original_c_calls']==5152 and replay['hia_build_processes']==30
    for key in ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'):assert replay[key]==0
    assert replay['full_linux_acceptance']=='HOLD' and replay['default_runtime_adopted'] is False
    decoders=inspect_decoder_audit(replay,details);execution=inspect_execution(root,work,build,native,replay)
    assert total['persistent_calls']==20 and total['persistent_transitions']==19 and total['persistent_caller_byte_assignments']==4
    assert total['carry_state_divergent_calls']==10 and total['carry_inputs_divergent_calls']==4
    assert total['raw_pointer_calls']==190 and total['raw_admitted_no_access_hia_calls']==36 and total['incorrect_calls']==9
    assert len(results[0]['incorrect_observations'])==9 and any(r['hia_return']==4294967540 for r in results[0]['incorrect_observations'])
    for side in ('hia','original_c'):
        for op in ('populate_msb','populate_lsb'):assert results[0]['populated_polynomials'][side][op]==list(range(256))
    assert not denied
    return dict(schema='heptakernel.crc8-v1.independent-saved-readback.v1',status='PASS',
       build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),reference_report=identity(reference_path),
       source_review=identity(review_path),qualification_source_inputs=build['source_inputs'],plan=plan_binding,
       counts=dict(total),parts=results,original_C_signatures=C_SIGNATURES,original_C_configuration=reference['configuration'],
       original_C_compilations_read=2,actual_compiler_attempts_read=attempts,stack_proofs_read=stacks,
       stack_proofs_were_saved_original_decoder_results=True,independent_new_stack_decoders=0,
       saved_replay_decoder_events=decoders,processes=execution,
       independent_model='Binary polynomial long division for MSB; bit reversal conjugacy for LSB; byte table lookup for checksum',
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



FINAL_PINS={'README.md': '7753f364239d3678c59eb61e3e589b808fc1327773012fed73797dabc27233d8', 'manifest.json': '083a2fb96752e9526e8a0ce0dfd92bfc07363f7798a67caecffd2270b54d8dfb', 'receipt.json': '59b679146bdcf634b8645bc6fa85015f54395e71663db0d83b323e7361d482af', 'parts.json': '98bebdf15c31e865e2b9fc127c45551e529bfeee2458455acfaf0a09fb9bd7ac', 'restore.py': '1176b6e939338414d883b50f50d989dc0795386068bd74be991687889df607cd', 'assembly-readback.json': '9f3c693fe278af6ad885fda9a129f1bf2b126a0df5f83b0b67b93b3b6a5dc1d4', 'raw-evidence.tar.xz.part-000': '5525b6fb1d87b1470619e1146a707ac1e1e320cd3e657fec8e93d3133f8db03c', 'raw-evidence.tar.xz.part-001': 'fc95acdc2080a0158cd5227b76089b19e7f0db57a31a2ac0454864246789b889'}
FINAL_ARCHIVE_BYTES=12329324
FINAL_ARCHIVE_SHA="ab44831bb167000725c6386848ba552096b1cea3b5daaa67e98d6041996433dc"
FINAL_MEMBERS=1929
FINAL_LOGICAL_BYTES=56239648

def mode_bound(row):
    path=bound(row);assert path.is_file() and not path.is_symlink() and path.stat().st_mode&0o777==row['mode'];return path
def mode_identity(path):return dict(identity(path),mode=Path(path).stat().st_mode&0o777)
def short_identity(row):return {key:row[key] for key in ('bytes','sha256','mode')}

def read_archive(destination,manifest):
    archive=destination/'raw-evidence.tar.xz';metadata=manifest['archive'];parts_path=destination/'parts.json'
    parts=document(parts_path);assert parts['schema']=='heptakernel.crc8-v1.archive-parts.v1'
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
    assert assembly['schema']=='heptakernel.crc8-v1.archive-assembly-readback.v1' and assembly['status']=='EXACT_ASSEMBLY_READBACK_PASS'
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
    failed=document(work/'crc8-v1-reference-r1/report.json');audit=document(work/'crc8-v1-reference-build-audit-r1/report.json')
    assert failed['status']==audit['status']=='FAIL'
    for key in ('compiler_driver_processes_started','original_c_compiler_attempts','original_c_compilations','original_c_calls','hia_calls','library_loads','guest_executions'):
        assert failed[key]==0
    assert len(failed['commands'])==1 and failed['commands'][0]['started'] is False and failed['commands'][0]['exit'] is None
    assert len(audit['rejected'])==1 and audit['events']==[]
    successful=document(work/'crc8-v1-reference-r2/report.json');passed=document(work/'crc8-v1-reference-build-audit-r2/report.json')
    assert successful['status']=='BUILT' and passed['status']=='PASS'
    assert successful['original_c_compilations']==successful['original_c_compiler_attempts']==2 and successful['compiler_driver_processes_started']==7
    assert passed['completed_original_C_compilations']==2 and len(passed['events'])==7 and passed['rejected']==[]
    for key in ('original_c_calls','hia_calls','library_loads','guest_executions'):assert successful[key]==0
    for name in ('reference-preflight-r1','cases-preflight-r1'):
        row=document(work/('crc8-v1-'+name)/'report.json');assert row['status']=='PASS' and row['tests_run']==14
        assert row['HIA_calls']==row['original_C_calls']==row['subject_library_loads']==row['guest_executions']==0
        assert row['errors']==row['failures']==[]
    correction=document(work/'crc8-v1-reader-preparation-r1/unexecuted-source-status-correction.json')
    assert correction['prior_reader_executions']==0 and correction['status']=='SOURCE_ONLY_CORRECTION_BEFORE_FIRST_READER_EXECUTION'
    before=bound(correction['before']).read_text();after=bound(correction['after']).read_text()
    assert after==before.replace("review=document(review_path);assert review['status']=='PASS'","review=document(review_path);assert review['status']=='CLEAR_SOURCE_REVIEW'")
    assert correction['new_target_calls']==correction['new_compilers']==correction['new_decoders']==correction['new_library_loads']==0
    return dict(failed_preliminary_external_audit=identity(work/'crc8-v1-reference-build-audit-r1/report.json'),
      failed_guard_started_compiler_processes=0,failed_guard_C_compile_attempts=0,
      preliminary_reference_report=identity(work/'crc8-v1-reference-r2/report.json'),preliminary_completed_C_compilations=2,
      preliminary_GCC_driver_processes=7,preliminary_target_calls=0,preliminary_reference_is_campaign_proof=False,
      unexecuted_reader_status_correction=identity(work/'crc8-v1-reader-preparation-r1/unexecuted-source-status-correction.json'))

def inspect_public_summary(root,work,manifest,summary,result):
    counts=result['counts'];parts=result['parts'];build=document(result['build_report']['path']);reference=document(result['reference_report']['path'])
    assert summary['actual_C_abi']==C_SIGNATURES
    assert summary['observed_counts']==[part['counts'] for part in parts]
    for key in ('correct_model_stages','checksum_returns','populated_polynomials'):
        assert summary[key]==[part[key] for part in parts]
    assert summary['actual_part_records']==[part['counts']['hia_calls'] for part in parts] and summary['actual_part_events']==[part['events'] for part in parts]
    complete_stacks={name:document(row['path'])['stack'] for name,row in build['builds'].items()}
    assert summary['export_stacks']==complete_stacks
    projected_stacks={name:{entry:proof['required_stack_bytes'] for entry,proof in rows.items()} for name,rows in complete_stacks.items()}
    assert projected_stacks==result['stack_proofs_read']
    assert summary['compiler_attempt_receipt']==build['compiler_attempts']
    assert summary['reference_library']==reference['library'] and summary['initial_source_lock']==reference['source_preflight']['initial_source_lock']
    numeric=dict(hia_attempts=5414,hia_returns=5414,original_c_attempts=5152,original_c_returns=5152,
      actual_original_C_void_returns=581,actual_original_C_byte_returns=4571,ffi_attempt_return_events=21132,
      correct_hia_calls=5405,deliberately_incorrect_hia_calls=9,actual_wide_incorrect_HIA_return=4294967540,corresponding_original_C_return=244,
      compiled_subject_modules=10,hia_compiler_attempts=30,hia_compiler_processes=30,hia_compiler_failures=0,native_gate_calls=10,export_stack_proofs=30,
      maximum_export_stack_bytes=9904,stack_policy_bytes=65536,original_functions=3,original_function_bytes=754,exact_original_regions=12,
      exact_original_region_bytes=3309,original_full_files=14,reference_source_inputs=64,original_c_provenance_tests=14,independent_model_tests=14,
      protected_hia_calls=251,protected_original_C_calls=28,protected_original_C_void_calls=6,protected_original_C_byte_calls=22,
      raw_null_hia_calls=190,raw_null_original_C_calls=0,raw_admitted_empty_hia_calls=36,persistent_calls=20,persistent_transitions=19,
      caller_byte_assignments=4,pre_call_carry_state_divergent_calls=10,both_called_different_crc_inputs=4,carry_consuming_hia_calls=11,carry_consuming_c_calls=8,
      hia_only_carry_updates=2,populate_kept_carry_calls=4,exact_alias_calls_per_side=10,partial_alias_calls_per_side=225,same_start_alias_calls_per_side=33,
      long_message_calls_per_side=8,saved_control_count=85,saved_record_controls=71,saved_event_controls=14,
      qualified_campaign_c_compilations=2,separate_reference_preflight_c_compilations=2,total_retained_c_compile_attempts=4,
      qualified_campaign_c_driver_processes=7,separate_preflight_c_driver_processes=7,total_retained_gcc_driver_processes=14,actual_c_compile_failures=0,
      subject_library_loads=11,original_c_library_loads=2,bound_source_inputs=108,bound_source_bytes=1225154)
    for key,wanted in numeric.items():assert type(summary[key]) is int and summary[key]==wanted,key
    for key in ('HIA_observed_returns_are_never_masked','actual_C_byte_values_are_integer_not_boolean','actual_C_void_values_are_None',
      'all_qualified_inputs_unchanged_during_campaign','complete_backing_owner_and_canaries_before_after_each_call',
      'complete_file_and_loaded_text_before_after_each_call','independent_actual_crc_carries','raw_metadata_is_full_u64',
      'table_data_aliases_are_same_physical_owner','alias_categories_may_overlap','two_unmodified_exports_per_wrong_module'):
        assert summary[key] is True,key
    for key in ('all_physical_memory_argument_domains_exhaustively_tested','native_access_order_equivalence_claimed','default_runtime_adopted',
      'preliminary_reference_is_campaign_proof','synthetic_preflight_observations_are_target_qualification','historical_completed_preflights_rerun',
      'historical_reports_rewritten','fresh_location_restoration_tested','self_contained_restoration'):
        assert summary[key] is False,key
    assert summary['full_linux_acceptance']=='HOLD' and summary['receipt_execution_guard']['rejected_attempts']==[]
    for key in ('receipt_new_compilers','receipt_new_decoder_processes','receipt_new_guests','receipt_new_library_loads','receipt_new_target_calls'):assert summary[key]==0
    assert summary['protected_active_end_at_guard_counts']=={k:v for k,v in parts[1]['counts'].items() if '_guard' in k}
    assert summary['source_variants']==manifest['source_variants'] and set(summary['source_variants'])==set(build['builds'])
    correct=functions((root/'src/linux_crc8_v1.hepta').read_text())
    for name,row in summary['source_variants'].items():
        item=document(build['builds'][name]['path']);source=bound(item['source']);parsed=functions(source.read_text())
        assert row['source']==short_identity(mode_identity(source)) and row['library']==item['library'] and row['exports']==item['exports'] and row['functions']==3
        unchanged=sorted(key for key in parsed if parsed[key]==correct[key]);assert row['unchanged_public_functions']==unchanged
        assert len(unchanged)==(3 if name=='correct' else 2)
    retained=[];incorrect={}
    with gzip.open(work/'crc8-v1-native-r1/ordinary/observations.jsonl.gz','rt') as stream:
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
    assert manifest['schema']=='heptakernel.crc8-v1-native-retention.v1' and manifest['status']=='ARCHIVE_READBACK_PASS'
    assert manifest['bound_source_inputs']==108 and manifest['bound_source_bytes']==1225154
    assert summary['schema']=='heptakernel.crc8-v1-native-receipt.v1' and summary['status']=='NATIVE_AND_AUDITED_REPLAY_PASS'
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
    retention_path=work/'crc8-v1-peer-retention-map-r1.json';retention=document(retention_path)
    assert retention['status']=='FROZEN_FOR_SOLE_ARCHIVE' and len(retention['files'])==256 and str(retention_path) in originals
    for path,row in retention['files'].items():
        assert path==row['path'] and mode_bound(row)==Path(path) and path in originals,path
        assert any(member_identities[name]==short_identity(row) for name in originals[path])
    current=work/'crc8-v1-independent-observations-r1'
    assert {p.name for p in current.iterdir()}=={'reader.py','command.json','stdout.txt','stderr.txt','process.json','report.json'}
    assert sha((current/'reader.py').read_bytes())=='bff802a1beacdc105564cde1f9059a01a47ff383343c13bf75c1463ff2eaf6cc'
    assert sha((current/'report.json').read_bytes())=='9577b2688845eb3f1e28bea93543368b96f4f98a3c49b8fb3f65fd2cba732072'
    previous=document(current/'report.json');process=document(current/'process.json')
    assert previous['status']=='PASS' and previous['counts']==result['counts'] and previous['parts']==result['parts']
    assert process['exit']==0 and process['elapsed_seconds']>0 and process['argv']==document(current/'command.json')
    assert bound(process['stderr']).read_bytes()==b'' and process['report']==identity(current/'report.json')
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
      exact_member_byte_and_mode_readback=True,all_members_matched_live_originals=True,complete_peer_history_files=256,
      complete_peer_history_map=mode_identity(retention_path),distribution=distribution,actual_first_reader=identity(current/'report.json'),
      portable_fresh_location_qualification_restoration_tested=False,new_target_calls=0,new_compilers=0,new_library_loads=0,new_decoders=0)
    assert not denied

def final_main():
    assert len(sys.argv)==2
    root=Path('/tmp/heptakernel-0095-review');work=Path('/tmp/heptakernel-0095-native-work-5')
    destination=root/'validation/native-linux-crc8-v1-20261230'
    result=saved_readback(root,work);archive_readback(root,work,destination,result)
    result['schema']='heptakernel.crc8-v1.independent-complete-readback.v1';result['independent_reader']=identity(Path(__file__))
    path=Path(sys.argv[1]);assert not path.exists();path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],hia=result['counts']['hia_calls'],original_C=result['counts']['original_c_calls'],
       archive_members=result['archive_readback']['members'],logical_bytes=result['archive_readback']['logical_bytes'],
       new_target_calls=0,report=identity(path)),sort_keys=True))

if __name__=='__main__':final_main()
