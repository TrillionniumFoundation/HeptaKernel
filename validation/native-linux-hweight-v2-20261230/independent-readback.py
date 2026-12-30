#!/usr/bin/env python3
"""Independently read saved scalar hweight observations; no target execution."""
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



WIDTHS={f'native_linux_hweight{width}_v1':width for width in (8,16,32,64)}
HIA_EXPORTS=tuple(WIDTHS)
C_EXPORTS={entry:'oracle_hweight'+str(width) for entry,width in WIDTHS.items()}
C_SIGNATURES={'oracle_hweight'+str(width):dict(parameters=['unsigned-long-long64' if width==64 else 'unsigned-int32'],result='unsigned-long64' if width==64 else 'unsigned-int32') for width in (8,16,32,64)}
EXPECTED_COUNTS=dict(zip(HIA_EXPORTS,(3733,69013,3477,3477)))
SCHEMA='heptakernel.linux-hweight-native.v2'
LEGACY_PINS={'src/linux_hweight_v1.hepta': (5304, '4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14'), 'tools/author_linux_hweight_v1.py': (26472, 'f4fe61aaaa3f5e07d585a7e543157fc81c64dc2ae813a6ba62006d3b1f320bb8'), 'tests/linux_hweight_v1_cases.py': (2808, 'd303cbd2dc51395ae37441f79ecdf3e40910e2ecbf43e8c0dd3cb0ffba1b7182'), 'tests/linux_hweight_native_cases.py': (14405, 'cb0b3688b97dd1b21a2d77b825b7afb6bab00547a1ebcdf232fbf92473b74a77'), 'tests/linux_hweight_v1_reference.py': (1307, '464b20092b5de23ba6bd0047d8a67a704ced23d491b28a7f73b4156aec57a966'), 'tests/test_linux_hweight_v1.py': (35253, '97614c632cae5c4bb6e540b40d3a435d5925431625ddfc91331992422c647c16')}
WRONG_VALUES={'hweight8-pairs-mask': 12, 'hweight8-subtract-to-add': 1, 'hweight8-quads-shift': 2, 'hweight8-byte-shift': 2, 'hweight8-result-cap': 0, 'hweight8-wrong-return': 3, 'hweight16-upper-pairs-mask': 3, 'hweight16-upper-quads-mask': 0, 'hweight16-upper-byte-mask': 0, 'hweight16-halfword-shift': 2, 'hweight16-missing-halfword-fold': 0, 'hweight16-result-cap': 0, 'hweight32-input-truncation': 0, 'hweight32-subtract-to-add': 1, 'hweight32-upper-quads-mask': 0, 'hweight32-upper-byte-mask': 0, 'hweight32-word-shift': 0, 'hweight32-result-cap': 0, 'hweight64-input-truncation': 0, 'hweight64-upper-quads-mask': 0, 'hweight64-upper-byte-mask': 0, 'hweight64-whole-shift': 0, 'hweight64-missing-word-fold': 0, 'hweight64-result-cap': 0, 'hweight64-return-plus-u32-limit': 4294967296}
FOUNDATION_PINS={'tools/author_linux_hweight_v2.py': (5313, '4fec1ced3f86a350d20b8367fc79142288f2914ce9cfe55994c78e1c5ee05c97'), 'tests/linux_hweight_v2_cases.py': (4467, 'ad8df0237b75e9887ecad2355a41459fcc44b3e7bb1894106689e6ec70e5fb5a'), 'compatibility/native-linux-hweight-v2-abi.json': (3832, '7b287818078d8c87d0cc5bb2eeac196fae7270554c24b693cc840b610648d6a6'), 'tests/linux_hweight_v2_reference.py': (19782, '8597a58fd91ee6cb8224c412f87aa49bfe4c3b741036048a9c87869d3748b899'), 'tests/test_linux_hweight_v2_reference.py': (11916, '91c23c1bb1e0388046dab01e79870d273f6623bb4fa279520f1f511371f1893c'), 'compatibility/native-linux-hweight-v2-linux-source-lock.json': (15739, '4788885cfc4c26debbc5c1686ef9686127a3abdfae1fa2654b9fdf3e6d941fd6'), 'tests/test_linux_hweight_v2_cases.py': (15560, 'be9737577fbbe372c4494bf7031e93439ba52357dbbdbdf0ab0760e80e888898')}

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def independent_value(entry,value):
    assert type(entry) is str and entry in HIA_EXPORTS and type(value) is int and 0<=value<=MASK
    return sum(byte.bit_count() for byte in (value%(1<<WIDTHS[entry])).to_bytes(8,'little'))

def independent_model(case):
    assert type(case) is dict and set(case)=={'id','entry','value'} and type(case['id']) is str and case['id']
    entry,value=case['entry'],case['value'];result=independent_value(entry,value)
    return dict(return_u64=result,original_c_args=[value if WIDTHS[entry]==64 else value%4294967296],
        original_c_return=result,original_c_return_type='unsigned long' if WIDTHS[entry]==64 else 'unsigned int')

def corpus(root):
    for name,(length,checksum) in LEGACY_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    sys.path.insert(0,str(root/'tests'))
    import linux_hweight_native_cases as original
    import linux_hweight_v2_cases as catalog
    originals=list(original.selected_cases());adapted=list(catalog.cases())
    assert len(originals)==len(adapted)==len({r['id'] for r in adapted})==79700
    mapped=[]
    for previous in originals:
        assert previous['entry'] in HIA_EXPORTS and previous['output_index'] is None and len(previous['args'])==1
        mapped.append(dict(id=previous['id'],entry=previous['entry'],value=previous['args'][0]))
    assert canonical(mapped)==canonical(adapted)
    source=(root/'src/linux_hweight_v1.hepta').read_text();variants=list(catalog.variants(source))
    assert len(variants)==len({text for _,text,_ in variants})==25 and [n for n,_,_ in variants]==list(WRONG_VALUES)
    for row in adapted:assert canonical(catalog.model(row))==canonical(independent_model(row))
    plans=[dict(group='ordinary',variant='correct',case=row) for row in mapped]
    def function(text,entry):
        start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+len('\nend\n');return text[start:end]
    for name,changed,witness in variants:
        assert changed!=source and changed.count('\nfn ')==changed.count('\nblock ')==4
        for other in HIA_EXPORTS:
            if other!=witness['entry']:assert function(changed,other)==function(source,other)
        expected=independent_model(witness);expected['return_u64']=WRONG_VALUES[name]
        assert canonical(catalog.incorrect_outcome(name,witness))==canonical(expected)
        assert expected['return_u64']!=expected['original_c_return']
        plans.append(dict(group='incorrect',variant=name,case=witness))
    raw={(r['entry'],r['value']) for r in mapped}
    selected={(r['entry'],independent_model(r)['original_c_args'][0]) for r in mapped}
    counted={(r['entry'],r['value']%(1<<WIDTHS[r['entry']])) for r in mapped}
    by_entry={};exhaustive={}
    for entry in HIA_EXPORTS:
        rows=[r for r in mapped if r['entry']==entry];width=WIDTHS[entry];count=EXPECTED_COUNTS[entry]
        raw_values={r['value'] for r in rows};values={independent_model(r)['original_c_args'][0] for r in rows}
        counted_values={r['value']%(1<<width) for r in rows};assert len(rows)==count
        by_entry[entry]=dict(original_rows=count,unique_raw_values=len(raw_values),repeated_raw_rows=count-len(raw_values),
            unique_c_argument_values=len(values),repeated_c_argument_rows=count-len(values),
            unique_counted_values=len(counted_values),repeated_counted_rows=count-len(counted_values),counted_bits=width)
        if width in (8,16):
            assert counted_values==set(range(1<<width))
            exhaustive[entry]=dict(counted_bits=width,distinct_selected_values=len(counted_values),complete_selected_domain=True,
                complete_physical_u32_argument_domain=False)
    binding=dict(original_source=identity(catalog.original.__file__),original_rows=79700,unique_labels=79700,
        original_complete_rows_sha256=sha(canonical(originals)),adapted_complete_rows_sha256=sha(canonical(mapped)),
        unique_entry_raw_values=len(raw),repeated_entry_raw_rows=79700-len(raw),
        unique_entry_c_argument_values=len(selected),repeated_entry_c_argument_rows=79700-len(selected),
        unique_entry_counted_values=len(counted),repeated_entry_counted_rows=79700-len(counted),
        by_entry=by_entry,exhaustive_selected_domains=exhaustive,
        labels_order_and_repeated_stimuli_preserved=True,memory_arguments=0,retained_mutable_state=0)
    assert binding['unique_entry_raw_values']==78032 and binding['repeated_entry_raw_rows']==1668
    assert binding['unique_entry_c_argument_values']==74669 and binding['repeated_entry_c_argument_rows']==5031
    return plans,binding,{'correct':source,**{name:changed for name,changed,_ in variants}}

def check_reference(reference,root):
    assert reference['schema']=='heptakernel.linux-hweight-reference.v2'
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==64 and reference['source_preflight']['file_count']==14
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    lock=document(root/'compatibility/native-linux-hweight-v2-linux-source-lock.json')
    assert configuration==dict(**lock['profile'],original_definitions=4,unchanged_regions=6,
        original_selected_bytes=1702,original_definition_bytes=1552,
        strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow')
    assert reference['signatures']==C_SIGNATURES
    assert reference['exports']==list(C_EXPORTS.values())
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-hweight-v2-linux-source-lock.json'
    assert preflight['lock']['sha256']=='4788885cfc4c26debbc5c1686ef9686127a3abdfae1fa2654b9fdf3e6d941fd6'
    assert preflight['repository']=='gregkh/linux'
    assert len(preflight['files'])==14 and len(preflight['source_locks'])==1
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==6
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==1702
    assert [(r['name'],r['bytes']) for r in reference['regions']]==[('__u64_gnu',48),('BITS_PER_LONG_configuration',102),('__sw_hweight32',456),('__sw_hweight16',212),('__sw_hweight8',167),('__sw_hweight64',717)]
    for width in (8,16,32,64):
        result='unsigned long' if width==64 else 'unsigned int';parameter='__u64' if width==64 else 'unsigned int'
        wrapper=(result+' oracle_hweight'+str(width)+'('+parameter+' value)\n{\n    return __sw_hweight'+str(width)+'(value);\n}').encode()
        assert wrapper in unit
    old_lock=document(root/'compatibility/native-linux-hweight-v1-linux-source-lock.json')
    assert old_lock['repository']=='gregkh/linux'
    for row in old_lock['definitions'].values():assert row['text'].encode() in unit
    assert b'return (w * 0x01010101) >> 24;' in unit and b'return (w * 0x0101010101010101ul) >> 56;' in unit
    assert b'#if BITS_PER_LONG == 32' in unit
    assert configuration['native_ilp32_abi_executed'] is configuration['fast_multiplier_branch_executed'] is False
    assert configuration['first_three_C_arguments_retain_all_low32_bits'] is True
    assert b'#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32\n#endif' in unit
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'hweight-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-std=gnu11','-O2','-DCONFIG_64BIT=1','-UCONFIG_ARCH_HAS_FAST_MULTIPLIER','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
                '-U__CHECKER__','-U__ASSEMBLY__','-U__ASSEMBLER__',
                '-fno-strict-aliasing','-fno-strict-overflow','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands'])==2
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes();check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))






def signature(case,side):
    return C_SIGNATURES[C_EXPORTS[case['entry']]] if side=='original_c' else dict(parameters=['unsigned-int64'],result='unsigned-int64')


def check_row(row,spec,index,bindings):
    assert type(row) is dict and set(row)=={'index','spec','hia','original_c'}
    assert type(row['index']) is int and row['index']==index and canonical(row['spec'])==canonical(spec)
    case=spec['case'];correct=independent_model(case);wrong=spec['variant']!='correct'
    wanted=WRONG_VALUES[spec['variant']] if wrong else correct['return_u64']
    for side in ('hia','original_c'):
        observed=row[side];is_c=side=='original_c';small=WIDTHS[case['entry']]!=64
        argument_limit=U32 if is_c and small else MASK
        return_limit=U32 if is_c and small else MASK
        assert type(observed) is dict and set(observed)=={'entry','argv','signature','value','library_before','library_after'}
        assert observed['entry']==(C_EXPORTS[case['entry']] if is_c else case['entry'])
        assert canonical(observed['signature'])==canonical(signature(case,side))
        argv=correct['original_c_args'] if is_c else [case['value']]
        assert type(observed['argv']) is list and len(observed['argv'])==1
        assert all(type(word) is int and 0<=word<=argument_limit for word in observed['argv']) and observed['argv']==argv
        assert type(observed['value']) is int and 0<=observed['value']<=return_limit
        assert observed['value']==(correct['original_c_return'] if is_c else wanted)
        assert observed['library_before']==observed['library_after']==bindings['original_c' if is_c else spec['variant']]
    if not wrong:assert row['hia']['value']==row['original_c']['value']<=WIDTHS[case['entry']]
    else:assert row['hia']['value']!=row['original_c']['value']
    return correct


def check_events(events,row,side):
    attempted,returned=strict(next(events)),strict(next(events));call=row[side];case=row['spec']['case']
    argument_limit=U32 if side=='original_c' and WIDTHS[case['entry']]!=64 else MASK
    return_limit=U32 if side=='original_c' and WIDTHS[case['entry']]!=64 else MASK
    assert type(attempted['index']) is type(returned['index']) is int
    assert type(attempted['argv']) is list and len(attempted['argv'])==1
    assert all(type(value) is int and 0<=value<=argument_limit for value in attempted['argv'])
    assert type(returned['value']) is int and 0<=returned['value']<=return_limit
    assert canonical(attempted)==canonical(dict(index=row['index'],side=side,entry=call['entry'],event='attempt',
        argv=call['argv'],signature=signature(case,side)))
    assert canonical(returned)==canonical(dict(index=row['index'],side=side,entry=call['entry'],event='return',
        value=call['value'],result_type=signature(case,side)['result']))





OBSERVATION_KEYS=('hia_calls','original_c_calls','correct_calls','incorrect_calls','hweight8_calls','hweight16_calls','hweight32_calls','hweight64_calls','c_unsigned_long64_calls','c_uint32_calls','hweight8_high_carrier_calls','hweight16_high_carrier_calls','hweight32_high_carrier_calls','hweight8_c_upper_bits_calls','hweight16_c_upper_bits_calls','hweight64_above_u32_input_calls','counted_zero_input_calls','counted_all_one_input_calls','counted_one_bit_input_calls','hia_zero_returns','original_c_zero_returns','hia_returns_above_u32')

def observation_counts(case,correct,hia,original,variant):
    width=WIDTHS[case['entry']];limit=(1<<width)-1;selected=case['value']%(1<<width);arg=correct['original_c_args'][0]
    return dict(hia_calls=1,original_c_calls=1,correct_calls=int(variant=='correct'),incorrect_calls=int(variant!='correct'),
        hweight8_calls=int(width==8),hweight16_calls=int(width==16),hweight32_calls=int(width==32),hweight64_calls=int(width==64),
        c_unsigned_long64_calls=int(width==64),c_uint32_calls=int(width!=64),
        hweight8_high_carrier_calls=int(width==8 and case['value']>U32),hweight16_high_carrier_calls=int(width==16 and case['value']>U32),
        hweight32_high_carrier_calls=int(width==32 and case['value']>U32),hweight8_c_upper_bits_calls=int(width==8 and arg>limit),
        hweight16_c_upper_bits_calls=int(width==16 and arg>limit),hweight64_above_u32_input_calls=int(width==64 and case['value']>U32),
        counted_zero_input_calls=int(selected==0),counted_all_one_input_calls=int(selected==limit),counted_one_bit_input_calls=int(selected.bit_count()==1),
        hia_zero_returns=int(hia==0),original_c_zero_returns=int(original==0),hia_returns_above_u32=int(hia>U32))


def inspect_part(path,plans,bindings,corpus_binding):
    report=document(path);output=Path(report['output'])
    assert Path(path)==output/'report.json' and report['status']=='PASS' and report['schema']==SCHEMA+'.part'
    assert report['isolation']=='separate-scalar-worker' and type(report['worker_pid']) is int and report['worker_pid']>0
    assert report['corpus']==corpus_binding and report['complete_loaded_file_and_text_checked_each_call'] is True
    assert bound(report['observations'])==output/'observations.jsonl.gz'
    assert bound(report['events'])==output/'events.jsonl'
    counts=Counter();variants=Counter();wrong=[];labels=[];actual_cases=[]
    raw_values=set();selected_values=set();entry_calls=Counter()
    counted_values=set();counted_by_entry={entry:set() for entry in HIA_EXPORTS}
    ranges={side:[None,None] for side in ('hia','original_c')}
    by_entry={entry:{side:[None,None] for side in ('hia','original_c')} for entry in HIA_EXPORTS}
    with gzip.open(output/'observations.jsonl.gz','rt') as journal,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            row=strict(next(journal));correct=check_row(row,spec,index,bindings);case=spec['case']
            entry_calls[case['entry']]+=1
            for side in ('hia','original_c'):
                check_events(events,row,side);value=row[side]['value']
                for limits in (ranges[side],by_entry[case['entry']][side]):
                    limits[0]=value if limits[0] is None else min(limits[0],value)
                    limits[1]=value if limits[1] is None else max(limits[1],value)
            counts.update(observation_counts(case,correct,row['hia']['value'],row['original_c']['value'],spec['variant']))
            counts['ffi_events']+=4;counts['group/'+spec['group']]+=1;variants[spec['variant']]+=1
            if spec['variant']=='correct':
                labels.append(case['id']);actual_cases.append(case)
                raw_values.add((case['entry'],case['value']))
                selected_values.add((case['entry'],correct['original_c_args'][0]))
                value=case['value']%(1<<WIDTHS[case['entry']]);counted_values.add((case['entry'],value));counted_by_entry[case['entry']].add(value)
            else:
                wrong.append(dict(variant=spec['variant'],id=case['id'],entry=case['entry'],
                    hia_argv=row['hia']['argv'],original_c_argv=row['original_c']['argv'],
                    actual_hia_return=row['hia']['value'],actual_original_c_return=row['original_c']['value'],
                    actual_C_signature=row['original_c']['signature'],independent_literal=WRONG_VALUES[spec['variant']]))
        assert journal.read()=='' and events.read()==''
    assert len(labels)==len(set(labels))==79700
    assert sha(canonical(actual_cases))==corpus_binding['adapted_complete_rows_sha256']
    assert len(raw_values)==corpus_binding['unique_entry_raw_values']
    assert len(selected_values)==corpus_binding['unique_entry_c_argument_values']
    assert variants==Counter({'correct':79700,**{name:1 for name in WRONG_VALUES}})
    assert entry_calls==Counter(dict(zip(HIA_EXPORTS,(3739,69019,3483,3484))))
    assert counts['hia_calls']==counts['original_c_calls']==79725 and counts['ffi_events']==318900
    assert counts['correct_calls']==79700 and counts['incorrect_calls']==25 and counts['hia_returns_above_u32']==1
    assert ranges==dict(hia=[0,4294967296],original_c=[0,64])
    assert by_entry=={entry:dict(hia=[0,4294967296 if width==64 else 12 if width==8 else width],original_c=[0,width]) for entry,width in WIDTHS.items()}
    assert len(counted_values)==corpus_binding['unique_entry_counted_values']
    domains={}
    for entry,values in counted_by_entry.items():
        width=WIDTHS[entry]
        if width in (8,16):assert values==set(range(1<<width))
        domains[entry]=dict(counted_bits=width,distinct_selected_values=len(values),complete_selected_domain=width in (8,16),complete_physical_argument_domain=False)
    for key in OBSERVATION_KEYS:assert type(report[key]) is int and report[key]==counts[key]
    for side in ('hia','original_c'):
        assert type(report[side+'_attempts']) is type(report[side+'_returns']) is int
        assert report[side+'_attempts']==report[side+'_returns']==counts[side+'_calls']
    assert type(report['subject_library_loads']) is type(report['original_c_library_loads']) is int
    assert report['subject_library_loads']==26 and report['original_c_library_loads']==1
    for key in ('new_hia_compilers','new_native_gate_calls','guest_executions','memory_arguments','memory_outputs','retained_mutable_state'):
        assert type(report[key]) is int and report[key]==0
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['fast_multiplier_branch_executed'] is report['native_ilp32_abi_executed'] is False
    assert not denied
    return dict(report=identity(path),counts=dict(counts),variants=dict(variants),corpus=corpus_binding,
        scalar_ranges=ranges,per_entry_scalar_ranges=by_entry,per_entry_calls=dict(entry_calls),
        actual_selected_domains=domains,actual_compiled_incorrect_variants=wrong,worker_pid=report['worker_pid'],
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,new_target_calls=0)





def inspect_build(root,path,variants):
    build=document(path)
    assert Path(path)==Path(build['output'])/'report.json'
    assert build['schema']==SCHEMA+'.build' and build['status']=='COMPILED'
    assert build['hia_compiler_processes']==78 and build['native_prelink_calls']==len(build['builds'])==26
    assert set(build['builds'])==set(variants)
    assert build['subject_calls']==build['guest_executions']==0 and build['full_linux_acceptance']=='HOLD'
    check_sources(build,root);check_artifacts(build)
    details,bindings={},{}
    exports={entry:dict(effects=8,parameters=[1]) for entry in HIA_EXPORTS}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for artifact in item['artifacts'].values():bound(artifact)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']==exports and set(item['stack'])==set(HIA_EXPORTS)
        assert bound(item['source']).read_bytes()==variants[name].encode()
    assert len({row['file_sha256'] for row in bindings.values()})==26
    assert bound(details['correct']['source'])==root/'src/linux_hweight_v1.hepta'
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    assert document(public['lock']['path'])['public_parameters']==(
        '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
    assert public['exports']=={entry:dict(parameters=[1],physical_widths=[1],physical_words=1) for entry in HIA_EXPORTS}
    assert build['hia_compiler_processes_scope']=='Successfully completed modules only; attempted processes are recorded separately'
    attempts=build['compiler_attempts'];assert attempts['scope_completed'] is True and attempts['active'] is False
    assert attempts['attempted_compiler_processes']==build['attempted_compiler_processes']==78
    assert attempts['observation']=='subprocess.Popen audit events for the two original qualified compiler paths'
    journal=bound(attempts['journal']);assert journal==Path(build['output'])/'compiler-attempts.jsonl'
    actual=[strict(line) for line in journal.read_text().splitlines()];expected=[]
    for name in variants:
        for kind,key in (('subject','compiler'),('subject','compiler'),('gate','core')):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[details[name][key]['path']]))
    assert actual==expected
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert sum(len(row) for row in stacks.values())==104
    assert all(0<value<=65536 for entries in stacks.values() for value in entries.values())
    return build,details,bindings,stacks,actual

def inspect_decoder_audit(replay,details):
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==52 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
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
    assert decodes==Counter({name:2 for name in details})
    assert not denied
    return dict(decodes)



REVIEW_PINS={'.github/workflows/native-linux-hweight-v2.yml': (18077, '3ea4d135c244e9a431de2fa118025cb9488a9b81e9d19a5592c296579980c83c'), 'docs/native-linux-hweight-v2.md': (14960, 'f358a7c1d835ce4e62e35d472a413ff06fb19b4a756d8af511a973da9a75dd84'), 'tests/test_linux_hweight_v2_native.py': (54902, '7ca8c73728fccc5be7fbe193c8e2099716388d772901a3011928ed187bfac43b')}
CONTROL_NAMES=('row-index', 'row-index-boolean', 'original-label', 'original-entry', 'variant-identity', 'missing-hia-call', 'missing-c-call', 'hia-value-word', 'hia-extra-argument', 'c-extra-argument', 'hia-missing-argument', 'c-missing-argument', 'hia-entry', 'c-entry', 'hia-abi-return', 'hia-abi-argument', 'hia-result', 'hia-boolean-result', 'hia-negative-result', 'hia-return-over-u64', 'complete-text-hash', 'complete-file-hash', 'wrong-subject-library', 'c-library-substitution', 'wrong-hia-u32-narrowed', 'repeated8-label', 'hia-wide8-word', 'c8-argument', 'c8-abi-return', 'c8-abi-argument', 'c8-result', 'c8-boolean-result', 'c8-negative-result', 'c8-upper-return-word', 'repeated16-label', 'hia-wide16-word', 'c16-argument', 'c16-abi-return', 'c16-abi-argument', 'c16-result', 'c16-boolean-result', 'c16-negative-result', 'c16-upper-return-word', 'repeated32-label', 'hia-wide32-word', 'c32-argument', 'c32-abi-return', 'c32-abi-argument', 'c32-result', 'c32-boolean-result', 'c32-negative-result', 'c32-upper-return-word', 'repeated64-label', 'hia-wide64-word', 'c64-argument', 'c64-abi-return', 'c64-abi-argument', 'c64-result', 'c64-boolean-result', 'c64-negative-result', 'c64-upper-return-word', 'c8-unused-upper-argument', 'c16-unused-upper-argument', 'c64-return-over-u64', 'event-hia-full-word', 'event-hia-boolean-result', 'event-entry', 'event-index-boolean', 'event-argument-boolean', 'event-missing-return', 'event-extra-field', 'event-wrong-hia-narrowed', 'event-hia-return-over-u64', 'event-c8-argument', 'event-c8-boolean-result', 'event-c8-signature', 'event-c8-return-type', 'event-c8-result', 'event-c16-argument', 'event-c16-boolean-result', 'event-c16-signature', 'event-c16-return-type', 'event-c16-result', 'event-c32-argument', 'event-c32-boolean-result', 'event-c32-signature', 'event-c32-return-type', 'event-c32-result', 'event-c64-argument', 'event-c64-boolean-result', 'event-c64-signature', 'event-c64-return-type', 'event-c64-result', 'event-c8-unused-upper-argument', 'event-c16-unused-upper-argument', 'event-c64-return-over-u64')



def saved_readback(root,build_path,native_path,replay_path):
    for name,(length,checksum) in REVIEW_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    plans,corpus_binding,variants=corpus(root)
    build,details,bindings,stacks,compiler_events=inspect_build(root,build_path,variants)
    assert len(build['source_inputs'])==119 and sum(r['bytes'] for r in build['source_inputs'].values())==1373447
    native,replay=map(document,(native_path,replay_path))
    assert native['schema']==SCHEMA and replay['schema']==SCHEMA+'.replay'
    assert native['status']==replay['status']=='PASS' and Path(native_path)==Path(native['output'])/'report.json'
    assert native['build_report']==identity(build_path) and replay['original_report']==identity(native_path)
    check_artifacts(native)
    reference_path=bound(native['reference_report'])
    assert reference_path==Path(native['output'])/'linux-reference/report.json'
    reference=document(reference_path);bindings['original_c']=check_reference(reference,root)
    path=bound(native['worker_report']);part=document(path)
    assert path==Path(native['output'])/'worker/observed/report.json'
    assert part['source_inputs']==build['source_inputs'] and part['build_report']==native['build_report']
    assert part['reference_report']==native['reference_report']
    check_sources(part,root);check_artifacts(part)
    runtime=part['runtime'];runtime_python=bound(runtime['python'])
    assert runtime['byteorder']=='little' and runtime['platform']=='linux' and runtime['machine'] in ('x86_64','amd64')
    assert all(runtime[key]==8 for key in ('pointer_bytes','size_t_bytes','ulong_bytes','ulonglong_bytes'))
    assert runtime['int_bytes']==runtime['uint32_bytes']==4 and runtime['native_ilp32_abi_executed'] is False
    assert set(part['libraries'])==set(details)|{'original_c'}
    for name,library in part['libraries'].items():
        assert set(library)=={'file','sealed_path','text_base','binding','exports'}
        assert library['binding']==bindings[name]
        assert library['sealed_path'].startswith('/proc/self/fd/') and library['sealed_path'].rsplit('/',1)[1].isdigit()
        assert type(library['text_base']) is int and 0<library['text_base']<1<<64
        assert library['file']==(reference['library'] if name=='original_c' else details[name]['library'])
        assert library['exports']==(list(C_EXPORTS.values()) if name=='original_c' else list(HIA_EXPORTS))
    result=inspect_part(path,plans,bindings,corpus_binding);counts=result['counts']
    saved=replay['worker'];assert saved['status']=='PASS'
    assert saved['counts']=={key:counts[key] for key in OBSERVATION_KEYS}
    assert saved['variant_calls']==result['variants'] and saved['actual_return_limits']==result['per_entry_scalar_ranges']
    assert saved['entry_calls']==result['per_entry_calls']
    assert saved['actual_selected_domains']==result['actual_selected_domains']
    assert saved['corpus']==native['corpus']==replay['corpus']==corpus_binding
    assert saved['saved_observation_controls']==list(CONTROL_NAMES) and len(CONTROL_NAMES)==96


    for side in ('hia','original_c'):
        for suffix in ('calls','attempts','returns'):
            assert type(native[side+'_'+suffix]) is int and native[side+'_'+suffix]==79725
    for key in OBSERVATION_KEYS:assert type(native[key]) is int and native[key]==counts[key]
    assert type(native['subject_library_loads']) is int and native['subject_library_loads']==26
    assert type(native['original_c_library_loads']) is int and native['original_c_library_loads']==1
    assert native['original_c_compilations']==reference['original_c_compilations']==2
    for key in ('new_hia_compilers','new_native_gate_calls','guest_executions','memory_arguments','memory_outputs','retained_mutable_state'):
        assert type(native[key]) is int and native[key]==0
    assert native['native_ilp32_abi_executed'] is part['native_ilp32_abi_executed'] is False
    assert native['fast_multiplier_branch_executed'] is part['fast_multiplier_branch_executed'] is runtime['fast_multiplier_branch_executed'] is False
    assert native['default_runtime_adopted'] is False and native['full_linux_acceptance']=='HOLD'
    process_path=bound(native['worker_process']);assert process_path==Path(native['output'])/'worker/process.json'
    process=document(process_path)
    assert type(process['exit']) is int and process['exit']==0 and process['error'] is None and process['process_group_stopped'] is True
    assert process['timeout_seconds']==900 and process['report_path']==native['worker_report']['path']
    assert type(process['pid']) is type(process['parent_pid']) is type(native['launcher_pid']) is int
    assert process['pid']==part['worker_pid']>0 and process['parent_pid']==native['launcher_pid']>0
    assert process['pid']!=process['parent_pid']
    assert bound(process['stderr'])==Path(native['output'])/'worker/stderr' and Path(process['stderr']['path']).read_bytes()==b''
    assert bound(process['stdout'])==Path(native['output'])/'worker/stdout'
    terminal=document(process['stdout']['path'])
    assert terminal==dict(schema=SCHEMA+'.part',status='PASS',hia_calls=79725,original_c_calls=79725)
    assert process['argv']==[str(runtime_python),'-I','-S','-B',str(root/'tests/test_linux_hweight_v2_native.py'),
        '--worker',str(build_path),'--reference-report',str(reference_path),'--output',str(path.parent)]
    for row in (replay,saved):
        assert all(type(row[key]) is int and row[key]==0 for key in
                   ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'))
        assert row['memory_arguments']==row['retained_mutable_state']==0 and row['native_ilp32_abi_executed'] is row['fast_multiplier_branch_executed'] is False
    assert replay['replayed_hia_calls']==replay['replayed_original_c_calls']==79725
    assert replay['hia_build_processes']==78 and replay['default_runtime_adopted'] is False and replay['full_linux_acceptance']=='HOLD'
    decodes=inspect_decoder_audit(replay,details)
    assert not denied
    return dict(schema='heptakernel.hweight-native-independent-readback.v2',status='PASS',generation=4,
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=119,reference_source_inputs=64,complete_original_C_files=14,unchanged_original_C_regions=6,
        original_C_selected_bytes=1702,original_C_function_bytes=1552,original_C_functions=4,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=counts,worker=result,
        original_labeled_rows=79700,actual_compiled_incorrect_variants=result['actual_compiled_incorrect_variants'],
        preserved_legacy_source_pins={name:dict(bytes=length,sha256=checksum) for name,(length,checksum) in LEGACY_PINS.items()},
        actual_C_abi=C_SIGNATURES,actual_HIA_abi={entry:dict(parameters=['uint64'],result='uint64') for entry in HIA_EXPORTS},
        native_ilp32_abi_executed=False,fast_multiplier_branch_executed=False,
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,protected_memory_campaign=False,
        stack_required_bytes=stacks,public_abi=build['public_abi'],observed_compiler_attempts=compiler_events,
        replay_static_decoders=decodes,replay_rejected_attempts=0,saved_observation_controls=list(CONTROL_NAMES),
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)






def preparation_readback(root):
    base=Path('/tmp/heptakernel-0095-native-work-4')
    review=document(base/'hweight-v2-independent-source-review-r1.json')
    assert review['status']=='PASS_INDEPENDENT_SOURCE_REVIEW_ONLY' and review['source_inputs']==119 and review['source_bytes']==1373447
    for name,row in review['source_manifest'].items():
        path=root/name;assert row==dict(bytes=path.stat().st_size,sha256=sha(path.read_bytes()),mode=path.stat().st_mode&0o777)
    assert review['saved_controls']==96 and review['record_controls']==64 and review['event_controls']==32
    assert review['rejected_execution_attempts']==[]
    assert all(review[k]==0 for k in ('new_subject_calls','new_original_C_calls','new_compilers','new_decoders','new_library_loads'))
    reference_path=base/'hweight-v2-reference-r1/report.json';reference=document(reference_path);check_reference(reference,root)
    preflight=base/'hweight-v2-reference-preflight-r2';report=document(preflight/'report.json');audit=document(preflight/'verify-receipt.json')
    assert report['status']=='PASS_REFERENCE_PREFLIGHT_ONLY' and report['reference_tests']==12 and report['native_qualification'] is False
    assert report['separate_original_C_compilations']==2 and report['new_HIA_compiler_processes']==report['HIA_target_calls']==report['original_C_target_calls']==0
    assert audit['status']=='PASS_FILE_ONLY_REFERENCE_VERIFICATION' and audit['reference_report']==identity(reference_path)
    assert audit['rejected_attempts']==[] and report['verify_receipt']==audit
    assert audit['new_compilers']==audit['new_static_decoders']==audit['new_library_loads']==audit['new_target_calls']==0
    assert [r['label'] for r in report['commands']]==['provenance-tests','reference-build','reference-file-only-verify']
    for row in report['commands']:
        assert row['exit']==0 and row['elapsed_seconds']>=0
        for stream in ('stdout','stderr'):assert (preflight/(row['label']+'.'+stream)).is_file()
    original_failure=base/'hweight-v2-reference-preflight-r1';failed=document(original_failure/'report.json')
    assert failed['status']=='FAIL_REFERENCE_PREFLIGHT_ONLY' and failed['native_qualification'] is False
    assert len(failed['commands'])==1 and failed['commands'][0]['label']=='provenance-tests' and failed['commands'][0]['exit']==1
    assert failed['new_HIA_compiler_processes']==failed['HIA_target_calls']==failed['original_C_target_calls']==0
    diagnostics=(original_failure/'provenance-tests.stderr').read_text()
    assert 'FAILED (errors=7)' in diagnostics and 'Complete pinned original differs: tests/linux_reference/hweight_locked/lib/hweight.c' in diagnostics
    lock_name='compatibility/native-linux-hweight-v2-linux-source-lock.json'
    before=document(original_failure/'inputs'/lock_name);after=document(root/lock_name)
    assert before['repository']=='torvalds/linux' and after['repository']=='gregkh/linux'
    before['repository']='gregkh/linux';assert before==after
    for directory in (original_failure,preflight):
        snapshot=document(directory/'source-manifest.json');assert len(snapshot)==3
        for name,row in snapshot.items():
            path=directory/'inputs'/name;assert row==dict(bytes=path.stat().st_size,sha256=sha(path.read_bytes()),mode=path.stat().st_mode&0o777)
            if directory==preflight:assert path.read_bytes()==(root/name).read_bytes()
    prep=base/'hweight-v2-source-preparation-r1';guard=document(prep/'repository-attribution-guard-r2.historical-tool.json')
    assert guard['evidence_kind']=='Previously visible tool completion; recorded without rerunning'
    assert guard['tool_completion_chunk']=='0c6ca1' and guard['exit_code']==1 and guard['assertion_failed_before_any_source_write'] is True
    assert guard['new_compiler_or_target_calls']==0 and guard['output'].endswith('AssertionError\n')
    correction=document(prep/'repository-attribution-correction-r3.json')
    assert correction['status']=='CORRECTED_SOURCE_ATTRIBUTION_BEFORE_COMPILATION'
    assert correction['original_ancestral_lock_or_source_bytes_changed'] is correction['original_function_bytes_changed'] is correction['ABI_changed'] is False
    assert correction['new_C_compiler_attempts']==correction['new_HIA_compiler_attempts']==correction['new_target_calls']==0
    model_path=base/'hweight-v2-cases-preflight-r1/report.json';model=document(model_path);model_audit=document(model_path.parent/'audit-receipt.json')
    assert model['status']=='PASS_MODEL_ONLY' and model['exit']==0
    assert model_audit['status']=='PASS' and model_audit['tests']==14 and model_audit['rejected_attempts']==[]
    assert [r['hash_seed'] for r in model_audit['accepted_python_processes']]==['1','987654']
    assert len(model_audit['accepted_python_processes'])==len(model_audit['matched_python_launches'])==2
    for permitted,spawned in zip(model_audit['accepted_python_processes'],model_audit['matched_python_launches'],strict=True):
        assert permitted['argv']==spawned['argv'] and permitted['hash_seed']==spawned['hash_seed']
    assert all(model_audit[k]==0 for k in ('new_HIA_compiler_processes','new_original_C_compiler_processes','HIA_target_calls','original_C_target_calls','library_loads'))
    source_manifest=document(model_path.parent/'source-manifest.json');assert len(source_manifest)==38
    for name,row in source_manifest.items():
        live=root/name;saved=model_path.parent/'inputs'/name
        assert row==dict(bytes=live.stat().st_size,sha256=sha(live.read_bytes()),mode=live.stat().st_mode&0o777)
        assert saved.read_bytes()==live.read_bytes() and saved.stat().st_mode&0o777==row['mode']
    checkpoint=Path('/workspace/scratch/0095a5ad5451/heptakernel-recovery/fd-hweight-v2-source-g4-r1.tar.gz')
    assert checkpoint.stat().st_size==291122 and sha(checkpoint.read_bytes())=='1c0813a21284889a6ae901d34c6a3ac582fb89aaa588f0befc168ed7ea67471e'
    mapping={'source':root,'source-preparation':prep,'reference-build-r1':reference_path.parent,
        'reference-preflight-r1':original_failure,'reference-preflight-r2':preflight,'cases-preflight-r1':model_path.parent}
    total=0;names=set()
    with tarfile.open(checkpoint,'r:gz') as archive:
        for member in archive:
            path=Path(member.name);assert member.isfile() and not member.linkname and not member.issparse()
            assert not path.is_absolute() and '..' not in path.parts and member.name not in names
            names.add(member.name);live=mapping[path.parts[0]].joinpath(*path.parts[1:]);raw=archive.extractfile(member).read()
            assert raw==live.read_bytes() and member.mode==live.stat().st_mode&0o777;total+=len(raw)
    assert len(names)==173 and total==1204747 and not denied
    return dict(separate_preliminary_reference=identity(reference_path),separate_preliminary_C_compilations=2,
        separate_preliminary_C_compiler_attempts=2,separate_preliminary_GCC_driver_processes=7,preliminary_reference_is_campaign_proof=False,
        reference_test_preflight=identity(preflight/'report.json'),preliminary_file_only_audit=identity(preflight/'verify-receipt.json'),
        failed_provenance_preflight=identity(original_failure/'report.json'),failed_provenance_preflight_C_compiler_attempts=0,
        source_attribution_guard_history=identity(prep/'repository-attribution-guard-r2.historical-tool.json'),
        model_only_preflight=identity(model_path),source_review=identity(base/'hweight-v2-independent-source-review-r1.json'),
        source_checkpoint=identity(checkpoint),checkpoint_members=173,checkpoint_logical_bytes=1204747,
        source_or_ancestral_lock_bytes_changed=False,reference_C_compile_failures=0,
        reference_library_preflight_scope='Expected saved file/text bytes only; no target load or sealing performed')


def synthetic_preflight(plans,variants):
    bindings={name:dict(file_bytes=100+index,file_sha256=sha((name+'file').encode()),text_bytes=80+index,
        text_sha256=sha((name+'text').encode()),seals=15) for index,name in enumerate([*variants,'original_c'])}
    synthetic=[]
    for entry in HIA_EXPORTS:
        for value in (0,1,MASK):synthetic.append(dict(group='ordinary',variant='correct',case=dict(id='synthetic/'+entry+'/'+str(value),entry=entry,value=value)))
    synthetic.extend(p for p in plans if p['variant']!='correct')
    rows=[];events_checked=0
    for index,spec in enumerate(synthetic):
        case=spec['case'];correct=independent_model(case);row=dict(index=index,spec=copy.deepcopy(spec))
        for side in ('hia','original_c'):
            c=side=='original_c';wanted=correct['original_c_return'] if c or spec['variant']=='correct' else WRONG_VALUES[spec['variant']]
            lib=bindings['original_c' if c else spec['variant']]
            row[side]=dict(entry=C_EXPORTS[case['entry']] if c else case['entry'],argv=correct['original_c_args'] if c else [case['value']],
                signature=copy.deepcopy(signature(case,side)),value=wanted,library_before=copy.deepcopy(lib),library_after=copy.deepcopy(lib))
        check_row(row,spec,index,bindings);rows.append(row)
        for side in ('hia','original_c'):
            call=row[side]
            attempt=dict(index=index,side=side,entry=call['entry'],event='attempt',argv=call['argv'],signature=call['signature'])
            returned=dict(index=index,side=side,entry=call['entry'],event='return',value=call['value'],result_type=call['signature']['result'])
            check_events(iter([json.dumps(attempt),json.dumps(returned)]),row,side);events_checked+=1
    assert len(rows)==37 and events_checked==74
    checks=[]
    def reject(name,original,mutate):
        row=copy.deepcopy(original);mutate(row);assert canonical(row)!=canonical(original)
        try:check_row(row,original['spec'],original['index'],bindings)
        except (AssertionError,KeyError,TypeError):checks.append(name)
        else:raise AssertionError('Synthetic corruption accepted: '+name)
    zero=rows[0]
    reject('boolean-row-index',zero,lambda row:row.__setitem__('index',False))
    reject('boolean-HIA-word',zero,lambda row:row['hia'].__setitem__('argv',[False]))
    reject('boolean-HIA-return',zero,lambda row:row['hia'].__setitem__('value',False))
    reject('boolean-C-return',zero,lambda row:row['original_c'].__setitem__('value',False))
    reject('extra-argument',zero,lambda row:row['hia']['argv'].append(0))
    reject('missing-argument',zero,lambda row:row['original_c']['argv'].clear())
    reject('changed-full-library',zero,lambda row:row['hia']['library_after'].__setitem__('text_sha256','0'*64))
    for width in (8,16,32,64):
        row=next(row for row in rows if row['spec']['case']['entry']==f'native_linux_hweight{width}_v1' and row['spec']['case']['value']==MASK)
        reject('C-'+str(width)+'-signature',row,lambda x:x['original_c']['signature'].__setitem__('result','unsigned-int32' if width==64 else 'unsigned-long64'))
        reject('C-'+str(width)+'-argument',row,lambda x:x['original_c'].__setitem__('argv',[0]))
        reject('C-'+str(width)+'-result',row,lambda x:x['original_c'].__setitem__('value',x['original_c']['value']+1))
        if width in (8,16):reject('C-unused-upper-'+str(width),row,lambda x:x['original_c'].__setitem__('argv',[(1<<width)-1]))
    wide=rows[-1];assert wide['hia']['value']==4294967296 and wide['original_c']['value']==0
    reject('wide-HIA-not-narrowed',wide,lambda row:row['hia'].__setitem__('value',0))
    assert len(checks)==len(set(checks))==22 and not denied
    return dict(synthetic_row_accepts=len(rows),synthetic_event_pairs=events_checked,synthetic_row_rejections=checks,
        observations_are_actual_native_calls=False)



def read_archive_parts(destination,manifest):
    def metadata(path):
        assert path.is_file() and not path.is_symlink()
        raw=path.read_bytes();return dict(bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)
    parts_path=destination/'parts.json';assert sha(parts_path.read_bytes())==PARTS_MANIFEST_SHA
    parts=document(parts_path)
    assert parts['schema']=='heptakernel.hweight-v2.archive-parts.v1' and parts['status']=='PARTS_WRITTEN_AND_READ_BACK'
    assert parts['archive_name']=='raw-evidence.tar.xz' and parts['archive']==manifest['archive']
    assert parts['chunk_size']==8388480 and parts['source_manifest']==metadata(destination/'manifest.json')
    assert parts['restorer']==metadata(destination/'restore.py')
    assert parts['one_logical_archive'] is parts['original_archive_unchanged'] is True
    assert parts['execution_rejections']==[] and all(parts[k]==0 for k in ('new_compilers','new_decoders','new_targets','new_library_loads'))
    assert type(parts['parts']) is list and parts['parts']
    chunks=[];offset=0;names=[]
    for index,row in enumerate(parts['parts']):
        name='raw-evidence.tar.xz.part-'+str(index).zfill(3);path=destination/name
        assert row['name']==name and type(row['offset']) is int and row['offset']==offset
        assert type(row['bytes']) is int and 0<row['bytes']<=8388480 and row['mode']==0o644
        assert dict(name=name,offset=offset,**metadata(path))==row
        raw=path.read_bytes();chunks.append(raw);names.append(name);offset+=len(raw)
        if index+1<len(parts['parts']):assert len(raw)==8388480
    assert set(names)=={p.name for p in destination.glob('raw-evidence.tar.xz.part-*')}
    raw=b''.join(chunks)
    assert len(raw)==offset==manifest['archive']['bytes'] and sha(raw)==manifest['archive']['sha256']
    original=destination/'raw-evidence.tar.xz';checked_original=False
    if original.exists():
        assert metadata(original)==manifest['archive'] and original.read_bytes()==raw;checked_original=True
    return raw,dict(parts_manifest=identity(parts_path),restorer=identity(destination/'restore.py'),
        ordered_parts=parts['parts'],one_logical_archive=True,exact_in_memory_reassembly=True,
        locally_present_full_archive_compared=checked_original,published_parts_suffice_for_logical_archive=True,
        new_restorer_or_native_execution=False)


def mode_bound(row):
    path=bound(row)
    assert path.is_file() and not path.is_symlink()
    assert path.stat().st_mode&0o777==row['mode']
    return path

def assembly_readback(root,destination,raw,manifest,distribution):
    path=destination/'assembly-readback.json'
    assert sha(path.read_bytes())=='613f3336f554a111845f6995f744d21f3c6b2ffc1895dbf5062a052b7c346f1f'
    row=document(path);parts=document(destination/'parts.json')
    assert row['schema']=='heptakernel.hweight-v2.archive-assembly-readback.v1'
    assert row['status']=='EXACT_ASSEMBLY_READBACK_PASS'
    assert row['byte_for_byte_compared'] is row['fresh_archive_reassembly_performed'] is row['one_original_logical_archive'] is True
    assert row['compared_bytes']==len(raw)==17405992 and row['comparison_chunks']==17 and row['ordered_part_count']==3
    assert row['fresh_location_qualification_restoration_tested'] is row['qualification_inputs_modified'] is False
    assert row['execution_rejections']==[]
    assert all(type(row[key]) is int and row[key]==0 for key in ('new_compilers','new_decoders','new_targets','new_library_loads'))
    for key,expected in [('parts_manifest',destination/'parts.json'),('restorer',destination/'restore.py'),
                         ('source_manifest',destination/'manifest.json')]:
        assert mode_bound(row[key])==expected
    assert Path(row['original_archive']['path'])==destination/'raw-evidence.tar.xz'
    assert {key:row['original_archive'][key] for key in ('bytes','sha256','mode')}==manifest['archive']
    if (destination/'raw-evidence.tar.xz').exists():
        assert mode_bound(row['original_archive']).read_bytes()==raw
    restored=mode_bound(row['restored_archive'])
    assert restored==Path('/tmp/heptakernel-0095-native-work-4/hweight-v2-reassembled-r1.tar.xz')
    assert restored!=destination/'raw-evidence.tar.xz' and restored.read_bytes()==raw
    assert {key:row['restored_archive'][key] for key in ('bytes','sha256','mode')}==manifest['archive']
    template=mode_bound(row['original_restore_template'])
    assert template==Path('/tmp/heptakernel-0095-native-work-4/hweight-v2-restore-parts-r1.py')
    assert template.read_bytes()==(destination/'restore.py').read_bytes()
    receipt_path=mode_bound(row['restoration_cli_receipt'])
    assert receipt_path==Path('/tmp/heptakernel-0095-native-work-4/hweight-v2-restoration-cli-r1.json')
    actual=document(receipt_path);assert actual==row['restoration_cli_result']
    assert actual['status']=='PASS_REASSEMBLED_ARCHIVE' and actual['archive']==row['restored_archive']
    assert actual['ordered_parts']==parts['parts'] and actual['reassembled_file_reread'] is True
    assert actual['parts_manifest']==identity(destination/'parts.json')
    assert actual['execution_rejections']==[]
    assert all(type(actual[key]) is int and actual[key]==0 for key in ('new_compilers','new_decoders','new_targets','new_library_loads'))
    process_path=mode_bound(row['restoration_process_identity'])
    assert process_path==Path('/tmp/heptakernel-0095-native-work-4/hweight-v2-retention-r1/restore/process.json')
    process=document(process_path);assert process==row['restoration_process']
    assert process['status']=='EXITED' and process['phase']=='restore' and process['exit']==0
    assert type(process['pid']) is int and process['pid']>0 and process['elapsed_seconds']>0
    expected_argv=['/usr/bin/python3','-I','-S','-B',str(destination/'restore.py'),'--parts-dir',str(destination),
                   '--output',str(restored),'--receipt',str(receipt_path)]
    assert process['argv']==expected_argv and process['cwd']==str(root)
    command=document(mode_bound(process['command']))
    assert command['argv']==expected_argv and command['cwd']==str(root) and command['phase']=='restore'
    assert command['subject_execution_requested'] is False
    assert command['environment_overrides']==dict(LANG='C',LC_ALL='C',TMPDIR='/tmp/heptakernel-0095-native-work-4')
    stdout=mode_bound(process['stdout']).read_text();stderr=mode_bound(process['stderr']).read_text()
    assert stdout==row['restoration_stdout'] and stderr==row['restoration_stderr']==''
    assert strict(stdout)==actual
    assert distribution['ordered_parts']==parts['parts'] and distribution['chunk_size']==8388480
    assert distribution['one_logical_archive'] is distribution['exact_reassembly_performed'] is True
    assert distribution['logical_archive_repacked'] is False and distribution['archive_published_as_ordered_parts'] is True
    for key,expected in [('parts_manifest',destination/'parts.json'),('restorer',destination/'restore.py'),('assembly_readback',path)]:
        assert mode_bound(distribution[key])==expected
    return dict(assembly_receipt=identity(path),restoration_cli_receipt=identity(receipt_path),
        restoration_process=identity(process_path),restored_archive=row['restored_archive'],
        observed_cli_exit=0,ordered_part_count=3,all_bytes_compared=len(raw),
        exact_previous_cli_reassembly_verified=True,new_archive_restorer_executions=0,
        fresh_location_qualification_restoration_tested=False)



PARTS_MANIFEST_SHA='dec1b27260f26a75abf3bf59fc2b5502307554414c28368ebc9e06ff4f384c22'

def archive_readback(root,destination,receipt):
    assert sha((destination/'manifest.json').read_bytes())=='c8b4ffebb6977517bcf7ee5b2b199c1988551cbf50c83de26c5995be788a4553'
    assert sha((destination/'receipt.json').read_bytes())=='b234bfe53deb346953315780ed44ab1838ffcf5bd2ddb7f394f9710f05073da9'
    manifest=document(destination/'manifest.json');summary=document(destination/'receipt.json')
    assert manifest['schema']=='heptakernel.hweight-v2-native-retention.v1' and manifest['status']=='ARCHIVE_READBACK_PASS'
    assert manifest['bound_source_inputs']==119 and manifest['bound_source_bytes']==1373447
    raw,parts_receipt=read_archive_parts(destination,manifest)
    assert len(raw)==17405992 and sha(raw)=='354593f9e41504b37fd00c895ee2127021d34e8b0648473e1ef3273db4e51a0c'
    assert summary['schema']=='heptakernel.hweight-v2-native-receipt.v1' and summary['status']=='NATIVE_AND_AUDITED_REPLAY_PASS'
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
        assert summary[name]==row  # Published report identities intentionally omit live paths.
    assert manifest['qualified_campaign_c_compilations']==manifest['separate_reference_preflight_c_compilations']==2
    assert manifest['qualified_campaign_gcc_driver_processes']==manifest['separate_successful_preflight_gcc_driver_processes']==7
    assert manifest['total_retained_c_compile_attempts']==4 and manifest['actual_c_compile_failures']==0
    assert manifest['historical_failed_c_compile_attempts']==0 and manifest['total_retained_gcc_driver_processes']==14
    assert manifest['failed_provenance_preflight_before_compilation'] is True
    assert manifest['failed_provenance_reason']=='Initial repository attribution assertion; gregkh/linux identity corrected before C compilation'
    assert manifest['historical_completed_preflights_rerun'] is manifest['historical_reports_rewritten'] is False
    assert manifest['native_ilp32_abi_executed'] is manifest['fast_multiplier_branch_executed'] is False
    assert manifest['original_5304_byte_hia_unchanged'] is manifest['original_79700_labels_order_and_repeated_stimuli_preserved'] is True
    assert manifest['original_24_scoped_incorrect_variants_preserved'] is manifest['pre_native_harness_stale_library_count_corrected'] is True
    assert manifest['additional_full_u64_incorrect_return_observed']==4294967296
    assert manifest['all_qualified_inputs_unchanged_after_first_native_build'] is True
    assert manifest['preliminary_reference_is_campaign_proof'] is manifest['independent_preflight_is_native_qualification'] is False
    assert all(type(manifest[key]) is int and manifest[key]==0 for key in ('new_compiler_calls','new_subject_calls',
        'new_original_c_calls','new_guest_executions','new_decoder_processes','new_library_loads'))
    assert manifest['retention_execution_guard']['rejected_attempts']==[]
    assert manifest['full_linux_acceptance']=='HOLD' and manifest['default_runtime_adopted'] is False
    assert manifest['fresh_location_restoration_tested'] is manifest['self_contained_restoration'] is False
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    assert roots['repo']==root
    named_files={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    prepared=roots['reader-preparation'];current=roots['independent-observations']
    assert document(prepared/'process.json')['exit']==0 and (prepared/'stderr.txt').read_bytes()==b''
    preflight=document(prepared/'report.json')
    assert preflight['status']=='PASS_READER_PREPARATION_ONLY' and preflight['planned_HIA_calls']==preflight['planned_original_C_calls']==79725
    assert preflight['subject_modules']==26 and preflight['source_inputs_reviewed']==119 and preflight['actual_observations_read'] is False
    assert preflight['rejected_execution_attempts']==[]
    assert all(preflight[key]==0 for key in ('new_HIA_calls','new_original_C_calls','new_decoder_calls','new_compiler_calls','new_library_loads'))
    assert {p.name for p in current.iterdir()}=={'reader.py','driver.py','command.txt','stdout.txt','stderr.txt','report.json'}
    assert (prepared/'reader.py').read_bytes()==(current/'reader.py').read_bytes()
    assert sha((current/'reader.py').read_bytes())=='f68292372ad4761830ff2bc9f7c3cb8b4d77330783ea3b3dcb93595369e065e0'
    assert (current/'stderr.txt').read_bytes()==b'' and document(current/'command.txt')['exit_code']==0
    saved=document(current/'report.json');assert saved['status']=='PASS' and saved['counts']==receipt['counts']
    assert mode_bound(summary['independent_observation_readback'])==current/'report.json'
    assert summary['entry_calls']==receipt['worker']['per_entry_calls']
    for key,value in summary['observed_counts'].items():assert type(value) is int and receipt['counts'][key]==value
    assert summary['hia_attempts']==summary['hia_returns']==summary['original_c_attempts']==summary['original_c_returns']==79725
    assert summary['saved_record_controls']==64 and summary['saved_event_controls']==32
    assert summary['wrong_hweight64_full_u64_observed']==4294967296 and summary['maximum_export_stack_bytes']==7744
    assert mode_bound(summary['validation_readme'])==destination/'README.md'
    assert summary['receipt_execution_guard']['rejected_attempts']==[]
    for process_row in summary['outer_processes'].values():
        process=document(mode_bound(process_row));assert process['exit']==0 and process['elapsed_seconds']>0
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
            assert original.is_file() and not original.is_symlink(),member.name
            assert original.read_bytes()==data and original.stat().st_mode&0o777==member.mode,member.name
            comparisons+=1
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==1850
    assert logical_bytes==manifest['logical_bytes']==119160625
    assert len([name for name in names if name.startswith('bound-source/')])==119
    assembly=assembly_readback(root,destination,raw,manifest,summary['publication_distribution'])
    assert [row['phase'] for row in summary['retention_processes']]==['pack','split','restore','assembly']
    for row in summary['retention_processes']:
        assert row['status']=='EXITED' and row['exit']==0 and row['elapsed_seconds']>0
        command=document(mode_bound(row['command']))
        assert command['argv']==row['argv'] and command['cwd']==row['cwd']==str(root)
        assert command['phase']==row['phase'] and command['subject_execution_requested'] is False
        stdout=mode_bound(row['stdout']).read_text();stderr=mode_bound(row['stderr']).read_text()
        assert dict(stdout=stdout,stderr=stderr)==summary['retention_process_streams'][row['phase']]
        assert stderr==''
        result=strict(stdout)
        if row['phase']=='pack':
            for key,value in result.items():assert manifest[key]==value
        elif row['phase']=='split':assert result==document(destination/'parts.json')
        elif row['phase']=='restore':assert result==document(destination/'assembly-readback.json')['restoration_cli_result']
        else:
            for key,value in result.items():assert document(destination/'assembly-readback.json')[key]==value
    receipt['archive']=dict(path=str(destination/'raw-evidence.tar.xz'),bytes=len(raw),sha256=sha(raw),members=len(names),
        logical_bytes=logical_bytes,exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons,
        logical_archive_bytes_read_from_published_parts=True)
    receipt['publication_parts']=parts_receipt;receipt['actual_archive_assembly_readback']=assembly
    receipt['separately_retained_reference_preflight_C_compilations']=2
    receipt['total_retained_C_compile_attempts']=4;receipt['total_retained_C_compile_completions']=4
    receipt['total_retained_C_compile_failures']=0;receipt['total_retained_GCC_driver_processes']=14
    receipt['source_provenance_failures_before_C_compilation_retained']=True
    receipt['preliminary_reference_is_campaign_proof']=False;receipt['historical_reports_modified']=False
    receipt['successful_reader_preparation']=identity(prepared/'report.json')
    receipt['successful_independent_observation_report']=identity(current/'report.json')
    receipt['published_summary']=identity(destination/'receipt.json')

def main():
    assert len(sys.argv)==6,'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root,build_path,native_path,replay_path,destination=[Path(value).resolve() for value in sys.argv[1:]]
    assert destination.is_dir()
    receipt=saved_readback(root,build_path,native_path,replay_path)
    receipt['preparations']=preparation_readback(root)
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['prior_independent_archive_reader']=strict('{"archived_evidence_changed": false, "correction": {"after": "        assert summary[name]==row  # Published report identities intentionally omit live paths.\\n", "before": "        assert mode_bound(summary[name])==Path(current[\'path\'])\\n"}, "kind": "Independent final archive reader schema correction, not target qualification failure", "new_compilers": 0, "new_decoders": 0, "new_target_calls": 0, "original_reader_bytes": 71804, "original_reader_sha256": "ab82b89665b51adae60238b372ab29841a234d150fb65fc891079acfc2058f8a", "original_snapshot": "/tmp/heptakernel-0095-native-work-4/hweight-v2-final-readback-r1/reader.py", "process": {"argv": ["/usr/bin/python3", "-I", "-S", "-B", "/tmp/heptakernel-0095-review/validation/native-linux-hweight-v2-20261230/independent-readback.py", "/tmp/heptakernel-0095-review", "/tmp/heptakernel-0095-native-work-4/hweight-v2-build-r1/report.json", "/tmp/heptakernel-0095-native-work-4/hweight-v2-native-r1/report.json", "/tmp/heptakernel-0095-native-work-4/hweight-v2-replay-r1/report.json", "/tmp/heptakernel-0095-review/validation/native-linux-hweight-v2-20261230"], "cwd": "/tmp/heptakernel-0095-review", "elapsed_seconds": 40.042579343004036, "exit": 1, "status": "FAIL"}, "stderr": "Traceback (most recent call last):\\n  File \\"/tmp/heptakernel-0095-review/validation/native-linux-hweight-v2-20261230/independent-readback.py\\", line 883, in <module>\\n    if __name__==\'__main__\':main()\\n                            ~~~~^^\\n  File \\"/tmp/heptakernel-0095-review/validation/native-linux-hweight-v2-20261230/independent-readback.py\\", line 872, in main\\n    archive_readback(root,destination,receipt)\\n    ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^\\n  File \\"/tmp/heptakernel-0095-review/validation/native-linux-hweight-v2-20261230/independent-readback.py\\", line 773, in archive_readback\\n    assert mode_bound(summary[name])==Path(current[\'path\'])\\n           ~~~~~~~~~~^^^^^^^^^^^^^^^\\n  File \\"/tmp/heptakernel-0095-review/validation/native-linux-hweight-v2-20261230/independent-readback.py\\", line 692, in mode_bound\\n    path=bound(row)\\n  File \\"/tmp/heptakernel-0095-review/validation/native-linux-hweight-v2-20261230/independent-readback.py\\", line 33, in bound\\n    assert identity(row[\'path\'])=={key:row[key] for key in (\'path\',\'bytes\',\'sha256\')}\\n                    ~~~^^^^^^^^\\nKeyError: \'path\'\\n"}')
    receipt['reader']=identity(__file__)
    receipt['command']=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        *map(str,(root,build_path,native_path,replay_path,destination))]
    output=destination/'independent-readback.json';assert not output.exists()
    output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=receipt['counts'],archive_members=receipt['archive']['members'],
        archive_sha256=receipt['archive']['sha256'],publication_parts=len(receipt['publication_parts']['ordered_parts']),
        actual_previous_reassembly_verified=True,receipt=str(output)),sort_keys=True))

if __name__=='__main__':main()


