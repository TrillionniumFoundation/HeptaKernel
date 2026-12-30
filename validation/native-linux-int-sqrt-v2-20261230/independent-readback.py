#!/usr/bin/env python3
"""Independently read saved scalar int_sqrt observations; no target execution."""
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



S32='native_linux_int_sqrt32_v1'
S64='native_linux_int_sqrt64_v1'
HIA_EXPORTS=(S32,S64)
C_EXPORTS={S32:'oracle_int_sqrt32',S64:'oracle_int_sqrt64'}
C_SIGNATURES={'oracle_int_sqrt32':dict(parameters=['unsigned-int32'],result='unsigned-long64'),
 'oracle_int_sqrt64':dict(parameters=['unsigned-long-long64'],result='unsigned-int32')}
SCHEMA='heptakernel.linux-int-sqrt-native.v2'
LEGACY_PINS={
 'src/linux_int_sqrt_v1.hepta':(2668,'1dbe4c548de3912efe000a15180dc6544de6aac41891359d63d4250764ef2549'),
 'tools/author_linux_int_sqrt_v1.py':(31136,'a5ba8bd34bcf181b5846019b24411451038603ac967780a33172d9c1fa40a1ff'),
 'tests/linux_int_sqrt_v1_cases.py':(3338,'4e67214f41f4a96d64444815d23494cc9841b62384e30a59f7cf113160c1630e'),
 'tests/linux_int_sqrt_native_cases.py':(19549,'15b24968cce5d7ab3757738a1e1a7f82b731e4d0305061882854e6477b198ab5'),
 'tests/linux_int_sqrt_v1_reference.py':(1329,'633976afa43e6231629ac8ecee29857782bbcf3d00ecf37c1202539cee29f88c'),
}
WRONG_VALUES={
 'sqrt32-not-normalized':65535,'sqrt64-truncated':0,
 'sqrt32-initial-power-too-small':32767,'sqrt64-initial-power-too-small':2147483647,
 'sqrt32-strict-comparison':1,'sqrt64-strict-comparison':65535,
 'sqrt32-return-plus-one':1,'sqrt64-return-plus-one':4294967296,
}
OBSERVATION_KEYS=('hia_calls','original_c_calls','correct_calls','incorrect_calls','sqrt32_calls','sqrt64_calls',
 'c_unsigned_long64_calls','c_uint32_calls','sqrt32_high_carrier_calls','sqrt64_above_u32_input_calls',
 'selected_zero_input_calls','selected_one_input_calls','selected_perfect_square_calls','hia_zero_returns',
 'original_c_zero_returns','original_c_high_bit_returns','hia_returns_above_u32')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def independent_value(entry,value):
    assert type(entry) is str and entry in HIA_EXPORTS and type(value) is int and 0<=value<=MASK
    selected=value%4294967296 if entry==S32 else value
    result=math.isqrt(selected)
    assert result*result<=selected<(result+1)*(result+1)
    return result


def independent_model(case):
    assert type(case) is dict and set(case)=={'id','entry','value'}
    assert type(case['id']) is str and case['id']
    entry,value=case['entry'],case['value'];result=independent_value(entry,value)
    return dict(return_u64=result,original_c_args=[value%4294967296 if entry==S32 else value],
        original_c_return=result,original_c_return_type='unsigned long' if entry==S32 else 'u32')


def corpus(root):
    for name,(length,checksum) in LEGACY_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    sys.path.insert(0,str(root/'tests'))
    import linux_int_sqrt_native_cases as original
    import linux_int_sqrt_v2_cases as catalog
    originals=list(original.selected_cases());adapted=list(catalog.cases())
    assert len(originals)==len(adapted)==len({r['id'] for r in adapted})==15362
    mapped=[]
    for previous in originals:
        assert previous['entry'] in HIA_EXPORTS and previous['output_index'] is None and len(previous['args'])==1
        mapped.append(dict(id=previous['id'],entry=previous['entry'],value=previous['args'][0]))
    assert canonical(mapped)==canonical(adapted)
    source=(root/'src/linux_int_sqrt_v1.hepta').read_text();variants=list(catalog.variants(source))
    assert len(variants)==len({t for _,t,_ in variants})==8 and [n for n,_,_ in variants]==list(WRONG_VALUES)
    for row in adapted:assert canonical(catalog.model(row))==canonical(independent_model(row))
    plans=[dict(group='ordinary',variant='correct',case=row) for row in mapped]
    def function(text,entry):
        start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+len('\nend\n');return text[start:end]
    for name,changed,witness in variants:
        assert changed!=source and changed.count('\nfn ')==2
        assert changed.count('\nblock ')==source.count('\nblock ')
        other=S64 if witness['entry']==S32 else S32
        assert function(changed,other)==function(source,other)
        expected=independent_model(witness);expected['return_u64']=WRONG_VALUES[name]
        assert canonical(catalog.incorrect_outcome(name,witness))==canonical(expected)
        assert expected['return_u64']!=expected['original_c_return']
        plans.append(dict(group='incorrect',variant=name,case=witness))
    raw={(r['entry'],r['value']) for r in mapped}
    selected={(r['entry'],independent_model(r)['original_c_args'][0]) for r in mapped}
    by_entry={}
    for entry in HIA_EXPORTS:
        rows=[r for r in mapped if r['entry']==entry];raw_values={r['value'] for r in rows}
        values={independent_model(r)['original_c_args'][0] for r in rows}
        assert len(rows)==7681
        by_entry[entry]=dict(original_rows=7681,unique_raw_values=len(raw_values),repeated_raw_rows=7681-len(raw_values),
            unique_selected_values=len(values),repeated_selected_rows=7681-len(values))
    binding=dict(original_source=identity(catalog.original.__file__),original_rows=15362,unique_labels=15362,
        original_complete_rows_sha256=sha(canonical(originals)),adapted_complete_rows_sha256=sha(canonical(mapped)),
        unique_entry_raw_values=len(raw),repeated_entry_raw_rows=15362-len(raw),
        unique_entry_selected_values=len(selected),repeated_entry_selected_rows=15362-len(selected),
        by_entry=by_entry,labels_order_and_repeated_stimuli_preserved=True,memory_arguments=0,retained_mutable_state=0)
    assert binding['unique_entry_raw_values']==14542 and binding['repeated_entry_raw_rows']==820
    return plans,binding,{'correct':source,**{name:changed for name,changed,_ in variants}}

def check_reference(reference,root):
    assert reference['schema']=='heptakernel.linux-int-sqrt-reference.v2'
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==69 and reference['source_preflight']['file_count']==18
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    lock=document(root/'compatibility/native-linux-int-sqrt-v2-linux-source-lock.json')
    assert configuration==dict(**lock['profile'],original_definitions=3,unchanged_regions=11,
        original_selected_bytes=1441,original_definition_bytes=903,original_definition_and_context_bytes=1003,
        strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow')
    assert reference['signatures']==C_SIGNATURES
    assert reference['exports']==list(C_EXPORTS.values())
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-int-sqrt-v2-linux-source-lock.json'
    assert preflight['lock']['sha256']=='44e23e312a5c4915e38c5e4c27976bd8efe4cd32ea5a6cee8fd221d173957078'
    assert preflight['repository']=='torvalds/linux'
    assert len(preflight['files'])==18 and len(preflight['source_locks'])==2
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==11
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==1441
    assert [(r['name'],r['bytes']) for r in reference['regions']]==[('__u32',28),('__u64_gnu',48),('u32',19),('u64',19),
        ('BITS_PER_LONG_configuration',102),('__always_inline',82),('__attribute_const__',67),('generic___fls',598),
        ('__fls_generic_route',73),('int_sqrt',240),('int_sqrt64_lp64_declaration_context',165)]
    assert b'unsigned long oracle_int_sqrt32(unsigned int value)\n{\n    return int_sqrt(value);\n}' in unit
    assert b'u32 oracle_int_sqrt64(u64 value)\n{\n    return int_sqrt64(value);\n}' in unit
    old_lock=document(root/'compatibility/native-linux-int-sqrt-v1-linux-source-lock.json')
    assert old_lock['definitions']['int_sqrt64_ilp32']['text'].encode() not in unit
    assert old_lock['definitions']['int_sqrt64_lp64_inline']['text'].encode() in unit
    assert b'#define __fls(word) generic___fls(word)' in unit
    assert b'#ifdef CONFIG_64BIT\n#define BITS_PER_LONG 64\n#else\n#define BITS_PER_LONG 32\n#endif' in unit
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'int-sqrt-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-std=gnu11','-O2','-DCONFIG_64BIT=1','-U__HAVE_ARCH___FLS','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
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


def observation_counts(case,correct,hia,original,variant):
    small=case['entry']==S32;selected=correct['original_c_args'][0]
    return dict(hia_calls=1,original_c_calls=1,correct_calls=int(variant=='correct'),incorrect_calls=int(variant!='correct'),
        sqrt32_calls=int(small),sqrt64_calls=int(not small),c_unsigned_long64_calls=int(small),c_uint32_calls=int(not small),
        sqrt32_high_carrier_calls=int(small and case['value']>U32),sqrt64_above_u32_input_calls=int(not small and case['value']>U32),
        selected_zero_input_calls=int(selected==0),selected_one_input_calls=int(selected==1),
        selected_perfect_square_calls=int(correct['return_u64']**2==selected),hia_zero_returns=int(hia==0),
        original_c_zero_returns=int(original==0),original_c_high_bit_returns=int(original>=2147483648),
        hia_returns_above_u32=int(hia>U32))


def check_row(row,spec,index,bindings):
    assert type(row) is dict and set(row)=={'index','spec','hia','original_c'}
    assert type(row['index']) is int and row['index']==index and canonical(row['spec'])==canonical(spec)
    case=spec['case'];correct=independent_model(case);wrong=spec['variant']!='correct'
    wanted=WRONG_VALUES[spec['variant']] if wrong else correct['return_u64']
    for side in ('hia','original_c'):
        observed=row[side];is_c=side=='original_c';small=case['entry']==S32
        argument_limit=U32 if is_c and small else MASK
        return_limit=U32 if is_c and not small else MASK
        assert type(observed) is dict and set(observed)=={'entry','argv','signature','value','library_before','library_after'}
        assert observed['entry']==(C_EXPORTS[case['entry']] if is_c else case['entry'])
        assert canonical(observed['signature'])==canonical(signature(case,side))
        argv=correct['original_c_args'] if is_c else [case['value']]
        assert type(observed['argv']) is list and len(observed['argv'])==1
        assert all(type(word) is int and 0<=word<=argument_limit for word in observed['argv']) and observed['argv']==argv
        assert type(observed['value']) is int and 0<=observed['value']<=return_limit
        assert observed['value']==(correct['original_c_return'] if is_c else wanted)
        assert observed['library_before']==observed['library_after']==bindings['original_c' if is_c else spec['variant']]
    if not wrong:assert row['hia']['value']==row['original_c']['value']<=(65535 if case['entry']==S32 else U32)
    else:assert row['hia']['value']!=row['original_c']['value']
    return correct


def check_events(events,row,side):
    attempted,returned=strict(next(events)),strict(next(events));call=row[side];case=row['spec']['case']
    argument_limit=U32 if side=='original_c' and case['entry']==S32 else MASK
    return_limit=U32 if side=='original_c' and case['entry']==S64 else MASK
    assert type(attempted['index']) is type(returned['index']) is int
    assert type(attempted['argv']) is list and len(attempted['argv'])==1
    assert all(type(value) is int and 0<=value<=argument_limit for value in attempted['argv'])
    assert type(returned['value']) is int and 0<=returned['value']<=return_limit
    assert canonical(attempted)==canonical(dict(index=row['index'],side=side,entry=call['entry'],event='attempt',
        argv=call['argv'],signature=signature(case,side)))
    assert canonical(returned)==canonical(dict(index=row['index'],side=side,entry=call['entry'],event='return',
        value=call['value'],result_type=signature(case,side)['result']))



def inspect_part(path,plans,bindings,corpus_binding):
    report=document(path);output=Path(report['output'])
    assert Path(path)==output/'report.json' and report['status']=='PASS' and report['schema']==SCHEMA+'.part'
    assert report['isolation']=='separate-scalar-worker' and type(report['worker_pid']) is int and report['worker_pid']>0
    assert report['corpus']==corpus_binding and report['complete_loaded_file_and_text_checked_each_call'] is True
    assert bound(report['observations'])==output/'observations.jsonl.gz'
    assert bound(report['events'])==output/'events.jsonl'
    counts=Counter();variants=Counter();wrong=[];labels=[];actual_cases=[]
    raw_values=set();selected_values=set();entry_calls=Counter()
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
            else:
                wrong.append(dict(variant=spec['variant'],id=case['id'],entry=case['entry'],
                    hia_argv=row['hia']['argv'],original_c_argv=row['original_c']['argv'],
                    actual_hia_return=row['hia']['value'],actual_original_c_return=row['original_c']['value'],
                    actual_C_signature=row['original_c']['signature'],independent_literal=WRONG_VALUES[spec['variant']]))
        assert journal.read()=='' and events.read()==''
    assert len(labels)==len(set(labels))==15362
    assert sha(canonical(actual_cases))==corpus_binding['adapted_complete_rows_sha256']
    assert len(raw_values)==corpus_binding['unique_entry_raw_values']
    assert len(selected_values)==corpus_binding['unique_entry_selected_values']
    assert variants==Counter({'correct':15362,**{name:1 for name in WRONG_VALUES}})
    assert entry_calls==Counter({S32:7685,S64:7685})
    assert counts['hia_calls']==counts['original_c_calls']==15370 and counts['ffi_events']==61480
    assert counts['correct_calls']==15362 and counts['incorrect_calls']==8 and counts['hia_returns_above_u32']==1
    assert ranges==dict(hia=[0,4294967296],original_c=[0,4294967295])
    assert by_entry=={S32:dict(hia=[0,65535],original_c=[0,65535]),
                      S64:dict(hia=[0,4294967296],original_c=[0,4294967295])}
    for key in OBSERVATION_KEYS:assert type(report[key]) is int and report[key]==counts[key]
    for side in ('hia','original_c'):
        assert type(report[side+'_attempts']) is type(report[side+'_returns']) is int
        assert report[side+'_attempts']==report[side+'_returns']==counts[side+'_calls']
    assert type(report['subject_library_loads']) is type(report['original_c_library_loads']) is int
    assert report['subject_library_loads']==9 and report['original_c_library_loads']==1
    for key in ('new_hia_compilers','new_native_gate_calls','guest_executions','memory_arguments','memory_outputs','retained_mutable_state'):
        assert type(report[key]) is int and report[key]==0
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD'
    assert not denied
    return dict(report=identity(path),counts=dict(counts),variants=dict(variants),corpus=corpus_binding,
        scalar_ranges=ranges,per_entry_scalar_ranges=by_entry,per_entry_calls=dict(entry_calls),
        actual_compiled_incorrect_variants=wrong,worker_pid=report['worker_pid'],
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,new_target_calls=0)



def inspect_build(root,path,variants):
    build=document(path)
    assert Path(path)==Path(build['output'])/'report.json'
    assert build['schema']==SCHEMA+'.build' and build['status']=='COMPILED'
    assert build['hia_compiler_processes']==27 and build['native_prelink_calls']==len(build['builds'])==9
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
    assert len({row['file_sha256'] for row in bindings.values()})==9
    assert bound(details['correct']['source'])==root/'src/linux_int_sqrt_v1.hepta'
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    assert document(public['lock']['path'])['public_parameters']==(
        '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
    assert public['exports']=={entry:dict(parameters=[1],physical_widths=[1],physical_words=1) for entry in HIA_EXPORTS}
    assert build['hia_compiler_processes_scope']=='Successfully completed modules only; attempted processes are recorded separately'
    attempts=build['compiler_attempts'];assert attempts['scope_completed'] is True and attempts['active'] is False
    assert attempts['attempted_compiler_processes']==build['attempted_compiler_processes']==27
    assert attempts['observation']=='subprocess.Popen audit events for the two original qualified compiler paths'
    journal=bound(attempts['journal']);assert journal==Path(build['output'])/'compiler-attempts.jsonl'
    actual=[strict(line) for line in journal.read_text().splitlines()];expected=[]
    for name in variants:
        for kind,key in (('subject','compiler'),('subject','compiler'),('gate','core')):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[details[name][key]['path']]))
    assert actual==expected
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert sum(len(row) for row in stacks.values())==18
    assert all(0<value<=65536 for entries in stacks.values() for value in entries.values())
    return build,details,bindings,stacks,actual

def inspect_decoder_audit(replay,details):
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==18 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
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

REVIEW_PINS={'.github/workflows/native-linux-int-sqrt-v2.yml': (18724, 'c0f8668d1207bdfddda3096c8549131a0fd21f0ba59f37df98e961b1b9efb395'), 'docs/native-linux-int-sqrt-v2.md': (12593, 'c2f95358061abbdd126af003bfbcd9ac63bd84e4ed842e8fb75c025fee35e315'), 'tests/test_linux_int_sqrt_v2_native.py': (50656, '7f21497fe4e1e3e0dd809717325b0c8f99dfbcad274b84fe1ac9c28f8e47fe80')}
CONTROL_NAMES=('row-index', 'row-index-boolean', 'original-label', 'original-entry', 'repeated32-label', 'repeated64-label', 'variant-identity', 'missing-hia-call', 'missing-c-call', 'hia-value-word', 'hia-wide32-word', 'hia-wide64-word', 'c32-normalization', 'c64-full-word', 'hia-extra-argument', 'c-extra-argument', 'hia-missing-argument', 'c-missing-argument', 'hia-entry', 'c-entry', 'hia-abi-return', 'hia-abi-argument', 'c32-abi-return', 'c64-abi-return', 'c32-abi-argument', 'c64-abi-argument', 'hia-result', 'c32-result', 'c64-result', 'hia-boolean-result', 'c32-boolean-result', 'c64-boolean-result', 'c64-signed-result', 'c32-return-upper-word', 'c64-return-over-u32', 'wrong-hia-u32-narrowed', 'hia-negative-result', 'complete-text-hash', 'complete-file-hash', 'wrong-subject-library', 'c-library-substitution', 'event-hia-full-word', 'event-c32-normalization', 'event-c64-full-word', 'event-hia-boolean-result', 'event-c32-boolean-result', 'event-c64-boolean-result', 'event-entry', 'event-index-boolean', 'event-argument-boolean', 'event-missing-return', 'event-extra-field', 'event-wrong-hia-narrowed', 'event-c32-signature', 'event-c64-return-type')


def saved_readback(root,build_path,native_path,replay_path):
    for name,(length,checksum) in REVIEW_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    plans,corpus_binding,variants=corpus(root)
    build,details,bindings,stacks,compiler_events=inspect_build(root,build_path,variants)
    assert len(build['source_inputs'])==123 and sum(r['bytes'] for r in build['source_inputs'].values())==1492003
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
    assert saved['corpus']==native['corpus']==replay['corpus']==corpus_binding
    assert saved['saved_observation_controls']==list(CONTROL_NAMES) and len(CONTROL_NAMES)==55


    for side in ('hia','original_c'):
        for suffix in ('calls','attempts','returns'):
            assert type(native[side+'_'+suffix]) is int and native[side+'_'+suffix]==15370
    for key in OBSERVATION_KEYS:assert type(native[key]) is int and native[key]==counts[key]
    assert type(native['subject_library_loads']) is int and native['subject_library_loads']==9
    assert type(native['original_c_library_loads']) is int and native['original_c_library_loads']==1
    assert native['original_c_compilations']==reference['original_c_compilations']==2
    for key in ('new_hia_compilers','new_native_gate_calls','guest_executions','memory_arguments','memory_outputs','retained_mutable_state'):
        assert type(native[key]) is int and native[key]==0
    assert native['native_ilp32_abi_executed'] is part['native_ilp32_abi_executed'] is False
    assert native['default_runtime_adopted'] is False and native['full_linux_acceptance']=='HOLD'
    process_path=bound(native['worker_process']);assert process_path==Path(native['output'])/'worker/process.json'
    process=document(process_path)
    assert type(process['exit']) is int and process['exit']==0 and process['error'] is None and process['process_group_stopped'] is True
    assert process['timeout_seconds']==300 and process['report_path']==native['worker_report']['path']
    assert type(process['pid']) is type(process['parent_pid']) is type(native['launcher_pid']) is int
    assert process['pid']==part['worker_pid']>0 and process['parent_pid']==native['launcher_pid']>0
    assert process['pid']!=process['parent_pid']
    assert bound(process['stderr'])==Path(native['output'])/'worker/stderr' and Path(process['stderr']['path']).read_bytes()==b''
    assert bound(process['stdout'])==Path(native['output'])/'worker/stdout'
    terminal=document(process['stdout']['path'])
    assert terminal==dict(schema=SCHEMA+'.part',status='PASS',hia_calls=15370,original_c_calls=15370)
    assert process['argv']==[str(runtime_python),'-I','-S','-B',str(root/'tests/test_linux_int_sqrt_v2_native.py'),
        '--worker',str(build_path),'--reference-report',str(reference_path),'--output',str(path.parent)]
    for row in (replay,saved):
        assert all(type(row[key]) is int and row[key]==0 for key in
                   ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'))
        assert row['memory_arguments']==row['retained_mutable_state']==0 and row['native_ilp32_abi_executed'] is False
    assert replay['replayed_hia_calls']==replay['replayed_original_c_calls']==15370
    assert replay['hia_build_processes']==27 and replay['default_runtime_adopted'] is False and replay['full_linux_acceptance']=='HOLD'
    decodes=inspect_decoder_audit(replay,details)
    assert not denied
    return dict(schema='heptakernel.int-sqrt-native-independent-readback.v2',status='PASS',generation=4,
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=123,reference_source_inputs=69,complete_original_C_files=18,unchanged_original_C_regions=11,
        original_C_selected_bytes=1441,original_C_function_bytes=903,original_C_functions=3,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=counts,worker=result,
        original_labeled_rows=15362,actual_compiled_incorrect_variants=result['actual_compiled_incorrect_variants'],
        preserved_legacy_source_pins={name:dict(bytes=length,sha256=checksum) for name,(length,checksum) in LEGACY_PINS.items()},
        actual_C_abi=C_SIGNATURES,actual_HIA_abi={entry:dict(parameters=['uint64'],result='uint64') for entry in HIA_EXPORTS},
        native_ilp32_abi_executed=False,
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,protected_memory_campaign=False,
        stack_required_bytes=stacks,public_abi=build['public_abi'],observed_compiler_attempts=compiler_events,
        replay_static_decoders=decodes,replay_rejected_attempts=0,saved_observation_controls=list(CONTROL_NAMES),
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)




def preparation_readback(root,base,foundation):
    reference_path=base/'int-sqrt-v2-reference-r2/report.json'
    reference=document(reference_path);check_reference(reference,root)
    preflight=base/'int-sqrt-v2-reference-preflight-r2'
    report=document(preflight/'report.json');audit=document(preflight/'verify-receipt.json')
    assert report['status']=='PASS_REFERENCE_PREFLIGHT_ONLY' and report['reference_tests']==12
    assert report['separate_original_C_compilations']==2 and report['native_qualification'] is False
    assert report['new_HIA_compiler_processes']==report['original_C_target_calls']==report['HIA_target_calls']==0
    assert audit['status']=='PASS_FILE_ONLY_REFERENCE_VERIFICATION' and audit['reference_report']==identity(reference_path)
    assert audit['rejected_attempts']==[]
    assert audit['new_compilers']==audit['new_static_decoders']==audit['new_library_loads']==audit['new_target_calls']==0
    assert report['verify_receipt']==audit
    for row in report['commands']:
        assert row['exit']==0 and row['elapsed_seconds']>=0
        for name in ('stdout','stderr'):assert (preflight/(row['label']+'.'+name)).is_file()
    failed_path=base/'int-sqrt-v2-reference-r1/report.json';failed=document(failed_path)
    assert failed['status']=='FAIL' and failed['original_c_compiler_attempts']==1 and failed['original_c_compilations']==0
    assert failed['compiler_driver_processes_started']==len(failed['commands'])==6
    assert failed['hia_calls']==failed['original_c_calls']==failed['library_loads']==failed['guest_executions']==0
    assert failed['commands'][-1]['label']=='compile-1' and failed['commands'][-1]['compilation'] is True
    assert failed['commands'][-1]['exit']==1
    diagnostics=bound(failed['commands'][-1]['stderr']).read_bytes()
    assert b'static assertion failed: "original bit-scan prototype differs"' in diagnostics
    failed_unit=bound(failed['source']).read_bytes()
    assert b'__typeof__(&generic___fls), unsigned int (*)(unsigned long)' in failed_unit
    assert b'__typeof__(generic___fls(1UL)), unsigned int' in bound(reference['source']).read_bytes()
    for name,row in failed['source_inputs'].items():
        saved=base/'int-sqrt-v2-reference-r1/inputs'/name
        assert saved.stat().st_size==row['bytes'] and sha(saved.read_bytes())==row['sha256']
        assert saved.stat().st_mode&0o777==row['mode']
    historical_model=base/'int-sqrt-v2-cases-preflight-r1'
    rejected=document(historical_model/'audit-receipt.json')
    assert document(historical_model/'report.json')['status']=='FAIL_MODEL_PREFLIGHT_ONLY'
    assert rejected['status']=='FAIL_MODEL_TESTS' and rejected['tests']==13
    assert rejected['rejected_attempts']==['os.posix_spawn'] and len(rejected['accepted_python_processes'])==1
    model_path=base/'int-sqrt-v2-cases-preflight-r2/report.json';model=document(model_path)
    assert model['status']=='PASS_MODEL_ONLY' and model['exit']==0
    model_audit=document(model_path.parent/'audit-receipt.json')
    assert model_audit['status']=='PASS' and model_audit['tests']==13 and model_audit['rejected_attempts']==[]
    assert [r['hash_seed'] for r in model_audit['accepted_python_processes']]==['1','987654']
    assert len(model_audit['accepted_python_processes'])==len(model_audit['matched_python_launches'])==2
    for permitted,spawned in zip(model_audit['accepted_python_processes'],model_audit['matched_python_launches'],strict=True):
        assert permitted['argv']==spawned['argv'] and permitted['hash_seed']==spawned['hash_seed']
    for item in (model_audit,rejected):
        assert all(item[k]==0 for k in ('new_HIA_compiler_processes','new_original_C_compiler_processes','HIA_target_calls','original_C_target_calls','library_loads'))
    source_manifest=document(model_path.parent/'source-manifest.json');assert len(source_manifest)==10
    for name,row in source_manifest.items():
        live=root/name;saved=model_path.parent/'inputs'/name
        assert row==dict(bytes=live.stat().st_size,sha256=sha(live.read_bytes()),mode=live.stat().st_mode&0o777)
        assert saved.read_bytes()==live.read_bytes() and saved.stat().st_mode&0o777==row['mode']
        assert (historical_model/'inputs'/name).read_bytes()==saved.read_bytes()
    plans,corpus_binding,variants=corpus(root)
    initial=document(foundation/'report.json');process=document(foundation/'process.json')
    assert process['exit']==0 and initial['status']=='PASS_FILE_AND_MODEL_ONLY' and initial['complete_saved_reader'] is False
    assert bound(initial['reader'])==foundation/'reader.py'
    assert initial['models_checked']==15370 and initial['subject_modules']==9
    assert initial['synthetic_row_accepts']==6 and len(initial['synthetic_row_rejections'])==12
    assert initial['corpus']==corpus_binding and initial['preserved_reference_report']==identity(reference_path)
    assert initial['new_HIA_calls']==initial['new_original_C_calls']==initial['new_compilers']==initial['new_decoders']==initial['new_library_loads']==0
    assert initial['rejected_execution_attempts']==[] and (foundation/'stderr.txt').read_bytes()==b''
    checkpoint=Path('/workspace/scratch/0095a5ad5451/heptakernel-recovery/fd-int-sqrt-v2-source-r1.tar.gz')
    raw=checkpoint.read_bytes()
    assert len(raw)==400204 and sha(raw)=='bab1cfc0be66af4ecc187a7ba691175b181a6a4370b78d93df6cdd6832be86a7'
    mapping={'source':root,'source-preparation':Path('/tmp/heptakernel-0095-native-work-4/history-generation3/int-sqrt-v2/source-preparation'),
        'reference-build-r1':base/'int-sqrt-v2-reference-r1','reference-build-r2':base/'int-sqrt-v2-reference-r2',
        'reference-preflight-r1':base/'int-sqrt-v2-reference-preflight-r1','reference-preflight-r2':base/'int-sqrt-v2-reference-preflight-r2',
        'cases-preflight-r1':base/'int-sqrt-v2-cases-preflight-r1','cases-preflight-r2':base/'int-sqrt-v2-cases-preflight-r2'}
    with tarfile.open(checkpoint,'r:gz') as archive:
        members=archive.getmembers()
        assert len(members)==len({m.name for m in members})==248 and sum(m.size for m in members)==1664106
        for member in members:
            parts=Path(member.name).parts
            assert member.isfile() and len(parts)>1 and parts[0] in mapping and '..' not in parts and not Path(member.name).is_absolute()
            live=mapping[parts[0]].joinpath(*parts[1:])
            assert archive.extractfile(member).read()==live.read_bytes() and member.mode==live.stat().st_mode&0o777
    assert not denied
    return dict(separate_preliminary_reference=identity(reference_path),separate_preliminary_C_compilations=2,
        preliminary_reference_is_campaign_proof=False,reference_test_preflight=identity(preflight/'report.json'),
        preliminary_file_only_audit=identity(preflight/'verify-receipt.json'),model_only_preflight=identity(model_path),
        reader_foundation_preflight=identity(foundation/'report.json'),historical_failed_reference=identity(failed_path),
        historical_failed_C_compiler_attempts=1,historical_C_target_calls=0,
        historical_model_audit_driver_failure=identity(historical_model/'report.json'),
        historical_model_source_changed=False,generation3_checkpoint=identity(checkpoint),
        generation3_checkpoint_members=248,generation3_checkpoint_logical_bytes=1664106,
        checkpoint_recovery_live_mapping={n:str(p) for n,p in mapping.items()},checkpoint_recovery_reports_modified=False,
        reference_source_preparation_compiler_attempts=3,reference_source_preparation_compiler_completions=2,
        reference_library_preflight_scope='Expected file/text bytes and required seal mask only; no target load or sealing performed.')

def archive_readback(root,destination,receipt):
    assert sha((destination/'manifest.json').read_bytes())=='cc0f938bf235ef50d534491118e465fbbfcb53b030c7f1cda16a811585c8865f'
    manifest=document(destination/'manifest.json');archive=destination/'raw-evidence.tar.xz';raw=archive.read_bytes()
    assert manifest['schema']=='heptakernel.int-sqrt-v2-native-retention.v1' and manifest['status']=='ARCHIVE_READBACK_PASS'
    assert manifest['bound_source_inputs']==123 and manifest['bound_source_bytes']==1492003
    assert len(raw)==manifest['archive']['bytes']==10957144
    assert sha(raw)==manifest['archive']['sha256']=='6e32d8991b58a318c18d0a3be6d4fb31abf70b10bb79ef5362694d5459ebb1b2'
    assert archive.stat().st_mode&0o777==manifest['archive']['mode']
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
    assert manifest['qualified_campaign_c_compilations']==manifest['separate_generation3_reference_preflight_c_compilations']==2
    assert manifest['qualified_campaign_gcc_driver_processes']==manifest['separate_generation3_successful_preflight_gcc_driver_processes']==7
    assert manifest['total_retained_c_compile_attempts']==5 and manifest['actual_c_compile_failures']==1
    assert manifest['historical_failed_c_compile_attempts']==1 and manifest['historical_failed_preflight_gcc_driver_processes']==6
    assert manifest['total_retained_gcc_driver_processes']==20
    assert manifest['first_complete_final_harness_identity_generation']==4 and manifest['historical_preflight_generation']==3
    assert manifest['historical_completed_preflights_rerun'] is manifest['historical_reports_rewritten'] is False
    assert manifest['reconstructed_document_prior_final_digest_available'] is False
    assert manifest['recovered_native_draft_exact_prior_digest'] is True
    assert manifest['native_ilp32_abi_executed'] is False
    assert manifest['original_2668_byte_hia_unchanged'] is manifest['original_15362_labels_order_and_repeated_stimuli_preserved'] is True
    assert manifest['all_qualified_inputs_unchanged_after_first_native_build'] is True
    assert manifest['preliminary_reference_is_campaign_proof'] is manifest['independent_preflight_is_native_qualification'] is False
    assert all(manifest[key]==0 for key in ('new_compiler_calls','new_subject_calls','new_original_c_calls',
        'new_guest_executions','new_decoder_processes','new_library_loads'))
    assert manifest['retention_execution_guard']['rejected_attempts']==[]
    assert manifest['full_linux_acceptance']=='HOLD' and manifest['default_runtime_adopted'] is False
    assert manifest['fresh_location_restoration_tested'] is manifest['self_contained_restoration'] is False
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    named_files={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    prepared=roots['reader-preparation-r2'];current=roots['independent-observations']
    assert document(prepared/'process.json')['exit']==0 and (prepared/'stderr.txt').read_bytes()==b''
    preflight=document(prepared/'report.json')
    assert preflight['status']=='PASS_READER_PREPARATION_ONLY' and preflight['planned_HIA_calls']==preflight['planned_original_C_calls']==15370
    assert preflight['subject_modules']==9 and preflight['source_inputs_reviewed']==123 and preflight['actual_observations_read'] is False
    assert preflight['rejected_execution_attempts']==[]
    assert all(preflight[key]==0 for key in ('new_HIA_calls','new_original_C_calls','new_decoder_calls','new_compiler_calls','new_library_loads'))
    assert {p.name for p in current.iterdir()}=={'reader.py','driver.py','command.txt','stdout.txt','stderr.txt','report.json'}
    assert (prepared/'reader.py').read_bytes()==(current/'reader.py').read_bytes()
    assert (current/'stderr.txt').read_bytes()==b'' and document(current/'command.txt')['exit_code']==0
    saved=document(current/'report.json');assert saved['status']=='PASS' and saved['counts']==receipt['counts']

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
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==1642
    assert logical_bytes==manifest['logical_bytes']==56157450
    receipt['archive']=dict(path=str(archive),bytes=len(raw),sha256=sha(raw),members=len(names),logical_bytes=logical_bytes,
        exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons)
    receipt['separately_retained_generation3_preflight_C_compilations']=2
    receipt['total_retained_C_compile_attempts']=5
    receipt['total_retained_C_compile_completions']=4
    receipt['total_retained_C_compile_failures']=1
    receipt['total_retained_GCC_driver_processes']=20
    receipt['preliminary_reference_is_campaign_proof']=False
    receipt['historical_reports_modified']=False
    receipt['first_complete_final_harness_identity_generation']=4
    receipt['historical_preflight_generation']=3
    receipt['successful_reader_preparation']=identity(prepared/'report.json')
    receipt['successful_independent_observation_report']=identity(current/'report.json')



def main():
    assert len(sys.argv)==6,'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root,build_path,native_path,replay_path,destination=[Path(value).resolve() for value in sys.argv[1:]]
    assert destination.is_dir()
    receipt=saved_readback(root,build_path,native_path,replay_path)
    receipt['preparations']=preparation_readback(root,Path('/tmp/heptakernel-0095-native-work-3'),
        Path('/tmp/heptakernel-0095-native-work-4/int-sqrt-v2-reader-preparation-r1'))
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['reader']=identity(__file__)
    receipt['command']=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        *map(str,(root,build_path,native_path,replay_path,destination))]
    output=destination/'independent-readback.json';assert not output.exists()
    output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=receipt['counts'],archive_members=receipt['archive']['members'],
        archive_sha256=receipt['archive']['sha256'],receipt=str(output)),sort_keys=True))


if __name__=='__main__':main()
