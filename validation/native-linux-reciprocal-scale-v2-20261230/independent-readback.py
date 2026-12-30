#!/usr/bin/env python3
"""Independently read saved scalar reciprocal_scale observations; no target execution."""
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
    assert exported == {C_EXPORT}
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


HIA_EXPORT='native_linux_reciprocal_scale_v1'
C_EXPORT='oracle_reciprocal_scale'
SCHEMA='heptakernel.linux-reciprocal-scale-native.v2'
LEGACY_PINS={
 'src/linux_reciprocal_scale_v1.hepta':(527,'05e254a49637f1eb7ac9e7182d61966a12040f3743bb66014935face63c9c14c'),
 'tools/author_linux_reciprocal_scale_v1.py':(21351,'2c41128463a1e89e802cc3fd912a6fa65b5b2e75313436a405bdd40a7fe3035b'),
 'tests/linux_reciprocal_scale_v1_cases.py':(3046,'8041f3a1f03b4e2ae9e34f16b9c124841ac5254f41cadd3dd41f1c99b2616343'),
 'tests/linux_reciprocal_scale_native_cases.py':(14439,'ba8a59cf7be456b2eaa6830a1717aa97eb09cbcaf6b53d9080068e212199c3bf'),
 'tests/linux_reciprocal_scale_v1_reference.py':(1460,'dfef72bbf6fc74896fe6a4b85820b3808a604453e96cc858d392ba85aa57dcff'),
}
WRONG_VALUES={
 'left-not-normalized':4294967295,'right-not-normalized':4294967295,'shift31':8589934588,
 'shift33':2147483647,'return-low32':1,'add-instead-of-multiply':1,'product-wrap32':0,
 'result-high-bit-dropped':2147483646,
}
OBSERVATION_KEYS=('hia_calls','original_c_calls','correct_calls','incorrect_calls','high_left_carrier_calls',
 'high_right_carrier_calls','normalized_zero_left_calls','normalized_zero_right_calls','zero_endpoint_calls',
 'hia_zero_returns','original_c_zero_returns','hia_high_bit_returns','original_c_high_bit_returns','hia_returns_above_u32')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def independent_value(left,right):
    assert all(type(value) is int and 0<=value<=MASK for value in (left,right))
    a=divmod(left,4294967296)[1];b=divmod(right,4294967296)[1]
    return (a*b)//4294967296


def independent_model(case):
    assert type(case) is dict and set(case)=={'id','entry','left','right'}
    assert type(case['id']) is str and case['id'] and case['entry']==HIA_EXPORT
    left,right=case['left'],case['right'];value=independent_value(left,right)
    return dict(return_u64=value,original_c_args=[left%4294967296,right%4294967296],original_c_return_u32=value)


def corpus(root):
    for name,(length,checksum) in LEGACY_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    sys.path.insert(0,str(root/'tests'))
    import linux_reciprocal_scale_native_cases as original
    import linux_reciprocal_scale_v2_cases as catalog
    originals=list(original.selected_cases());adapted=list(catalog.cases())
    assert len(originals)==len(adapted)==len({r['id'] for r in adapted})==8097
    mapped=[]
    for old in originals:
        assert old['entry']==HIA_EXPORT and old['output_index'] is None and len(old['args'])==2
        mapped.append(dict(id=old['id'],entry=old['entry'],left=old['args'][0],right=old['args'][1]))
    assert canonical(mapped)==canonical(adapted)
    source=(root/'src/linux_reciprocal_scale_v1.hepta').read_text()
    variants=list(catalog.variants(source))
    assert len(variants)==len({text for _,text,_ in variants})==8 and [name for name,_,_ in variants]==list(WRONG_VALUES)
    for row in adapted:assert canonical(catalog.model(row))==canonical(independent_model(row))
    plans=[dict(group='ordinary',variant='correct',case=row) for row in mapped]
    for name,changed,witness in variants:
        assert changed!=source and changed.count('\nfn ')==changed.count('\nblock ')==1
        assert changed.count('  ret(result)\n')==1
        expected=independent_model(witness);expected['return_u64']=WRONG_VALUES[name]
        assert canonical(catalog.incorrect_outcome(name,witness))==canonical(expected)
        assert expected['return_u64']!=independent_value(witness['left'],witness['right'])
        plans.append(dict(group='incorrect',variant=name,case=witness))
    raw_pairs={(row['left'],row['right']) for row in mapped}
    normalized={(row['left']%4294967296,row['right']%4294967296) for row in mapped}
    binding=dict(original_source=identity(catalog.original.__file__),original_rows=8097,unique_labels=8097,
        original_complete_rows_sha256=sha(canonical(originals)),adapted_complete_rows_sha256=sha(canonical(mapped)),
        unique_raw_pairs=len(raw_pairs),repeated_raw_pair_rows=8097-len(raw_pairs),
        unique_normalized_pairs=len(normalized),repeated_normalized_pair_rows=8097-len(normalized),
        labels_order_and_repeated_stimuli_preserved=True,memory_arguments=0,retained_mutable_state=0)
    assert binding['repeated_raw_pair_rows']>0 and binding['repeated_normalized_pair_rows']>0
    return plans,binding,{'correct':source,**{name:text for name,text,_ in variants}}

def check_reference(reference,root):
    assert reference['schema']=='heptakernel.linux-reciprocal-scale-reference.v2'
    assert reference['status']=='BUILT' and reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==59 and reference['source_preflight']['file_count']==9
    check_sources(reference,root,'inputs');check_artifacts(reference)
    configuration=reference['configuration']
    lock=document(root/'compatibility/native-linux-reciprocal-scale-v2-linux-source-lock.json')
    assert configuration==dict(**lock['profile'],original_definitions=1,unchanged_regions=5,
        original_selected_bytes=214,original_definition_bytes=100,
        strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow')
    assert reference['signatures']=={C_EXPORT:dict(result='unsigned-int32',parameters=['unsigned-int32','unsigned-int32'])}
    assert reference['exports']==[C_EXPORT]
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==root/'compatibility/native-linux-reciprocal-scale-v2-linux-source-lock.json'
    assert preflight['lock']['sha256']=='7dd3d73280a6663566fb37f9527fb58672087e7dfcbd7e0451cdf082f32d25a2'
    assert preflight['repository']=='torvalds/linux'
    assert len(preflight['files'])==9 and len(preflight['source_locks'])==1
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit=bound(reference['source']).read_bytes();assert len(reference['regions'])==5
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==214
    assert [(r['name'],r['bytes']) for r in reference['regions']]==[('__u32',28),('__u64_gnu',48),('u32',19),('u64',19),('reciprocal_scale',100)]
    assert reference['regions'][-1]['sha256']=='740622a99d0b9c4337eaf078248f7458f15242a515e5f1abf2cdbbb5c55f9369'
    assert b'u32 oracle_reciprocal_scale(u32 val, u32 ep_ro)\n{\n    return reciprocal_scale(val, ep_ro);\n}' in unit
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'reciprocal-scale-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    bound(reference['compiler'])
    for row in reference['toolchain'].values():bound(row)
    for row in reference['commands']:
        assert row['exit']==0 and row['error'] is None and row['process_group_stopped'] is True
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if row['compilation']:
            assert all(flag in row['argv'] for flag in ('-std=gnu11','-O2','-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN',
                '-U__CHECKER__','-U__ASSEMBLY__','-U__ASSEMBLER__',
                '-fno-strict-aliasing','-fno-strict-overflow','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert sum(row['compilation'] for row in reference['commands'])==2
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes();check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))




def observation_counts(case,correct,hia,original,variant):
    left,right=correct['original_c_args']
    return dict(hia_calls=1,original_c_calls=1,correct_calls=int(variant=='correct'),incorrect_calls=int(variant!='correct'),
        high_left_carrier_calls=int(case['left']>U32),high_right_carrier_calls=int(case['right']>U32),
        normalized_zero_left_calls=int(left==0),normalized_zero_right_calls=int(right==0),zero_endpoint_calls=int(left==0 or right==0),
        hia_zero_returns=int(hia==0),original_c_zero_returns=int(original==0),hia_high_bit_returns=int(hia>=2147483648),
        original_c_high_bit_returns=int(original>=2147483648),hia_returns_above_u32=int(hia>U32))


def check_row(row,spec,index,bindings):
    assert type(row) is dict and set(row)=={'index','spec','hia','original_c'}
    assert type(row['index']) is int and row['index']==index and canonical(row['spec'])==canonical(spec)
    case=spec['case'];correct=independent_model(case);wrong=spec['variant']!='correct'
    wanted=WRONG_VALUES[spec['variant']] if wrong else correct['return_u64']
    for side in ('hia','original_c'):
        observed=row[side];is_c=side=='original_c';limit=U32 if is_c else MASK
        assert type(observed) is dict and set(observed)=={'entry','argv','value','library_before','library_after'}
        assert observed['entry']==(C_EXPORT if is_c else HIA_EXPORT)
        argv=correct['original_c_args'] if is_c else [case['left'],case['right']]
        assert type(observed['argv']) is list and len(observed['argv'])==2
        assert all(type(word) is int and 0<=word<=limit for word in observed['argv']) and observed['argv']==argv
        assert type(observed['value']) is int and 0<=observed['value']<=limit
        assert observed['value']==(correct['original_c_return_u32'] if is_c else wanted)
        expected=bindings['original_c' if is_c else spec['variant']]
        assert observed['library_before']==observed['library_after']==expected
    if not wrong:assert row['hia']['value']==row['original_c']['value']<=4294967294
    else:assert row['hia']['value']!=row['original_c']['value']
    return correct


def check_events(events,row,side):
    attempt,result=strict(next(events)),strict(next(events));call=row[side]
    bound_value=U32 if side=='original_c' else MASK
    assert type(attempt['index']) is type(result['index']) is int
    assert type(attempt['argv']) is list and len(attempt['argv'])==2
    assert all(type(value) is int and 0<=value<=bound_value for value in attempt['argv'])
    assert type(result['value']) is int and 0<=result['value']<=bound_value
    assert attempt==dict(index=row['index'],side=side,entry=call['entry'],event='attempt',argv=call['argv'])
    assert result==dict(index=row['index'],side=side,entry=call['entry'],event='return',value=call['value'])



def inspect_part(path,plans,bindings,corpus_binding):
    report=document(path);output=Path(report['output'])
    assert Path(path)==output/'report.json' and report['status']=='PASS' and report['schema']==SCHEMA+'.part'
    assert report['isolation']=='separate-scalar-worker' and type(report['worker_pid']) is int and report['worker_pid']>0
    assert report['corpus']==corpus_binding and report['complete_loaded_file_and_text_checked_each_call'] is True
    assert bound(report['observations'])==output/'observations.jsonl.gz' and bound(report['events'])==output/'events.jsonl'
    counts=Counter();variants=Counter();wrong=[];raw_pairs=set();normalized_pairs=set();labels=[];actual_cases=[]
    limits={side:[None,None] for side in ('hia','original_c')}
    with gzip.open(output/'observations.jsonl.gz','rt') as journal,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(plans):
            row=strict(next(journal));correct=check_row(row,spec,index,bindings);case=spec['case']
            for side in ('hia','original_c'):
                check_events(events,row,side);value=row[side]['value']
                limits[side][0]=value if limits[side][0] is None else min(limits[side][0],value)
                limits[side][1]=value if limits[side][1] is None else max(limits[side][1],value)
            counts.update(observation_counts(case,correct,row['hia']['value'],row['original_c']['value'],spec['variant']))
            counts['ffi_events']+=4;counts['group/'+spec['group']]+=1;variants[spec['variant']]+=1
            if spec['variant']=='correct':
                labels.append(case['id']);actual_cases.append(case)
                raw_pairs.add((case['left'],case['right']));normalized_pairs.add(tuple(correct['original_c_args']))
            else:
                wrong.append(dict(variant=spec['variant'],id=case['id'],hia_argv=row['hia']['argv'],original_c_argv=row['original_c']['argv'],
                    actual_hia_return=row['hia']['value'],actual_original_c_return=row['original_c']['value'],
                    independent_literal=WRONG_VALUES[spec['variant']]))
        assert journal.read()=='' and events.read()==''
    assert len(labels)==len(set(labels))==8097
    assert sha(canonical(actual_cases))==corpus_binding['adapted_complete_rows_sha256']
    assert len(raw_pairs)==corpus_binding['unique_raw_pairs'] and len(normalized_pairs)==corpus_binding['unique_normalized_pairs']
    assert variants==Counter({'correct':8097,**{name:1 for name in WRONG_VALUES}})
    assert counts['hia_calls']==counts['original_c_calls']==8105 and counts['ffi_events']==32420
    assert counts['correct_calls']==8097 and counts['incorrect_calls']==8 and counts['hia_returns_above_u32']==1
    assert limits==dict(hia=[0,8589934588],original_c=[0,4294967294])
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
        scalar_ranges=limits,actual_compiled_incorrect_variants=wrong,worker_pid=report['worker_pid'],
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
    exports={HIA_EXPORT:dict(effects=8,parameters=[1,1])}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for entry in item['artifacts'].values():bound(entry)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']==exports and set(item['stack'])=={HIA_EXPORT}
        assert bound(item['source']).read_bytes()==variants[name].encode()
    assert len({row['file_sha256'] for row in bindings.values()})==9
    assert bound(details['correct']['source'])==root/'src/linux_reciprocal_scale_v1.hepta'
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    assert document(public['lock']['path'])['public_parameters']==(
        '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
    assert public['exports']=={HIA_EXPORT:dict(parameters=[1,1],physical_widths=[1,1],physical_words=2)}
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

REVIEW_PINS={
 'tests/test_linux_reciprocal_scale_v2_native.py':(46038,'5a074750d7b600c5941f7ae380fe3ac9b386d5809b97eef7141fbb471ba2a527'),
 'docs/native-linux-reciprocal-scale-v2.md':(14261,'a1e69e9e3540d76e2acb836716709ff184cdc63c3f09a9e35dcc234960e4e3ce'),
 '.github/workflows/native-linux-reciprocal-scale-v2.yml':(17801,'f057df52dce5f3c4cff0ffc60a672c03d1df17cadbe854ffe250fff3573823ba'),
}
CONTROL_NAMES=(
 'row-index','row-index-boolean','original-label','repeated-stimulus-label','variant-identity','missing-hia-call','missing-c-call',
 'hia-left','hia-right','hia-wide-left','hia-wide-right','c-left-normalization','c-right-normalization',
 'hia-argument-order','c-argument-order','hia-extra-argument','c-extra-argument','hia-value','c-value',
 'hia-bool-value','c-bool-value','c-signed-result','c-high-bit-dropped','c-result-exceeds-u32','wrong-hia-u32-narrowed',
 'hia-negative-value','complete-text-hash','complete-file-hash','wrong-subject-library','c-library-substitution',
 'event-hia-high-left','event-c-nonnormalized-left','event-hia-boolean-value','event-c-boolean-value','event-entry',
 'event-index-boolean','event-argument-boolean','event-missing-return','event-extra-field','event-wrong-hia-narrowed')


def saved_readback(root,build_path,native_path,replay_path):
    for name,(length,checksum) in REVIEW_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    plans,corpus_binding,variants=corpus(root)
    build,details,bindings,stacks,compiler_events=inspect_build(root,build_path,variants)
    assert len(build['source_inputs'])==113 and sum(r['bytes'] for r in build['source_inputs'].values())==1353001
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
    assert all(runtime[key]==8 for key in ('pointer_bytes','size_t_bytes','ulong_bytes'))
    assert runtime['int_bytes']==runtime['uint32_bytes']==4
    assert set(part['libraries'])==set(details)|{'original_c'}
    for name,library in part['libraries'].items():
        assert set(library)=={'file','sealed_path','text_base','binding','exports'}
        assert library['binding']==bindings[name]
        assert library['sealed_path'].startswith('/proc/self/fd/') and library['sealed_path'].rsplit('/',1)[1].isdigit()
        assert type(library['text_base']) is int and 0<library['text_base']<1<<64
        assert library['file']==(reference['library'] if name=='original_c' else details[name]['library'])
        assert library['exports']==[C_EXPORT if name=='original_c' else HIA_EXPORT]
    result=inspect_part(path,plans,bindings,corpus_binding);counts=result['counts']
    saved=replay['worker'];assert saved['status']=='PASS'
    assert saved['counts']=={key:counts[key] for key in OBSERVATION_KEYS}
    assert saved['variant_calls']==result['variants'] and saved['actual_return_limits']==result['scalar_ranges']
    assert saved['corpus']==native['corpus']==replay['corpus']==corpus_binding
    assert saved['saved_observation_controls']==list(CONTROL_NAMES) and len(CONTROL_NAMES)==40


    for side in ('hia','original_c'):
        for suffix in ('calls','attempts','returns'):
            assert type(native[side+'_'+suffix]) is int and native[side+'_'+suffix]==8105
    for key in OBSERVATION_KEYS:assert type(native[key]) is int and native[key]==counts[key]
    assert type(native['subject_library_loads']) is int and native['subject_library_loads']==9
    assert type(native['original_c_library_loads']) is int and native['original_c_library_loads']==1
    assert native['original_c_compilations']==reference['original_c_compilations']==2
    for key in ('new_hia_compilers','new_native_gate_calls','guest_executions','memory_arguments','memory_outputs','retained_mutable_state'):
        assert type(native[key]) is int and native[key]==0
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
    assert terminal==dict(schema=SCHEMA+'.part',status='PASS',hia_calls=8105,original_c_calls=8105)
    assert process['argv']==[str(runtime_python),'-I','-S','-B',str(root/'tests/test_linux_reciprocal_scale_v2_native.py'),
        '--worker',str(build_path),'--reference-report',str(reference_path),'--output',str(path.parent)]
    for row in (replay,saved):
        assert all(type(row[key]) is int and row[key]==0 for key in
                   ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'))
        assert row['memory_arguments']==row['retained_mutable_state']==0
    assert replay['replayed_hia_calls']==replay['replayed_original_c_calls']==8105
    assert replay['hia_build_processes']==27 and replay['default_runtime_adopted'] is False and replay['full_linux_acceptance']=='HOLD'
    decodes=inspect_decoder_audit(replay,details)
    assert not denied
    return dict(schema='heptakernel.reciprocal-scale-native-independent-readback.v2',status='PASS',generation=3,
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=113,reference_source_inputs=59,complete_original_C_files=9,unchanged_original_C_regions=5,
        original_C_selected_bytes=214,original_C_function_bytes=100,original_C_functions=1,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=counts,worker=result,
        original_labeled_rows=8097,actual_compiled_incorrect_variants=result['actual_compiled_incorrect_variants'],
        preserved_legacy_source_pins={name:dict(bytes=length,sha256=checksum) for name,(length,checksum) in LEGACY_PINS.items()},
        actual_C_abi=dict(parameters=['uint32','uint32'],result='uint32'),actual_HIA_abi=dict(parameters=['uint64','uint64'],result='uint64'),
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,protected_memory_campaign=False,
        stack_required_bytes=stacks,public_abi=build['public_abi'],observed_compiler_attempts=compiler_events,
        replay_static_decoders=decodes,replay_rejected_attempts=0,saved_observation_controls=list(CONTROL_NAMES),
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)



def preparation_readback(root):
    base=Path('/home/agent');prefix='heptakernel-0095-reciprocal-scale-v2-'
    reference_path=base/(prefix+'reference-r1/report.json')
    reference=document(reference_path);check_reference(reference,root)
    preflight=base/(prefix+'reference-preflight-r1')
    report=document(preflight/'report.json');audit=document(preflight/'verify-receipt.json')
    assert report['status']=='PASS_REFERENCE_PREFLIGHT_ONLY' and report['reference_tests']==10
    assert report['separate_original_C_compilations']==2 and report['native_qualification'] is False
    assert report['new_HIA_compiler_processes']==report['original_C_target_calls']==report['HIA_target_calls']==0
    assert audit['status']=='PASS_FILE_ONLY_REFERENCE_VERIFICATION' and audit['reference_report']==identity(reference_path)
    assert audit['rejected_attempts']==[]
    assert audit['new_compilers']==audit['new_static_decoders']==audit['new_library_loads']==audit['new_target_calls']==0
    assert report['verify_receipt']==audit
    for row in report['commands']:
        assert row['exit']==0 and row['elapsed_seconds']>=0
        for name in ('stdout','stderr'):assert (preflight/(row['label']+'.'+name)).is_file()
    model_path=base/(prefix+'cases-preflight-r1/report.json');model=document(model_path)
    assert model['status']=='PASS_MODEL_ONLY' and model['model_tests']==12 and model['python_hash_seed_subprocesses']==2
    assert model['planned_hia_calls']==model['planned_c_calls']==8105
    assert model['catalog_counts']==dict(ordinary=8097,wrong=8) and model['model_extra_upper_byte_pairs']==65536
    plans,corpus_binding,variants=corpus(root)
    groups=dict(ordinary=[s['case'] for s in plans if s['variant']=='correct'],wrong=[s['case'] for s in plans if s['variant']!='correct'])
    assert model['catalog_sha256']==sha(canonical(groups))
    assert model['catalog_file_sha256']==sha((root/'tests/linux_reciprocal_scale_v2_cases.py').read_bytes())
    assert model['catalog_sha256_scope']=='Canonical sorted-key JSON of complete ordinary rows and incorrect subject witness rows; not a Python source digest'
    source_manifest=document(model_path.parent/'source-manifest.json');assert len(source_manifest)==32
    for name,row in source_manifest.items():
        path=root/name;raw=path.read_bytes();saved=model_path.parent/'source-inputs'/name
        assert row==dict(bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)
        assert saved.read_bytes()==raw and saved.stat().st_mode&0o777==row['mode']
    assert model['preserved_existing_hia_source'] is True
    assert model['hia_subject_calls']==model['original_c_target_calls']==model['subject_compiler_processes']==model['shared_library_loads']==0
    checkpoint_path=Path('/workspace/scratch/0095a5ad5451/heptakernel-recovery/fd-reciprocal-scale-v2-source-r2.tar.gz')
    raw=checkpoint_path.read_bytes()
    assert len(raw)==238975 and sha(raw)=='01e29cc23fcf8d5edac4c490fc9191cb754312bbf4c6b02007b3e6b9ddd524b4'
    history=Path('/tmp/heptakernel-0095-native-work-3/history-generation2/reciprocal-scale-v2')
    mapping={'source':root,'source-preparation':history/'source-preparation',
        'reference-build':reference_path.parent,'reference-preflight':preflight,'cases-preflight':model_path.parent}
    with tarfile.open(checkpoint_path,'r:gz') as archive:
        members=archive.getmembers()
        assert len(members)==len({m.name for m in members})==139 and sum(m.size for m in members)==993422
        for member in members:
            assert member.isfile();parts=Path(member.name).parts
            assert len(parts)>1 and parts[0] in mapping and '..' not in parts and not Path(member.name).is_absolute()
            live=mapping[parts[0]].joinpath(*parts[1:])
            assert archive.extractfile(member).read()==live.read_bytes()
            assert member.mode==live.stat().st_mode&0o777
    foundation=Path('/tmp/heptakernel-0095-native-work-3/reciprocal-scale-v2-reader-preparation-r1')
    initial=document(foundation/'foundation-report.json');process=document(foundation/'foundation-process.json')
    assert process['exit_code']==0 and initial['status']=='PASS_FILE_AND_MODEL_ONLY' and initial['complete_saved_reader'] is False
    assert bound(initial['reader'])==foundation/'reader.py'
    assert initial['models_checked']==8105 and initial['synthetic_row_accepts']==4 and len(initial['synthetic_row_rejections'])==7
    assert initial['corpus']==corpus_binding and initial['preserved_reference_report']==identity(reference_path)
    assert initial['new_HIA_calls']==initial['new_original_C_calls']==initial['new_compilers']==initial['new_decoders']==initial['new_library_loads']==0
    assert initial['rejected_execution_attempts']==[] and (foundation/'foundation.stderr').read_bytes()==b''
    assert not denied
    return dict(separate_preliminary_reference=identity(reference_path),separate_preliminary_C_compilations=2,
        preliminary_reference_is_campaign_proof=False,reference_test_preflight=identity(preflight/'report.json'),
        preliminary_file_only_audit=identity(preflight/'verify-receipt.json'),model_only_preflight=identity(model_path),
        reader_foundation_preflight=identity(foundation/'foundation-report.json'),generation2_checkpoint=identity(checkpoint_path),
        generation2_checkpoint_members=139,generation2_checkpoint_logical_bytes=993422,
        checkpoint_recovery_live_mapping={name:str(path) for name,path in mapping.items()},
        checkpoint_recovery_reports_modified=False,reference_source_preparation_compiler_failures=0,
        reference_library_preflight_scope='Expected file/text bytes and required seal mask only; no loaded sealing or target call observed during preflight.')




def archive_readback(root,destination,receipt):
    assert sha((destination/'manifest.json').read_bytes())=='2c9542531c1ec1f3dfa18514360646afb4d135cb55768077bcc3f1941bcb3b8b'
    manifest=document(destination/'manifest.json');archive=destination/'raw-evidence.tar.xz';raw=archive.read_bytes()
    assert manifest['schema']=='heptakernel.reciprocal-scale-v2-native-retention.v1' and manifest['status']=='ARCHIVE_READBACK_PASS'
    assert manifest['bound_source_inputs']==113 and manifest['bound_source_bytes']==1353001
    assert len(raw)==manifest['archive']['bytes']==9246752
    assert sha(raw)==manifest['archive']['sha256']=='3980b5e2cdb16efc69ec71cb110fd40dcd9be069c68d7eed960bf32e3a480f07'
    assert archive.stat().st_mode&0o777==manifest['archive']['mode']
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
    assert manifest['qualified_campaign_c_compilations']==manifest['separate_generation2_reference_preflight_c_compilations']==2
    assert manifest['qualified_campaign_gcc_driver_processes']==manifest['separate_generation2_preflight_gcc_driver_processes']==7
    assert manifest['total_retained_c_compile_attempts']==4 and manifest['actual_c_compile_failures']==0
    assert manifest['first_complete_final_harness_identity_generation']==3 and manifest['historical_preflight_generation']==2
    assert manifest['historical_completed_preflights_rerun'] is manifest['historical_reports_rewritten'] is False
    assert manifest['reconstructed_draft_prior_final_digest_available'] is False
    assert manifest['original_527_byte_hia_unchanged'] is manifest['original_8097_labels_order_and_repeated_stimuli_preserved'] is True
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
    assert document(prepared/'process.json')['exit_code']==0 and (prepared/'stderr.txt').read_bytes()==b''
    preflight=document(prepared/'report.json')
    assert preflight['status']=='PASS_READER_PREPARATION_ONLY' and preflight['planned_HIA_calls']==preflight['planned_original_C_calls']==8105
    assert preflight['subject_modules']==9 and preflight['source_inputs_reviewed']==113 and preflight['actual_observations_read'] is False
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
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==1427
    assert logical_bytes==manifest['logical_bytes']==46007811
    receipt['archive']=dict(path=str(archive),bytes=len(raw),sha256=sha(raw),members=len(names),logical_bytes=logical_bytes,
        exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons)
    receipt['separately_retained_generation2_preflight_C_compilations']=2
    receipt['total_retained_C_compile_attempts']=4
    receipt['preliminary_reference_is_campaign_proof']=False
    receipt['historical_reports_modified']=False
    receipt['first_complete_final_harness_identity_generation']=3
    receipt['historical_preflight_generation']=2
    receipt['successful_reader_preparation']=identity(prepared/'report.json')
    receipt['successful_independent_observation_report']=identity(current/'report.json')


def main():
    assert len(sys.argv)==6,'Expected ROOT BUILD_REPORT NATIVE_REPORT REPLAY_REPORT DESTINATION'
    root,build_path,native_path,replay_path,destination=[Path(value).resolve() for value in sys.argv[1:]]
    assert destination.is_dir()
    receipt=saved_readback(root,build_path,native_path,replay_path)
    receipt['preparations']=preparation_readback(root)
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['reader']=identity(__file__)
    receipt['command']=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        *map(str,(root,build_path,native_path,replay_path,destination))]
    output=destination/'independent-readback.json';assert not output.exists()
    output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',counts=receipt['counts'],archive_members=receipt['archive']['members'],receipt=str(output)),sort_keys=True))


if __name__=='__main__':main()
