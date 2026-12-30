#!/usr/bin/env python3
"""Independently read saved scalar gcd observations; no target execution."""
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



WIDTHS={f'native_linux_gcd{width}_v1':width for width in (32,64)}
HIA_EXPORTS=tuple(WIDTHS)
C_EXPORTS={entry:'oracle_gcd'+str(width) for entry,width in WIDTHS.items()}
C_SIGNATURES={name:dict(parameters=['unsigned-long64','unsigned-long64'],result='unsigned-long64') for name in C_EXPORTS.values()}
EXPECTED_COUNTS=dict(zip(HIA_EXPORTS,(7216,7664)))
SCHEMA='heptakernel.linux-gcd-native.v2'
LEGACY_PINS={'src/linux_gcd_v1.hepta': (6487, '0cc3571a4d6618efb7d39ee5e3bbaa39db27717b18a4a69040c22fab0974a442'), 'tools/author_linux_gcd_v1.py': (36719, '0a727639fb8fd515884f75b4518e9c893a4df8d33a68918b5fff42149050b84e'), 'tests/linux_gcd_v1_cases.py': (4017, '915a8397e67573370fe4cb23940c787eadbed34a5649b7c8934d8fdf7bdc4a23'), 'tests/linux_gcd_native_cases.py': (20132, '014d4c1efd222d02841af680a5886f9739b976cf752b7caae0256cdfe8f3bcbe'), 'tests/linux_gcd_v1_reference.py': (865, '3c359444c8919fed7bc3ed22d56f36635030ad47317cb3451cd0d2d80e2fb7c5'), 'tests/test_linux_gcd_v1.py': (52143, 'acb8f9b3dfd4de53b36684ffc30f48733d972e7f60627cc026dd728d85454dea'), 'tests/linux_gcd_v1_text.py': (15075, 'cc3fcc925575018b3050d97be4a972217a752ddadf7a1745f87539692219bb43')}
WRONG_VALUES={'gcd32-normalize-left-add': 4294967295, 'gcd32-normalize-right-add': 4294967295, 'gcd32-zero-word-mask': 0, 'gcd32-union-and': 0, 'gcd32-lost-left-zero-return': 0, 'gcd32-lost-right-zero-return': 0, 'gcd32-lost-common-power': 1, 'gcd32-wrong-right-early-comparison': 1, 'gcd32-wrong-left-early-comparison': 1, 'gcd32-premature-equal-return': 9, 'gcd32-bypassed-ordered-descent': 9, 'gcd32-correction-or': 1, 'gcd32-right-shift-two': 1, 'gcd32-final-shift-two': 1, 'gcd32-other-word-width': 4294967296, 'gcd32-reversed-correction-test': 1, 'gcd64-normalize-left-add': 18446744073709551615, 'gcd64-normalize-right-add': 18446744073709551615, 'gcd64-zero-word-mask': 0, 'gcd64-union-and': 0, 'gcd64-lost-left-zero-return': 0, 'gcd64-lost-right-zero-return': 0, 'gcd64-lost-common-power': 1, 'gcd64-wrong-right-early-comparison': 1, 'gcd64-wrong-left-early-comparison': 1, 'gcd64-premature-equal-return': 9, 'gcd64-bypassed-ordered-descent': 9, 'gcd64-correction-or': 1, 'gcd64-right-shift-two': 1, 'gcd64-final-shift-two': 1, 'gcd64-other-word-width': 0, 'gcd64-reversed-correction-test': 1, 'gcd64-return-plus-u32-limit': 4294967296}
FOUNDATION_PINS={'tools/author_linux_gcd_v2.py': (4810, 'f82468cdf1ceccccfb5168bf9de50bd842a44137fe2647a983e1f8f7dd44d015'), 'tests/linux_gcd_v2_cases.py': (10262, '863f6eb6b32b8b0ec7116ee3a8f70f9a3eb462287ebedf8327acef6063883335'), 'compatibility/native-linux-gcd-v2-abi.json': (3018, '4c769c425c291558cce8f0f21ce6035d3aabb1ce11db5b2dfa2b9ecb2ae0d993'), 'tests/linux_gcd_v2_reference.py': (18793, '983d23dbd6658e6d949398fa60582d9a2bd9f6231161558b2f91ffb54011dd81'), 'tests/test_linux_gcd_v2_reference.py': (11528, 'dd7c59e347d48557c144a5145bbe0cd8d8fa7bd47ec5425e2cb38c027adf23d6'), 'compatibility/native-linux-gcd-v2-linux-source-lock.json': (14215, '502c452dd89c47e7226d3ee70e1fd11feec327ec5080ed37e298c074a4be379d'), 'tests/test_linux_gcd_v2_cases.py': (22748, 'f3c4937d1d792219cf95fda860edd9db931ecc3109cfc425a5f81d61d220d49b')}

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def independent_model(case):
    assert type(case) is dict and set(case)=={'id','entry','left','right'}
    assert type(case['id']) is str and case['id'] and type(case['entry']) is str and case['entry'] in HIA_EXPORTS
    assert all(type(case[key]) is int and 0<=case[key]<=MASK for key in ('left','right'))
    modulus=1<<WIDTHS[case['entry']];args=[case['left']%modulus,case['right']%modulus]
    value=math.gcd(*args)
    return dict(return_u64=value,original_c_args=args,original_c_return=value,original_c_return_type='unsigned long')

PRUNED_VARIANTS={'gcd32-bypassed-ordered-descent','gcd64-bypassed-ordered-descent'}

def independent_adaptations(source,variants,catalog):
    def fn(text,entry):
        start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+5
        return text[start:end]
    def graph(text,entry):
        body=fn(text,entry);matches=list(re.finditer(r'(?m)^block (\w+)\(',body))
        assert matches and len({m[1] for m in matches})==len(matches)
        header=body[:matches[0].start()];blocks={};edges={}
        for index,match in enumerate(matches):
            name=match[1];chunk=body[match.start():matches[index+1].start() if index+1<len(matches) else len(body)]
            transfers=re.findall(r'(?m)^  (?:jump|branch) ([^\n]+)$',chunk)
            returns=re.findall(r'(?m)^  ret\([^\n]*\)$',chunk)
            assert len(transfers)+len(returns)==1
            blocks[name]=chunk;edges[name]=set(re.findall(r'(\w+)\(',transfers[0])) if transfers else set()
        assert all(target in blocks for values in edges.values() for target in values)
        seen=set();pending=['start']
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);pending.extend(edges[name]-seen)
        return header,blocks,edges,seen
    originals=list(catalog.historical_variants(source));assert len(originals)==33
    result={}
    for (name,before,witness),(native_name,after,native_witness) in zip(originals,variants,strict=True):
        assert name==native_name and witness==native_witness
        entry=witness['entry'];width,left,right,old,new,wrong=catalog.changes()[name]
        body=fn(source,entry);assert body.count(old)==1
        assert before==source.replace(body,body.replace(old,new,1),1)
        for exported in HIA_EXPORTS:
            _,blocks,_,reachable=graph(after,exported);assert set(blocks)==reachable
        if name not in PRUNED_VARIANTS:
            assert before==after;continue
        header,blocks,edges,seen=graph(before,entry)
        native_header,native_blocks,native_edges,native_seen=graph(after,entry)
        assert set(blocks)-seen=={'subtract','correct','finish'} and edges['order']=={'done'}
        assert header==native_header and native_seen==set(native_blocks)==seen
        assert native_blocks=={label:chunk for label,chunk in blocks.items() if label in seen}
        assert native_edges=={label:targets for label,targets in edges.items() if label in seen}
        assert fn(after,entry)==header+''.join(chunk for label,chunk in blocks.items() if label in seen)
        for exported in HIA_EXPORTS:
            if exported!=entry:assert fn(before,exported)==fn(after,exported)==fn(source,exported)
        assert (left,right,wrong)==(3,9,9) and (len(before.encode()),len(after.encode()))==(6459,5691)
        identify=lambda value:dict(bytes=len(value.encode()),sha256=sha(value.encode()))
        result[name]=dict(entry=entry,adaptation='delete-only-unreachable-blocks',removed_blocks=['subtract','correct','finish'],
            original_subject=identify(before),native_subject=identify(after),original_function_blocks=15,native_function_blocks=12,
            reachable_instructions_unchanged=True,other_export_unchanged=True,witness=witness,wrong_return_u64=9)
    assert set(result)==PRUNED_VARIANTS
    return result


def corpus(root):
    for name,(length,checksum) in LEGACY_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    sys.path.insert(0,str(root/'tests'))
    import linux_gcd_native_cases as original
    import linux_gcd_v2_cases as catalog
    originals=list(original.selected_cases());adapted=list(catalog.cases())
    assert len(originals)==len(adapted)==len({r['id'] for r in adapted})==14880
    mapped=[]
    for previous in originals:
        assert previous['entry'] in HIA_EXPORTS and previous['output_index'] is None and len(previous['args'])==2
        mapped.append(dict(id=previous['id'],entry=previous['entry'],left=previous['args'][0],right=previous['args'][1]))
    assert canonical(mapped)==canonical(adapted)
    source=(root/'src/linux_gcd_v1.hepta').read_text();variants=list(catalog.variants(source))
    assert len(variants)==len({text for _,text,_ in variants})==33 and [n for n,_,_ in variants]==list(WRONG_VALUES)
    for row in adapted:assert canonical(catalog.model(row))==canonical(independent_model(row))
    plans=[dict(group='ordinary',variant='correct',case=row) for row in mapped]
    def function(text,entry):
        start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+len('\nend\n');return text[start:end]
    for name,changed,witness in variants:
        assert changed!=source and changed.count('\nfn ')==2
        assert changed.count('\nblock ')==(27 if name in PRUNED_VARIANTS else 30)
        for other in HIA_EXPORTS:
            if other!=witness['entry']:assert function(changed,other)==function(source,other)
        expected=independent_model(witness);expected['return_u64']=WRONG_VALUES[name]
        assert canonical(catalog.incorrect_outcome(name,witness))==canonical(expected)
        assert expected['return_u64']!=expected['original_c_return']
        plans.append(dict(group='incorrect',variant=name,case=witness))
    raw={(r['entry'],r['left'],r['right']) for r in mapped}
    selected={(r['entry'],*independent_model(r)['original_c_args']) for r in mapped}
    assert len(raw)==len(selected)==14714 and len(mapped)-len(raw)==166
    by_entry={}
    for entry,width in WIDTHS.items():
        rows=[r for r in mapped if r['entry']==entry];count=EXPECTED_COUNTS[entry]
        raw_values={(r['left'],r['right']) for r in rows}
        selected_values={tuple(independent_model(r)['original_c_args']) for r in rows}
        assert len(rows)==count
        by_entry[entry]=dict(original_rows=count,unique_raw_pairs=len(raw_values),repeated_raw_pairs=count-len(raw_values),
            unique_c_argument_pairs=len(selected_values),repeated_c_argument_pairs=count-len(selected_values),selected_value_bits=width,actual_c_parameter_bits=[64,64],actual_c_result_bits=64)
    binding=dict(original_source=identity(catalog.original.__file__),original_rows=14880,unique_labels=14880,
        original_complete_rows_sha256=sha(canonical(originals)),adapted_complete_rows_sha256=sha(canonical(mapped)),
        unique_entry_raw_pairs=len(raw),repeated_entry_raw_pairs=14880-len(raw),
        unique_entry_c_argument_pairs=len(selected),repeated_entry_c_argument_pairs=14880-len(selected),by_entry=by_entry,
        labels_order_and_repeated_stimuli_preserved=True,paired_argument_order_preserved=True,complete_physical_argument_domain=False,memory_arguments=0,retained_mutable_state=0)
    assert len(plans)==14913 and Counter(row['case']['entry'] for row in plans)==dict(zip(HIA_EXPORTS,(7232,7681)))
    assert catalog.native_mutation_adaptations(source)==independent_adaptations(source,variants,catalog)
    return plans,binding,{'correct':source,**{name:changed for name,changed,_ in variants}}


def check_reference(reference,root):
    import ast
    assert reference['schema']=='heptakernel.linux-gcd-reference.v2' and reference['status']=='BUILT'
    assert reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==68 and reference['source_preflight']['file_count']==18
    check_sources(reference,root,'inputs');check_artifacts(reference)
    for name,row in reference['source_inputs'].items():assert (root/name).stat().st_mode&0o777==row['mode']
    configuration=reference['configuration'];lock_path=root/'compatibility/native-linux-gcd-v2-linux-source-lock.json'
    assert sha(lock_path.read_bytes())=='502c452dd89c47e7226d3ee70e1fd11feec327ec5080ed37e298c074a4be379d'
    lock=document(lock_path)
    assert configuration==dict(**lock['profile'],original_definitions=1,unchanged_regions=2,
        original_selected_bytes=597,original_definition_bytes=511,
        strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow')
    assert reference['signatures']==C_SIGNATURES and reference['exports']==list(C_EXPORTS.values())
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==lock_path and preflight['repository']=='torvalds/linux'
    assert len(preflight['files'])==18 and len(preflight['source_locks'])==1
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit_path=bound(reference['source']);unit=unit_path.read_bytes();assert unit_path==Path(reference['output'])/'gcd-reference.c'
    assert len(reference['regions'])==2
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==597
    assert [(r['name'],r['bytes']) for r in reference['regions']]==[('swap',86),('gcd',511)]
    helper=ast.parse((root/'tests/linux_gcd_v2_reference.py').read_bytes());literal={}
    for node in helper.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            if node.targets[0].id in ('PREAMBLE','WRAPPERS','FLAGS'):literal[node.targets[0].id]=ast.literal_eval(node.value)
    assert set(literal)=={'PREAMBLE','WRAPPERS','FLAGS'}
    exact=bytearray(literal['PREAMBLE'])
    for row in lock['definitions']:
        exact.extend(('\n/* Exact original region: '+row['name']+' */\n').encode())
        exact.extend(row['text'].encode());exact.extend(b'\n')
    exact.extend(literal['WRAPPERS']);assert unit==bytes(exact)
    for width in (32,64):
        wrapper=('unsigned long oracle_gcd'+str(width)+'(unsigned long left, unsigned long right)\n{\n    return gcd(left, right);\n}').encode()
        assert wrapper in unit
    old_lock=document(root/'compatibility/native-linux-gcd-v1-linux-source-lock.json')
    assert old_lock['repository']=='torvalds/linux' and len(old_lock['files'])==18
    assert old_lock['definitions']['gcd']['text'].encode() in unit
    assert len(old_lock['definitions']['gcd']['text'].encode())==511
    assert b'#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)\n\tif (static_branch_likely(&efficient_ffs_key))\n\t\treturn binary_gcd(a, b);\n#endif' in unit
    assert b'static unsigned long binary_gcd(' not in unit
    assert b'#define swap(a, b) \\\n\tdo { typeof(a) __tmp = (a); (a) = (b); (b) = __tmp; } while (0)\n' in unit
    assert configuration['CONFIG_CPU_NO_EFFICIENT_FFS']==1 and configuration['low32_selection_at_call_boundary'] is True
    assert configuration['native_ilp32_abi_executed'] is configuration['efficient_ffs_branch_executed'] is configuration['static_key_state_executed'] is False
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'gcd-reference.c':reference['source']}
        assert row['tokens']==[reference['source']['path']] and reference['source']['path'] in dep
    compiler=bound(reference['compiler']);output=Path(reference['output'])
    assert reference['environment']==dict(LANG='C',LC_ALL='C',PATH='/usr/bin:/bin',TMPDIR=str(output/'temporary'))
    roles=('cc1','as','collect2','ld');assert set(reference['toolchain'])==set(roles)
    for role,row in reference['toolchain'].items():
        tool=bound(row);spelling=(output/('locate-'+role+'.stdout')).read_text().strip()
        if '/' in spelling:assert Path(spelling).resolve()==tool
        else:assert Path('/usr/bin',spelling).resolve()==tool
    expected=[('compiler-version',[str(compiler),'--version'],False)]
    expected.extend(('locate-'+role,[str(compiler),'-print-prog-name='+role],False) for role in roles)
    for index in (1,2):
        expected.append(('compile-'+str(index),[str(compiler),*literal['FLAGS'],'-MF',str(output/('reference-'+str(index)+'.d')),
            '-MT','reference.so','-o',str(output/('reference-'+str(index)+'.so')),str(unit_path)],True))
    for row,(label,argv,compilation) in zip(reference['commands'],expected,strict=True):
        assert row['label']==label and row['argv']==argv and row['compilation'] is compilation
        assert row['exit']==0 and row['error'] is None and row['started'] is True and row['process_group_stopped'] is True
        assert row['timeout_seconds']==60 and row['cwd']==str(output)
        assert bound(row['stderr']).read_bytes()==b'';bound(row['stdout'])
        assert row['environment']==reference['environment']
        if compilation:
            assert all(flag in row['argv'] for flag in ('-std=gnu11','-O2','-DCONFIG_CPU_NO_EFFICIENT_FFS=1',
                '-D__LITTLE_ENDIAN=1','-U__BIG_ENDIAN','-U__CHECKER__','-U__ASSEMBLY__','-U__ASSEMBLER__',
                '-fno-strict-aliasing','-fno-strict-overflow','-nostdinc','-nostdlib','-fno-builtin','-ffreestanding'))
    assert reference['original_c_calls']==reference['hia_calls']==reference['library_loads']==reference['guest_executions']==0
    assert reference['actual_C_dependency_gate_passed'] is reference['actual_ELF_gate_passed'] is True
    first,second=(bound(row['file']) for row in reference['libraries'])
    assert first.read_bytes()==second.read_bytes();check_C_ELF(first);check_C_ELF(second)
    return executable(bound(reference['library']))


def signature(case,side):
    return C_SIGNATURES[C_EXPORTS[case['entry']]] if side=='original_c' else dict(parameters=['unsigned-int64','unsigned-int64'],result='unsigned-int64')

def check_row(row,spec,index,bindings):
    assert type(row) is dict and set(row)=={'index','spec','hia','original_c'}
    assert type(row['index']) is int and row['index']==index and canonical(row['spec'])==canonical(spec)
    case=spec['case'];correct=independent_model(case);wrong=spec['variant']!='correct'
    wanted=WRONG_VALUES[spec['variant']] if wrong else correct['return_u64']
    for side in ('hia','original_c'):
        observed=row[side];is_c=side=='original_c'
        assert type(observed) is dict and set(observed)=={'entry','argv','signature','value','library_before','library_after'}
        assert observed['entry']==(C_EXPORTS[case['entry']] if is_c else case['entry'])
        assert canonical(observed['signature'])==canonical(signature(case,side))
        argv=correct['original_c_args'] if is_c else [case['left'],case['right']]
        assert type(observed['argv']) is list and len(observed['argv'])==2
        assert all(type(word) is int and 0<=word<=MASK for word in observed['argv']) and observed['argv']==argv
        assert type(observed['value']) is int and 0<=observed['value']<=MASK
        assert observed['value']==(correct['original_c_return'] if is_c else wanted)
        assert observed['library_before']==observed['library_after']==bindings['original_c' if is_c else spec['variant']]
    if not wrong:assert row['hia']['value']==row['original_c']['value']<(1<<WIDTHS[case['entry']])
    else:assert row['hia']['value']!=row['original_c']['value']
    return correct

def check_events(events,row,side):
    attempted,returned=strict(next(events)),strict(next(events));call=row[side];case=row['spec']['case']
    assert type(attempted['index']) is type(returned['index']) is int
    assert type(attempted['argv']) is list and len(attempted['argv'])==2
    assert all(type(value) is int and 0<=value<=MASK for value in attempted['argv'])
    assert type(returned['value']) is int and 0<=returned['value']<=MASK
    assert canonical(attempted)==canonical(dict(index=row['index'],side=side,entry=call['entry'],event='attempt',
        argv=call['argv'],signature=signature(case,side)))
    assert canonical(returned)==canonical(dict(index=row['index'],side=side,entry=call['entry'],event='return',
        value=call['value'],result_type=signature(case,side)['result']))



QUALIFICATION_SOURCE_FILES=122
QUALIFICATION_SOURCE_BYTES=1514435
REVIEW_PINS={'.github/workflows/native-linux-gcd-v2.yml': (18071, '40cadbefccc464fb4da77d63b7312ae87cdede6ee2130eecfe568be0ad7b93e7'), 'docs/native-linux-gcd-v2.md': (14942, '401093722fdfa63b1614b9c0bc6794aed578114304127900d9d91e937fc42d5a'), 'tests/test_linux_gcd_v2_native.py': (57360, 'c16ed4cdd110a9c66a954db3f37383a682ff258dd4f724b86399986403368b28')}
OBSERVATION_KEYS=('hia_calls', 'original_c_calls', 'correct_calls', 'incorrect_calls', 'gcd32_calls', 'gcd64_calls', 'c_unsigned_long64_calls', 'gcd32_high_left_carrier_calls', 'gcd32_high_right_carrier_calls', 'gcd64_above_u32_left_calls', 'gcd64_above_u32_right_calls', 'selected_both_zero_calls', 'selected_left_zero_calls', 'selected_right_zero_calls', 'selected_equal_nonzero_calls', 'original_c_one_returns', 'hia_zero_returns', 'original_c_zero_returns', 'hia_returns_above_u32', 'original_c_returns_above_u32', 'gcd32_hia_returns_above_u32', 'added_wide_wrong_calls')
CONTROL_NAMES=('row-index', 'row-index-boolean', 'original-label', 'original-entry', 'variant-identity', 'missing-hia-call', 'missing-c-call', 'hia-left-word', 'hia-right-word', 'hia-extra-argument', 'c-extra-argument', 'hia-missing-argument', 'c-missing-argument', 'hia-reordered-arguments', 'c-reordered-arguments', 'hia-entry', 'c-entry', 'hia-abi-return', 'hia-abi-left', 'hia-abi-right', 'hia-result', 'c-result', 'hia-text-hash', 'hia-file-hash', 'c-text-hash', 'c-file-hash', 'wrong-subject-library', 'c-library-substitution', 'wrong-hia-wide-narrowed', 'wrong32-hia-wide-narrowed', 'c64-high-return-narrowed', 'row-extra-field', 'hia-observation-extra-field', 'c-observation-extra-field', 'repeated32-label', 'hia-wide32-left', 'c32-selected-left', 'hia-wide32-right', 'c32-selected-right', 'c32-abi-return', 'c32-abi-left', 'c32-abi-right', 'c32-result', 'repeated64-label', 'hia-wide64-left', 'c64-selected-left', 'hia-wide64-right', 'c64-selected-right', 'c64-abi-return', 'c64-abi-left', 'c64-abi-right', 'c64-result', 'hia-boolean-result', 'hia-negative-result', 'hia-return-over-u64', 'hia-left-argument-boolean', 'hia-left-argument-negative', 'hia-left-argument-over-u64', 'hia-right-argument-boolean', 'hia-right-argument-negative', 'hia-right-argument-over-u64', 'c-boolean-result', 'c-negative-result', 'c-return-over-u64', 'c-left-argument-boolean', 'c-left-argument-negative', 'c-left-argument-over-u64', 'c-right-argument-boolean', 'c-right-argument-negative', 'c-right-argument-over-u64', 'event-hia-left-raw', 'event-hia-right-raw', 'event-entry', 'event-index-boolean', 'event-hia-extra-argument', 'event-hia-missing-argument', 'event-hia-reordered-arguments', 'event-hia-boolean-result', 'event-hia-negative-result', 'event-hia-return-over-u64', 'event-hia-left-argument-boolean', 'event-hia-right-argument-boolean', 'event-c-extra-argument', 'event-c-missing-argument', 'event-c-reordered-arguments', 'event-c-boolean-result', 'event-c-negative-result', 'event-c-return-over-u64', 'event-c-left-argument-boolean', 'event-c-right-argument-boolean', 'event-missing-return', 'event-extra-field', 'event-wrong-hia-wide-narrowed', 'event-c64-return-narrowed', 'event-c32-left-argument', 'event-c32-signature-left', 'event-c32-right-argument', 'event-c32-signature-right', 'event-c32-signature-return', 'event-c32-return-type', 'event-c32-result', 'event-c64-left-argument', 'event-c64-signature-left', 'event-c64-right-argument', 'event-c64-signature-right', 'event-c64-signature-return', 'event-c64-return-type', 'event-c64-result', 'event-hia-signature-left', 'event-hia-signature-right', 'event-return-index-boolean', 'event-return-entry', 'event-attempt-side')

def generation5_readback(root):
    base=Path('/tmp/heptakernel-0095-native-work-5');rdir=base/'fd-gcd-v2-generation5-recovery-r1'
    recovery=document(rdir/'report.json');draft=document(rdir/'reader-reconstruction/report.json')
    assert recovery['status']=='GENERATION5_FD_GCD_SOURCE_HISTORY_RECOVERY_PASS'
    assert recovery['old_reports_modified'] is recovery['old_preflights_rerun'] is recovery['historical_receipts_reconstructed_as_original'] is False
    assert len(recovery['missing_uncheckpointed_historical_receipt_files'])==3
    assert all(not Path(path).exists() for path in recovery['missing_uncheckpointed_historical_receipt_files'])
    for name,row in recovery['source_inputs'].items():assert bound(row)==root/name
    assert draft['status']=='GENERATION5_OUTSIDE_READER_DRAFT_BYTE_RECONSTRUCTION_PASS'
    assert draft['original_reader_complete'] is draft['original_reader_executed'] is draft['old_preflights_rerun'] is False
    for row in draft['files'].values():bound(row)
    failure_dir=base/'gcd-v2-checkpoint-preparation-r1';failure=document(failure_dir/'report.json')
    assert failure['status']=='RETAINED_EXTERNAL_CHECKPOINT_SCRIPT_FAILURE' and failure['tool_exit']==1
    assert failure['archive_created'] is failure['compiler_started'] is failure['qualification_sources_changed'] is failure['target_called'] is False
    assert 'AssertionError' in (failure_dir/'retained-stderr.txt').read_text()
    lost_dir=base/'gcd-v2-generation4-delta-preflight-history';lost=document(lost_dir/'retained-tool-output.json')
    assert lost['process']['exit']==0 and 'ea75ea' in lost['provenance']
    assert (lost_dir/'retained-stdout.txt').read_bytes()==lost['stdout'].encode()
    assert (lost_dir/'retained-stderr.txt').read_bytes()==lost['stderr'].encode()==b''
    assert sha(lost['stdout'].encode())==lost['process']['stdout']['sha256']
    assert not Path(lost['process']['preflight_report']['path']).exists()
    files={}
    for role,directory in [('external-checkpoint-failure',failure_dir),('historical-delta-terminal',lost_dir)]:
        for path in sorted(directory.rglob('*')):
            if path.is_file():files[role+'/'+str(path.relative_to(directory))]=dict(**identity(path),mode=path.stat().st_mode&0o777)
    return dict(recovery_report=identity(rdir/'report.json'),draft_reconstruction=identity(rdir/'reader-reconstruction/report.json'),
        missing_historical_checkpoint_receipts=recovery['missing_uncheckpointed_historical_receipt_files'],
        original_delta_raw_report_available=False,historical_delta_terminal_preserved=True,
        failure_was_HIA_compilation=False,files=files,new_targets=0,new_compilers=0,new_decoders=0)


def observation_counts(case, correct, hia, original, variant):
    width=WIDTHS[case['entry']];left,right=correct['original_c_args']
    return dict(hia_calls=1,original_c_calls=1,correct_calls=int(variant=='correct'),incorrect_calls=int(variant!='correct'),
        gcd32_calls=int(width==32),gcd64_calls=int(width==64),c_unsigned_long64_calls=1,
        gcd32_high_left_carrier_calls=int(width==32 and case['left']>U32),
        gcd32_high_right_carrier_calls=int(width==32 and case['right']>U32),
        gcd64_above_u32_left_calls=int(width==64 and left>U32),gcd64_above_u32_right_calls=int(width==64 and right>U32),
        selected_both_zero_calls=int(left==right==0),selected_left_zero_calls=int(left==0),selected_right_zero_calls=int(right==0),
        selected_equal_nonzero_calls=int(left==right and left!=0),original_c_one_returns=int(original==1),
        hia_zero_returns=int(hia==0),original_c_zero_returns=int(original==0),hia_returns_above_u32=int(hia>U32),
        original_c_returns_above_u32=int(original>U32),gcd32_hia_returns_above_u32=int(width==32 and hia>U32),
        added_wide_wrong_calls=int(variant=='gcd64-return-plus-u32-limit'))


def inspect_part(path,plans,bindings,corpus_binding):
    report=document(path);output=Path(report['output'])
    assert Path(path)==output/'report.json' and report['status']=='PASS' and report['schema']==SCHEMA+'.part'
    assert report['isolation']=='separate-scalar-worker' and type(report['worker_pid']) is int and report['worker_pid']>0
    assert report['corpus']==corpus_binding and report['complete_loaded_file_and_text_checked_each_call'] is True
    assert bound(report['observations'])==output/'observations.jsonl.gz'
    assert bound(report['events'])==output/'events.jsonl'
    counts=Counter();variants=Counter();wrong=[];labels=[];actual_cases=[]
    raw_pairs=set();selected_pairs=set();entry_calls=Counter()
    selected_by_entry={entry:set() for entry in HIA_EXPORTS}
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
                raw_pairs.add((case['entry'],case['left'],case['right']))
                pair=tuple(correct['original_c_args'])
                selected_pairs.add((case['entry'],*pair));selected_by_entry[case['entry']].add(pair)
            else:
                wrong.append(dict(variant=spec['variant'],id=case['id'],entry=case['entry'],
                    hia_argv=row['hia']['argv'],original_c_argv=row['original_c']['argv'],
                    actual_hia_return=row['hia']['value'],actual_original_c_return=row['original_c']['value'],
                    actual_C_signature=row['original_c']['signature'],independent_literal=WRONG_VALUES[spec['variant']]))
        assert journal.read()=='' and events.read()==''
    assert len(labels)==len(set(labels))==14880
    assert sha(canonical(actual_cases))==corpus_binding['adapted_complete_rows_sha256']
    assert len(raw_pairs)==corpus_binding['unique_entry_raw_pairs']==14714
    assert len(selected_pairs)==corpus_binding['unique_entry_c_argument_pairs']==14714
    assert variants==Counter({'correct':14880,**{name:1 for name in WRONG_VALUES}})
    assert entry_calls==Counter(dict(zip(HIA_EXPORTS,(7232,7681))))
    assert counts['hia_calls']==counts['original_c_calls']==14913 and counts['ffi_events']==59652
    assert counts['correct_calls']==14880 and counts['incorrect_calls']==33
    assert counts['gcd32_hia_returns_above_u32']==1 and counts['added_wide_wrong_calls']==1
    assert ranges==dict(hia=[0,MASK],original_c=[0,MASK])
    assert by_entry=={entry:dict(hia=[0,1<<32 if width==32 else MASK],original_c=[0,U32 if width==32 else MASK])
                     for entry,width in WIDTHS.items()}
    domains={}
    for entry,values in selected_by_entry.items():
        assert len(values)==corpus_binding['by_entry'][entry]['unique_c_argument_pairs']
        domains[entry]=dict(selected_value_bits=WIDTHS[entry],actual_c_parameter_bits=[64,64],actual_c_result_bits=64,
            distinct_selected_pairs=len(values),complete_selected_pair_domain=False,complete_physical_argument_domain=False,
            sorted_selected_pairs_sha256=sha(json.dumps(sorted(values),separators=(',',':')).encode()))
    for key in OBSERVATION_KEYS:assert type(report[key]) is int and report[key]==counts[key]
    for side in ('hia','original_c'):
        assert type(report[side+'_attempts']) is type(report[side+'_returns']) is int
        assert report[side+'_attempts']==report[side+'_returns']==counts[side+'_calls']
    assert type(report['subject_library_loads']) is type(report['original_c_library_loads']) is int
    assert report['subject_library_loads']==34 and report['original_c_library_loads']==1
    for key in ('new_hia_compilers','new_native_gate_calls','guest_executions','memory_arguments','memory_outputs','retained_mutable_state'):
        assert type(report[key]) is int and report[key]==0
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['efficient_ffs_branch_executed'] is report['static_key_state_executed'] is report['native_ilp32_abi_executed'] is False
    assert not denied
    return dict(report=identity(path),counts=dict(counts),variants=dict(variants),corpus=corpus_binding,
        scalar_ranges=ranges,per_entry_scalar_ranges=by_entry,per_entry_calls=dict(entry_calls),
        actual_selected_domains=domains,actual_compiled_incorrect_variants=wrong,worker_pid=report['worker_pid'],
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,new_target_calls=0)


def inspect_build(root,path,variants):
    build=document(path)
    assert Path(path)==Path(build['output'])/'report.json'
    assert build['schema']==SCHEMA+'.build' and build['status']=='COMPILED'
    assert build['hia_compiler_processes']==102 and build['native_prelink_calls']==len(build['builds'])==34
    assert set(build['builds'])==set(variants)
    assert build['subject_calls']==build['guest_executions']==0 and build['full_linux_acceptance']=='HOLD'
    check_sources(build,root);check_artifacts(build)
    details,bindings={},{}
    exports={entry:dict(effects=8,parameters=[1,1]) for entry in HIA_EXPORTS}
    for name,row in build['builds'].items():
        item=document(bound(row));details[name]=item
        assert item['status']=='COMPILED' and item['subject_compiler_invocations']==2 and item['gate_compiler_invocations']==1
        assert item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0
        for key in ('source','object','library','core','compiler','helper','decoder'):bound(item[key])
        for artifact in item['artifacts'].values():bound(artifact)
        bindings[name]=executable(item['library']['path'])
        assert item['exports']==exports and set(item['stack'])==set(HIA_EXPORTS)
        assert bound(item['source']).read_bytes()==variants[name].encode()
    assert len(bindings)==34
    import linux_gcd_v2_cases as catalog
    source=(root/'src/linux_gcd_v1.hepta').read_text()
    adapted=independent_adaptations(source,list(catalog.variants(source)),catalog)
    assert canonical(build['native_mutation_adaptations'])==canonical(adapted)
    for name,row in adapted.items():
        actual=details[name]['source']
        assert {key:actual[key] for key in ('bytes','sha256')}==row['native_subject']
    assert bound(details['correct']['source'])==root/'src/linux_gcd_v1.hepta'
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    assert document(public['lock']['path'])['public_parameters']==(
        '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
    assert public['exports']=={entry:dict(parameters=[1,1],physical_widths=[1,1],physical_words=2) for entry in HIA_EXPORTS}
    assert build['hia_compiler_processes_scope']=='Successfully completed modules only; attempted processes are recorded separately'
    attempts=build['compiler_attempts'];assert attempts['scope_completed'] is True and attempts['active'] is False
    assert attempts['attempted_compiler_processes']==build['attempted_compiler_processes']==102
    assert attempts['observation']=='subprocess.Popen audit events for the two original qualified compiler paths'
    journal=bound(attempts['journal']);assert journal==Path(build['output'])/'compiler-attempts.jsonl'
    actual=[strict(line) for line in journal.read_text().splitlines()];expected=[]
    for name in variants:
        for kind,key in (('subject','compiler'),('subject','compiler'),('gate','core')):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[details[name][key]['path']]))
    assert actual==expected
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert sum(len(row) for row in stacks.values())==68
    assert all(0<value<=65536 for entries in stacks.values() for value in entries.values())
    return build,details,bindings,stacks,actual

def inspect_decoder_audit(replay,details):
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==68 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
    assert all(audit[key]==0 for key in ('new_ctypes_library_loads','new_subject_compiler_processes','new_subject_entry_calls'))
    bound(audit['decoder']);bound(audit['decoder_source'])
    assert audit['event_log']==replay['execution_audit_journal']
    assert [strict(line) for line in bound(audit['event_log']).read_text().splitlines()]==audit['static_decoder_events']
    groups={}
    for name,item in details.items():
        base,code=text_section(item['library']['path']);key=(base,len(code),sha(code))
        groups.setdefault(key,[]).append(name)
    decodes=Counter()
    for row in audit['static_decoder_events']:
        assert row['allowed'] is True and row['event']=='subprocess.Popen' and row['executable']==audit['decoder']
        assert row['cwd'] is None and row['environment'] is None
        key=(row['text_base'],row['text_bytes'],row['text_sha256'])
        assert key in groups and sorted(row['matching_subjects'])==sorted(groups[key])
        base=key[0]
        assert row['argv'][:-1]==[audit['decoder']['path'],'-D','-z','-w','-b','binary','-m','i386:x86-64','-M','intel',
                                  '--insn-width=16','--adjust-vma='+str(base)]
        assert Path(row['argv'][-1]).name=='text.bin' and Path(row['argv'][-1]).parent.name.startswith('hepta-boot-stack-')
        decodes[key]+=1
    assert decodes==Counter({key:2*len(names) for key,names in groups.items()})
    assert sum(decodes.values())==68 and not denied
    return [dict(text_base=key[0],text_bytes=key[1],text_sha256=key[2],
                 matching_subjects=sorted(groups[key]),static_decoder_events=count)
            for key,count in sorted(decodes.items())]


def inspect_execution(root,build_path,native_path,replay_path,runtime_python):
    base=Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-execution-r2')
    result={}
    for phase,path in [('build',build_path),('native',native_path),('replay',replay_path)]:
        directory=base/phase;process=document(directory/'process.json');command=document(directory/'command.json')
        report=document(path);output=path.parent
        assert path.name=='report.json' and output==base.parent/('gcd-v2-'+phase+'-r2')
        if phase=='replay':assert 'output' not in report
        else:assert Path(report['output'])==output
        assert process['status']=='EXITED' and type(process['exit']) is int and process['exit']==0
        assert process['phase']==phase and process['subject_output']==str(output)
        assert process['argv']==command['argv'] and process['cwd']==command['cwd']==str(root)
        argv=command['argv'];assert Path(argv[0]).resolve()==Path(runtime_python).resolve()
        assert argv[1:5]==['-I','-S','-B',str(root/'tests/test_linux_gcd_v2_native.py')]
        assert argv[-2:]==['--output',str(output)]
        if phase=='build':
            assert argv[5:7]==['--build','--core-compiler'] and argv[8]=='--disjoint-compiler-dir' and len(argv)==12
            built=document(bound(report['builds']['correct']))
            assert argv[7]==built['core']['path'] and argv[9]==str(Path(built['compiler']['path']).parent)
            terminal=dict(schema=SCHEMA+'.build',status='COMPILED')
        elif phase=='native':
            assert argv[5:7]==['--run',str(build_path)] and len(argv)==9
            terminal=dict(schema=SCHEMA,status='PASS',hia_calls=14913,original_c_calls=14913)
        else:
            assert argv[5:7]==['--replay',str(native_path)] and len(argv)==9
            terminal=dict(schema=SCHEMA+'.replay',status='PASS',replayed_hia_calls=14913,replayed_original_c_calls=14913)
        assert bound(process['qualification_report'])==path
        assert bound(process['driver'])==root/'tests/test_linux_gcd_v2_native.py'
        assert process['driver']['mode']==(root/'tests/test_linux_gcd_v2_native.py').stat().st_mode&0o777
        assert bound(process['stderr'])==directory/'stderr.txt' and (directory/'stderr.txt').read_bytes()==b''
        assert bound(process['stdout'])==directory/'stdout.txt' and document(directory/'stdout.txt')==terminal
        assert type(process['pid']) is int and process['pid']>0 and type(process['launcher_pid']) is int and process['launcher_pid']>0
        assert isinstance(process['elapsed_seconds'],(int,float)) and process['elapsed_seconds']>=0
        provenance={
            'historical_transport_preflight':Path('/tmp/heptakernel-0095-native-work-4/gcd-v2-harness-preflight-r1/report.json'),
            'source_restoration_review':base.parent/'gcd-v2-source-restoration-review-r2/report.json',
            'independent_source_review':base.parent/'gcd-v2-independent-source-review-r2.json',
            'retained_generation4_delta_terminal':base.parent/'gcd-v2-generation4-delta-preflight-history/retained-tool-output.json',
            'launch_binding':base.parent/'gcd-v2-r2-launch-binding.json'}
        for key,expected_path in provenance.items():
            assert bound(process[key])==expected_path and process[key]['mode']==(expected_path.stat().st_mode&0o777)
        assert document(provenance['historical_transport_preflight'])['status']=='PASS_SOURCE_PAIRED_SCALAR_TRANSPORT_ONLY'
        assert document(provenance['source_restoration_review'])['status']=='PASS_GENERATION5_SOURCE_RESTORATION_REVIEW'
        assert document(provenance['independent_source_review'])['status']=='PASS_INDEPENDENT_SOURCE_REVIEW_ONLY'
        launch=document(provenance['launch_binding']);assert launch['status']=='READY_AFTER_RESTORATION_AND_INDEPENDENT_REVIEW'
        for key in set(provenance)-{'launch_binding'}:assert launch[key]==process[key]
        assert launch['driver']==process['driver']
        for key in ('ordinary_tools_restoration','source_checkpoint'):
            linked=bound(launch[key]);assert launch[key]['mode']==(linked.stat().st_mode&0o777)
        assert process['host_generation']=='recovered-local-2026-12-30-generation-5'
        for key,count in [('historical_r1_actual_compiler_attempts',34),('historical_r1_successful_compiler_processes',33),('historical_r1_failed_attempts',1)]:
            assert type(process[key]) is int and process[key]==count
        result[phase]=dict(process=identity(directory/'process.json'),command=identity(directory/'command.json'),
            stdout=identity(directory/'stdout.txt'),stderr=identity(directory/'stderr.txt'),exit=0,
            elapsed_seconds=process['elapsed_seconds'],qualification_report=identity(path))
    return result


def saved_readback(root,build_path,native_path,replay_path):
    for name,(length,checksum) in REVIEW_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    plans,corpus_binding,variants=corpus(root)
    build,details,bindings,stacks,compiler_events=inspect_build(root,build_path,variants)
    assert len(build['source_inputs'])==QUALIFICATION_SOURCE_FILES and sum(r['bytes'] for r in build['source_inputs'].values())==QUALIFICATION_SOURCE_BYTES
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
    assert all(runtime[key]==8 for key in ('pointer_bytes','size_t_bytes','ulong_bytes','hia_word_bytes'))
    assert runtime['int_bytes']==4 and runtime['native_ilp32_abi_executed'] is False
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
    assert saved['saved_observation_controls']==list(CONTROL_NAMES) and len(CONTROL_NAMES)==113


    for side in ('hia','original_c'):
        for suffix in ('calls','attempts','returns'):
            assert type(native[side+'_'+suffix]) is int and native[side+'_'+suffix]==14913
    for key in OBSERVATION_KEYS:assert type(native[key]) is int and native[key]==counts[key]
    assert type(native['subject_library_loads']) is int and native['subject_library_loads']==34
    assert type(native['original_c_library_loads']) is int and native['original_c_library_loads']==1
    assert native['original_c_compilations']==reference['original_c_compilations']==2
    for key in ('new_hia_compilers','new_native_gate_calls','guest_executions','memory_arguments','memory_outputs','retained_mutable_state'):
        assert type(native[key]) is int and native[key]==0
    assert native['native_ilp32_abi_executed'] is part['native_ilp32_abi_executed'] is False
    assert native['efficient_ffs_branch_executed'] is part['efficient_ffs_branch_executed'] is runtime['efficient_ffs_branch_executed'] is False
    assert native['static_key_state_executed'] is part['static_key_state_executed'] is runtime['static_key_state_executed'] is False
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
    assert terminal==dict(schema=SCHEMA+'.part',status='PASS',hia_calls=14913,original_c_calls=14913)
    assert process['argv']==[str(runtime_python),'-I','-S','-B',str(root/'tests/test_linux_gcd_v2_native.py'),
        '--worker',str(build_path),'--reference-report',str(reference_path),'--output',str(path.parent)]
    for row in (replay,saved):
        assert all(type(row[key]) is int and row[key]==0 for key in
                   ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'))
        assert row['memory_arguments']==row['retained_mutable_state']==0 and row['native_ilp32_abi_executed'] is row['efficient_ffs_branch_executed'] is row['static_key_state_executed'] is False
    assert replay['replayed_hia_calls']==replay['replayed_original_c_calls']==14913
    assert replay['hia_build_processes']==102 and replay['default_runtime_adopted'] is False and replay['full_linux_acceptance']=='HOLD'
    decodes=inspect_decoder_audit(replay,details)
    execution=inspect_execution(root,build_path,native_path,replay_path,runtime_python)
    assert not denied
    return dict(schema='heptakernel.gcd-native-independent-readback.v2',status='PASS',generation=5,
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=QUALIFICATION_SOURCE_FILES,reference_source_inputs=68,complete_original_C_files=18,unchanged_original_C_regions=2,
        original_C_selected_bytes=597,original_C_function_bytes=511,original_C_functions=1,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=counts,worker=result,
        original_labeled_rows=14880,actual_compiled_incorrect_variants=result['actual_compiled_incorrect_variants'],
        preserved_legacy_source_pins={name:dict(bytes=length,sha256=checksum) for name,(length,checksum) in LEGACY_PINS.items()},
        actual_C_abi=C_SIGNATURES,actual_HIA_abi={entry:dict(parameters=['uint64','uint64'],result='uint64') for entry in HIA_EXPORTS},
        native_ilp32_abi_executed=False,efficient_ffs_branch_executed=False,static_key_state_executed=False,
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,protected_memory_campaign=False,
        stack_required_bytes=stacks,public_abi=build['public_abi'],observed_compiler_attempts=compiler_events,
        native_mutation_adaptations=build['native_mutation_adaptations'],captured_execution=execution,
        replay_static_decoders=decodes,replay_rejected_attempts=0,saved_observation_controls=list(CONTROL_NAMES),
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)








def file_metadata(path):
    path=Path(path);raw=path.read_bytes()
    return dict(bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)


def check_checkpoint(report_path,expected,overrides=None):
    report=document(report_path);path=bound(report['archive']);length,digest,members,logical=expected
    assert path.stat().st_size==length and sha(path.read_bytes())==digest
    assert report['members']==members and report['logical_bytes']==logical
    seen=set();total=0;overrides={} if overrides is None else overrides
    with tarfile.open(path,'r:gz') as archive:
        for member in archive:
            name=Path(member.name)
            assert member.isfile() and not member.linkname and not member.issparse()
            assert not name.is_absolute() and '..' not in name.parts and member.name not in seen
            seen.add(member.name);row=report['files'][member.name];raw=archive.extractfile(member).read()
            assert dict(bytes=len(raw),sha256=sha(raw),mode=member.mode)=={key:row[key] for key in ('bytes','sha256','mode')}
            live=Path(overrides.get(member.name,row['source']))
            assert raw==live.read_bytes() and member.mode==live.stat().st_mode&0o777
            total+=len(raw)
    assert seen==set(report['files']) and len(seen)==members and total==logical
    return dict(report=identity(report_path),archive=identity(path),members=members,logical_bytes=logical)


def historical_build_readback(root):
    base=Path('/tmp/heptakernel-0095-native-work-4');path=base/'gcd-v2-build-r1/report.json'
    report=document(path);output=Path(report['output'])
    assert path==output/'report.json' and report['schema']==SCHEMA+'.build' and report['status']=='FAIL'
    assert report['error']=="AssertionError(('subject', 2, b''))"
    assert report['attempted_compiler_processes']==34 and report['hia_compiler_processes']==33
    assert report['native_prelink_calls']==len(report['builds'])==11
    assert report['subject_calls']==report['guest_executions']==0 and report['full_linux_acceptance']=='HOLD'
    assert len(report['source_inputs'])==122 and sum(row['bytes'] for row in report['source_inputs'].values())==1503694
    old_review=document(base/'gcd-v2-independent-source-review-r1.json')
    assert old_review['status']=='PASS_INDEPENDENT_SOURCE_REVIEW_ONLY' and old_review['source_inputs']==122 and old_review['source_bytes']==1503694
    assert set(old_review['source_manifest'])==set(report['source_inputs'])
    for name,row in report['source_inputs'].items():
        saved=output/'source-inputs'/name
        expected=dict(bytes=row['bytes'],sha256=row['sha256'])
        assert {key:file_metadata(saved)[key] for key in expected}==expected
        assert file_metadata(saved)==old_review['source_manifest'][name]
        assert row['path']==str(root/name)
    sys.path.insert(0,str(root/'tests'));import linux_gcd_v2_cases as catalog
    source=(root/'src/linux_gcd_v1.hepta').read_text()
    originals={'correct':source,**{name:text for name,text,_ in catalog.historical_variants(source)}}
    names=list(originals);assert names[11]=='gcd32-bypassed-ordered-descent' and set(report['builds'])==set(names[:11])
    details={};expected=[]
    for name in names[:11]:
        row=document(bound(report['builds'][name]));details[name]=row
        assert row['status']=='COMPILED' and row['subject_compiler_invocations']==2 and row['gate_compiler_invocations']==1
        assert row['subject_calls']==row['subject_library_loads']==row['guest_executions']==0
        assert bound(row['source']).read_text()==originals[name]
        for artifact in row['artifacts'].values():bound(artifact)
        bound(row['object']);bound(row['library'])
        for kind,key in (('subject','compiler'),('subject','compiler'),('gate','core')):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[bound(row[key]).as_posix()]))
    failed_dir=output/names[11];failed=document(failed_dir/'report.json')
    assert failed['status']=='FAIL' and failed['error']==report['error'] and failed['subject_calls']==failed['guest_executions']==0
    assert bound(failed['source']).read_text()==originals[names[11]]
    assert failed['source']['bytes']==6459 and failed['source']['sha256']=='4a1cc9298f1ac2c9d93a78c3715340f8c50d7d27697e99734fa52515d8e7d26a'
    assert (failed_dir/'objects/subject.hepta').read_bytes()==bound(failed['source']).read_bytes()
    assert (failed_dir/'objects/subject.compile-0.stdout').read_bytes()==(failed_dir/'objects/subject.compile-0.stderr').read_bytes()==b''
    assert {str(p.relative_to(failed_dir)) for p in failed_dir.rglob('*') if p.is_file()}=={
        'report.json','objects/subject.hepta','objects/subject.compile-0.stdout','objects/subject.compile-0.stderr'}
    expected.append(dict(index=33,variant=names[11],kind='subject',argv=[bound(failed['compiler']).as_posix()]))
    audit=report['compiler_attempts'];assert audit['active'] is False and audit['scope_completed'] is True
    assert audit['attempted_compiler_processes']==34
    assert [strict(line) for line in bound(audit['journal']).read_text().splitlines()]==expected
    process_path=base/'gcd-v2-execution-r1/build/process.json';process=document(process_path)
    command=document(process_path.with_name('command.json'))
    assert process['exit']==1 and process['status']=='EXITED' and process['phase']=='build'
    assert process['argv']==command['argv'] and process['qualification_report']['path']==str(path)
    bound(process['qualification_report']);assert bound(process['stdout']).read_bytes()==b''
    assert "AssertionError: ('subject', 2, b'')" in bound(process['stderr']).read_text()
    assert command['argv'][-2:]==['--output',str(output)]
    return dict(report=identity(path),failed_module_report=identity(failed_dir/'report.json'),
        execution_process=identity(process_path),actual_compiler_attempts=34,completed_compiler_processes=33,
        successful_modules=11,successful_gates=11,failed_subject_compiler_exit=2,failed_subject_stdout_bytes=0,
        failed_subject_stderr_bytes=0,failed_subject_ELF_created=False,HIA_calls=0,original_C_calls=0,
        failed_variant=names[11],failure_retained_without_reexecuting=True)


def preparation_readback(root):
    base=Path('/tmp/heptakernel-0095-native-work-4')
    review_path=Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-independent-source-review-r2.json');review=document(review_path)
    assert review['status']=='PASS_INDEPENDENT_SOURCE_REVIEW_ONLY' and review['source_inputs']==QUALIFICATION_SOURCE_FILES
    assert review['source_bytes']==QUALIFICATION_SOURCE_BYTES
    for name,row in review['source_manifest'].items():assert row==file_metadata(root/name)
    assert review['saved_controls']==113 and review['record_controls']==70 and review['event_controls']==43
    assert review['rejected_execution_attempts']==[] and review['findings']==[]
    assert all(review[k]==0 for k in ('new_subject_calls','new_original_C_calls','new_compilers','new_decoders','new_library_loads'))
    reference_path=base/'gcd-v2-reference-r1/report.json';reference=document(reference_path);check_reference(reference,root)
    preflight=base/'gcd-v2-reference-preflight-r1';report=document(preflight/'report.json');audit=document(preflight/'verify-receipt.json')
    assert report['status']=='PASS_REFERENCE_PREFLIGHT_ONLY' and report['reference_tests']==12 and report['native_qualification'] is False
    assert report['separate_original_C_compilations']==2 and report['new_HIA_compiler_processes']==report['HIA_target_calls']==report['original_C_target_calls']==0
    assert audit['status']=='PASS_FILE_ONLY_REFERENCE_VERIFICATION' and audit['reference_report']==identity(reference_path)
    assert audit['rejected_attempts']==[] and report['verify_receipt']==audit
    assert audit['new_compilers']==audit['new_static_decoders']==audit['new_library_loads']==audit['new_target_calls']==0
    assert [row['label'] for row in report['commands']]==['provenance-tests','reference-build','reference-file-only-verify']
    for row in report['commands']:
        assert row['exit']==0 and row['elapsed_seconds']>=0
        for stream in ('stdout','stderr'):assert (preflight/(row['label']+'.'+stream)).is_file()
    snapshot=document(preflight/'source-manifest.json');assert len(snapshot)==3
    for name,row in snapshot.items():
        saved=preflight/'inputs'/name;assert row==file_metadata(saved)==file_metadata(root/name)
        assert saved.read_bytes()==(root/name).read_bytes()
    model_reports={};model_manifests={}
    for number,tests in ((1,14),(2,16)):
        directory=base/f'gcd-v2-cases-preflight-r{number}';model=document(directory/'report.json');model_audit=document(directory/'audit-receipt.json')
        assert model['status']=='PASS_MODEL_ONLY' and model['exit']==0
        assert model_audit['status']=='PASS' and model_audit['tests']==tests and model_audit['rejected_attempts']==[]
        assert [row['hash_seed'] for row in model_audit['accepted_python_processes']]==['1','987654']
        assert len(model_audit['accepted_python_processes'])==len(model_audit['matched_python_launches'])==2
        for admitted,spawned in zip(model_audit['accepted_python_processes'],model_audit['matched_python_launches'],strict=True):
            assert admitted['argv']==spawned['argv'] and admitted['hash_seed']==spawned['hash_seed']
        assert all(model_audit[k]==0 for k in ('new_HIA_compiler_processes','new_original_C_compiler_processes','HIA_target_calls','original_C_target_calls','library_loads'))
        manifest=document(directory/'source-manifest.json');assert len(manifest)==41
        for name,row in manifest.items():
            assert row==file_metadata(directory/'inputs'/name)
            if number==2:assert row==file_metadata(root/name)
        model_reports[str(number)]=identity(directory/'report.json');model_manifests[number]=manifest
    assert set(model_manifests[1])==set(model_manifests[2])
    assert {name for name in model_manifests[1] if model_manifests[1][name]!=model_manifests[2][name]}=={
        'tests/linux_gcd_v2_cases.py','tests/test_linux_gcd_v2_cases.py'}
    foundation_path=base/'gcd-v2-reader-foundation-preflight-r1/report.json';foundation=document(foundation_path)
    assert foundation['status']=='PASS_READER_FOUNDATION_ONLY' and foundation['synthetic_row_accepts']==42 and foundation['synthetic_event_pairs']==84
    assert len(foundation['synthetic_corruptions_rejected'])==21 and foundation['rejected_execution_attempts']==[]
    assert foundation['observations_are_native_calls'] is foundation['actual_native_observations_read'] is False
    assert all(foundation[k]==0 for k in ('new_compilers','new_static_decoders','new_HIA_calls','new_original_C_calls','new_library_loads'))
    assert bound(foundation['reader']).stat().st_size==20951 and foundation['reader']['sha256']=='2a48a40baafb5c1aeaa912b69d2a0c489c3732d8bc47073dfcfb55c0b92d3852'
    checkpoints=[
        check_checkpoint(Path('/tmp/heptakernel-0095-native-work-5/fd-gcd-v2-generation5-recovery-r1/source-r1-readback-manifest.json'),
            (309547,'108b34d587d594022acded70a887f237da1fd19538bfcd5d09fd39c9f2fc1a24',165,1306735),
            {'repo/tests/test_linux_gcd_v2_cases.py':base/'gcd-v2-cases-preflight-r1/inputs/tests/test_linux_gcd_v2_cases.py'}),
        check_checkpoint(Path('/tmp/heptakernel-0095-native-work-5/fd-gcd-v2-generation5-recovery-r1/source-r2-recovery-manifest.json'),
            (441455,'6629f10f132137fa6de3d5a9dd4468eba31a36c09f6bee91f4d5c06993d0e432',218,1826782)),
        check_checkpoint(Path('/tmp/heptakernel-0095-native-work-5/fd-gcd-v2-generation5-recovery-r1/foundation-r1-recovery-manifest.json'),
            (29882,'4895ca4c0efb43f883aba0f98d3314807ea0cc1260c4fe99b5619626ad3fccec',18,131802)),
    ]
    failure=historical_build_readback(root)
    assert not denied
    return dict(separate_preliminary_reference=identity(reference_path),separate_preliminary_C_compilations=2,
        separate_preliminary_C_compiler_attempts=2,separate_preliminary_GCC_driver_processes=7,preliminary_reference_is_campaign_proof=False,
        reference_test_preflight=identity(preflight/'report.json'),preliminary_file_only_audit=identity(preflight/'verify-receipt.json'),
        generation5_history=generation5_readback(root),model_only_preflights=model_reports,source_review=identity(review_path),foundation_preflight=identity(foundation_path),
        source_and_foundation_checkpoints=checkpoints,historical_failed_HIA_build=failure,reference_C_compile_failures=0,
        reference_library_preflight_scope='Expected saved file/text bytes only; no target load or sealing performed')


def synthetic_preflight(plans,variants):
    selected=[]
    for entry in HIA_EXPORTS:
     rows=[p for p in plans if p['variant']=='correct' and p['case']['entry']==entry]
     for predicate in [lambda r:r['left']==r['right']==0,lambda r:r['left']>U32,
                       lambda r:r['right']>U32,lambda r:r['left']!=r['right']]:
      row=next(p for p in rows if predicate(p['case']))
      if row not in selected:selected.append(row)
     selected.append(max(rows,key=lambda p:independent_model(p['case'])['original_c_return']))
    selected.extend(p for p in plans if p['variant']!='correct')
    bindings={name:dict(kind='EXPLICIT_SYNTHETIC_BINDING_NOT_NATIVE',tag=name) for name in [*variants,'original_c']}
    records=[];event_pairs=0
    for index,p in enumerate(selected):
     correct=independent_model(p['case']);row=dict(index=index,spec=p)
     for side in ['hia','original_c']:
      is_c=side=='original_c';lib='original_c' if is_c else p['variant']
      value=correct['original_c_return'] if is_c else (correct['return_u64'] if p['variant']=='correct' else WRONG_VALUES[p['variant']])
      row[side]=dict(entry=C_EXPORTS[p['case']['entry']] if is_c else p['case']['entry'],
       argv=correct['original_c_args'] if is_c else [p['case']['left'],p['case']['right']],signature=signature(p['case'],side),value=value,
       library_before=bindings[lib],library_after=bindings[lib])
     check_row(row,p,index,bindings)
     for side in ['hia','original_c']:
      call=row[side];attempt=dict(index=index,side=side,entry=call['entry'],event='attempt',argv=call['argv'],signature=call['signature'])
      returned=dict(index=index,side=side,entry=call['entry'],event='return',value=call['value'],result_type=call['signature']['result'])
      check_events(iter([canonical(attempt),canonical(returned)]),row,side);event_pairs+=1
     records.append(row)
    rejected=[]
    def reject(name,row,change):
     candidate=copy.deepcopy(row);change(candidate);assert canonical(candidate)!=canonical(row)
     try:check_row(candidate,row['spec'],row['index'],bindings)
     except (AssertionError,KeyError,TypeError,ValueError):rejected.append(name)
     else:raise AssertionError('Synthetic corruption was accepted: '+name)
    base=records[0]
    reject('boolean-index',base,lambda x:x.__setitem__('index',False))
    for side in ['hia','original_c']:
     reject(side+'-boolean-word',base,lambda x,s=side:x[s]['argv'].__setitem__(0,False))
     reject(side+'-missing-word',base,lambda x,s=side:x[s]['argv'].pop())
     reject(side+'-extra-word',base,lambda x,s=side:x[s]['argv'].append(0))
     reject(side+'-boolean-return',base,lambda x,s=side:x[s].__setitem__('value',False))
     reject(side+'-negative-return',base,lambda x,s=side:x[s].__setitem__('value',-1))
     reject(side+'-over-u64',base,lambda x,s=side:x[s].__setitem__('value',1<<64))
     reject(side+'-wrong-signature',base,lambda x,s=side:x[s]['signature']['parameters'].__setitem__(1,'unsigned-int32'))
     reject(side+'-library-identity',base,lambda x,s=side:x[s].__setitem__('library_after',dict(kind='substituted')))
    wide32=next(r for r in records if WIDTHS[r['spec']['case']['entry']]==32 and r['spec']['case']['left']>U32)
    reject('raw-left-must-not-narrow',wide32,lambda x:x['hia']['argv'].__setitem__(0,x['hia']['argv'][0]&U32))
    reject('C-left-must-normalize',wide32,lambda x:x['original_c']['argv'].__setitem__(0,x['spec']['case']['left']))
    wide64=next(r for r in records if r['original_c']['value']>U32)
    reject('C-ulong-result-must-not-narrow',wide64,lambda x:x['original_c'].__setitem__('value',x['original_c']['value']&U32))
    wide_wrong=records[-1];assert wide_wrong['hia']['value']==4294967296
    reject('wrong-HIA-full-u64-retained',wide_wrong,lambda x:x['hia'].__setitem__('value',0))
    assert len(rejected)==len(set(rejected))==21 and not denied
    return dict(synthetic_row_accepts=len(records),synthetic_event_pairs=event_pairs,synthetic_corruptions_rejected=rejected,observations_are_native_calls=False)


def external_reader_schema_failure():
    base=Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-independent-observations-r2')
    files={p.name:identity(p) for p in sorted(base.iterdir()) if p.is_file()}
    assert set(files)=={'reader.py','driver.py','command.json','stdout.txt','stderr.txt','process.json'}
    assert files['reader.py']['bytes']==72964 and files['reader.py']['sha256']=='06d787ef6d33f49e2c0775fabf1ae6eaf3318ab3aa0a5a5ec856a23b577da273'
    assert files['process.json']['sha256']=='f921d9457a92e03945059f6c931458bbd8e9ffa483b3846979ea1581677c56d8'
    assert files['stderr.txt']['sha256']=='c7ee7e027fe73c8fea2690480e1509baa3d7d059d8a5b0839314dc56aad4dea7'
    process=document(base/'process.json');command=document(base/'command.json')
    assert type(process['exit']) is int and process['exit']==1 and process['argv']==command['argv']
    assert all(type(process[key]) is int and process[key]==0 for key in ('new_compilers','new_decoders','new_target_calls'))
    assert (base/'stdout.txt').read_bytes()==b'' and "KeyError: 'preflight_report'" in (base/'stderr.txt').read_text()
    correction=base.parent/'gcd-v2-reader-preparation-r1'
    return dict(classification='External file-only reader expected the prior execution-process provenance schema',
        original_attempt_files=files,correction_creator=identity(correction/'fix-execution-schema-r2.py'),
        exact_patch=identity(correction/'execution-schema-r2.diff'),correction_report=identity(correction/'execution-schema-r2.json'),
        original_attempt_completed=False,qualification_inputs_changed=False,qualification_records_changed=False,
        new_HIA_or_original_C_calls=0,new_compilers=0,new_decoders=0,new_library_loads=0)


def external_reader_replay_schema_failure():
    base=Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-independent-observations-r3')
    files={p.name:identity(p) for p in sorted(base.iterdir()) if p.is_file()}
    assert set(files)=={'reader.py','driver.py','command.json','stdout.txt','stderr.txt','process.json'}
    assert files['reader.py']['bytes']==76493 and files['reader.py']['sha256']=='851ba1459361d3d0382008afdf8733e5afa9804cc85df901ccbf61a7db1547b6'
    process=document(base/'process.json');command=document(base/'command.json')
    assert type(process['exit']) is int and process['exit']==1 and process['argv']==command['argv']
    assert all(type(process[key]) is int and process[key]==0 for key in ('new_compilers','new_decoders','new_target_calls'))
    assert (base/'stdout.txt').read_bytes()==b'' and "KeyError: 'output'" in (base/'stderr.txt').read_text()
    correction=base.parent/'gcd-v2-reader-preparation-r1'
    return dict(classification='External file-only reader expected an output field in a saved replay report that binds its directory through captured execution',
        original_attempt_files=files,correction_creator=identity(correction/'fix-replay-output-schema-r3.py'),
        exact_patch=identity(correction/'replay-output-schema-r3.diff'),correction_report=identity(correction/'replay-output-schema-r3.json'),
        original_attempt_completed=False,qualification_inputs_changed=False,qualification_records_changed=False,
        new_HIA_or_original_C_calls=0,new_compilers=0,new_decoders=0,new_library_loads=0)




PARTS_MANIFEST_SHA='a3432526f7276137e11498153912418c983372f9e171472e7d0ab7f922da2d26'

def read_archive_parts(destination,manifest):
    def metadata(path):
        assert path.is_file() and not path.is_symlink()
        raw=path.read_bytes();return dict(bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)
    parts_path=destination/'parts.json';assert sha(parts_path.read_bytes())==PARTS_MANIFEST_SHA
    parts=document(parts_path)
    assert parts['schema']=='heptakernel.gcd-v2.archive-parts.v1' and parts['status']=='PARTS_WRITTEN_AND_READ_BACK'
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
    assert sha(path.read_bytes())=='3644f7a6cea916117833c7d50e892f2433186ae2ff3ca1d3e807ca010997be07'
    row=document(path);parts=document(destination/'parts.json')
    assert row['schema']=='heptakernel.gcd-v2.archive-assembly-readback.v1'
    assert row['status']=='EXACT_ASSEMBLY_READBACK_PASS'
    assert row['byte_for_byte_compared'] is row['fresh_archive_reassembly_performed'] is row['one_original_logical_archive'] is True
    assert row['compared_bytes']==len(raw)==20351404 and row['comparison_chunks']==20 and row['ordered_part_count']==3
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
    assert restored==Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-reassembled-r1.tar.xz')
    assert restored!=destination/'raw-evidence.tar.xz' and restored.read_bytes()==raw
    assert {key:row['restored_archive'][key] for key in ('bytes','sha256','mode')}==manifest['archive']
    template=mode_bound(row['original_restore_template'])
    assert template==Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-restore-parts-r1.py')
    assert template.read_bytes()==(destination/'restore.py').read_bytes()
    receipt_path=mode_bound(row['restoration_cli_receipt'])
    assert receipt_path==Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-restoration-cli-r1.json')
    actual=document(receipt_path);assert actual==row['restoration_cli_result']
    assert actual['status']=='PASS_REASSEMBLED_ARCHIVE' and actual['archive']==row['restored_archive']
    assert actual['ordered_parts']==parts['parts'] and actual['reassembled_file_reread'] is True
    assert actual['parts_manifest']==identity(destination/'parts.json')
    assert actual['execution_rejections']==[]
    assert all(type(actual[key]) is int and actual[key]==0 for key in ('new_compilers','new_decoders','new_targets','new_library_loads'))
    process_path=mode_bound(row['restoration_process_identity'])
    assert process_path==Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-retention-r1/restore/process.json')
    process=document(process_path);assert process==row['restoration_process']
    assert process['status']=='EXITED' and process['phase']=='restore' and process['exit']==0
    assert type(process['pid']) is int and process['pid']>0 and process['elapsed_seconds']>0
    expected_argv=['/usr/bin/python3','-I','-S','-B',str(destination/'restore.py'),'--parts-dir',str(destination),
                   '--output',str(restored),'--receipt',str(receipt_path)]
    assert process['argv']==expected_argv and process['cwd']==str(root)
    command=document(mode_bound(process['command']))
    assert command['argv']==expected_argv and command['cwd']==str(root) and command['phase']=='restore'
    assert command['subject_execution_requested'] is False
    assert command['environment_overrides']==dict(LANG='C',LC_ALL='C',TMPDIR='/tmp/heptakernel-0095-native-work-5')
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



def archive_readback(root,destination,receipt):
    pins={'manifest.json':'e65cfe7e1e753978484f9a4126d3e45c6d2ccab0a9753137d51d0f55d731e9e6',
          'receipt.json':'d2735f802e93240f87123010e416514abb3984fe1d2b9bcf10575acd1bb0988b',
          'README.md':'b61a7117de4563bf20151e9843b55313d3edbfb2ef05987c45419702309ecb0d'}
    for name,checksum in pins.items():assert sha((destination/name).read_bytes())==checksum
    manifest=document(destination/'manifest.json');summary=document(destination/'receipt.json')
    assert manifest['schema']=='heptakernel.gcd-v2-native-retention.v1' and manifest['status']=='ARCHIVE_READBACK_PASS'
    assert manifest['bound_source_inputs']==122 and manifest['bound_source_bytes']==1514435
    raw,parts_receipt=read_archive_parts(destination,manifest)
    assert len(raw)==20351404 and sha(raw)=='46fda0b4d2d5c0c816a72edee7b903877c2b73d89dc0f56bd2a94ea50d7ef5dd'
    assert summary['schema']=='heptakernel.gcd-v2-native-receipt.v1' and summary['status']=='NATIVE_AND_AUDITED_REPLAY_PASS'
    for name in ('build_report','native_report','replay_report'):
        current=receipt[name];row=manifest[name]
        assert set(row)=={'bytes','sha256','mode'} and set(current)=={'path','bytes','sha256'}
        assert current['bytes']==row['bytes'] and current['sha256']==row['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode']
        assert summary[name]==row
    numbers={'actual_r1_compiler_attempts':34,'completed_r1_compiler_processes':33,'completed_r1_native_gates':11,
        'failed_r1_compiler_attempts':1,'actual_r2_compiler_attempts':102,'completed_r2_compiler_processes':102,
        'completed_r2_native_gates':34,'total_actual_hia_compiler_attempts':136,'total_completed_hia_compiler_processes':135,
        'total_completed_native_gates':45,'total_hia_compiler_failures':1,'qualified_campaign_c_compilations':2,
        'separate_reference_preflight_c_compilations':2,'qualified_campaign_gcc_driver_processes':7,
        'separate_preflight_gcc_driver_processes':7,'total_retained_c_compile_attempts':4,'actual_c_compile_failures':0,
        'historical_failed_c_compile_attempts':0,'total_retained_gcc_driver_processes':14}
    for key,value in numbers.items():assert type(manifest[key]) is int and manifest[key]==value
    assert manifest['native_mutation_adaptations']==receipt['native_mutation_adaptations']==summary['native_mutation_adaptations']
    for key in ('historical_completed_preflights_rerun','historical_reports_rewritten','native_ilp32_abi_executed',
                'efficient_ffs_branch_executed','static_key_state_executed','preliminary_reference_is_campaign_proof',
                'independent_preflight_is_native_qualification','fresh_location_restoration_tested','self_contained_restoration'):
        assert manifest[key] is False
    for key in ('correct_original_hia_unchanged','old_original_mutation_data_unchanged',
                'original_14880_labels_order_and_repeated_stimuli_preserved','original_32_wrong_reachable_behaviors_preserved',
                'all_qualified_inputs_unchanged_during_successful_r2','new_generation5_restoration_review_separate',
                'external_checkpoint_identity_shape_failure_preserved','generation4_delta_terminal_retained_from_tool_history',
                'uncheckpointed_generation4_delta_preflight_raw_lost'):
        assert manifest[key] is True
    assert manifest['additional_full_u64_incorrect_return_observed']==4294967296
    assert manifest['lost_generation4_delta_report']==dict(bytes=39868,sha256='76e763d1c9d3cf0a176e304d6e5891e9b58a964ae33eaf4218c4fcd6589432a7')
    assert manifest['loss_documentation']=='generation4-delta-history/README.md'
    assert all(type(manifest[key]) is int and manifest[key]==0 for key in ('new_compiler_calls','new_subject_calls',
        'new_original_c_calls','new_guest_executions','new_decoder_processes','new_library_loads'))
    assert manifest['retention_execution_guard']['rejected_attempts']==[]
    assert manifest['full_linux_acceptance']=='HOLD' and manifest['default_runtime_adopted'] is False
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    assert roots['repo']==root
    named_files={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    prepared=Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-reader-preflight-r1')
    current=roots['independent-observations']
    assert current==Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-independent-observations-r4')
    assert document(prepared/'process.json')['exit']==0 and (prepared/'stderr.txt').read_bytes()==b''
    preflight=document(prepared/'report.json')
    assert preflight['status']=='PASS_READER_PREPARATION_ONLY' and preflight['planned_HIA_calls']==preflight['planned_original_C_calls']==14913
    assert preflight['subject_modules']==34 and preflight['source_inputs_reviewed']==122 and preflight['actual_observations_read'] is False
    assert preflight['rejected_execution_attempts']==[]
    assert all(preflight[key]==0 for key in ('new_HIA_calls','new_original_C_calls','new_decoder_calls','new_compiler_calls','new_library_loads'))
    assert {p.name for p in current.iterdir()}=={'reader.py','driver.py','command.json','stdout.txt','stderr.txt','process.json','report.json'}
    assert sha((current/'reader.py').read_bytes())=='c2a31e1fd8886f576107a96679d5449377b89c2265ebb2297b64f9459573e85b'
    assert (current/'stderr.txt').read_bytes()==b'' and document(current/'process.json')['exit']==0
    saved=document(current/'report.json');assert saved['status']=='PASS' and saved['counts']==receipt['counts']
    assert mode_bound(summary['independent_observation_readback'])==current/'report.json'
    assert saved['external_reader_failure_history']==receipt['external_reader_failure_history'] and len(saved['external_reader_failure_history'])==2
    assert summary['independent_reader_outer_metadata_failures_preserved'] is True
    assert summary['entry_calls']==receipt['worker']['per_entry_calls']
    for key,value in summary['observed_counts'].items():assert type(value) is int and receipt['counts'][key]==value
    assert summary['hia_attempts']==summary['hia_returns']==summary['original_c_attempts']==summary['original_c_returns']==14913
    assert summary['saved_record_controls']==70 and summary['saved_event_controls']==43
    assert summary['added_wrong_full_u64_observed']==4294967296 and summary['maximum_export_stack_bytes']==10000
    assert summary['ffi_attempt_return_events']==59652 and summary['compiled_subject_modules']==34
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
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==2716
    assert logical_bytes==manifest['logical_bytes']==96446251
    assert len([name for name in names if name.startswith('bound-source/')])==122
    for role,report_key in [('build','build_report'),('native','native_report'),('replay','replay_report'),('failed-build','failed_r1_build_report')]:
        assert manifest['files'][role+'/report.json']==manifest[report_key]
    retention_path=Path('/tmp/heptakernel-0095-native-work-5/gcd-v2-independent-retention-r1.json')
    retained_files=document(retention_path)['files'];retained_originals={}
    for name in names:
        origin=named_files.get(name)
        if origin is None:
            prefix,relative=name.split('/',1)
            if prefix in roots:origin=roots[prefix]/relative
        retained_originals.setdefault(str(origin),set()).add(name)
    for row in retained_files.values():
        assert row['path'] in retained_originals,row['path']
        assert any(manifest['files'][name]=={key:row[key] for key in ('bytes','sha256','mode')} for name in retained_originals[row['path']])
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
    receipt['historical_and_current_compiler_counts']=numbers
    receipt['preliminary_reference_is_campaign_proof']=False;receipt['historical_reports_modified']=False
    receipt['successful_reader_preparation']=identity(prepared/'report.json')
    receipt['successful_independent_observation_report']=identity(current/'report.json')
    receipt['complete_independent_history_manifest']=identity(retention_path)
    receipt['complete_independent_history_members_retained']=len(retained_files)
    receipt['published_summary']=identity(destination/'receipt.json')


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('root','build','native','replay','validation'):parser.add_argument('--'+name,required=True,type=Path)
    args=parser.parse_args();root=args.root.resolve();destination=args.validation.resolve()
    assert destination==root/'validation/native-linux-gcd-v2-20261230'
    receipt=saved_readback(root,args.build.resolve(),args.native.resolve(),args.replay.resolve())
    receipt['preparations']=preparation_readback(root)
    receipt['external_reader_failure_history']=[external_reader_schema_failure(),external_reader_replay_schema_failure()]
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['reader']=identity(__file__)
    output=destination/'independent-readback.json';assert not output.exists()
    output.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=receipt['status'],counts=receipt['counts'],archive=receipt['archive'],
        ordered_parts=len(receipt['publication_parts']['ordered_parts']),actual_previous_reassembly_verified=True,receipt=str(output)),sort_keys=True))


if __name__=='__main__':main()
