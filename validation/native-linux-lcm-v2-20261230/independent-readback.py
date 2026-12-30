#!/usr/bin/env python3
"""Independently read saved scalar LCM observations; no target execution."""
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





WIDTHS={('native_linux_'+name+str(width)+'_v1'):width for name in ('lcm','lcm_not_zero') for width in (32,64)}
HIA_EXPORTS=tuple(WIDTHS)
C_EXPORTS={entry:'oracle_'+entry.removeprefix('native_linux_').removesuffix('_v1') for entry in HIA_EXPORTS}
C_SIGNATURES={name:dict(parameters=['unsigned-long64','unsigned-long64'],result='unsigned-long64') for name in C_EXPORTS.values()}
EXPECTED_COUNTS=dict(zip(HIA_EXPORTS,(7216,7664,7216,7664)))
SCHEMA='heptakernel.linux-lcm-native.v2'
LEGACY_PINS={'src/linux_lcm_v1.hepta': (12355, '46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995'), 'tools/author_linux_lcm_v1.py': (49502, '9fa2598cb6c98652a1050a41c6704fe0b728d757837ea387a255b37b78eddd67'), 'tests/linux_lcm_v1_cases.py': (4145, 'd35315c1d8be72a084a7b4bad70b60540f1da48489afe421142614ee566a78d3'), 'tests/linux_lcm_native_cases.py': (25020, 'c91cf8cf10eecf46b1ba3b6f9e52be821e5a5cf6fb289dbe508cdda8dd8a239d'), 'tests/linux_lcm_v1_reference.py': (1150, 'f665bcc33892b822925102f7450c0a583a3222810436c2acb25925b00f034615'), 'tests/test_linux_lcm_v1.py': (54705, '6d70ce73160562fb6513578f5d05ecc8000f68c8c6867b0f3058b77da8633d2f'), 'tests/linux_lcm_v1_text.py': (18559, 'a5bc42f3555f8c826e93d3b0ff10cc460be0c7d526c794477b0a62570d0365aa')}
FOUNDATION_PINS={'tools/author_linux_lcm_v2.py': (8258, '8422e5d8c11307e6948c6f37e9be07d1f477ce5f9c83dc1d55742cc49e427f18'), 'tests/linux_lcm_v2_cases.py': (10922, 'eac6408ed78c84e0d181123b3efcc6041156b6e2f7d79e4f5becad28e271bcde'), 'compatibility/native-linux-lcm-v2-abi.json': (5160, 'f0829f3f39ad37a5c9cbc7e13db44d7a67a7f1168330c26642611eec0e1ebeb6'), 'tests/linux_lcm_v2_reference.py': (19586, '055102a82a477ef53b7c93bdb97ca5c9e2d0163c2f4055bf903e8b46759d17fa'), 'tests/test_linux_lcm_v2_reference.py': (13040, '9ca53cf68a042c4b2a940fdb0e079e38b43df907bfdfe1bbef0bbb03c9a62e55'), 'compatibility/native-linux-lcm-v2-linux-source-lock.json': (18856, 'c7049425f1ad57575763c3595ad17f1d72c448f6cbc19208feda35b126460315'), 'tests/test_linux_lcm_v2_cases.py': (22393, 'd592e54d258e4f203f9a3dc5122cc189bbd537c35dd1d363048555e63f3054f8')}
WRONG_VALUES={'lcm-32-left-add': 4294967295, 'lcm-32-right-add': 4294967295, 'lcm-32-zero-input-mask': 0, 'lcm-32-wrong-left-zero': 7, 'lcm-32-wrong-right-zero': 7, 'lcm-32-divide-right': 27, 'lcm-32-gcd-left-left': 9, 'lcm-32-add-instead-of-product': 11, 'lcm-32-zero-output-mask': 0, 'lcm-32-multiply-before-divide': 0, 'lcm-32-divide-by-right-not-gcd': 0, 'lcm-32-wrong-input-width': 15, 'lcm-64-left-add': 18446744073709551615, 'lcm-64-right-add': 18446744073709551615, 'lcm-64-zero-input-mask': 0, 'lcm-64-wrong-left-zero': 7, 'lcm-64-wrong-right-zero': 7, 'lcm-64-divide-right': 27, 'lcm-64-gcd-left-left': 9, 'lcm-64-add-instead-of-product': 11, 'lcm-64-zero-output-mask': 0, 'lcm-64-multiply-before-divide': 0, 'lcm-64-divide-by-right-not-gcd': 0, 'lcm-64-wrong-input-width': 18, 'lcm-not-zero32-wrong-right-fallback': 0, 'lcm-not-zero32-lost-left-fallback': 0, 'lcm-not-zero32-reverse-result-test': 9, 'lcm-not-zero32-return-left-not-lcm': 6, 'lcm-not-zero32-left-add': 4294967295, 'lcm-not-zero32-zero-input-mask': 0, 'lcm-not-zero64-wrong-right-fallback': 0, 'lcm-not-zero64-lost-left-fallback': 0, 'lcm-not-zero64-reverse-result-test': 9, 'lcm-not-zero64-return-left-not-lcm': 6, 'lcm-not-zero64-left-add': 18446744073709551615, 'lcm-not-zero64-zero-input-mask': 0, 'lcm-gcd-correction-or32': 315, 'lcm-gcd-correction-or64': 315, 'lcm-divider-missing-top-bit': 0, 'lcm-divider-strict-remainder-comparison': 9, 'lcm-divider-negative-quotient-digit': 18446744073709551598, 'lcm-divider-add-remainder': 27, 'lcm64-return-plus-u32-limit': 4294967296}



def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def independent_model(case):
    assert type(case) is dict and set(case)=={'id','entry','left','right'}
    assert type(case['id']) is str and case['id'] and type(case['entry']) is str and case['entry'] in HIA_EXPORTS
    assert all(type(case[key]) is int and 0<=case[key]<=MASK for key in ('left','right'))
    modulus=1<<WIDTHS[case['entry']];args=[case['left']%modulus,case['right']%modulus]
    full=math.lcm(*args)%(1<<64);value=full%modulus
    if '_not_zero' in case['entry']:
        if not full:full=args[1] if args[1] else args[0]
        if not value:value=args[1] if args[1] else args[0]
    return dict(return_u64=value,original_c_args=args,original_c_return=full,original_c_return_type='unsigned long')


def check_reference(reference,root):
    import ast
    assert reference['schema']=='heptakernel.linux-lcm-reference.v2' and reference['status']=='BUILT'
    assert reference['original_c_compilations']==reference['original_c_compiler_attempts']==2
    assert reference['compiler_driver_processes_started']==len(reference['commands'])==7
    assert len(reference['source_inputs'])==70 and reference['source_preflight']['file_count']==20
    check_sources(reference,root,'inputs');check_artifacts(reference)
    for name,row in reference['source_inputs'].items():assert (root/name).stat().st_mode&0o777==row['mode']
    configuration=reference['configuration'];lock_path=root/'compatibility/native-linux-lcm-v2-linux-source-lock.json'
    assert sha(lock_path.read_bytes())=='c7049425f1ad57575763c3595ad17f1d72c448f6cbc19208feda35b126460315'
    lock=document(lock_path)
    assert configuration==dict(**lock['profile'],original_definitions=3,unchanged_regions=4,
        original_selected_bytes=848,original_definition_bytes=762,
        strict_aliasing_flag='-fno-strict-aliasing',strict_overflow_flag='-fno-strict-overflow')
    assert reference['signatures']==C_SIGNATURES and reference['exports']==list(C_EXPORTS.values())
    preflight=reference['source_preflight'];assert preflight['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert bound(preflight['lock'])==lock_path and preflight['repository']=='torvalds/linux'
    assert len(preflight['files'])==20 and len(preflight['source_locks'])==1
    for name,row in preflight['source_locks'].items():
        assert bound(row)==root/name and (root/name).stat().st_mode&0o777==row['mode']
    for name,row in preflight['files'].items():
        raw=bound(row).read_bytes();assert root/name==Path(row['path'])
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
        assert (root/name).stat().st_mode&0o777==row['mode']
    unit_path=bound(reference['source']);unit=unit_path.read_bytes();assert unit_path==Path(reference['output'])/'lcm-reference.c'
    assert len(reference['regions'])==4
    for row in reference['regions']:
        original=(root/row['parent_path']).read_bytes();raw=original[row['original_offset']:row['original_offset']+row['bytes']]
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        assert unit[row['translation_unit_offset']:row['translation_unit_offset']+row['bytes']]==raw
        assert original[:row['original_offset']].count(b'\n')+1==row['first_line']
    assert sum(row['bytes'] for row in reference['regions'])==848
    assert [(r['name'],r['bytes']) for r in reference['regions']]==[('swap',86),('gcd',511),('lcm',116),('lcm_not_zero',135)]
    helper=ast.parse((root/'tests/linux_lcm_v2_reference.py').read_bytes());literal={}
    for node in helper.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            if node.targets[0].id in ('PREAMBLE','WRAPPERS','FLAGS'):literal[node.targets[0].id]=ast.literal_eval(node.value)
    assert set(literal)=={'PREAMBLE','WRAPPERS','FLAGS'}
    exact=bytearray(literal['PREAMBLE'])
    for row in lock['definitions']:
        exact.extend(('\n/* Exact original region: '+row['name']+' */\n').encode())
        exact.extend(row['text'].encode());exact.extend(b'\n')
    exact.extend(literal['WRAPPERS']);assert unit==bytes(exact)
    for symbol in ('lcm','lcm_not_zero'):
        for width in (32,64):
            wrapper=('unsigned long oracle_'+symbol+str(width)+'(unsigned long left, unsigned long right)\n{\n    return '+symbol+'(left, right);\n}').encode()
            assert wrapper in unit
    assert configuration['actual_C_return_is_never_narrowed'] is configuration['observed_HIA_return_is_never_masked'] is True
    assert configuration['numeric32_return_projection_is_machine_abi'] is False
    old_lock=document(root/'compatibility/native-linux-lcm-v1-linux-source-lock.json')
    assert old_lock['repository']=='torvalds/linux' and len(old_lock['files'])==20
    for symbol in ('gcd','lcm','lcm_not_zero'):assert old_lock['definitions'][symbol]['text'].encode() in unit
    assert len(old_lock['definitions']['gcd']['text'].encode())==511
    assert b'#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)\n\tif (static_branch_likely(&efficient_ffs_key))\n\t\treturn binary_gcd(a, b);\n#endif' in unit
    assert b'static unsigned long binary_gcd(' not in unit
    assert b'#define swap(a, b) \\\n\tdo { typeof(a) __tmp = (a); (a) = (b); (b) = __tmp; } while (0)\n' in unit
    assert configuration['CONFIG_CPU_NO_EFFICIENT_FFS']==1 and configuration['low32_selection_at_call_boundary'] is True
    assert configuration['native_ilp32_abi_executed'] is configuration['efficient_ffs_branch_executed'] is configuration['static_key_state_executed'] is False
    assert [row['count'] for row in reference['dependencies']]==[1,1]
    for row in reference['dependencies']:
        dep=bound(row['file']).read_text()
        assert row['exact_set'] is True and row['inputs']=={'lcm-reference.c':reference['source']}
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
    projected_C=row['original_c']['value']%(1<<WIDTHS[case['entry']])
    if not wrong:assert row['hia']['value']==projected_C
    else:assert row['hia']['value']!=projected_C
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



REVIEW_PINS={'tests/test_linux_lcm_v2_native.py': (62435, '26908ce6d111c909e3b95ffcaaf8afed77ee8e7e7d54baed2a1c4af802d9b254'), 'docs/native-linux-lcm-v2.md': (15256, '2e57bfa328a4949d4f71628b949951f1551ee8bc7d279ad7a5b08a5be7f7dfe5'), '.github/workflows/native-linux-lcm-v2.yml': (18926, '16b7b14a696f65100ff14dc4b7e2053badd66944cbca06866e4d9396a64a0c23')}
QUALIFICATION_SOURCE_FILES=129
QUALIFICATION_SOURCE_BYTES=1620466
OBSERVATION_KEYS=('hia_calls', 'original_c_calls', 'correct_calls', 'incorrect_calls', 'lcm32_calls', 'lcm64_calls', 'lcm_not_zero32_calls', 'lcm_not_zero64_calls', 'numeric32_calls', 'numeric64_calls', 'c_unsigned_long64_calls', 'numeric32_high_left_carrier_calls', 'numeric32_high_right_carrier_calls', 'numeric64_above_u32_left_calls', 'numeric64_above_u32_right_calls', 'selected_both_zero_calls', 'selected_left_zero_calls', 'selected_right_zero_calls', 'selected_equal_nonzero_calls', 'not_zero_selected_zero_operand_calls', 'hia_zero_returns', 'original_c_zero_returns', 'hia_returns_above_u32', 'original_c_returns_above_u32', 'numeric32_original_c_returns_above_u32', 'numeric32_correct_full_c_projection_calls', 'numeric32_hia_returns_above_u32', 'added_wide_wrong_calls')
CONTROL_NAMES=('row-index', 'row-index-boolean', 'original-label', 'original-entry', 'variant-identity', 'missing-hia-call', 'missing-c-call', 'hia-left-word', 'hia-right-word', 'hia-extra-argument', 'c-extra-argument', 'hia-missing-argument', 'c-missing-argument', 'hia-reordered-arguments', 'c-reordered-arguments', 'hia-entry', 'c-entry', 'hia-abi-return', 'hia-abi-left', 'hia-abi-right', 'hia-result', 'c-result', 'hia-text-hash', 'hia-file-hash', 'c-text-hash', 'c-file-hash', 'wrong-subject-library', 'c-library-substitution', 'wrong-hia-wide-narrowed', 'c64-high-return-narrowed', 'row-extra-field', 'hia-observation-extra-field', 'c-observation-extra-field', 'repeated32-label', 'hia-wide32-left', 'c32-selected-left', 'hia-wide32-right', 'c32-selected-right', 'c32-abi-return', 'c32-abi-left', 'c32-abi-right', 'c32-result', 'repeated64-label', 'hia-wide64-left', 'c64-selected-left', 'hia-wide64-right', 'c64-selected-right', 'c64-abi-return', 'c64-abi-left', 'c64-abi-right', 'c64-result', 'hia-boolean-result', 'hia-negative-result', 'hia-return-over-u64', 'hia-left-argument-boolean', 'hia-left-argument-negative', 'hia-left-argument-over-u64', 'hia-right-argument-boolean', 'hia-right-argument-negative', 'hia-right-argument-over-u64', 'c-boolean-result', 'c-negative-result', 'c-return-over-u64', 'c-left-argument-boolean', 'c-left-argument-negative', 'c-left-argument-over-u64', 'c-right-argument-boolean', 'c-right-argument-negative', 'c-right-argument-over-u64', 'event-hia-left-raw', 'event-hia-right-raw', 'event-entry', 'event-index-boolean', 'event-hia-extra-argument', 'event-hia-missing-argument', 'event-hia-reordered-arguments', 'event-hia-boolean-result', 'event-hia-negative-result', 'event-hia-return-over-u64', 'event-hia-left-argument-boolean', 'event-hia-right-argument-boolean', 'event-c-extra-argument', 'event-c-missing-argument', 'event-c-reordered-arguments', 'event-c-boolean-result', 'event-c-negative-result', 'event-c-return-over-u64', 'event-c-left-argument-boolean', 'event-c-right-argument-boolean', 'event-missing-return', 'event-extra-field', 'event-wrong-hia-wide-narrowed', 'event-c64-return-narrowed', 'event-c32-left-argument', 'event-c32-signature-left', 'event-c32-right-argument', 'event-c32-signature-right', 'event-c32-signature-return', 'event-c32-return-type', 'event-c32-result', 'event-c64-left-argument', 'event-c64-signature-left', 'event-c64-right-argument', 'event-c64-signature-right', 'event-c64-signature-return', 'event-c64-return-type', 'event-c64-result', 'event-hia-signature-left', 'event-hia-signature-right', 'event-return-index-boolean', 'event-return-entry', 'event-attempt-side', 'c32-full-return-narrowed-lcm32', 'hia32-unprojected-c-lcm32', 'hia32-unmasked-wide-lcm32', 'event-c32-full-return-narrowed-lcm32', 'event-hia32-unprojected-c-lcm32', 'event-hia32-unmasked-wide-lcm32', 'c32-full-return-narrowed-not-zero32', 'hia32-unprojected-c-not-zero32', 'hia32-unmasked-wide-not-zero32', 'event-c32-full-return-narrowed-not-zero32', 'event-hia32-unprojected-c-not-zero32', 'event-hia32-unmasked-wide-not-zero32', 'not-zero32-hia-entry', 'not-zero32-c-entry', 'not-zero32-c-result', 'event-hia-not-zero32-entry', 'event-c-not-zero32-entry', 'event-c-not-zero32-value', 'not-zero64-hia-entry', 'not-zero64-c-entry', 'not-zero64-c-result', 'event-hia-not-zero64-entry', 'event-c-not-zero64-entry', 'event-c-not-zero64-value')

def corpus(root):
    for name,(length,checksum) in (LEGACY_PINS|FOUNDATION_PINS).items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    sys.path.insert(0,str(root/'tests'))
    import linux_lcm_native_cases as original
    import linux_lcm_v2_cases as catalog
    originals=list(original.selected_cases());adapted=list(catalog.cases())
    assert len(originals)==len(adapted)==len({r['id'] for r in adapted})==29760
    mapped=[]
    for previous in originals:
        assert previous['entry'] in HIA_EXPORTS and previous['output_index'] is None and len(previous['args'])==2
        mapped.append(dict(id=previous['id'],entry=previous['entry'],left=previous['args'][0],right=previous['args'][1]))
    assert canonical(mapped)==canonical(adapted)
    source=(root/'src/linux_lcm_v1.hepta').read_text();variants=list(catalog.variants(source))
    assert len(variants)==len({text for _,text,_ in variants})==43 and [n for n,_,_ in variants]==list(WRONG_VALUES)
    for row in adapted:assert canonical(catalog.model(row))==canonical(independent_model(row))
    plans=[dict(group='ordinary',variant='correct',case=row) for row in mapped]
    functions=(*HIA_EXPORTS,'lcm_gcd32_v1','lcm_gcd64_v1','lcm_div_u64_v1')
    def function(text,entry):
        start=text.index('fn '+entry+'(');end=text.index('\nend\n',start)+len('\nend\n');return text[start:end]
    def cfg(text,entry):
        body=function(text,entry);matches=list(re.finditer(r'(?m)^block (\w+)\(',body));blocks={};edges={}
        assert matches and len({m[1] for m in matches})==len(matches)
        for index,match in enumerate(matches):
            name=match[1];chunk=body[match.start():matches[index+1].start() if index+1<len(matches) else len(body)]
            transfers=re.findall(r'(?m)^  (?:jump|branch) ([^\n]+)$',chunk)
            returns=re.findall(r'(?m)^  ret\([^\n]*\)$',chunk);assert len(transfers)+len(returns)==1
            blocks[name]=chunk;edges[name]=set(re.findall(r'(\w+)\(',transfers[0])) if transfers else set()
        assert all(target in blocks for values in edges.values() for target in values)
        seen=set();pending=['start']
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);pending.extend(edges[name]-seen)
        assert set(blocks)==seen
        return len(blocks)
    for name,changed,witness in variants:
        assert changed!=source and changed.count('\nfn ')==7 and changed.count('\nblock ')==50
        target,entry,left,right,needle,replacement,wrong=catalog.changes()[name]
        body=function(source,target);assert body.count(needle)==1
        assert changed==source.replace(body,body.replace(needle,replacement,1),1)
        for other in functions:
            if other!=target:assert function(changed,other)==function(source,other)
            assert cfg(changed,other)==cfg(source,other)
        correct=independent_model(witness);expected=dict(correct,return_u64=WRONG_VALUES[name])
        assert canonical(catalog.incorrect_outcome(name,witness))==canonical(expected)
        assert expected['return_u64']!=correct['return_u64']
        plans.append(dict(group='incorrect',variant=name,case=witness))
    raw={(r['entry'],r['left'],r['right']) for r in mapped}
    selected={(r['entry'],*independent_model(r)['original_c_args']) for r in mapped}
    assert len(raw)==len(selected)==29428 and len(mapped)-len(raw)==332
    by_entry={}
    for entry,width in WIDTHS.items():
        rows=[r for r in mapped if r['entry']==entry];count=EXPECTED_COUNTS[entry]
        raw_values={(r['left'],r['right']) for r in rows}
        selected_values={tuple(independent_model(r)['original_c_args']) for r in rows}
        assert len(rows)==count
        by_entry[entry]=dict(original_rows=count,unique_raw_pairs=len(raw_values),repeated_raw_pairs=count-len(raw_values),
            unique_c_argument_pairs=len(selected_values),repeated_c_argument_pairs=count-len(selected_values),
            selected_value_bits=width,actual_c_parameter_bits=[64,64],actual_c_result_bits=64,
            full_c_projection_required_rows=sum(independent_model(r)['original_c_return']!=independent_model(r)['return_u64'] for r in rows),
            c_comparison_mask=(1<<width)-1,full_c_return_preserved=True,hia_return_is_never_masked=True)
    binding=dict(original_source=identity(catalog.original.__file__),original_rows=29760,unique_labels=29760,
        original_complete_rows_sha256=sha(canonical(originals)),adapted_complete_rows_sha256=sha(canonical(mapped)),
        unique_entry_raw_pairs=len(raw),repeated_entry_raw_pairs=29760-len(raw),
        unique_entry_c_argument_pairs=len(selected),repeated_entry_c_argument_pairs=29760-len(selected),by_entry=by_entry,
        full_c_projection_required_rows=sum(row['full_c_projection_required_rows'] for row in by_entry.values()),
        full_c_return_preserved=True,hia_return_is_never_masked=True,
        labels_order_and_repeated_stimuli_preserved=True,paired_argument_order_preserved=True,
        complete_physical_argument_domain=False,memory_arguments=0,retained_mutable_state=0)
    assert binding['full_c_projection_required_rows']==5554
    assert len(plans)==29803 and Counter(row['case']['entry'] for row in plans)==dict(zip(HIA_EXPORTS,(7229,7682,7222,7670)))
    return plans,binding,{'correct':source,**{name:changed for name,changed,_ in variants}}

def source_variant_metadata(variants):
    import linux_lcm_v2_cases as catalog
    def split(source):
        functions=list(re.finditer(r'(?ms)^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n',source))
        result={match[1]:match[0] for match in functions}
        assert len(result)==len(functions)==7
        return result
    original=split(variants['correct']);result={}
    for name,text in variants.items():
        parts=split(text);assert set(parts)==set(original)
        modified=[function for function,body in parts.items() if body!=original[function]]
        if name=='correct':
            assert not modified;target=entry=None
        else:
            target,entry,*_=catalog.changes()[name];assert modified==[target]
        result[name]=dict(bytes=len(text.encode()),sha256=sha(text.encode()),modified_function=target,
            witness_export=entry,functions=7,unmodified_function_bodies=7 if target is None else 6)
    return result


def observation_counts(case,correct,hia,original,variant):
    entry=case['entry'];width=WIDTHS[entry];left,right=correct['original_c_args']
    counts=dict(hia_calls=1,original_c_calls=1,correct_calls=int(variant=='correct'),incorrect_calls=int(variant!='correct'),
        numeric32_calls=int(width==32),numeric64_calls=int(width==64),c_unsigned_long64_calls=1,
        numeric32_high_left_carrier_calls=int(width==32 and case['left']>U32),
        numeric32_high_right_carrier_calls=int(width==32 and case['right']>U32),
        numeric64_above_u32_left_calls=int(width==64 and left>U32),
        numeric64_above_u32_right_calls=int(width==64 and right>U32),
        selected_both_zero_calls=int(left==right==0),selected_left_zero_calls=int(left==0),selected_right_zero_calls=int(right==0),
        selected_equal_nonzero_calls=int(left==right and left!=0),
        not_zero_selected_zero_operand_calls=int('_not_zero' in entry and (left==0 or right==0)),
        hia_zero_returns=int(hia==0),original_c_zero_returns=int(original==0),hia_returns_above_u32=int(hia>U32),
        original_c_returns_above_u32=int(original>U32),numeric32_original_c_returns_above_u32=int(width==32 and original>U32),
        numeric32_correct_full_c_projection_calls=int(width==32 and variant=='correct' and original!=hia),
        numeric32_hia_returns_above_u32=int(width==32 and hia>U32),
        added_wide_wrong_calls=int(variant=='lcm64-return-plus-u32-limit'))
    for exported in HIA_EXPORTS:
        key=exported.removeprefix('native_linux_').removesuffix('_v1')+'_calls'
        counts[key]=int(entry==exported)
    assert set(counts)==set(OBSERVATION_KEYS)
    return counts


def inspect_execution(root,build_path,native_path,replay_path,runtime_python):
    base=Path('/tmp/heptakernel-0095-native-work-5/lcm-v2-execution-r1');work=base.parent
    result={};driver=root/'tests/test_linux_lcm_v2_native.py'
    binding_path=work/'lcm-v2-r1-launch-binding.json';binding=document(binding_path)
    assert binding['status']=='READY_AFTER_TRANSPORT_PREFLIGHT_AND_INDEPENDENT_REVIEW'
    for phase,path in [('build',build_path),('native',native_path),('replay',replay_path)]:
        directory=base/phase;process=document(directory/'process.json');command=document(directory/'command.json')
        report=document(path);output=path.parent
        assert path.name=='report.json' and output==work/('lcm-v2-'+phase+'-r1')
        if phase=='replay':assert 'output' not in report
        else:assert Path(report['output'])==output
        assert process['status']=='EXITED' and type(process['exit']) is int and process['exit']==0
        assert process['phase']==phase and process['subject_output']==str(output)
        assert process['argv']==command['argv'] and process['cwd']==command['cwd']==str(root)
        argv=command['argv'];assert Path(argv[0]).resolve()==Path(runtime_python).resolve()
        assert argv[1:5]==['-I','-S','-B',str(driver)] and argv[-2:]==['--output',str(output)]
        if phase=='build':
            assert argv[5:7]==['--build','--core-compiler'] and argv[8]=='--disjoint-compiler-dir' and len(argv)==12
            graph=document(bound(report['builds']['correct']))
            assert argv[7]==graph['core']['path'] and argv[9]==str(Path(graph['compiler']['path']).parent)
            terminal=dict(schema=SCHEMA+'.build',status='COMPILED')
        elif phase=='native':
            assert argv[5:7]==['--run',str(build_path)] and len(argv)==9
            terminal=dict(schema=SCHEMA,status='PASS',hia_calls=29803,original_c_calls=29803)
        else:
            assert argv[5:7]==['--replay',str(native_path)] and len(argv)==9
            terminal=dict(schema=SCHEMA+'.replay',status='PASS',replayed_hia_calls=29803,replayed_original_c_calls=29803)
        assert bound(process['qualification_report'])==path and bound(process['driver'])==driver
        assert process['driver']['mode']==driver.stat().st_mode&0o777
        assert bound(process['stderr'])==directory/'stderr.txt' and (directory/'stderr.txt').read_bytes()==b''
        assert bound(process['stdout'])==directory/'stdout.txt' and document(directory/'stdout.txt')==terminal
        assert type(process['pid']) is int and process['pid']>0 and type(process['launcher_pid']) is int and process['launcher_pid']>0
        assert isinstance(process['elapsed_seconds'],(int,float)) and process['elapsed_seconds']>=0
        assert (directory/'launcher.py').read_bytes()==(work/'lcm-v2-execute-r1.py').read_bytes()
        assert command['environment_overrides']==dict(LANG='C',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',TMPDIR=str(work/'lcm-v2-temporary-r1'))
        provenance={
            'preflight_report':work/'lcm-v2-harness-preflight-r1/report.json',
            'independent_source_review':work/'lcm-v2-independent-source-review-r3.json',
            'launch_binding':binding_path}
        for key,expected in provenance.items():
            assert bound(process[key])==expected and process[key]['mode']==expected.stat().st_mode&0o777
        assert binding['transport_preflight']==process['preflight_report']
        assert binding['independent_source_review']==process['independent_source_review'] and binding['driver']==process['driver']
        assert document(provenance['preflight_report'])['status']=='PASS_SOURCE_PAIRED_SCALAR_TRANSPORT_ONLY'
        assert document(provenance['independent_source_review'])['status']==binding['independent_review_status']=='CLEAR_SOURCE_REVIEW'
        for key in ('ordinary_tools_restoration','source_checkpoint'):
            linked=bound(binding[key]);assert binding[key]['mode']==linked.stat().st_mode&0o777
        assert process['host_generation']=='recovered-local-2026-12-30-generation-5'
        assert type(process['historical_hia_compiler_attempts']) is int and process['historical_hia_compiler_attempts']==0
        assert type(process['historical_hia_target_calls']) is int and process['historical_hia_target_calls']==0
        result[phase]=dict(process=identity(directory/'process.json'),command=identity(directory/'command.json'),
            stdout=identity(directory/'stdout.txt'),stderr=identity(directory/'stderr.txt'),exit=0,
            elapsed_seconds=process['elapsed_seconds'],qualification_report=identity(path))
    return result


def peer_review_readback(root):
    work=Path('/tmp/heptakernel-0095-native-work-5');report_path=work/'lcm-v2-independent-source-review-r3.json'
    report=document(report_path)
    assert report['status']=='CLEAR_SOURCE_REVIEW' and report['source_files']==129 and report['source_bytes']==1620466
    assert len(report['source_inputs'])==129 and sum(row['bytes'] for row in report['source_inputs'].values())==1620466
    for name,row in report['source_inputs'].items():
        assert bound(row)==root/name and row['mode']==(root/name).stat().st_mode&0o777
    assert report['new_HIA_calls']==report['new_C_calls']==report['new_compiler_processes']==report['new_decoder_processes']==report['new_subject_library_loads']==0
    assert report['denied_execution_attempts']==[] and report['original_model_or_C_preflights_reexecuted'] is False
    assert report['saved_control_inventory']['record']==81 and report['saved_control_inventory']['event']==55
    assert [row[0] for row in report['saved_control_inventory']['names']]==list(CONTROL_NAMES)
    scripts=[work/('lcm-v2-independent-source-review-r'+str(n)+'.py') for n in (1,2,3)]
    first,second,third=[p.read_text() for p in scripts]
    assert second==first.replace("if '-gcd-' in name","if name.startswith('lcm-gcd-correction-or')").replace('lcm-v2-independent-source-review-r1.json','lcm-v2-independent-source-review-r2.json')
    needle="assert 'scope=\"Successfully completed modules only' not in source"
    replacement="assert 'hia_compiler_processes_scope=\"Successfully completed modules only; attempted processes are recorded separately\"' in body('build')"
    assert third==second.replace(needle,replacement).replace('lcm-v2-independent-source-review-r2.json','lcm-v2-independent-source-review-r3.json')
    attempts=[]
    for n,script in zip((1,2,3),scripts,strict=True):
        directory=work/('lcm-v2-source-review-launch-r'+str(n));process=document(directory/'process.json');command=document(directory/'command.json')
        assert process['argv']==command['argv'] and process['cwd']==command['cwd']==str(root)
        assert process['argv'][1:]==['-I','-S','-B',str(script)] and process['duration_seconds']>0
        assert type(process['exit']) is int and process['exit']==(0 if n==3 else 1)
        assert bound(process['driver'])==directory/'driver.py'
        stdout=bound(process['stdout']);stderr=bound(process['stderr'])
        assert stdout==directory/'stdout.txt' and stderr==directory/'stderr.txt'
        if n<3:
            assert not stdout.read_bytes() and 'AssertionError' in stderr.read_text()
            assert not (work/('lcm-v2-independent-source-review-r'+str(n)+'.json')).exists()
        else:
            assert not stderr.read_bytes() and document(stdout)['status']=='CLEAR_SOURCE_REVIEW'
            assert bound(document(stdout)['report'])==report_path
        attempts.append(dict(reader=identity(script),process=identity(directory/'process.json'),exit=process['exit']))
    assert "if '-gcd-' in name" in (work/'lcm-v2-source-review-launch-r1/stderr.txt').read_text()
    assert needle in (work/'lcm-v2-source-review-launch-r2/stderr.txt').read_text()
    return dict(final_review=identity(report_path),attempts=attempts,qualification_sources_changed=False,
        external_review_assertion_failures=2,final_review_passed=True,new_targets=0,new_compilers=0)

def inspect_part(path,plans,bindings,corpus_binding,source_metadata):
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
                    actual_C_signature=row['original_c']['signature'],independent_literal=WRONG_VALUES[spec['variant']],
                    modified_function=source_metadata[spec['variant']]['modified_function'],
                    source_identity=source_metadata[spec['variant']],
                    actual_C_comparison_projection=row['original_c']['value']% (1<<WIDTHS[case['entry']])) )
        assert journal.read()=='' and events.read()==''
    assert len(labels)==len(set(labels))==29760
    assert sha(canonical(actual_cases))==corpus_binding['adapted_complete_rows_sha256']
    assert len(raw_pairs)==corpus_binding['unique_entry_raw_pairs']==29428
    assert len(selected_pairs)==corpus_binding['unique_entry_c_argument_pairs']==29428
    assert variants==Counter({'correct':29760,**{name:1 for name in WRONG_VALUES}})
    assert entry_calls==Counter(dict(zip(HIA_EXPORTS,(7229,7682,7222,7670))))
    assert counts['hia_calls']==counts['original_c_calls']==29803 and counts['ffi_events']==119212
    assert counts['correct_calls']==29760 and counts['incorrect_calls']==43
    assert counts['numeric32_hia_returns_above_u32']==0 and counts['added_wide_wrong_calls']==1
    assert counts['numeric32_correct_full_c_projection_calls']==5554
    expected_limits={entry:{side:[None,None] for side in ('hia','original_c')} for entry in HIA_EXPORTS}
    for spec in plans:
        expected=independent_model(spec['case'])
        for side in ('hia','original_c'):
            value=expected['original_c_return'] if side=='original_c' else (expected['return_u64'] if spec['variant']=='correct' else WRONG_VALUES[spec['variant']])
            bounds=expected_limits[spec['case']['entry']][side]
            bounds[0]=value if bounds[0] is None else min(bounds[0],value)
            bounds[1]=value if bounds[1] is None else max(bounds[1],value)
    assert by_entry==expected_limits
    assert ranges=={side:[min(row[side][0] for row in expected_limits.values()),max(row[side][1] for row in expected_limits.values())] for side in ('hia','original_c')}
    domains={}
    for entry,values in selected_by_entry.items():
        assert len(values)==corpus_binding['by_entry'][entry]['unique_c_argument_pairs']
        domains[entry]=dict(selected_value_bits=WIDTHS[entry],actual_c_parameter_bits=[64,64],actual_c_result_bits=64,
            c_comparison_mask=(1<<WIDTHS[entry])-1,full_c_return_preserved=True,hia_return_is_never_masked=True,
            distinct_selected_pairs=len(values),complete_selected_pair_domain=False,complete_physical_argument_domain=False,
            sorted_selected_pairs_sha256=sha(json.dumps(sorted(values),separators=(',',':')).encode()))
    for key in OBSERVATION_KEYS:assert type(report[key]) is int and report[key]==counts[key]
    for side in ('hia','original_c'):
        assert type(report[side+'_attempts']) is type(report[side+'_returns']) is int
        assert report[side+'_attempts']==report[side+'_returns']==counts[side+'_calls']
    assert type(report['subject_library_loads']) is type(report['original_c_library_loads']) is int
    assert report['subject_library_loads']==44 and report['original_c_library_loads']==1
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
    assert build['hia_compiler_processes']==132 and build['native_prelink_calls']==len(build['builds'])==44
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
    assert len(bindings)==44
    assert 'native_mutation_adaptations' not in build
    assert canonical(build['source_variants'])==canonical(source_variant_metadata(variants))
    assert bound(details['correct']['source'])==root/'src/linux_lcm_v1.hepta'
    public=build['public_abi'];assert public['maximum_public_words']==6
    assert bound(public['lock'])==root/'compatibility/hia-link-disjoint-toolchain-lock.json'
    assert document(public['lock']['path'])['public_parameters']==(
        '0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six')
    assert public['exports']=={entry:dict(parameters=[1,1],physical_widths=[1,1],physical_words=2) for entry in HIA_EXPORTS}
    assert build['hia_compiler_processes_scope']=='Successfully completed modules only; attempted processes are recorded separately'
    attempts=build['compiler_attempts'];assert attempts['scope_completed'] is True and attempts['active'] is False
    assert attempts['attempted_compiler_processes']==build['attempted_compiler_processes']==132
    assert attempts['observation']=='subprocess.Popen audit events for the two original qualified compiler paths'
    journal=bound(attempts['journal']);assert journal==Path(build['output'])/'compiler-attempts.jsonl'
    actual=[strict(line) for line in journal.read_text().splitlines()];expected=[]
    for name in variants:
        for kind,key in (('subject','compiler'),('subject','compiler'),('gate','core')):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[details[name][key]['path']]))
    assert actual==expected
    stacks={name:{export:row['required_stack_bytes'] for export,row in item['stack'].items()} for name,item in details.items()}
    assert sum(len(row) for row in stacks.values())==176
    assert all(0<value<=65536 for entries in stacks.values() for value in entries.values())
    return build,details,bindings,stacks,actual

def inspect_decoder_audit(replay,details):
    audit=replay['execution_audit'];assert audit['scope_completed'] is True and audit['active'] is False
    assert audit['static_decoder_subprocess_attempts']==88 and audit['rejected_attempts']==0 and audit['rejected_events']==[]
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
    assert sum(decodes.values())==88 and not denied
    return [dict(text_base=key[0],text_bytes=key[1],text_sha256=key[2],
                 matching_subjects=sorted(groups[key]),static_decoder_events=count)
            for key,count in sorted(decodes.items())]


def saved_readback(root,build_path,native_path,replay_path):
    for name,(length,checksum) in REVIEW_PINS.items():
        raw=(root/name).read_bytes();assert len(raw)==length and sha(raw)==checksum
    plans,corpus_binding,variants=corpus(root)
    build,details,bindings,stacks,compiler_events=inspect_build(root,build_path,variants)
    assert len(build['source_inputs'])==QUALIFICATION_SOURCE_FILES and sum(r['bytes'] for r in build['source_inputs'].values())==QUALIFICATION_SOURCE_BYTES
    frozen_review=document('/tmp/heptakernel-0095-native-work-5/lcm-v2-independent-source-review-r3.json')['source_inputs']
    assert build['source_inputs']=={name:{key:row[key] for key in ('path','bytes','sha256')} for name,row in frozen_review.items()}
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
    result=inspect_part(path,plans,bindings,corpus_binding,build['source_variants']);counts=result['counts']
    saved=replay['worker'];assert saved['status']=='PASS'
    assert saved['counts']=={key:counts[key] for key in OBSERVATION_KEYS}
    assert saved['variant_calls']==result['variants'] and saved['actual_return_limits']==result['per_entry_scalar_ranges']
    assert saved['entry_calls']==result['per_entry_calls']
    assert saved['actual_selected_domains']==result['actual_selected_domains']
    assert saved['corpus']==native['corpus']==replay['corpus']==corpus_binding
    assert saved['saved_observation_controls']==list(CONTROL_NAMES) and len(CONTROL_NAMES)==136


    for side in ('hia','original_c'):
        for suffix in ('calls','attempts','returns'):
            assert type(native[side+'_'+suffix]) is int and native[side+'_'+suffix]==29803
    for key in OBSERVATION_KEYS:assert type(native[key]) is int and native[key]==counts[key]
    assert type(native['subject_library_loads']) is int and native['subject_library_loads']==44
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
    assert terminal==dict(schema=SCHEMA+'.part',status='PASS',hia_calls=29803,original_c_calls=29803)
    assert process['argv']==[str(runtime_python),'-I','-S','-B',str(root/'tests/test_linux_lcm_v2_native.py'),
        '--worker',str(build_path),'--reference-report',str(reference_path),'--output',str(path.parent)]
    for row in (replay,saved):
        assert all(type(row[key]) is int and row[key]==0 for key in
                   ('new_subject_calls','new_original_c_calls','new_compilers','new_library_loads','new_guests'))
        assert row['memory_arguments']==row['retained_mutable_state']==0 and row['native_ilp32_abi_executed'] is row['efficient_ffs_branch_executed'] is row['static_key_state_executed'] is False
    assert replay['replayed_hia_calls']==replay['replayed_original_c_calls']==29803
    assert replay['hia_build_processes']==132 and replay['default_runtime_adopted'] is False and replay['full_linux_acceptance']=='HOLD'
    decodes=inspect_decoder_audit(replay,details)
    execution=inspect_execution(root,build_path,native_path,replay_path,runtime_python)
    assert not denied
    return dict(schema='heptakernel.lcm-native-independent-readback.v2',status='PASS',generation=5,
        build_report=identity(build_path),native_report=identity(native_path),replay_report=identity(replay_path),
        source_inputs=QUALIFICATION_SOURCE_FILES,reference_source_inputs=70,complete_original_C_files=20,unchanged_original_C_regions=4,
        original_C_selected_bytes=848,original_C_function_bytes=762,original_C_functions=3,
        original_C_compilations=2,actual_C_dependency_counts=[1,1],counts=counts,worker=result,
        original_labeled_rows=29760,actual_compiled_incorrect_variants=result['actual_compiled_incorrect_variants'],
        preserved_legacy_source_pins={name:dict(bytes=length,sha256=checksum) for name,(length,checksum) in LEGACY_PINS.items()},
        actual_C_abi=C_SIGNATURES,full_C_returns_retained=True,only_C_comparison_projected=True,
        observed_HIA_return_never_masked=True,numeric32_correct_full_C_projection_calls=5554,
        actual_HIA_abi={entry:dict(parameters=['uint64','uint64'],result='uint64') for entry in HIA_EXPORTS},
        native_ilp32_abi_executed=False,efficient_ffs_branch_executed=False,static_key_state_executed=False,
        memory_arguments=0,memory_outputs=0,retained_mutable_state=0,protected_memory_campaign=False,
        stack_required_bytes=stacks,public_abi=build['public_abi'],observed_compiler_attempts=compiler_events,
        source_variants=build['source_variants'],captured_execution=execution,
        replay_static_decoders=decodes,replay_rejected_attempts=0,saved_observation_controls=list(CONTROL_NAMES),
        independent_reader_execution_audit=dict(rejected_attempts=denied,new_subprocesses=0,new_compilers=0,
            new_static_decoders=0,new_library_loads=0,new_HIA_or_original_C_calls=0,new_guests=0),
        default_runtime_adopted=False,full_linux_acceptance='HOLD',fresh_location_restoration_tested=False)

def preparation_readback(root):
    import ast
    work=Path('/tmp/heptakernel-0095-native-work-5')
    def with_mode(row):
        path=bound(row);assert path.stat().st_mode&0o777==row['mode'];return path
    def snapshots(report,directory):
        names={str(p.relative_to(directory/'inputs')) for p in (directory/'inputs').rglob('*') if p.is_file()}
        assert names==set(report['source_inputs'])
        for name,row in report['source_inputs'].items():
            original=with_mode(row);copied=directory/'inputs'/name
            assert original==root/name and copied.read_bytes()==original.read_bytes()
            assert copied.stat().st_mode&0o777==row['mode']
    ref_directory=work/'lcm-v2-reference-preflight-r1'
    ref_preflight=document(ref_directory/'report.json');ref_build=work/'lcm-v2-reference-r1/report.json'
    assert ref_preflight['status']=='PASS_REFERENCE_BUILD_AND_FILE_ONLY_VERIFICATION'
    assert ref_preflight['unit_tests']==13 and len(ref_preflight['source_inputs'])==70
    assert ref_preflight['source_inputs']==document(ref_build)['source_inputs']
    snapshots(ref_preflight,ref_directory)
    assert with_mode(ref_preflight['reference_report'])==ref_build
    check_reference(document(ref_build),root)
    assert ref_preflight['original_C_compilations']==2 and ref_preflight['compiler_driver_processes']==7
    assert ref_preflight['complete_original_files']==20 and ref_preflight['unchanged_regions']==4
    assert ref_preflight['original_selected_bytes']==848 and ref_preflight['original_functions']==3
    assert ref_preflight['exports']==list(C_EXPORTS.values()) and ref_preflight['signatures']==C_SIGNATURES
    assert ref_preflight['actual_C_dependency_counts']==[1,1] and ref_preflight['not_the_final_native_campaign'] is True
    assert ref_preflight['original_C_calls']==ref_preflight['HIA_calls']==ref_preflight['library_loads']==0
    audit=ref_preflight['file_only_verifier'];assert audit['rejected_attempts']==[]
    assert all(type(audit[k]) is int and audit[k]==0 for k in ('new_subprocesses','new_compilers','new_decoders','new_library_loads','new_HIA_calls','new_C_calls'))
    process=document(with_mode(ref_preflight['unit_test_process']));assert process['exit']==0
    assert process['argv']==['/usr/bin/python3.13','-I','-S','-B',str(root/'tests/test_linux_lcm_v2_reference.py'),'-v']
    assert process['cwd']==str(root) and with_mode(process['stdout']).read_bytes()==b''
    test_log=with_mode(process['stderr']).read_text();assert 'Ran 13 tests' in test_log and test_log.endswith('\nOK\n')
    assert with_mode(ref_preflight['creator'])==work/'lcm-v2-source-preparation-r1/reference-preflight-r1.py'
    terminal_path=work/'lcm-v2-source-preparation-r1/reference-preflight-tool-terminal-r1.json'
    terminal=document(terminal_path)
    assert terminal['completion_chunk']=='74624a' and terminal['exit_code']==0 and terminal['outer_process_raw_report_was_not_created'] is True
    assert terminal['command']==['/usr/bin/python3.13','-I','-S','-B',str(work/'lcm-v2-source-preparation-r1/reference-preflight-r1.py')]
    terminal_value=strict(terminal['stdout']);assert terminal_value['status']==ref_preflight['status'] and terminal_value['unit_tests']==13
    assert terminal_value['library']==document(ref_build)['library']
    assert terminal_value['original_C_calls']==terminal_value['HIA_calls']==0
    old=work/'lcm-v2-cases-preflight-r1';new=work/'lcm-v2-cases-preflight-r2'
    model=document(new/'report.json');assert model['status']=='PASS_MODEL_WITH_TARGETED_PYTHON_CHILD_GUARD_FIX'
    assert model['unit_tests']==1 and model['combined_unit_tests']==16 and model['errors']==model['failures']==0
    assert len(model['source_inputs'])==48;snapshots(model,old);snapshots(model,new)
    assert model['source_inputs_unchanged'] is True and model['passed_model_tests_reexecuted'] is False
    assert not (old/'report.json').exists()
    old_unit=(old/'unittest.txt').read_text();new_unit=(new/'unittest.txt').read_text()
    assert 'Ran 16 tests' in old_unit and old_unit.endswith('\nFAILED (failures=1)\n')
    assert 'forbids target execution: os.posix_spawn' in old_unit
    assert 'Ran 1 test' in new_unit and new_unit.endswith('\nOK\n')
    prior_passes=[line.split(' (',1)[0] for line in old_unit.splitlines() if line.endswith(' ... ok')]
    assert len(prior_passes)==len(set(prior_passes))==15 and model['prior_model_tests_passed']==prior_passes
    unit=ast.parse((root/'tests/test_linux_lcm_v2_cases.py').read_bytes())
    expected_tests={n.name for n in ast.walk(unit) if isinstance(n,ast.FunctionDef) and n.name.startswith('test_')}
    assert expected_tests==set(prior_passes)|{'test_two_real_hash_seed_children_preserve_all_rows_and_mutants'}
    assert with_mode(model['prior_unittest_output'])==old/'unittest.txt' and with_mode(model['unittest_output'])==new/'unittest.txt'
    old_launch=work/'lcm-v2-cases-preflight-launch-r1';new_launch=work/'lcm-v2-cases-preflight-launch-r2'
    assert with_mode(model['prior_launch_process'])==old_launch/'process.json'
    for revision,directory,exit_code in [('r1',old_launch,1),('r2',new_launch,0)]:
        process=document(directory/'process.json');command=document(directory/'command.json')
        assert process['exit']==exit_code and process['elapsed_seconds']>0 and process['argv']==command['argv']
        assert command['cwd']==process['cwd']==str(root)
        assert process['argv']==['/usr/bin/python3.13','-I','-S','-B',str(work/'lcm-v2-source-preparation-r1'/('cases-preflight-'+revision+'.py'))]
        if exit_code:assert 'AssertionError' in (directory/'stderr.txt').read_text()
        else:assert (directory/'stderr.txt').read_bytes()==b'' and strict((directory/'stdout.txt').read_bytes())['status']==model['status']
    assert (old/'hashseed-1/command.json').is_file() and not (old/'hashseed-1/process.json').exists()
    assert not (old/'hashseed-987654').exists()
    children=model['actual_python_hashseed_children'];attempts=model['actual_python_process_attempts'];spawns=model['actual_python_posix_spawn_events']
    assert len(children)==len(attempts)==len(spawns)==2 and [r['seed'] for r in children]==['1','987654']
    script_node=next(n for n in ast.walk(unit) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='script' for t in n.targets))
    script=ast.literal_eval(script_node.value);digests=[]
    for child,attempt,spawn in zip(children,attempts,spawns,strict=True):
        directory=new/('hashseed-'+child['seed']);assert document(directory/'process.json')==child
        assert child['exit']==0 and child['elapsed_seconds']>0
        assert child['argv']==['/usr/bin/python3.13','-S','-B','-c',script,str(root/'tests'),str(root/'src/linux_lcm_v1.hepta')]
        assert attempt==spawn==dict(argv=child['argv'],seed=child['seed'])
        command=document(with_mode(child['command']));assert command['argv']==child['argv']
        assert command['environment_override']==dict(PYTHONHASHSEED=child['seed']) and command['inherited_environment_not_copied'] is True
        assert with_mode(child['stderr']).read_bytes()==b''
        digest=with_mode(child['stdout']).read_bytes();assert re.fullmatch(rb'[0-9a-f]{64}\n',digest);digests.append(digest)
    assert digests[0]==digests[1]
    assert model['rejected_execution_attempts']==[] and all(type(model[k]) is int and model[k]==0 for k in ('HIA_calls','C_calls','compilers','library_loads','decoder_calls'))
    assert model['original_labeled_rows']==29760 and model['retained_repeated_stimuli']==332
    assert model['independent_power_position_cases']==16384 and model['source_interpreted_wrong_witnesses']==43
    assert model['numeric32_full_C_results_distinct_from_HIA']==5554 and model['C_returns_above_u32']==12030
    assert model['model_checks_are_native_calls'] is False and model['original_HIA_source_unchanged'] is True
    foundation=work/'lcm-v2-reader-foundation-preflight-r1'
    foundation_report=document(foundation/'report.json');assert foundation_report['status']=='PASS_SOURCE_AND_SYNTHETIC_ROWS_ONLY'
    assert document(foundation/'process.json')['exit']==0 and (foundation/'stderr.txt').read_bytes()==b''
    assert foundation_report['planned_HIA_calls']==foundation_report['planned_original_C_calls']==29803 and foundation_report['subject_modules']==44
    assert foundation_report['synthetic_checks']['synthetic_row_accepts']==55 and foundation_report['synthetic_checks']['synthetic_event_pairs']==110
    assert len(foundation_report['synthetic_checks']['synthetic_corruptions_rejected'])==25
    assert foundation_report['execution_rejections']==[] and foundation_report['actual_native_observations_read'] is False
    assert all(foundation_report[k]==0 for k in ('new_HIA_calls','new_C_calls','new_compilers','new_static_decoders','new_library_loads','new_guests'))
    assert bound(foundation_report['preliminary_reference_report'])==ref_build
    assert bound(foundation_report['reader'])==foundation/'reader.py'
    assert (foundation/'reader.py').read_bytes()==(work/'lcm-v2-independent-reader-foundation-r1.py').read_bytes()
    assert sha((foundation/'reader.py').read_bytes())=='babe3eb15334bc9585cfc14e01d0da70191826059e9298c18def4d4dd2a20f4c'
    return dict(original_C_reference_preflight=identity(ref_directory/'report.json'),retained_reference_build=identity(ref_build),
        historical_reference_tool_terminal=identity(terminal_path),reference_outer_raw_process_not_created=True,
        model_preflight_r1_failure=identity(old_launch/'process.json'),model_preflight_r1_unittest=identity(old/'unittest.txt'),
        model_preflight_r2_targeted_success=identity(new/'report.json'),model_preflight_r2_process=identity(new_launch/'process.json'),
        source_inputs_unchanged=True,model_tests_passed=16,initial_model_tests_passed=15,targeted_corrected_model_tests_passed=1,
        actual_hashseed_python_children=2,original_C_provenance_tests=13,separate_original_C_compilations=2,
        reader_foundation=identity(foundation/'report.json'),new_compilers=0,new_decoders=0,new_library_loads=0,new_HIA_calls=0,new_C_calls=0,
        original_reference_preflight_reexecuted=False,passed_model_tests_reexecuted=False)

def synthetic_preflight(plans,variants):
    selected=[]
    for entry in HIA_EXPORTS:
        rows=[p for p in plans if p['group']=='ordinary' and p['case']['entry']==entry]
        selected.extend([rows[0],next(p for p in rows if p['case']['left']>U32),
            next(p for p in rows if independent_model(p['case'])['original_c_return']>U32)])
    selected.extend(p for p in plans if p['group']=='incorrect')
    assert len(selected)==55
    bindings={name:dict(kind='synthetic-not-an-actual-library',name=name) for name in [*variants,'original_c']}
    records=[];pairs=0
    for index,spec in enumerate(selected):
        case=spec['case'];model=independent_model(case);row=dict(index=index,spec=spec)
        for side in ('hia','original_c'):
            is_c=side=='original_c';key='original_c' if is_c else spec['variant']
            value=model['original_c_return'] if is_c else (model['return_u64'] if spec['variant']=='correct' else WRONG_VALUES[spec['variant']])
            row[side]=dict(entry=C_EXPORTS[case['entry']] if is_c else case['entry'],
                argv=model['original_c_args'] if is_c else [case['left'],case['right']],signature=signature(case,side),value=value,
                library_before=bindings[key],library_after=bindings[key])
        check_row(row,spec,index,bindings)
        for side in ('hia','original_c'):
            call=row[side]
            attempt=dict(index=index,side=side,entry=call['entry'],event='attempt',argv=call['argv'],signature=call['signature'])
            returned=dict(index=index,side=side,entry=call['entry'],event='return',value=call['value'],result_type=call['signature']['result'])
            check_events(iter([canonical(attempt),canonical(returned)]),row,side);pairs+=1
        records.append(row)
    rejected=[]
    def reject(name,row,change):
        candidate=copy.deepcopy(row);change(candidate);assert canonical(candidate)!=canonical(row)
        try:check_row(candidate,row['spec'],row['index'],bindings)
        except (AssertionError,KeyError,TypeError,ValueError):rejected.append(name)
        else:raise AssertionError('Synthetic corruption was accepted: '+name)
    base=records[0]
    reject('boolean-index',base,lambda x:x.__setitem__('index',False))
    for side in ('hia','original_c'):
        reject(side+'-boolean-word',base,lambda x,s=side:x[s]['argv'].__setitem__(0,False))
        reject(side+'-missing-word',base,lambda x,s=side:x[s]['argv'].pop())
        reject(side+'-extra-word',base,lambda x,s=side:x[s]['argv'].append(0))
        reject(side+'-boolean-return',base,lambda x,s=side:x[s].__setitem__('value',False))
        reject(side+'-negative-return',base,lambda x,s=side:x[s].__setitem__('value',-1))
        reject(side+'-over-u64',base,lambda x,s=side:x[s].__setitem__('value',1<<64))
        reject(side+'-wrong-signature',base,lambda x,s=side:x[s]['signature']['parameters'].__setitem__(1,'unsigned-int32'))
        reject(side+'-library-identity',base,lambda x,s=side:x[s].__setitem__('library_after',dict(kind='substituted')))
    for entry in HIA_EXPORTS:
        wide=next(r for r in records if r['spec']['case']['entry']==entry and r['original_c']['value']>U32 and r['spec']['variant']=='correct')
        reject(entry+'-C-full-result-must-not-narrow',wide,lambda x:x['original_c'].__setitem__('value',x['original_c']['value']&U32))
    raw32=next(r for r in records if WIDTHS[r['spec']['case']['entry']]==32 and r['spec']['case']['left']>U32)
    reject('raw-HIA-left-must-not-narrow',raw32,lambda x:x['hia']['argv'].__setitem__(0,x['hia']['argv'][0]&U32))
    reject('C-left-must-be-selected',raw32,lambda x:x['original_c']['argv'].__setitem__(0,x['spec']['case']['left']))
    wrong=records[-1];assert wrong['hia']['value']==4294967296
    reject('wide-wrong-HIA-must-not-narrow',wrong,lambda x:x['hia'].__setitem__('value',0))
    correct32=next(r for r in records if WIDTHS[r['spec']['case']['entry']]==32 and r['original_c']['value']>U32 and r['spec']['variant']=='correct')
    reject('HIA-must-equal-projected-C-not-full-C',correct32,lambda x:x['hia'].__setitem__('value',x['original_c']['value']))
    assert len(rejected)==len(set(rejected))==25 and not denied
    return dict(synthetic_row_accepts=len(records),synthetic_event_pairs=pairs,synthetic_corruptions_rejected=rejected,
        observations_are_native_calls=False,C_results_are_retained_in_full=True,only_C_comparison_is_projected=True)

FINAL_PINS={'manifest.json': 'a05175a33c19bed34cac1bb3d56cf484deb0ff8cee29a2850487f9f209ee6d57', 'receipt.json': '8a91773573b645ae69a84fc4262bc2e46b9588a7ae9ffce6ff54d0be40e98d6e', 'README.md': 'e1de7bac44b07f02199ab6665ac9934e83d27649b70563385d468d481672842b', 'parts.json': '965053324e328fc8b80c2b7492bb8275c17e8a81d9d356af2faff89e23320abf', 'assembly-readback.json': '4ee1e5d8d1a02ccaa8c80536620e619b96423923e9e14ec2f6931e8f28fbddf6', 'restore.py': '625ca897886a167701237735c379a50534037d313dcb49606dc04f51e13d3c30'}
FINAL_ARCHIVE_BYTES=15604492
FINAL_ARCHIVE_SHA='093bf54d4e2945fd36f7baca4fb466685a4e2a560dda7aa7eeac46a52113a062'
FINAL_MEMBERS=2783
FINAL_LOGICAL_BYTES=104252219

def read_archive_parts(destination,manifest):
    def metadata(path):
        assert path.is_file() and not path.is_symlink()
        raw=path.read_bytes();return dict(bytes=len(raw),sha256=sha(raw),mode=path.stat().st_mode&0o777)
    parts_path=destination/'parts.json';assert sha(parts_path.read_bytes())==FINAL_PINS['parts.json']
    parts=document(parts_path)
    assert parts['schema']=='heptakernel.lcm-v2.archive-parts.v1' and parts['status']=='PARTS_WRITTEN_AND_READ_BACK'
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
    assert sha(path.read_bytes())==FINAL_PINS['assembly-readback.json']
    row=document(path);parts=document(destination/'parts.json')
    assert row['schema']=='heptakernel.lcm-v2.archive-assembly-readback.v1'
    assert row['status']=='EXACT_ASSEMBLY_READBACK_PASS'
    assert row['byte_for_byte_compared'] is row['fresh_archive_reassembly_performed'] is row['one_original_logical_archive'] is True
    assert row['compared_bytes']==len(raw)==manifest['archive']['bytes'] and row['comparison_chunks']==(len(raw)+(1<<20)-1)//(1<<20) and row['ordered_part_count']==len(parts['parts'])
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
    assert restored==Path('/tmp/heptakernel-0095-native-work-5/lcm-v2-reassembled-r1.tar.xz')
    assert restored!=destination/'raw-evidence.tar.xz' and restored.read_bytes()==raw
    assert {key:row['restored_archive'][key] for key in ('bytes','sha256','mode')}==manifest['archive']
    template=mode_bound(row['original_restore_template'])
    assert template==Path('/tmp/heptakernel-0095-native-work-5/lcm-v2-restore-parts-r1.py')
    assert template.read_bytes()==(destination/'restore.py').read_bytes()
    receipt_path=mode_bound(row['restoration_cli_receipt'])
    assert receipt_path==Path('/tmp/heptakernel-0095-native-work-5/lcm-v2-restoration-cli-r1.json')
    actual=document(receipt_path);assert actual==row['restoration_cli_result']
    assert actual['status']=='PASS_REASSEMBLED_ARCHIVE' and actual['archive']==row['restored_archive']
    assert actual['ordered_parts']==parts['parts'] and actual['reassembled_file_reread'] is True
    assert actual['parts_manifest']==identity(destination/'parts.json')
    assert actual['execution_rejections']==[]
    assert all(type(actual[key]) is int and actual[key]==0 for key in ('new_compilers','new_decoders','new_targets','new_library_loads'))
    process_path=mode_bound(row['restoration_process_identity'])
    assert process_path==Path('/tmp/heptakernel-0095-native-work-5/lcm-v2-retention-r1/restore/process.json')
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
    assert distribution['logical_archive_repacked'] is False and distribution['ordered_parts_prepared'] is True
    for key,expected in [('parts_manifest',destination/'parts.json'),('restorer',destination/'restore.py'),('assembly_readback',path)]:
        assert mode_bound(distribution[key])==expected
    return dict(assembly_receipt=identity(path),restoration_cli_receipt=identity(receipt_path),
        restoration_process=identity(process_path),restored_archive=row['restored_archive'],
        observed_cli_exit=0,ordered_part_count=len(parts['parts']),all_bytes_compared=len(raw),
        exact_previous_cli_reassembly_verified=True,new_archive_restorer_executions=0,
        fresh_location_qualification_restoration_tested=False)

def archive_readback(root,destination,receipt):
    for name,digest in FINAL_PINS.items():
        assert sha((destination/name).read_bytes())==digest,name
    manifest=document(destination/'manifest.json');summary=document(destination/'receipt.json')
    assert manifest['schema']=='heptakernel.lcm-v2-native-retention.v1' and manifest['status']=='ARCHIVE_READBACK_PASS'
    assert manifest['bound_source_inputs']==129 and manifest['bound_source_bytes']==1620466
    raw,parts_receipt=read_archive_parts(destination,manifest)
    assert len(raw)==FINAL_ARCHIVE_BYTES and sha(raw)==FINAL_ARCHIVE_SHA
    assert summary['schema']=='heptakernel.lcm-v2-native-receipt.v1' and summary['status']=='NATIVE_AND_AUDITED_REPLAY_PASS'
    for key in ('build_report','native_report','replay_report'):
        row=manifest[key];current=receipt[key]
        assert set(row)=={'bytes','sha256','mode'} and set(current)=={'path','bytes','sha256'}
        assert row['bytes']==current['bytes'] and row['sha256']==current['sha256']
        assert Path(current['path']).stat().st_mode&0o777==row['mode'] and summary[key]==row
    numbers=dict(actual_hia_compiler_attempts=132,completed_hia_compiler_processes=132,hia_compiler_failures=0,
        completed_native_gates=44,qualified_campaign_c_compilations=2,separate_reference_preflight_c_compilations=2,
        historical_failed_c_compile_attempts=0,total_retained_c_compile_attempts=4,actual_c_compile_failures=0,
        qualified_campaign_gcc_driver_processes=7,separate_preflight_gcc_driver_processes=7,total_retained_gcc_driver_processes=14)
    for key,wanted in numbers.items():assert type(manifest[key]) is int and manifest[key]==wanted
    assert canonical(manifest['source_variants'])==canonical(receipt['source_variants'])
    for key in ('correct_original_hia_unchanged','old_original_mutation_data_unchanged',
        'original_29760_labels_order_and_repeated_stimuli_preserved','original_42_scoped_wrong_sources_preserved',
        'full_original_c_returns_preserved','only_original_c_comparison_projected','observed_hia_returns_never_masked',
        'all_qualified_inputs_unchanged_during_campaign','external_model_hashseed_guard_failure_and_targeted_repair_preserved',
        'external_source_review_assertion_failures_and_exact_repairs_preserved'):
        assert manifest[key] is True,key
    assert manifest['additional_full_u64_incorrect_return_observed']==4294967296
    assert manifest['numeric32_full_c_projection_required_calls']==5554
    for key in ('historical_reports_rewritten','historical_completed_preflights_rerun','native_ilp32_abi_executed',
        'efficient_ffs_branch_executed','static_key_state_executed','preliminary_reference_is_campaign_proof',
        'independent_preflight_is_native_qualification','self_contained_restoration','fresh_location_restoration_tested'):
        assert manifest[key] is False,key
    for key in ('new_compiler_calls','new_decoder_processes','new_subject_calls','new_original_c_calls','new_guest_executions','new_library_loads'):
        assert type(manifest[key]) is int and manifest[key]==0
    assert manifest['retention_execution_guard']['rejected_attempts']==[]
    assert manifest['full_linux_acceptance']=='HOLD' and manifest['default_runtime_adopted'] is False
    roots={key.replace('_','-'):Path(value) for key,value in manifest['original_roots'].items()}
    roots.update({'bound-source':root,'delivery-source':root,
        'original-toolchain-capsule':root/'validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3'})
    assert roots['repo']==root
    named={name:Path(path) for name,path in manifest['special_member_sources'].items()}
    current=roots['independent-observations'];work=Path('/tmp/heptakernel-0095-native-work-5')
    assert current==work/'lcm-v2-independent-observations-r1'
    assert {p.name for p in current.iterdir()}=={'reader.py','command.json','stdout.txt','stderr.txt','process.json','report.json'}
    assert sha((current/'reader.py').read_bytes())=='26351902b498490833828154cb74e3eed9b64c6ac7ab7c412d009eeaa8f8d515'
    assert sha((current/'report.json').read_bytes())=='b3867772b8340dd890447470be6427f7b61d386f2716db792bd02f4b3006f325'
    saved=document(current/'report.json');process=document(current/'process.json');command=document(current/'command.json')
    assert saved['status']=='PASS' and saved['counts']==receipt['counts']
    assert saved['source_variants']==receipt['source_variants'] and saved['worker']==receipt['worker']
    assert saved['preliminary_preparation_readback']==receipt['preliminary_preparation_readback']
    assert saved['peer_source_review_readback']==receipt['peer_source_review_readback']
    assert process['exit']==0 and process['elapsed_seconds']>0 and (current/'stderr.txt').read_bytes()==b''
    assert process['argv']==command['argv'] and process['cwd']==command['cwd']==str(root)
    assert mode_bound(summary['independent_observation_readback'])==current/'report.json'
    prepared=work/'lcm-v2-reader-preflight-r1';preflight=document(prepared/'report.json')
    assert preflight['status']=='PASS_COMPLETE_READER_PREFLIGHT' and preflight['native_observations_read'] is False
    assert document(prepared/'process.json')['exit']==0 and (prepared/'stderr.txt').read_bytes()==b''
    assert preflight['planned_counts']['hia_calls']==preflight['planned_counts']['original_c_calls']==29803
    assert preflight['source_inputs']==129 and preflight['source_bytes']==1620466 and preflight['execution_rejections']==[]
    names=set();logical_bytes=0;comparisons=0;originals={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as archive:
        for member in archive:
            assert member.isfile() and not member.linkname and not member.issparse()
            assert member.name not in names and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts
            names.add(member.name);data=archive.extractfile(member).read()
            assert dict(bytes=len(data),sha256=sha(data),mode=member.mode)==manifest['files'][member.name]
            logical_bytes+=len(data);prefix,relative=member.name.split('/',1);original=named.get(member.name)
            if original is None and prefix in roots:original=roots[prefix]/relative
            assert original is not None and original.is_file() and not original.is_symlink(),member.name
            assert original.read_bytes()==data and original.stat().st_mode&0o777==member.mode,member.name
            originals.setdefault(str(original),set()).add(member.name);comparisons+=1
    assert names==set(manifest['files']) and len(names)==manifest['members']==comparisons==FINAL_MEMBERS
    assert logical_bytes==manifest['logical_bytes']==FINAL_LOGICAL_BYTES
    assert len([name for name in names if name.startswith('bound-source/')])==129
    assert len([name for name in names if name.startswith('delivery-source/')])==10
    for role,key in [('build','build_report'),('native','native_report'),('replay','replay_report')]:
        assert manifest['files'][role+'/report.json']==manifest[key]
    retention_path=work/'lcm-v2-independent-retention-r1.json';retention=document(retention_path)
    assert retention['status']=='FROZEN_INDEPENDENT_INPUTS_AFTER_NATIVE_READBACK' and retention['regular_files']==len(retention['files'])==381
    for row in retention['files'].values():
        assert row['path'] in originals,row['path']
        assert any(manifest['files'][name]=={key:row[key] for key in ('bytes','sha256','mode')} for name in originals[row['path']])
    summary_details=summary_readback(root,destination,summary,receipt)
    assembly=assembly_readback(root,destination,raw,manifest,summary['publication_distribution'])
    assert [row['phase'] for row in summary['retention_processes']]==['pack','split','restore','assembly']
    for row in summary['retention_processes']:
        assert row['status']=='EXITED' and row['exit']==0 and row['elapsed_seconds']>0
        command=document(mode_bound(row['command']))
        assert command['argv']==row['argv'] and command['cwd']==row['cwd']==str(root)
        assert command['phase']==row['phase'] and command['subject_execution_requested'] is False
        stdout=mode_bound(row['stdout']).read_text();stderr=mode_bound(row['stderr']).read_text()
        assert dict(stdout=stdout,stderr=stderr)==summary['retention_process_streams'][row['phase']] and stderr==''
        value=strict(stdout)
        if row['phase']=='pack':
            for key,wanted in value.items():assert manifest[key]==wanted
        elif row['phase']=='split':assert value==document(destination/'parts.json')
        elif row['phase']=='restore':assert value==document(destination/'assembly-readback.json')['restoration_cli_result']
        else:
            for key,wanted in value.items():assert document(destination/'assembly-readback.json')[key]==wanted
    receipt['archive']=dict(path=str(destination/'raw-evidence.tar.xz'),bytes=len(raw),sha256=sha(raw),members=len(names),
        logical_bytes=logical_bytes,exact_mode_and_byte_readback=True,comparisons_to_original_files=comparisons,
        logical_archive_bytes_read_from_published_parts=True)
    receipt['publication_parts']=parts_receipt;receipt['actual_archive_assembly_readback']=assembly
    receipt['compiler_history_counts']=numbers;receipt['published_summary_readback']=summary_details
    receipt['complete_independent_history_manifest']=identity(retention_path)
    receipt['complete_independent_history_members_retained']=len(retention['files'])
    receipt['successful_independent_observation_report']=identity(current/'report.json')
    receipt['successful_reader_preflight']=identity(prepared/'report.json')
    receipt['published_summary']=identity(destination/'receipt.json')

def summary_readback(root,destination,summary,receipt):
    work=Path('/tmp/heptakernel-0095-native-work-5')
    build=document(receipt['build_report']['path']);native=document(receipt['native_report']['path'])
    replay=document(receipt['replay_report']['path']);reference=document(native['reference_report']['path'])
    assert summary['bound_source_inputs']==129 and summary['bound_source_bytes']==1620466
    assert mode_bound(summary['preserved_existing_hia'])==root/'src/linux_lcm_v1.hepta'
    assert summary['source_author_check']==document(Path(build['output'])/'source-check.json')
    assert summary['source_variants']==build['source_variants']==receipt['source_variants'] and summary['source_function_bodies']==7
    assert summary['original_labeled_corpus']==receipt['worker']['corpus']
    assert summary['actual_selected_domains']==receipt['worker']['actual_selected_domains']
    assert summary['public_abi']==build['public_abi']
    assert summary['actual_C_abi']==C_SIGNATURES
    assert summary['actual_HIA_abi']=={entry:dict(parameters=['unsigned-int64','unsigned-int64'],result='unsigned-int64') for entry in HIA_EXPORTS}
    for key in ('actual_C_values_are_integer_not_boolean','actual_types_checked_before_each_call',
        'numeric32_C_inputs_are_low32_selected_values_in_actual_LP64_ABI','actual_full_C_return_is_never_narrowed',
        'only_C_correct_result_comparison_is_projected','HIA_observed_returns_are_never_masked',
        'complete_file_and_loaded_text_before_after_each_call','external_model_spawn_guard_failure_and_targeted_fix_preserved',
        'all_qualified_inputs_unchanged_during_campaign'):
        assert summary[key] is True,key
    integers=dict(hia_compiler_attempts=132,hia_compiler_processes=132,hia_compiler_failures=0,native_gate_calls=44,
        compiled_subject_modules=44,export_stack_proofs=176,maximum_export_stack_bytes=15232,stack_policy_bytes=65536,
        hia_attempts=29803,hia_returns=29803,original_c_attempts=29803,original_c_returns=29803,ffi_attempt_return_events=119212,
        correct_hia_calls=29760,deliberately_incorrect_hia_calls=43,original_scoped_wrong_sources_preserved=42,additional_wide_wrong_variants=1,
        added_wrong_full_u64_observed=4294967296,subject_library_loads=44,original_c_library_loads=1,worker_timeout_seconds=900,
        original_full_files=20,exact_original_regions=4,exact_original_region_bytes=848,original_function_bytes=762,
        original_functions=3,original_swap_macro_bytes=86,reference_source_inputs=70,qualified_campaign_c_compilations=2,
        qualified_campaign_c_driver_processes=7,separate_reference_preflight_c_compilations=2,separate_preflight_c_driver_processes=7,
        historical_failed_c_compile_attempts=0,total_retained_c_compile_attempts=4,total_retained_gcc_driver_processes=14,actual_c_compile_failures=0,
        saved_record_controls=81,saved_event_controls=55,preflight_scalar_conversion_model_probes=29803,preflight_synthetic_saved_controls=136,
        combined_independent_model_tests=16,initial_model_tests_passed_before_external_guard_failure=15,targeted_hashseed_test_passed=1,
        actual_model_hashseed_children=2,original_c_provenance_tests=13,external_source_review_assertion_failures_preserved=2,
        correct_projection_required_calls=5554)
    for key,value in integers.items():assert type(summary[key]) is int and summary[key]==value,key
    assert summary['compiler_attempt_receipt']==build['compiler_attempts']
    stacks={name:document(row['path'])['stack'] for name,row in build['builds'].items()}
    assert summary['export_stacks']==stacks
    assert summary['correct_export_stack_bytes']==receipt['stack_required_bytes']['correct']
    assert max(value for row in receipt['stack_required_bytes'].values() for value in row.values())==15232
    assert summary['actual_variant_calls']==receipt['worker']['variants']
    assert summary['entry_calls']==receipt['worker']['per_entry_calls']
    assert summary['observed_counts']=={key:receipt['counts'][key] for key in OBSERVATION_KEYS}
    assert summary['actual_return_limits']==receipt['worker']['per_entry_scalar_ranges']
    assert summary['scalar_worker_process']==document(native['worker_process']['path'])
    assert summary['original_linux_repository']=='torvalds/linux'
    assert summary['original_linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert summary['reference_library']==reference['library']
    assert summary['saved_observation_controls']==list(CONTROL_NAMES)
    assert summary['replay_execution_audit']==replay['execution_audit']
    preflight=document(work/'lcm-v2-harness-preflight-r1/report.json')
    assert summary['preflight_synthetic_event_checks']==preflight['synthetic_event_checks']
    assert summary['workflow_dependency_filters']==preflight['workflow_dependency_filters']
    assert mode_bound(summary['source_review_terminal_clear'])==work/'lcm-v2-independent-source-review-r3.json'
    assert mode_bound(summary['generation5_original_tool_restoration'])==work/'ordinary-tools-restoration.json'
    assert mode_bound(summary['validation_readme'])==destination/'README.md'
    for key in ('memory_arguments','memory_outputs','retained_mutable_state','receipt_new_compilers','receipt_new_decoder_processes',
                'receipt_new_target_calls','receipt_new_library_loads','receipt_new_guests'):
        assert type(summary[key]) is int and summary[key]==0
    for key in ('native_ilp32_abi_executed','efficient_ffs_branch_executed','static_key_state_executed','protected_memory_campaign',
        'ownership_alias_or_mutable_history_claims','preliminary_reference_is_campaign_proof','synthetic_preflight_observations_are_target_qualification',
        'previous_passed_model_tests_reexecuted','historical_reports_rewritten','historical_completed_preflights_rerun',
        'default_runtime_adopted','self_contained_restoration','fresh_location_restoration_tested',
        'scalar_physical_argument_domain_exhaustively_tested','selected_pair_domains_exhaustively_observed','compile_time_constant_specialization_qualified'):
        assert summary[key] is False,key
    assert summary['full_linux_acceptance']=='HOLD' and summary['receipt_execution_guard']['rejected_attempts']==[]
    wrong={};examples={};projected=0
    part=document(native['worker_report']['path'])
    with gzip.open(part['observations']['path'],'rt') as stream:
        for line in stream:
            row=strict(line);case=row['spec']['case'];hia=row['hia']['value'];original=row['original_c']['value']
            if row['spec']['group']=='incorrect':
                name=row['spec']['variant'];assert name not in wrong
                wrong[name]=dict(index=row['index'],case=case,hia=hia,original_c=original,
                    hia_args=row['hia']['argv'],original_c_args=row['original_c']['argv'])
            elif hia!=original:
                assert WIDTHS[case['entry']]==32 and original>U32 and hia==original%(1<<32)
                projected+=1;examples.setdefault(case['entry'],dict(index=row['index'],case=case,hia=hia,
                    full_original_c=original,original_c_args=row['original_c']['argv']))
    assert wrong==summary['actual_incorrect_observations'] and len(wrong)==43
    assert projected==5554 and examples==summary['actual_projection_examples']
    assert set(examples)=={entry for entry,width in WIDTHS.items() if width==32}
    assert all(row['hia']==4294967294 and row['full_original_c']==8589934590 for row in examples.values())
    assert summary['archive']==document(destination/'manifest.json')['archive']
    assert summary['archive_members']==FINAL_MEMBERS and summary['archive_logical_bytes']==FINAL_LOGICAL_BYTES
    assert set(summary['outer_processes'])==set(summary['outer_elapsed_seconds'])=={'build','native','replay'}
    for phase,row in summary['outer_processes'].items():
        path=mode_bound(row);assert path==work/'lcm-v2-execution-r1'/phase/'process.json'
        actual=document(path);assert actual['exit']==0 and actual['elapsed_seconds']==summary['outer_elapsed_seconds'][phase]
        assert identity(path)==receipt['captured_execution'][phase]['process']
    return dict(observed_summary_recomputed=True,source_variants=44,wrong_subject_records=43,
        full_C_projection_rows=5554,actual_projection_examples=examples,summary=identity(destination/'receipt.json'))

def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('root','build','native','replay','validation'):parser.add_argument('--'+name,required=True,type=Path)
    args=parser.parse_args();root=args.root.resolve();destination=args.validation.resolve()
    assert destination==root/'validation/native-linux-lcm-v2-20261230'
    receipt=saved_readback(root,args.build.resolve(),args.native.resolve(),args.replay.resolve())
    receipt['preliminary_preparation_readback']=preparation_readback(root)
    receipt['peer_source_review_readback']=peer_review_readback(root)
    archive_readback(root,destination,receipt)
    assert not denied
    receipt['execution_rejections']=denied;receipt['reader']=identity(__file__)
    output=destination/'independent-readback.json';assert not output.exists()
    output.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=receipt['status'],archive=receipt['archive'],hia_calls=receipt['counts']['hia_calls'],
        original_c_calls=receipt['counts']['original_c_calls'],ordered_parts=len(receipt['publication_parts']['ordered_parts']),
        new_target_calls=0,new_compilers=0,new_decoders=0,report=identity(output)),sort_keys=True))


if __name__=='__main__':main()
