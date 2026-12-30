#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original CRC16 table/function and Linux u8/u16/LP64 size_t types.

The checksum returns original unsigned short16 without a fabricated status.
The isolated original-C build never loads or enters target code.
"""
from __future__ import annotations
import argparse,json,re,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Reference qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import linux_bcmp_v1_reference as common

require,sha,strict=common.require,common.sha,common.strict
identity,mode,save=common.identity,common.mode,common.save
SCHEMA='heptakernel.linux-crc16-reference.v1'
LOCK='compatibility/native-linux-crc16-v1-linux-source-lock.json'
LOCK_SHA='73d5c784b061cccbe91443ea68cb8b1afcea7d358c9ab35c65a36465e0068611'
INITIAL_PUBLISHED_COMMIT='bb3ef698756328f20f4e58a2573062888767c13d'
COMMIT='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
SOURCE='tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c'
HEADER='tests/linux_reference/crc16_v1_locked/include/linux/crc16.h'
EXPORTS=('oracle_crc16',)
exports=EXPORTS
FLAGS=(
    '-std=gnu11','-O2','-Wall','-Werror','-ffreestanding','-fno-builtin',
    '-fno-stack-protector','-fno-semantic-interposition','-fvisibility=hidden',
    '-fno-strict-aliasing','-fno-strict-overflow',
    '-frandom-seed=heptakernel-crc16-reference-v1',
    '-U__BITS_PER_LONG','-U__kernel_long_t','-U__kernel_size_t','-U_SIZE_T',
    '-U__CHECKER__','-U__ASSEMBLY__','-U__ASSEMBLER__',
    '-fPIC','-shared','-nostdinc','-nostdlib','-Wl,--no-undefined','-Wl,-z,noexecstack',
    '-Wl,--build-id=none','-Wl,-soname,libheptakernel-crc16-reference-v1.so','-MD',
)
PREAMBLE=b'''/* Exact original Linux CRC16/type regions; isolated LP64 GNU C ABI. */
#if !defined(__GNUC__) || defined(__ASSEMBLY__) || defined(__ASSEMBLER__)
#error "GNU C dependency profile required"
#endif
#if !defined(__x86_64__) || defined(__ILP32__)
#error "The selected original x86 LP64 type route is required"
#endif
_Static_assert(__CHAR_BIT__ == 8, "eight-bit byte required");
_Static_assert(sizeof(unsigned long) == 8 && sizeof(void *) == 8, "LP64 host required");
_Static_assert(sizeof(unsigned int) == 4 && sizeof(int) == 4, "original loop integer width required");
'''
WRAPPERS=b'''
/* ABI-only call using the original u16, u8 and size_t types. */
_Static_assert(__BITS_PER_LONG == 64, "original LP64 configuration differs");
_Static_assert(sizeof(u8) == 1 && (u8)-1 == 255, "original unsigned-byte domain differs");
_Static_assert(sizeof(u16) == 2 && (u16)-1 == 65535, "original unsigned-short16 domain differs");
_Static_assert(sizeof(size_t) == 8 && (size_t)-1 == 18446744073709551615UL, "original size_t64 domain differs");
_Static_assert(__builtin_types_compatible_p(u8, unsigned char), "original u8 is not unsigned char");
_Static_assert(__builtin_types_compatible_p(u16, unsigned short), "original u16 is not unsigned short");
_Static_assert(__builtin_types_compatible_p(size_t, unsigned long), "original size_t is not LP64 unsigned long");
_Static_assert(__builtin_types_compatible_p(size_t, __SIZE_TYPE__), "original size_t differs from host ABI");
_Static_assert(sizeof(crc16_table) == 512, "original 256-entry u16 table size differs");
_Static_assert(__builtin_types_compatible_p(__typeof__(&crc16), u16 (*)(u16, const u8 *, size_t)), "original checksum prototype differs");
__attribute__((visibility("default")))
u16 oracle_crc16(u16 crc, const u8 *data, size_t nbytes)
{
    return crc16(crc, data, nbytes);
}
'''


def c_signatures():
    return {'oracle_crc16':dict(parameters=['unsigned-short16','const-void-pointer','unsigned-size_t64'],
                               result='unsigned-short16')}


def source_records(value):
    if isinstance(value, dict):
        if all(key in value for key in ('bytes', 'sha256', 'git_blob')) and ('upstream_path' in value or 'origin_path' in value):
            yield value
        for child in value.values(): yield from source_records(child)
    elif isinstance(value, list):
        for child in value: yield from source_records(child)


def checked_lock(root=ROOT):
    root = Path(root).resolve(strict=True); raw = (root / LOCK).read_bytes()
    require(len(raw) == 24782 and sha(raw) == LOCK_SHA, 'Pinned crc16 source lock changed')
    lock = strict(raw)
    require(lock['schema'] == 'heptakernel.linux-crc16-source-lock.v1' and
            lock['repository'] == 'torvalds/linux' and lock['commit'] == COMMIT, 'Original Linux identity differs')
    require(lock['source_only'] is True and lock['original_source_modifications'] is False and
            lock['compiler_calls'] == lock['original_C_calls'] == lock['HIA_calls'] == 0, 'Source-lock stage differs')
    require(lock['complete_original_C_build_dependency_closure'] is True and
            lock['full_original_kernel_translation_unit_compiled'] is False, 'Isolated dependency scope differs')
    retained = lock['initial_source_lock']; initial_raw = retained['utf8'].encode()
    require(retained['original_path'] == LOCK and retained['published_commit'] == INITIAL_PUBLISHED_COMMIT and
            type(INITIAL_PUBLISHED_COMMIT) is str and re.fullmatch('[0-9a-f]{40}',INITIAL_PUBLISHED_COMMIT) and retained['mode'] == 0o644 and
            len(initial_raw) == retained['bytes'] == 4575 and sha(initial_raw) == retained['sha256'] ==
            '9f14c70f199b99fc7c8681270c428e1b103dc9dc26811ac6c7894e9d86c49497',
            'Initial published source lock is not retained byte-for-byte')
    initial = strict(initial_raw)
    require(initial['schema'] == lock['schema'] and initial['repository'] == lock['repository'] and
            initial['commit'] == COMMIT and initial['complete_original_C_build_dependency_closure'] is False and
            initial['source_only'] is True and initial['original_source_modifications'] is False and
            initial['compiler_calls'] == initial['original_C_calls'] == initial['HIA_calls'] == 0,
            'Initial source-only stage differs')
    require(lock['files'][:2] == initial['files'] and lock['definitions'][-3:] == initial['definitions'] and
            initial['exact_region_bytes'] == 2296, 'Initial original files or definitions were modified')
    return lock


def original_sources(root=ROOT):
    root = Path(root).resolve(strict=True); lock = checked_lock(root); ancestors, locks = {}, {}
    for row in lock['source_locks']:
        relative = Path(row['path']); path = root / relative; raw = path.read_bytes()
        require(not relative.is_absolute() and '..' not in relative.parts and relative.as_posix() == row['path'] and
                path.resolve(strict=True) == path and len(raw) == row['bytes'] and sha(raw) == row['sha256'] and
                mode(path) == row['mode'], 'Ancestral source lock differs: ' + row['path'])
        data = strict(raw)
        require(data['commit'] == row['commit'] == COMMIT and data['repository'] == row['repository'] == 'gregkh/linux',
                'Ancestral source repository or commit differs')
        require(row['path'] not in ancestors, 'Duplicate ancestral lock')
        ancestors[row['path']] = data; locks[row['path']] = dict(identity(path), mode=mode(path))
    files = {}
    for row in lock['files']:
        name = row['local_path']; relative = Path(name); path = root / relative
        require(name == relative.as_posix() and not relative.is_absolute() and '..' not in relative.parts and
                path.resolve(strict=True) == path and name not in files, 'Indirect or duplicate original path')
        raw = path.read_bytes()
        expected_repository = 'gregkh/linux' if 'source_lock' in row else 'torvalds/linux'
        require(row['repository'] == expected_repository and row['commit'] == COMMIT and len(raw) == row['bytes'] and
                sha(raw) == row['sha256'] and common.git_blob(raw) == row['git_blob'] and mode(path) == row['mode'],
                'Complete pinned original differs: ' + name)
        if 'source_lock' in row:
            data = ancestors[row['source_lock']]
            matches = [entry for entry in source_records(data) if entry.get('local_path', entry.get('path')) == name]
            require(data['repository'] == row['repository'] and matches and
                    all(entry.get('upstream_path',entry.get('origin_path')) == row['upstream_path'] and
                        all(entry[key] == row[key] for key in ('bytes','sha256','git_blob','mode')) for entry in matches),
                    'Original does not match its existing source lock')
        files[name] = dict(identity(path), mode=mode(path), git_blob=row['git_blob'], upstream_path=row['upstream_path'],
                          repository=row['repository'],commit=row['commit'])
    require(len(files) == 14 and len(lock['definitions']) == 13 and
            lock['exact_region_bytes'] == 4334, 'Original dependency inventory differs')
    for row in lock['definitions']:
        original = (root / row['parent_path']).read_bytes()
        raw = original[row['byte_offset']:row['byte_offset'] + row['bytes']]
        require(row['parent_path'] in files and raw.decode() == row['text'] and len(raw) == row['bytes'] and
                sha(raw) == row['sha256'] and original[:row['byte_offset']].count(b'\n') + 1 == row['first_line'],
                'Exact original region differs: ' + row['name'])
    retained = lock['initial_source_lock']
    return dict(lock=dict(identity(root / LOCK), mode=mode(root / LOCK)), source_locks=locks,
                initial_source_lock={key:retained[key] for key in ('published_commit','original_path','bytes','sha256','mode')},
                repository='torvalds/linux', commit=COMMIT, files=files, file_count=len(files),
                compiler_calls=0, original_C_calls=0, library_loads=0)


def original_definitions(root=ROOT):
    original_sources(root); lock = checked_lock(root); result, rows = bytearray(PREAMBLE), []
    upstream={row['local_path']:row['upstream_path'] for row in lock['files']}
    for row in lock['definitions']:
        result.extend(('\n/* Exact original region: ' + row['name'] + ' */\n').encode())
        start = len(result); result.extend(row['text'].encode()); result.extend(b'\n')
        rows.append(dict(name=row['name'], parent_path=row['parent_path'], upstream_path=upstream[row['parent_path']],
                         original_offset=row['byte_offset'], first_line=row['first_line'], bytes=row['bytes'],
                         sha256=row['sha256'], kind=row['kind'], translation_unit_offset=start))
    result.extend(WRAPPERS)
    return bytes(result), rows


def source_paths():
    lock = checked_lock(); original_sources()
    paths = set(common.source_paths()) | {ROOT / LOCK, Path(__file__).resolve(),
        ROOT / 'tests/test_linux_crc16_v1_reference.py'}
    paths.update(ROOT / row['path'] for row in lock['source_locks'])
    paths.update(ROOT / row['local_path'] for row in lock['files'])
    return sorted(paths)


def source_manifest():
    return {str(path.relative_to(ROOT)): dict(identity(path), mode=mode(path)) for path in source_paths()}


def profile():
    lock = checked_lock()
    return dict(**lock['profile'], original_definitions=1, unchanged_regions=len(lock['definitions']),
                original_selected_bytes=lock['exact_region_bytes'],
                original_definition_bytes=sum(row['bytes'] for row in lock['definitions'] if row['kind']=='definition'),
                strict_aliasing_flag='-fno-strict-aliasing', strict_overflow_flag='-fno-strict-overflow')


def compile_argv(compiler, output, index):
    output = Path(output)
    return [str(compiler), *FLAGS, '-MF', str(output / ('reference-' + str(index) + '.d')), '-MT', 'reference.so',
            '-o', str(output / ('reference-' + str(index) + '.so')), str(output / 'crc16-reference.c')]


def original_table_bytes(root=ROOT):
    """Decode retained literal constants only; no checksum algorithm replacement."""
    lock=checked_lock(root)
    table=next(row for row in lock['definitions'] if row['name']=='crc16_table')
    match=re.fullmatch(r'static const u16 crc16_table\[256\] = \{(.*?)\};\n',table['text'],re.S)
    require(match is not None,'Original static table declaration differs')
    tokens=re.findall(r'0x[0-9A-Fa-f]{4}',match[1])
    require(len(tokens)==256 and re.sub(r'0x[0-9A-Fa-f]{4}|[\s,]','',match[1])=='',
            'Original static table literal inventory differs')
    return b''.join(int(token,16).to_bytes(2,'little') for token in tokens)


def table_binding(parsed):
    matches=[row for row in parsed['records'] if row['name']=='crc16_table']
    require(len(matches)==1,'Original static CRC16 table symbol is missing or duplicated')
    symbol=matches[0]
    sections=[row for row in parsed['sections'].values() if row['index']==symbol['section']]
    require(len(sections)==1,'Original static CRC16 table section is missing')
    section=sections[0];start=symbol['value']-section['address'];length=symbol['size']
    expected=original_table_bytes()
    require(symbol['info']==1 and length==len(expected)==512 and section['type']==1 and
            section['flags']&2 and not section['flags']&5 and
            0<=start<start+length<=len(section['data']),
            'Original static CRC16 table is not a local read-only allocated object')
    observed=section['data'][start:start+length]
    require(observed==expected,'Compiled static CRC16 table bytes differ from the original literals')
    return dict(name='crc16_table',section=section['name'],address=symbol['value'],bytes=length,
                sha256=sha(observed),entries=256,unsigned_element_bits=16,byte_order='little',
                allocated=True,writable=False,executable=False,local=True)


def table_load_binding(raw,table):
    """Check actual file/VA mapping and read-only PT_LOAD flags without loading it."""
    require(len(raw)>=64 and raw[:7]==b'\x7fELF\x02\x01\x01','Invalid CRC16 table ELF image')
    program_at=struct.unpack_from('<Q',raw,32)[0]
    stride,count=struct.unpack_from('<HH',raw,54)
    require(stride==56 and 0<count<=1024 and program_at>=64 and
            program_at+stride*count<=len(raw),'Invalid CRC16 program headers')
    matches=[]
    for index in range(count):
        kind,flags,offset,address,physical,size,memory,alignment=struct.unpack_from('<II6Q',raw,program_at+index*stride)
        if kind==1 and address<=table['address'] and table['address']+table['bytes']<=address+size:
            matches.append(dict(index=index,flags=flags,file_offset=offset+table['address']-address,
                                address=address,file_bytes=size,memory_bytes=memory))
    require(len(matches)==1,'Original table has no unique file-backed load mapping')
    found=matches[0];at=found['file_offset'];size=table['bytes']
    require(found['flags']==4 and found['file_bytes']<=found['memory_bytes'] and
            0<=at<at+size<=len(raw),'Original static table load mapping is not exactly read-only')
    require(sha(raw[at:at+size])==table['sha256'],'CRC16 table file/VA mapping differs')
    return found


def elf_identity(path):
    parsed = common.native.inspect_oracle_library(path, EXPORTS)
    text, entries = parsed['sections']['.text'], {}
    table=table_binding(parsed);table['load_mapping']=table_load_binding(Path(path).read_bytes(),table)
    for name in EXPORTS:
        symbol = parsed['symbols'][name]; start, length = symbol['value'] - text['address'], symbol['size']
        require(0 <= start < start + length <= len(text['data']), 'Original wrapper escapes complete text')
        entries[name] = dict(address=symbol['value'], bytes=length, sha256=sha(text['data'][start:start + length]))
    return dict(file=identity(path), exports=entries, text_bytes=len(text['data']), text_sha256=sha(text['data']),
                original_table=table,undefined_symbols=[], needed_libraries=[],
                original_elf_gate='hia_primitives_native.inspect_oracle_library')


def build(output, *, cc='/usr/bin/gcc'):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), 'Fresh external reference output required')
    preflight, sources = original_sources(), source_manifest()
    unit, regions = original_definitions()
    output.mkdir(parents=True, mode=0o700); (output / 'temporary').mkdir(mode=0o700)
    source = output / 'crc16-reference.c'; source.write_bytes(unit)
    env = common.environment(output); compiler = common.tool_path(cc, env)
    for name, row in sources.items():
        copied = output / 'inputs' / name; copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes((ROOT / name).read_bytes()); copied.chmod(row['mode'])
    report = dict(schema=SCHEMA, status='BUILDING', output=str(output), commands=[], environment=env,
                  source_inputs=sources, source_preflight=preflight, source=identity(source), regions=regions,
                  compiler=identity(compiler), toolchain={}, exports=list(EXPORTS), signatures=c_signatures(),
                  configuration=profile(), original_c_compiler_attempts=0, original_c_compilations=0,
                  compiler_driver_processes_started=0, original_c_calls=0, hia_calls=0, library_loads=0,
                  guest_executions=0, actual_C_dependency_gate_passed=False, actual_ELF_gate_passed=False,
                  default_runtime_adopted=False, full_linux_acceptance='HOLD')
    save(output / 'report.json', report)
    try:
        version = common.command(output, report, 'compiler-version', [str(compiler), '--version'])
        require(b'gcc' in version.lower() or b'free software foundation' in version.lower(), 'GNU C compiler required')
        for role in common.TOOL_ROLES:
            spelling = common.command(output, report, 'locate-' + role,
                                      [str(compiler), '-print-prog-name=' + role]).decode().strip()
            report['toolchain'][role] = identity(common.tool_path(spelling, env))
        libraries, dependencies = [], []
        for index in (1, 2):
            common.command(output, report, 'compile-' + str(index), compile_argv(compiler, output, index), compilation=True)
            report['original_c_compilations'] += 1
            dependencies.append(common.dependency_binding(output / ('reference-' + str(index) + '.d'), source, output))
            libraries.append(elf_identity(output / ('reference-' + str(index) + '.so')))
        require(Path(libraries[0]['file']['path']).read_bytes() == Path(libraries[1]['file']['path']).read_bytes(),
                'Two complete original-C compilations differ')
        report.update(libraries=libraries, library=libraries[0]['file'], dependencies=dependencies,
                      actual_C_dependency_gate_passed=True, actual_ELF_gate_passed=True)
        report['output_files'], report['status'] = common.artifacts(output), 'BUILT'
        save(output / 'report.json', report); verify(output / 'report.json')
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); save(output / 'report.json', report)
        raise


def verify(report_path):
    """File/ELF-only readback; it never compiles, decodes, loads, or calls code."""
    report_path = Path(report_path).resolve(strict=True); report = strict(report_path.read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'BUILT', 'Incomplete original crc16 reference')
    output = Path(report['output']); require(report_path == output / 'report.json', 'Reference report location differs')
    require(report['source_preflight'] == original_sources(), 'Original complete source/dependency binding changed')
    require(report['source_inputs'] == source_manifest(), 'Complete source closure changed')
    for name, row in report['source_inputs'].items():
        original, copied = ROOT / name, output / 'inputs' / name
        require(copied.read_bytes() == original.read_bytes() and mode(copied) == row['mode'] == mode(original),
                'Complete source snapshot or mode differs: ' + name)
    unit, regions = original_definitions(); source = output / 'crc16-reference.c'
    require(source.read_bytes() == unit and report['source'] == identity(source) and report['regions'] == regions,
            'Generated translation unit or exact original regions differ')
    require(report['configuration'] == profile() and report['signatures'] == c_signatures() and
            report['exports'] == list(EXPORTS), 'Original profile or wrapper ABI changed')
    require(report['environment'] == common.environment(output), 'Controlled compiler environment changed')
    require(identity(report['compiler']['path']) == report['compiler'], 'Compiler changed')
    require(set(report['toolchain']) == set(common.TOOL_ROLES), 'Incomplete compiler toolchain')
    for role, row in report['toolchain'].items():
        require(identity(row['path']) == row, 'Compiler helper changed: ' + role)
        spelling = (output / ('locate-' + role + '.stdout')).read_text().strip()
        require(identity(common.tool_path(spelling, report['environment'])) == row, 'Actual located tool differs')
    compiler = report['compiler']['path']
    expected = [('compiler-version', [compiler, '--version'], False)]
    expected.extend(('locate-' + role, [compiler, '-print-prog-name=' + role], False) for role in common.TOOL_ROLES)
    expected.extend(('compile-' + str(index), compile_argv(compiler, output, index), True) for index in (1, 2))
    require(len(report['commands']) == len(expected) == 7, 'Wrong compiler driver inventory')
    for row, (label, argv, compilation) in zip(report['commands'], expected, strict=True):
        require(row['label'] == label and row['argv'] == argv and row['compilation'] is compilation,
                'Original C command differs')
        require(row['cwd'] == str(output) and row['environment'] == report['environment'] and
                row['timeout_seconds'] == 60 and row['started'] is True and row['exit'] == 0 and
                row['process_group_stopped'] is True and row['error'] is None, 'Compiler process did not complete')
        for stream in ('stdout', 'stderr'):
            require(row[stream] == identity(output / (label + '.' + stream)), 'Compiler capture changed')
        require((output / (label + '.stderr')).read_bytes() == b'', 'Compiler diagnostics changed')
    version = (output / 'compiler-version.stdout').read_bytes().lower()
    require(b'gcc' in version or b'free software foundation' in version, 'GNU compiler provenance missing')
    dependencies = [common.dependency_binding(output / ('reference-' + str(index) + '.d'), source, output)
                    for index in (1, 2)]
    require(report['dependencies'] == dependencies, 'Actual compiler dependencies changed')
    libraries = [elf_identity(output / ('reference-' + str(index) + '.so')) for index in (1, 2)]
    require(report['libraries'] == libraries and report['library'] == libraries[0]['file'], 'Original C ELF evidence differs')
    require(libraries[0]['file']['sha256'] == libraries[1]['file']['sha256'], 'Repeated complete C outputs differ')
    require(report['original_c_compiler_attempts'] == report['original_c_compilations'] == 2 and
            report['compiler_driver_processes_started'] == 7, 'Actual compiler totals differ')
    require(report['actual_C_dependency_gate_passed'] is True and report['actual_ELF_gate_passed'] is True,
            'Missing actual compiler/ELF gate')
    require(all(report[key] == 0 for key in ('original_c_calls', 'hia_calls', 'library_loads', 'guest_executions')),
            'Reference build crossed a subject entry boundary')
    require(report['default_runtime_adopted'] is False and report['full_linux_acceptance'] == 'HOLD', 'Scope changed')
    require(report['output_files'] == common.artifacts(output), 'Complete artifact inventory differs')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__); choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output', type=Path); choice.add_argument('--verify-only', type=Path)
    parser.add_argument('--cc', default='/usr/bin/gcc'); args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, 'Use isolated -I -S -B Python')
    report = verify(args.verify_only) if args.verify_only else build(args.output, cc=args.cc)
    print(json.dumps(dict(status=report['status'], library=report['library'], exports=report['exports'],
                         original_c_compilations=report['original_c_compilations'],
                         actual_dependency_counts=[row['count'] for row in report['dependencies']],
                         original_c_calls=0, hia_calls=0, library_loads=0), sort_keys=True))


if __name__ == '__main__': main()
