#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pinned bitmap_remap, generic find/weight and original x86 set/test.

Thirty original functions and 110 selected regions retain their exact bytes.
The ABI-only void wrapper preserves four bitmap pointers and unsigned low32
nbits. A caller must admit complete aligned words and an exclusive destination;
the three readonly pointers may alias. Build/verify never invoke target code.
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Reference qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import linux_bcmp_v1_reference as common

require, sha, strict = common.require, common.sha, common.strict
identity, mode, save = common.identity, common.mode, common.save
SCHEMA = 'heptakernel.linux-bitmap-remap-reference.v1'
LOCK = 'compatibility/native-linux-bitmap-remap-v1-linux-source-lock.json'
LOCK_SHA = '5184ea19bcde7e0e61ff88eaf286f7389d3b30c612d74ca23db658355684a598'
COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
MAKEFILE = 'tests/linux_reference/cmdline_helpers_v1_locked/Makefile'
EXPORTS = ('oracle_bitmap_remap',)
exports = EXPORTS
NEW_ORIGINALS = {'tests/linux_reference/bitmap_remap_locked/include/linux/instrumented.h': (6884, '3fff666597db228fa6f67c1ae6915103520081f1218cba0fae36a7ce8dd04114', 'a1b4cf81adc2aa7bede202e8d10868491b0895dd', 'include/linux/instrumented.h'), 'tests/linux_reference/bitmap_remap_locked/arch/x86/include/asm/alternative.h': (11131, 'bad89bad29a70353a5ba2a9284cd1c0a504fc5cb69f5ac03a10b74f3ae5c473b', '08af86ef090a8679e3d1cafe6c7178784afb4f3a', 'arch/x86/include/asm/alternative.h'), 'tests/linux_reference/bitmap_remap_locked/arch/x86/include/asm/asm.h': (7000, '359a9534ee3233bf9104b971ad1e8abb9c5027d1e5283c63ee92eacf63122084', '0e8c611bc9e2a1aa3c69dee65a935c38b56e88d5', 'arch/x86/include/asm/asm.h'), 'tests/linux_reference/bitmap_remap_locked/include/linux/kasan-checks.h': (1495, 'd6fb283c5ffeea532e1b778fe1bc8d44ea8547b25101068f84f277000a1e391b', '3d6d22a25bdc391c0015a6daf2249d6bea752dcb', 'include/linux/kasan-checks.h'), 'tests/linux_reference/bitmap_remap_locked/include/linux/kcsan-checks.h': (19130, '92309886f1022c575bff725610023a3897021b2a371a1c963a579f823886c0d6', 'e135dacaa90f3cdadc2c5b1b584ad4d005aba08b', 'include/linux/kcsan-checks.h')}
FLAGS = (
    '-std=gnu11', '-O2', '-Wall', '-Werror', '-ffreestanding', '-fno-builtin',
    '-fno-stack-protector', '-fno-semantic-interposition', '-fvisibility=hidden',
    '-fno-strict-aliasing', '-fno-strict-overflow',
    '-frandom-seed=heptakernel-bitmap-remap-reference-v1', '-DCONFIG_64BIT=1',
    '-DCONFIG_SMP=1', '-D__DISABLE_EXPORTS=1', '-UCONFIG_ARCH_HAS_FAST_MULTIPLIER',
    '-UCONFIG_KASAN', '-UCONFIG_KASAN_GENERIC', '-UCONFIG_KASAN_SW_TAGS', '-UCONFIG_KCSAN',
    '-UCONFIG_KCSAN_IGNORE_ATOMICS', '-U__SANITIZE_ADDRESS__', '-U__SANITIZE_THREAD__',
    '-UCONFIG_CC_HAS_ASM_INLINE',
    '-D__LITTLE_ENDIAN=1', '-U__BIG_ENDIAN', '-U__CHECKER__',
    '-UCONFIG_TRACE_BRANCH_PROFILING', '-UCONFIG_PROFILE_ALL_BRANCHES',
    '-U__ASSEMBLY__', '-U__ASSEMBLER__', '-U__HAVE_ARCH___FFS', '-U__HAVE_ARCH_MEMSET',
    '-fPIC', '-shared', '-nostdinc', '-nostdlib', '-Wl,--no-undefined', '-Wl,-z,noexecstack',
    '-Wl,--build-id=none', '-Wl,-soname,libheptakernel-bitmap-remap-reference-v1.so', '-MD',
)
PREAMBLE = b'''/* SPDX-License-Identifier: GPL-2.0-only */
/* LP64 ABI bridge; the following original Linux regions are unchanged. */
#if !defined(CONFIG_64BIT) || CONFIG_64BIT != 1 || !defined(__LITTLE_ENDIAN) || defined(__BIG_ENDIAN)
#error "The selected original profile requires little-endian CONFIG_64BIT"
#endif
#if defined(CONFIG_TRACE_BRANCH_PROFILING) || defined(CONFIG_PROFILE_ALL_BRANCHES) || defined(__CHECKER__)
#error "Branch profiling and sparse annotations are excluded from this host profile"
#endif
#if defined(__ASSEMBLY__) || defined(__ASSEMBLER__) || defined(__HAVE_ARCH___FFS) || defined(__HAVE_ARCH_MEMSET)
#error "Generic C dependency profile required"
#endif
#if !defined(__x86_64__) || !defined(CONFIG_SMP) || CONFIG_SMP != 1 || !defined(__DISABLE_EXPORTS)
#error "Exact x86 atomic operations and original export-disabled alignment branch required"
#endif
#if defined(CONFIG_KASAN) || defined(CONFIG_KASAN_GENERIC) || defined(CONFIG_KASAN_SW_TAGS) || defined(CONFIG_KCSAN)
#error "Selected original sanitizer stubs required"
#endif
#if defined(CONFIG_KCSAN_IGNORE_ATOMICS) || defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#error "Original unsanitized atomic-check configuration required"
#endif
#if defined(CONFIG_ARCH_HAS_FAST_MULTIPLIER) || defined(CONFIG_CC_HAS_ASM_INLINE)
#error "Generic nonfast-multiplier hweight and original asm branch required"
#endif
typedef __SIZE_TYPE__ size_t;
_Static_assert(__CHAR_BIT__ == 8, "eight-bit byte required");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian required");
_Static_assert(sizeof(unsigned long) == 8 && sizeof(void *) == 8, "LP64 required");
_Static_assert(sizeof(size_t) == 8 && (size_t)-1 > 0, "unsigned-size64 required");
_Static_assert(sizeof(unsigned int) == 4 && sizeof(int) == 4 && (int)-1 < 0, "int32 prototype required");
'''
WRAPPERS = b'''
/* ABI-only export: actual original unsigned-int nbits and void return. */
_Static_assert(BITS_PER_LONG == 64 && BITS_PER_BYTE == 8, "original word profile differs");
__attribute__((visibility("default")))
void oracle_bitmap_remap(unsigned long *dst, const unsigned long *src,
                         const unsigned long *old, const unsigned long *new,
                         unsigned int nbits)
{
    bitmap_remap(dst, src, old, new, nbits);
}
'''


def c_signatures():
    return {'oracle_bitmap_remap':dict(result='void',parameters=['ulong-pointer','const-ulong-pointer',
        'const-ulong-pointer','const-ulong-pointer','unsigned-int32'])}


def source_records(value):
    if isinstance(value, dict):
        if all(key in value for key in ('upstream_path', 'bytes', 'sha256', 'git_blob')):
            yield value
        for child in value.values(): yield from source_records(child)
    elif isinstance(value, list):
        for child in value: yield from source_records(child)


def checked_lock(root=ROOT):
    root = Path(root).resolve(strict=True); raw = (root / LOCK).read_bytes()
    require(len(raw) == 96850 and sha(raw) == LOCK_SHA, 'Pinned bitmap remap source lock changed')
    lock = strict(raw)
    require(lock['schema'] == 'heptakernel.linux-bitmap-remap-v1-source-lock.v1' and
            lock['repository'] == 'gregkh/linux' and lock['commit'] == COMMIT, 'Original Linux identity differs')
    require(lock['source_only'] is True and lock['original_source_modifications'] is False and
            lock['compiler_calls'] == lock['original_C_calls'] == lock['HIA_calls'] == 0, 'Source-lock stage differs')
    return lock


def original_sources(root=ROOT):
    root = Path(root).resolve(strict=True); lock = checked_lock(root); ancestors, locks = {}, {}
    for row in lock['source_locks']:
        path = root / row['path']; raw = path.read_bytes()
        require(path.resolve(strict=True) == path and len(raw) == row['bytes'] and sha(raw) == row['sha256'] and
                mode(path) == row['mode'], 'Ancestral source lock differs: ' + row['path'])
        data = strict(raw); require(data['commit'] == COMMIT, 'Ancestral source commit differs')
        ancestors[row['path']] = data; locks[row['path']] = dict(identity(path), mode=mode(path))
    files = {}
    for row in lock['files']:
        name = row['local_path']; relative = Path(name); path = root / relative
        require(name == relative.as_posix() and not relative.is_absolute() and '..' not in relative.parts and
                path.resolve(strict=True) == path and name not in files, 'Indirect or duplicate original path')
        raw = path.read_bytes()
        require(row['repository'] == 'gregkh/linux' and row['commit'] == COMMIT and len(raw) == row['bytes'] and
                sha(raw) == row['sha256'] and common.git_blob(raw) == row['git_blob'] and mode(path) == row['mode'],
                'Complete pinned original differs: ' + name)
        if 'source_lock' in row:
            matches = [entry for entry in source_records(ancestors[row['source_lock']])
                       if entry.get('local_path', entry.get('path')) == name]
            require(matches and all(all(entry[key] == row[key] for key in ('upstream_path','bytes','sha256','git_blob'))
                                    for entry in matches), 'Original does not match its existing source lock')
        else:
            require(name in NEW_ORIGINALS and tuple(row[key] for key in ('bytes','sha256','git_blob','upstream_path')) ==
                    NEW_ORIGINALS[name] and row['retrieval_url'] ==
                    'https://github.com/gregkh/linux/blob/' + COMMIT + '/' + row['upstream_path'],
                    'New complete original is not the independently pinned upstream file')
        files[name] = dict(identity(path), mode=mode(path), git_blob=row['git_blob'], upstream_path=row['upstream_path'])
    require(len(files) == 41 and len(lock['definitions']) == 110 and lock['exact_region_bytes'] == 22798,
            'Original dependency inventory differs')
    for row in [*lock['definitions'], *lock['configuration_regions']]:
        original = (root / row['parent_path']).read_bytes()
        raw = original[row['byte_offset']:row['byte_offset'] + row['bytes']]
        require(row['parent_path'] in files and raw.decode() == row['text'] and len(raw) == row['bytes'] and
                sha(raw) == row['sha256'] and original[:row['byte_offset']].count(b'\n') + 1 == row['first_line'],
                'Exact original region differs: ' + row['name'])
    return dict(lock=dict(identity(root / LOCK), mode=mode(root / LOCK)), source_locks=locks,
                repository='gregkh/linux', commit=COMMIT, files=files, file_count=len(files),
                compiler_calls=0, original_C_calls=0, library_loads=0)


def original_definitions(root=ROOT):
    original_sources(root); lock = checked_lock(root); result, rows = bytearray(PREAMBLE), []
    for row in lock['definitions']:
        result.extend(('\n/* Exact original region: ' + row['name'] + ' */\n').encode())
        start = len(result); result.extend(row['text'].encode()); result.extend(b'\n')
        rows.append(dict(name=row['name'], parent_path=row['parent_path'], upstream_path=row['upstream_path'],
                         original_offset=row['byte_offset'], first_line=row['first_line'], bytes=row['bytes'],
                         sha256=row['sha256'], kind=row['kind'], translation_unit_offset=start))
    result.extend(WRAPPERS)
    return bytes(result), rows


def source_paths():
    lock = checked_lock(); original_sources()
    paths = set(common.source_paths()) | {ROOT / LOCK, Path(__file__).resolve(),
        ROOT / 'tests/test_linux_bitmap_remap_v1_reference.py'}
    paths.update(ROOT / row['path'] for row in lock['source_locks'])
    paths.update(ROOT / row['local_path'] for row in lock['files'])
    return sorted(paths)


def source_manifest():
    return {str(path.relative_to(ROOT)): dict(identity(path), mode=mode(path)) for path in source_paths()}


def profile():
    lock = checked_lock()
    return dict(**lock['profile'], original_definitions=30, unchanged_regions=110, original_selected_bytes=22798,
                original_definition_bytes=sum(row['bytes'] for row in lock['definitions'] if row['kind']=='definition'),
                original_data_tables=0, strict_aliasing_flag='-fno-strict-aliasing', strict_overflow_flag='-fno-strict-overflow')


def compile_argv(compiler, output, index):
    output = Path(output)
    return [str(compiler), *FLAGS, '-MF', str(output / ('reference-' + str(index) + '.d')), '-MT', 'reference.so',
            '-o', str(output / ('reference-' + str(index) + '.so')), str(output / 'bitmap-remap-reference.c')]


def elf_identity(path):
    parsed = common.native.inspect_oracle_library(path, EXPORTS)
    text, entries = parsed['sections']['.text'], {}
    for name in EXPORTS:
        symbol = parsed['symbols'][name]; start, length = symbol['value'] - text['address'], symbol['size']
        require(0 <= start < start + length <= len(text['data']), 'Original wrapper escapes complete text')
        entries[name] = dict(address=symbol['value'], bytes=length, sha256=sha(text['data'][start:start + length]))
    return dict(file=identity(path), exports=entries, text_bytes=len(text['data']), text_sha256=sha(text['data']),
                undefined_symbols=[], needed_libraries=[], original_elf_gate='hia_primitives_native.inspect_oracle_library')


def build(output, *, cc='/usr/bin/gcc'):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), 'Fresh external reference output required')
    preflight, sources = original_sources(), source_manifest()
    unit, regions = original_definitions()
    output.mkdir(parents=True, mode=0o700); (output / 'temporary').mkdir(mode=0o700)
    source = output / 'bitmap-remap-reference.c'; source.write_bytes(unit)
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
    require(report['schema'] == SCHEMA and report['status'] == 'BUILT', 'Incomplete original bitmap remap reference')
    output = Path(report['output']); require(report_path == output / 'report.json', 'Reference report location differs')
    require(report['source_preflight'] == original_sources(), 'Original complete source/dependency binding changed')
    require(report['source_inputs'] == source_manifest(), 'Complete source closure changed')
    for name, row in report['source_inputs'].items():
        original, copied = ROOT / name, output / 'inputs' / name
        require(copied.read_bytes() == original.read_bytes() and mode(copied) == row['mode'] == mode(original),
                'Complete source snapshot or mode differs: ' + name)
    unit, regions = original_definitions(); source = output / 'bitmap-remap-reference.c'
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
