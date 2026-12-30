#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned original bitmap read/write/get8/set8 C with an explicit LE64 profile.

Both function definitions, both public macros and their complete dependency
regions are copied byte-for-byte from existing same-commit Linux locks. The four
export wrappers only invoke those originals. Build and saved verification never
load a subject library or execute a reference/target entry.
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
SCHEMA = 'heptakernel.linux-bitmap-value-reference.v1'
EXTRA_LOCK = 'compatibility/native-linux-glob-v1-host-reference-lock.json'
EXTRA_LOCK_SHA = 'b0ab4b55c7e769bf45757547d427e677ad62fdfd98503c28bd5f01cadeee401c'
BITMAP = 'tests/linux_reference/bitmap_replace_locked/include/linux/bitmap.h'
BITS = 'tests/linux_reference/bitmap_replace_locked/include/linux/bits.h'
LONG = 'tests/linux_reference/bitmap_replace_locked/include/asm-generic/bitsperlong.h'
TYPES = 'tests/linux_reference/bitmap_replace_locked/include/linux/types.h'
COMPILER = 'tests/linux_reference/glob_v1_locked/include/linux/compiler.h'
ATTRIBUTES = 'tests/linux_reference/glob_v1_locked/include/linux/compiler_attributes.h'
REGIONS = (
    ('bool', TYPES, 779, 22, 'f971f1ab213782f2d089f1467d252815eb177f18ee54a24b87a8abf5b200cc74'),
    ('BITS_PER_LONG', LONG, 156, 102, '97832b73ba41d6a6cfa3a3a570fab328b208f695801d6e216312ea6b1f3d98d6'),
    ('BITS_PER_BYTE', BITS, 358, 25, '3b3f26306e090cd3488befd944b5c961e1ca589ca5d66f39b3358622b3115c08'),
    ('BIT_WORD', BITS, 195, 45, '916ffd37166f1aa07f462ce1a3ed8d7fb379cf194289223adc16ba783c9be3e8'),
    ('BITMAP_FIRST_WORD_MASK', BITMAP, 11140, 80, '70ebf760ac3162e08a07a29e1609a5e744ca34d9adcd4a1ab64522a096748f30'),
    ('BITMAP_LAST_WORD_MASK', BITMAP, 11220, 80, 'e626f2369078bbd2075c42414af7e3925e1be418ff4aff85263dbf9348af061b'),
    ('__always_inline', ATTRIBUTES, 2655, 82, '9733e8e53c10d9b820a50cd77cbdf77501c0ca4800fff248be9f8ce4e3b1c848'),
    ('branch_prediction', COMPILER, 398, 1873, '8da703c0aedc6f7c2d9d2692dea9c7cb249c0b34ab9ba5fafc4c0b96b2335f77'),
    ('bitmap_read', BITMAP, 29743, 615, 'e275740098fee07153ef437ebcaffa6662d36ee6d8adba527c9287740c908bbc'),
    ('bitmap_write', BITMAP, 30922, 679, '694e577f5a15558877a1fd597f5178d06066c885efe13f809b7da3af38d0db7e'),
    ('bitmap_get_value8', BITMAP, 31602, 82, '50ee6cd18004a6c1d73dd0519ead0296e5c3fd5189614cfdf494099f91ecf4b5'),
    ('bitmap_set_value8', BITMAP, 31684, 96, '3200d275b54be32144890a37ff321e5d763cc83d6d4bce5db122379c513d6718'),
)
EXPORTS = ('oracle_bitmap_read', 'oracle_bitmap_write', 'oracle_bitmap_get_value8', 'oracle_bitmap_set_value8')
exports = EXPORTS
FLAGS = (
    '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffreestanding', '-fno-builtin',
    '-fno-stack-protector', '-fno-semantic-interposition', '-frandom-seed=heptakernel-bitmap-value-reference-v1',
    '-DCONFIG_64BIT=1', '-UCONFIG_TRACE_BRANCH_PROFILING', '-UCONFIG_PROFILE_ALL_BRANCHES',
    '-UDISABLE_BRANCH_PROFILING', '-U__CHECKER__', '-fPIC', '-shared', '-nostdinc', '-nostdlib',
    '-Wl,--no-undefined', '-Wl,-z,noexecstack', '-Wl,--build-id=none',
    '-Wl,-soname,libheptakernel-bitmap-value-reference-v1.so', '-MD',
)
PREAMBLE = b'''/* SPDX-License-Identifier: GPL-2.0-only */
/* Checked LE64 host size bridge; original definitions and macros follow unchanged. */
#if !defined(CONFIG_64BIT) || CONFIG_64BIT != 1
#error "The selected original profile requires CONFIG_64BIT=1"
#endif
#if defined(CONFIG_TRACE_BRANCH_PROFILING) || defined(CONFIG_PROFILE_ALL_BRANCHES)
#error "The selected original profile disables branch profiling"
#endif
typedef __SIZE_TYPE__ size_t;
_Static_assert(__CHAR_BIT__ == 8, "eight-bit byte required");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian required");
_Static_assert(sizeof(unsigned long) == 8, "unsigned-long64 required");
_Static_assert(sizeof(size_t) == 8 && (size_t)-1 > 0, "unsigned-size64 required");
_Static_assert(sizeof(void *) == 8 && sizeof(int) == 4, "LP64 required");
'''
WRAPPERS = b'''
/* ABI-only wrappers; get/set intentionally invoke the two original macros. */
_Static_assert(BITS_PER_LONG == 64 && BITS_PER_BYTE == 8, "original word profile differs");
_Static_assert(sizeof(bool) == 1, "original bool bridge differs");
unsigned long oracle_bitmap_read(const unsigned long *map, unsigned long start, unsigned long nbits)
{
    return bitmap_read(map, start, nbits);
}
void oracle_bitmap_write(unsigned long *map, unsigned long value, unsigned long start, unsigned long nbits)
{
    bitmap_write(map, value, start, nbits);
}
unsigned long oracle_bitmap_get_value8(const unsigned long *map, unsigned long start)
{
    return bitmap_get_value8(map, start);
}
void oracle_bitmap_set_value8(unsigned long *map, unsigned long value, unsigned long start)
{
    bitmap_set_value8(map, value, start);
}
'''


def c_signatures():
    return {
        'oracle_bitmap_read': dict(result='unsigned-long64', parameters=['const-ulong-pointer', 'unsigned-long64', 'unsigned-long64']),
        'oracle_bitmap_write': dict(result='void', parameters=['ulong-pointer', 'unsigned-long64', 'unsigned-long64', 'unsigned-long64']),
        'oracle_bitmap_get_value8': dict(result='unsigned-long64', parameters=['const-ulong-pointer', 'unsigned-long64']),
        'oracle_bitmap_set_value8': dict(result='void', parameters=['ulong-pointer', 'unsigned-long64', 'unsigned-long64']),
    }


def original_sources(root=ROOT):
    root = Path(root).resolve(strict=True)
    bitmap = common.original_sources(root)
    raw = (root / EXTRA_LOCK).read_bytes()
    require(sha(raw) == EXTRA_LOCK_SHA, 'Pinned dependency source lock changed')
    lock = strict(raw)
    require(lock['commit'] == bitmap['commit'] and lock['repository'] == bitmap['repository'],
            'Bitmap/dependency Linux commit differs')
    files = dict(bitmap['files'])
    for name in (COMPILER, ATTRIBUTES):
        selected = [row for row in lock['files'] if row['local_path'] == name]
        require(len(selected) == 1, 'Missing or duplicate original dependency')
        row = selected[0]; path = root / name; raw = path.read_bytes()
        require(path.resolve(strict=True) == path and len(raw) == row['bytes'] and sha(raw) == row['sha256']
                and common.git_blob(raw) == row['git_blob'] and mode(path) == 0o644,
                'Complete original dependency differs: ' + name)
        require(row['commit'] == bitmap['commit'] and row['repository'] == bitmap['repository'],
                'Original dependency identity differs')
        files[name] = dict(identity(path), mode=mode(path), git_blob=row['git_blob'], upstream_path=row['upstream_path'])
    return dict(bitmap_lock=bitmap['lock'], dependency_lock=dict(identity(root / EXTRA_LOCK), mode=mode(root / EXTRA_LOCK)),
                repository=bitmap['repository'], commit=bitmap['commit'], files=files, file_count=len(files),
                compiler_calls=0, original_C_calls=0, library_loads=0)


def original_definitions(root=ROOT):
    checked = original_sources(root); result, rows = bytearray(PREAMBLE), []
    for name, parent, offset, length, checksum in REGIONS:
        original = (Path(root) / parent).read_bytes(); raw = original[offset:offset + length]
        require(len(raw) == length and sha(raw) == checksum, 'Original exact region differs: ' + name)
        result.extend(('\n/* Exact original region: ' + name + ' */\n').encode())
        start = len(result); result.extend(raw); result.extend(b'\n')
        rows.append(dict(name=name, parent_path=parent, upstream_path=checked['files'][parent]['upstream_path'],
                         original_offset=offset, first_line=original[:offset].count(b'\n') + 1,
                         bytes=length, sha256=checksum, translation_unit_offset=start))
    result.extend(WRAPPERS)
    return bytes(result), rows


def source_paths():
    initial = set(common.source_paths()) | {ROOT / EXTRA_LOCK, ROOT / COMPILER, ROOT / ATTRIBUTES,
                 Path(__file__).resolve(), ROOT / 'tests/test_linux_bitmap_value_v1_reference.py'}
    original_sources()
    return sorted(initial)


def source_manifest():
    return {str(path.relative_to(ROOT)): dict(identity(path), mode=mode(path)) for path in source_paths()}


def profile():
    return dict(byteorder='little', unsigned_long_bits=64, size_t_bits=64, pointer_bits=64,
                CONFIG_64BIT=1, CONFIG_TRACE_BRANCH_PROFILING='undefined', CONFIG_PROFILE_ALL_BRANCHES='undefined',
                static_original_definitions=2, original_public_macros=2, unchanged_regions=12,
                original_function_bytes=1294, original_public_macro_bytes=178,
                original_selected_bytes=3781, bitmap_read_invalid_nbits='pinned implementation returns zero; API comment says undefined')


def compile_argv(compiler, output, index):
    output = Path(output)
    return [str(compiler), *FLAGS, '-MF', str(output / ('reference-' + str(index) + '.d')), '-MT', 'reference.so',
            '-o', str(output / ('reference-' + str(index) + '.so')), str(output / 'bitmap-value-reference.c')]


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
    source = output / 'bitmap-value-reference.c'; source.write_bytes(unit)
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
    require(report['schema'] == SCHEMA and report['status'] == 'BUILT', 'Incomplete original bitmap value reference')
    output = Path(report['output']); require(report_path == output / 'report.json', 'Reference report location differs')
    require(report['source_preflight'] == original_sources(), 'Original complete source/dependency binding changed')
    require(report['source_inputs'] == source_manifest(), 'Complete source closure changed')
    for name, row in report['source_inputs'].items():
        original, copied = ROOT / name, output / 'inputs' / name
        require(copied.read_bytes() == original.read_bytes() and mode(copied) == row['mode'] == mode(original),
                'Complete source snapshot or mode differs: ' + name)
    unit, regions = original_definitions(); source = output / 'bitmap-value-reference.c'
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
