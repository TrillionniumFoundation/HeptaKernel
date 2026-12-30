#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two unchanged pinned Linux generic bcmp/memcmp definitions, with a host bridge.

The original conditional source remains byte-identical. The selected profile
leaves CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS undefined and supplies only the
LP64 size_t/__visible bridge and two external symbol prefixes. Build and saved
verification do not load a library, call a subject, or inspect subject timing.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, shutil, subprocess, sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Reference qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import hia_primitives_native as native
import runtime_build_processes as processes

SCHEMA = 'heptakernel.linux-bcmp-reference.v1'
LOCK = 'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json'
LOCK_SHA = '8e9f4a795f82dec3bfdaef5f789522cebbd0426b915d2bb716823f8e3e30cc17'
SOURCE = 'tests/linux_reference/bitmap_replace_locked/lib/string.c'
COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
REGIONS = (
    ('memcmp', 14087, 577, 'b5da209e41fd58b504d3c518e1bd332792669ddd13270089f5288b0f20f2910c'),
    ('bcmp', 15196, 82, '49e81c0d75fa5e3cafa06e20a0ae8f2055bad674e02ab82f292d8607f7fd7822'),
)
EXPORTS = ('oracle_bcmp', 'oracle_memcmp')
exports = EXPORTS
TOOL_ROLES = ('cc1', 'as', 'collect2', 'ld')
PREAMBLE = b'''/* SPDX-License-Identifier: GPL-2.0-only */
/* Original definitions: Linux lib/string.c, Copyright (C) 1991, 1992 Linus Torvalds.
 * Host reference bridge only; the two function bodies below are unchanged. */
#if defined(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS)
#error "Only the generic scalar configuration is qualified"
#endif
typedef __SIZE_TYPE__ size_t;
_Static_assert(__CHAR_BIT__ == 8, "eight-bit byte required");
_Static_assert(sizeof(int) == 4 && (int)-1 < 0, "signed int32 required");
_Static_assert(sizeof(unsigned long) == 8, "unsigned64 long required");
_Static_assert(sizeof(size_t) == 8 && (size_t)-1 > 0, "unsigned64 size_t required");
_Static_assert(sizeof(void *) == 8, "LP64 pointer required");
#define __visible __attribute__((externally_visible))
#define memcmp oracle_memcmp
#define bcmp oracle_bcmp
'''
FLAGS = (
    '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffreestanding',
    '-fno-builtin', '-fno-stack-protector', '-fno-inline',
    '-fno-semantic-interposition', '-frandom-seed=heptakernel-bcmp-reference-v1',
    '-UCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS', '-fPIC', '-shared',
    '-nostdinc', '-nostdlib', '-Wl,--no-undefined', '-Wl,-z,noexecstack',
    '-Wl,--build-id=none', '-Wl,-soname,libheptakernel-bcmp-reference-v1.so', '-MD',
)


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Duplicate JSON key: ' + key)
            result[key] = value
        return result
    def invalid(value):
        raise ValueError('Nonfinite JSON number: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def identity(path):
    path = Path(path).resolve(strict=True)
    require(path.is_file(), 'Regular file required: ' + str(path))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def mode(path):
    return Path(path).stat().st_mode & 0o777


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def c_signatures():
    """Declarative ABI; the calling harness owns ctypes and actual entry calls."""
    return {name: dict(result='signed-int32', parameters=['const-void-pointer',
            'const-void-pointer', 'unsigned-size_t64']) for name in EXPORTS}


def original_sources(root=ROOT):
    root = Path(root).resolve(strict=True)
    lock_path = root / LOCK
    raw_lock = lock_path.read_bytes()
    require(len(raw_lock) == 14542 and sha(raw_lock) == LOCK_SHA, 'Pinned source lock changed')
    lock = strict(raw_lock)
    require(lock['schema'] == 'heptakernel.native-linux-bitmap-replace-v1-linux-source-lock.v1'
            and lock['repository'] == 'gregkh/linux' and lock['commit'] == COMMIT,
            'Original Linux identity differs')
    rows = {}
    require(len(lock['files']) == 23, 'Pinned complete source set changed')
    for record in lock['files']:
        name = record['local_path']
        relative = Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts and name == relative.as_posix(),
                'Noncanonical pinned source path')
        path = root / relative
        require(path.resolve(strict=True) == path and name not in rows, 'Duplicate or indirect source path')
        raw = path.read_bytes()
        require(len(raw) == record['bytes'] and sha(raw) == record['sha256'] and
                git_blob(raw) == record['git_blob'] and mode(path) == record['mode'],
                'Complete pinned source differs: ' + name)
        rows[name] = dict(identity(path), mode=mode(path), git_blob=record['git_blob'],
                          upstream_path=record['upstream_path'])
    require(SOURCE in rows and rows[SOURCE]['upstream_path'] == 'lib/string.c', 'Original string source missing')
    return dict(lock=dict(identity(lock_path), mode=mode(lock_path)), repository='gregkh/linux',
                commit=COMMIT, files=rows, file_count=len(rows), C_compiler_calls=0,
                original_c_calls=0, library_loads=0)


def original_definitions(root=ROOT):
    preflight = original_sources(root)
    original = (Path(root) / SOURCE).read_bytes()
    result, rows = bytearray(PREAMBLE), []
    for name, offset, length, checksum in REGIONS:
        body = original[offset:offset + length]
        require(len(body) == length and sha(body) == checksum, 'Exact original definition changed: ' + name)
        result.extend(('\n/* Exact original definition: ' + name + ' */\n').encode())
        start = len(result)
        result.extend(body)
        result.extend(b'\n')
        rows.append(dict(name=name, upstream_path='lib/string.c', original_offset=offset,
                         first_line=original[:offset].count(b'\n') + 1, bytes=length, sha256=checksum,
                         translation_unit_offset=start, external_name='oracle_' + name))
    require(preflight['files'][SOURCE]['bytes'] == 18566, 'Wrong complete original source')
    return bytes(result), rows


def source_paths():
    initial = {ROOT / name for name in original_sources()['files']}
    initial.update((ROOT / LOCK, Path(__file__).resolve(), Path(processes.__file__).resolve(),
                    Path(native.__file__).resolve(), ROOT / 'tests/test_linux_bcmp_v1_reference.py'))
    found, pending = set(), list(initial)
    while pending:
        path = Path(pending.pop()).resolve()
        if path in found:
            continue
        require(path.is_file() and path.is_relative_to(ROOT), 'Missing local reference input: ' + str(path))
        found.add(path)
        if path.suffix != '.py':
            continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = ([item.name for item in node.names] if isinstance(node, ast.Import) else
                     [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                for directory in (ROOT / 'tests', ROOT / 'tools'):
                    candidate = directory / (name.replace('.', '/') + '.py')
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(found)


def source_manifest():
    return {str(path.relative_to(ROOT)): dict(identity(path), mode=mode(path)) for path in source_paths()}


def environment(output):
    return dict(PATH='/usr/bin:/bin', LC_ALL='C', LANG='C', TMPDIR=str(Path(output) / 'temporary'))


def dependency_tokens(raw):
    """Read the complete single -MD rule, retaining escaped filename spelling."""
    text = raw.decode('utf-8')
    require(text.startswith('reference.so:'), 'Unexpected dependency target')
    text, words, word, index = text[len('reference.so:'):], [], [], 0
    while index < len(text):
        char = text[index]
        if char == '\\':
            require(index + 1 < len(text), 'Incomplete dependency escape')
            following = text[index + 1]
            if following == '\n':
                index += 2
                continue
            if following == '\r' and text[index + 2:index + 3] == '\n':
                index += 3
                continue
            word.append(following)
            index += 2
            continue
        if char == '$':
            require(text[index:index + 2] == '$$', 'Unexpected make expansion in dependencies')
            word.append('$')
            index += 2
            continue
        require(char not in ('\0', '#'), 'Unexpected dependency comment or NUL')
        if char.isspace():
            if word:
                words.append(''.join(word))
                word = []
        else:
            word.append(char)
        index += 1
    if word:
        words.append(''.join(word))
    require(words, 'Empty dependency rule')
    return words


def dependency_binding(depfile, source, cwd):
    source = Path(source).resolve(strict=True)
    tokens = dependency_tokens(Path(depfile).read_bytes())
    require(len(tokens) == 1, 'Actual compiler dependencies must contain exactly the generated translation unit')
    path = Path(tokens[0])
    path = path if path.is_absolute() else Path(cwd) / path
    require(path.resolve(strict=True) == source and path == source, 'Unexpected or indirect C dependency')
    return dict(file=identity(depfile), tokens=tokens, inputs={source.name: identity(source)}, count=1, exact_set=True)


def elf_identity(path):
    parsed = native.inspect_oracle_library(path, EXPORTS)
    text, entries = parsed['sections']['.text'], {}
    for name in EXPORTS:
        symbol = parsed['symbols'][name]
        start, length = symbol['value'] - text['address'], symbol['size']
        require(0 <= start < start + length <= len(text['data']), 'Reference export escapes complete text')
        entries[name] = dict(address=symbol['value'], bytes=length, sha256=sha(text['data'][start:start + length]))
    return dict(file=identity(path), exports=entries, text_bytes=len(text['data']), text_sha256=sha(text['data']),
                undefined_symbols=[], needed_libraries=[], original_elf_gate='hia_primitives_native.inspect_oracle_library')


def artifacts(output):
    output = Path(output)
    return {str(path.relative_to(output)): dict(identity(path), mode=mode(path))
            for path in sorted(output.rglob('*')) if path.is_file() and path != output / 'report.json'}


def tool_path(spelling, env):
    candidate = Path(spelling)
    if not candidate.is_absolute():
        require(candidate.name == spelling, 'Unexpected relative compiler tool path')
        found = shutil.which(spelling, path=env['PATH'])
        require(found is not None, 'Compiler tool missing: ' + spelling)
        candidate = Path(found)
    return candidate.resolve(strict=True)


def compile_argv(compiler, output, index):
    output = Path(output)
    return [str(compiler), *FLAGS, '-MF', str(output / ('reference-' + str(index) + '.d')),
            '-MT', 'reference.so', '-o', str(output / ('reference-' + str(index) + '.so')),
            str(output / 'bcmp-reference.c')]


def command(output, report, label, argv, *, compilation=False):
    output = Path(output)
    out, err = output / (label + '.stdout'), output / (label + '.stderr')
    require(not out.exists() and not err.exists(), 'Fresh process captures required')
    process, failure, stopped = None, None, False
    if compilation:
        report['original_c_compiler_attempts'] += 1
    try:
        with out.open('xb') as stdout, err.open('xb') as stderr:
            process = subprocess.Popen(argv, cwd=output, stdout=stdout, stderr=stderr,
                                       env=report['environment'], start_new_session=True)
            report['compiler_driver_processes_started'] += 1
            processes.wait_without_reaping(process, 60)
    except BaseException as error:
        failure = error
    finally:
        stopped = processes.stop_process_group(process)
        row = dict(label=label, argv=list(argv), cwd=str(output), environment=report['environment'],
                   timeout_seconds=60, started=process is not None, compilation=compilation,
                   exit=None if process is None else process.returncode, process_group_stopped=stopped,
                   error=None if failure is None else repr(failure), stdout=identity(out), stderr=identity(err))
        report['commands'].append(row)
        save(output / 'report.json', report)
    if failure is not None:
        raise failure
    require(row['exit'] == 0 and stopped, 'Reference process failed: ' + label)
    require(err.read_bytes() == b'', 'Reference compiler emitted diagnostics: ' + label)
    return out.read_bytes()


def build(output, *, cc='/usr/bin/gcc'):
    output = Path(output).resolve()
    require(not output.exists() and not output.is_relative_to(ROOT), 'Fresh external reference output required')
    preflight, sources = original_sources(), source_manifest()
    unit, regions = original_definitions()
    output.mkdir(parents=True, mode=0o700)
    (output / 'temporary').mkdir(mode=0o700)
    source = output / 'bcmp-reference.c'
    source.write_bytes(unit)
    env = environment(output)
    compiler = tool_path(cc, env)
    for name, row in sources.items():
        copied = output / 'inputs' / name
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes((ROOT / name).read_bytes())
        copied.chmod(row['mode'])
    report = dict(schema=SCHEMA, status='BUILDING', output=str(output), commands=[], environment=env,
                  source_inputs=sources, source_preflight=preflight, source=identity(source), regions=regions,
                  compiler=identity(compiler), toolchain={}, exports=list(EXPORTS), signatures=c_signatures(),
                  configuration=dict(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS='undefined', size_t_bits=64,
                                     result_bits=32, result_signed=True, original_function_bytes=659),
                  original_c_compiler_attempts=0, original_c_compilations=0, compiler_driver_processes_started=0,
                  original_c_calls=0, hia_calls=0, library_loads=0, guest_executions=0,
                  actual_C_dependency_gate_passed=False, actual_ELF_gate_passed=False,
                  default_runtime_adopted=False, full_linux_acceptance='HOLD')
    save(output / 'report.json', report)
    try:
        version = command(output, report, 'compiler-version', [str(compiler), '--version'])
        require(b'gcc' in version.lower() or b'free software foundation' in version.lower(), 'GNU C compiler required')
        for role in TOOL_ROLES:
            spelling = command(output, report, 'locate-' + role, [str(compiler), '-print-prog-name=' + role]).decode().strip()
            report['toolchain'][role] = identity(tool_path(spelling, env))
        libraries, dependencies = [], []
        for index in (1, 2):
            command(output, report, 'compile-' + str(index), compile_argv(compiler, output, index), compilation=True)
            report['original_c_compilations'] += 1
            dependencies.append(dependency_binding(output / ('reference-' + str(index) + '.d'), source, output))
            libraries.append(elf_identity(output / ('reference-' + str(index) + '.so')))
        require(Path(libraries[0]['file']['path']).read_bytes() == Path(libraries[1]['file']['path']).read_bytes(),
                'Two complete original-C compilations differ')
        report.update(libraries=libraries, library=libraries[0]['file'], dependencies=dependencies,
                      actual_C_dependency_gate_passed=True, actual_ELF_gate_passed=True)
        report['output_files'], report['status'] = artifacts(output), 'BUILT'
        save(output / 'report.json', report)
        verify(output / 'report.json')
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        save(output / 'report.json', report)
        raise


def verify(report_path):
    """Read saved files and pure ELF structures; no subprocess, load, or entry call."""
    report_path = Path(report_path).resolve(strict=True)
    report = strict(report_path.read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'BUILT', 'Incomplete original bcmp reference')
    output = Path(report['output'])
    require(report_path == output / 'report.json', 'Reference report location differs')
    require(report['source_preflight'] == original_sources(), 'Original source lock/files changed')
    require(report['source_inputs'] == source_manifest(), 'Complete source closure changed')
    for name, row in report['source_inputs'].items():
        original, copied = ROOT / name, output / 'inputs' / name
        require(copied.read_bytes() == original.read_bytes() and mode(copied) == row['mode'] == mode(original),
                'Complete source snapshot or mode differs: ' + name)
    unit, regions = original_definitions()
    source = output / 'bcmp-reference.c'
    require(source.read_bytes() == unit and report['source'] == identity(source) and report['regions'] == regions,
            'Generated TU or unchanged original regions differ')
    require(report['environment'] == environment(output), 'Controlled reference environment changed')
    require(report['exports'] == list(EXPORTS) and report['signatures'] == c_signatures(), 'Reference ABI changed')
    require(report['configuration'] == dict(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS='undefined', size_t_bits=64,
            result_bits=32, result_signed=True, original_function_bytes=659), 'Generic original profile changed')
    require(identity(report['compiler']['path']) == report['compiler'], 'Compiler changed')
    require(set(report['toolchain']) == set(TOOL_ROLES), 'Incomplete compiler toolchain')
    for role, row in report['toolchain'].items():
        require(identity(row['path']) == row, 'Compiler helper changed: ' + role)
        spelling = (output / ('locate-' + role + '.stdout')).read_text().strip()
        require(identity(tool_path(spelling, report['environment'])) == row, 'Actual located tool differs')
    compiler = report['compiler']['path']
    expected = [('compiler-version', [compiler, '--version'], False)]
    expected.extend(('locate-' + role, [compiler, '-print-prog-name=' + role], False) for role in TOOL_ROLES)
    expected.extend(('compile-' + str(index), compile_argv(compiler, output, index), True) for index in (1, 2))
    require(len(report['commands']) == len(expected) == 7, 'Wrong complete compiler-driver inventory')
    for row, (label, argv, compilation) in zip(report['commands'], expected, strict=True):
        require(row['label'] == label and row['argv'] == argv and row['compilation'] is compilation,
                'Reference command differs')
        require(row['cwd'] == str(output) and row['environment'] == report['environment'] and
                row['timeout_seconds'] == 60 and row['started'] is True and row['exit'] == 0 and
                row['process_group_stopped'] is True and row['error'] is None, 'Reference process did not complete')
        for stream in ('stdout', 'stderr'):
            require(row[stream] == identity(output / (label + '.' + stream)), 'Process capture differs')
        require((output / (label + '.stderr')).read_bytes() == b'', 'Reference process diagnostics changed')
    version = (output / 'compiler-version.stdout').read_bytes().lower()
    require(b'gcc' in version or b'free software foundation' in version, 'GNU compiler provenance missing')
    dependencies = [dependency_binding(output / ('reference-' + str(index) + '.d'), source, output) for index in (1, 2)]
    require(report['dependencies'] == dependencies, 'Actual compiler dependencies changed')
    libraries = [elf_identity(output / ('reference-' + str(index) + '.so')) for index in (1, 2)]
    require(report['libraries'] == libraries and report['library'] == libraries[0]['file'], 'Reference ELF evidence differs')
    require(libraries[0]['file']['sha256'] == libraries[1]['file']['sha256'], 'Repeated complete C outputs differ')
    require(report['original_c_compiler_attempts'] == report['original_c_compilations'] == 2 and
            report['compiler_driver_processes_started'] == 7, 'Actual compilation/process totals differ')
    require(report['actual_C_dependency_gate_passed'] is True and report['actual_ELF_gate_passed'] is True,
            'Missing actual compiler/ELF gates')
    require(all(report[key] == 0 for key in ('original_c_calls', 'hia_calls', 'library_loads', 'guest_executions')),
            'Reference build crossed a target-call boundary')
    require(report['default_runtime_adopted'] is False and report['full_linux_acceptance'] == 'HOLD', 'Reference scope changed')
    require(report['output_files'] == artifacts(output), 'Complete reference artifact inventory changed')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output', type=Path)
    choice.add_argument('--verify-only', type=Path)
    parser.add_argument('--cc', default='/usr/bin/gcc')
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, 'Use isolated -I -S -B Python')
    result = verify(args.verify_only) if args.verify_only else build(args.output, cc=args.cc)
    print(json.dumps(dict(status=result['status'], library=result['library'],
                         original_c_compilations=result['original_c_compilations'],
                         actual_dependency_counts=[row['count'] for row in result['dependencies']],
                         original_c_calls=0, hia_calls=0, library_loads=0), sort_keys=True))


if __name__ == '__main__':
    main()
