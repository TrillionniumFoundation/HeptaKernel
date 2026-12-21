#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the fixed GS/SYSCALL coordinator and bind retained machine bodies.

Production code is inspected, never executed on the host. The final runtime
must independently bind its five machine arguments and complete stack extent.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-start qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_syscall_start as author
import bootstrap_hia_kernel as kernel
import check_disk_init_boot_stack as stack
from hia_link_scalar_support import elf

SOURCE = ROOT / 'src/disk_init_syscall_start.hepta'
ABI = ROOT / 'compatibility/disk-init-syscall-start-abi.json'
EXPORT = 'native_disk_init_syscall_start'
PROFILE = 'hepta.hia.program.kernel-tlb.v1'
SCHEMA = 'heptakernel.disk-init-syscall-start-native.v1'
TOOLS = ('objcopy', 'objdump', 'nm', 'ld')
sha = lambda data: hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def source_paths():
    return sorted({Path(__file__).resolve(), SOURCE, ABI,
        Path(author.__file__).resolve(), Path(kernel.__file__).resolve(), kernel.LOCK,
        ROOT / 'tests/hia_link_scalar_support.py',
        ROOT / 'tests/test_disk_init_syscall_start_saved_records.py',
        *stack.source_paths(), *(ROOT / row[0] for row in author.RETAINED)})


def source_binding():
    data = SOURCE.read_bytes()
    assert data == author.source()
    contract = json.loads(ABI.read_bytes())
    assert contract['schema'] == 'heptakernel.disk-init-syscall-start-abi.v1'
    assert contract['source_sha256'] == sha(data)
    assert contract['profile'] == PROFILE and contract['export'] == EXPORT
    assert contract['parameters'] == ['descriptor:u64', 'callback:u64', 'stack:u64',
                                     'gdt:u64', 'capture:u64']
    assert contract['result'] == 'u64' and contract['high_alias'] == 0xffff800000000000
    assert contract['setup_snapshot'] == [0, 0, 0, 0xd00]
    assert contract['provider_order'] == ['gs', 'setup']
    assert contract['gs_nonzero_returns_before_setup'] is True
    assert contract['status_bits'] == 64 and contract['external_imports'] == 0
    assert contract['full_linux_acceptance'] == 'HOLD'
    retained = []
    for relative, body, renamed, mapping in author.retained_source():
        retained.append(dict(source=relative, source_sha256=sha((ROOT / relative).read_bytes()),
            original_functions_sha256=sha(body.encode()),
            retained_functions_sha256=sha(renamed.encode()), renames=mapping))
    assert contract['retained'] == retained
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
                exact_source_derivation=True)


def compile_source(output, name, compiler, source, export=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'source.hepta').write_bytes(source)
    compiler_before = identity(compiler)
    runs = []
    for ordinal in range(2):
        result = subprocess.run([str(compiler)], input=source, capture_output=True,
                                env={'PATH': ''}, timeout=60)
        (output / f'compile-{ordinal}.stdout').write_bytes(result.stdout)
        (output / f'compile-{ordinal}.stderr').write_bytes(result.stderr)
        assert result.returncode == 0 and not result.stderr
        assert result.stdout.startswith(b'\x7fELF')
        runs.append(result.stdout)
    assert runs[0] == runs[1] and identity(compiler) == compiler_before
    raw = output / 'raw.o'
    raw.write_bytes(runs[0])
    obj = output / (name + '.o')
    if export:
        subprocess.run(['objcopy', '--redefine-sym', 'f0=' + export, str(raw), str(obj)],
                       capture_output=True, check=True, timeout=30)
    else:
        obj.write_bytes(runs[0])
    original, changed = elf(runs[0]), elf(obj.read_bytes())
    assert original['sections']['.text']['data'] == changed['sections']['.text']['data']
    assert not subprocess.run(['nm', '-u', str(obj)], capture_output=True,
                              check=True, timeout=30).stdout.strip()
    return dict(path=str(obj), object_sha256=sha(obj.read_bytes()),
        raw_object=identity(raw), source=identity(output / 'source.hepta'),
        source_sha256=sha(source), native_export=export or 'f0',
        native_text_sha256=sha(changed['sections']['.text']['data']),
        native_text_bytes=len(changed['sections']['.text']['data']),
        empty_PATH_identical_compiles=2)


def stack_bound(row):
    parsed = elf(Path(row['path']).read_bytes())
    text = parsed['sections']['.text']
    assert text['address'] == 0
    decoded = stack.decode(text['data'], 0, Path(shutil.which('objdump')))
    analysis = stack.Analyzer(decoded, [(0, text['size'])], {}, -1, 65536)
    entry = parsed['symbols'][row['native_export']]['value']
    result = analysis.function(entry)
    needed = 3 * (result['bytes'] + 8) + 4096
    assert needed <= 65536
    return dict(entry=entry, maximum_stack_bytes=result['bytes'],
        required_reservation_bytes=needed, admitted_reservation_bytes=65536,
        policy='3 * (reachable stack bytes + 8) + 4096',
        reachable_functions=len(analysis.functions),
        reachable_instructions=len(analysis.decoded_reachable),
        call_graph=[analysis.functions[key] for key in sorted(analysis.functions)],
        production_code_executed=False)


def retained_machine_bodies(subject, predecessors):
    data = elf(Path(subject['path']).read_bytes())['sections']['.text']['data']
    result = {}
    for name, row in predecessors.items():
        parsed = elf(Path(row['path']).read_bytes())
        # The compiler emits internal functions followed by the SysV export
        # adapter. Only the new public five-word adapter replaces those shims.
        offset = parsed['symbols']['f0']['value']
        body = parsed['sections']['.text']['data'][:offset]
        assert body and data.count(body) == 1
        at = data.index(body)
        result[name] = dict(original_object=identity(row['path']),
            bytes=len(body), sha256=sha(body), coordinator_offset=at,
            exact_all_internal_function_bytes=True,
            original_public_adapter_bytes=parsed['symbols']['f0']['size'])
    return result


def compile_layout():
    return [('caller', 'syscall-start', SOURCE, EXPORT),
            ('gs', 'gs', ROOT / author.RETAINED[0][0], 'f0'),
            ('setup', 'setup', ROOT / author.RETAINED[1][0], 'f0')]


def artifact_paths(output):
    """The complete fixed compile product set, excluding its report itself."""
    output = Path(output).resolve()
    return {str(Path(role) / name): output / role / name
            for role, object_name, _, _ in compile_layout()
            for name in ('source.hepta', 'raw.o', object_name + '.o',
                         'compile-0.stdout', 'compile-0.stderr',
                         'compile-1.stdout', 'compile-1.stderr')}


def object_shape(data, export):
    # ET_REL, x86-64, current ELF version. No relocation or external metadata
    # may be hidden behind the component's zero-import claim.
    assert data[16:24] == b'\x01\x00\x3e\x00\x01\x00\x00\x00', 'object ELF kind'
    parsed = elf(data)
    sections, records = parsed['sections'], parsed['records']
    text = sections['.text']
    assert (text['type'], text['flags'], text['address']) == (1, 6, 0), 'object text section'
    assert {name for name, row in sections.items() if row['flags'] & 2} == {'.text'}, 'object allocated sections'
    assert '.hia.babi' not in sections, 'object external metadata'
    assert all(not row['size'] for row in sections.values() if row['type'] in (4, 9)), 'object relocations'
    assert not any(row['name'] and row['section'] == 0 for row in records), 'object external symbols'
    public = [row for row in records if row['info'] >> 4]
    assert len(public) == 1 and public[0]['name'] == export, 'object public export'
    symbol = public[0]
    assert (symbol['info'], symbol['other'], symbol['section']) == (18, 0, text['index']), 'object export attributes'
    assert 0 <= symbol['value'] < symbol['value'] + symbol['size'] <= text['size'], 'object export extent'
    return parsed


def verify_compile(row, directory, name, source, export):
    directory, source = Path(directory).resolve(), Path(source).resolve()
    source_data = source.read_bytes()
    assert row['path'] == str(directory / (name + '.o')), 'compiled object path'
    assert row['source'] == identity(directory / 'source.hepta'), 'compiled source identity'
    assert (directory / 'source.hepta').read_bytes() == source_data, 'compiled source origin'
    assert row['source_sha256'] == sha(source_data), 'compiled source digest'
    assert row['raw_object'] == identity(directory / 'raw.o'), 'raw object identity'
    assert row['native_export'] == export, 'compiled export name'
    assert row['empty_PATH_identical_compiles'] == 2, 'compile reproducibility count'
    raw = (directory / 'raw.o').read_bytes()
    assert (directory / 'compile-0.stdout').read_bytes() == raw == (directory / 'compile-1.stdout').read_bytes(), 'compile stdout equality'
    assert not (directory / 'compile-0.stderr').read_bytes() and not (directory / 'compile-1.stderr').read_bytes(), 'compile stderr empty'
    data = Path(row['path']).read_bytes()
    assert row['object_sha256'] == sha(data), 'compiled object digest'
    original, changed = object_shape(raw, 'f0'), object_shape(data, export)
    text = changed['sections']['.text']['data']
    assert text == original['sections']['.text']['data'], 'renamed object text equality'
    assert row['native_text_sha256'] == sha(text), 'compiled text digest'
    assert row['native_text_bytes'] == len(text), 'compiled text extent'
    if export == 'f0':
        assert data == raw, 'unrenamed object equality'
    # objcopy may remove the empty relocation section and reorder section
    # indices. Compare actual symbol properties using section names instead.
    def symbols(parsed, renamed):
        names = {section['index']: name for name, section in parsed['sections'].items()}
        return [{**symbol, 'name': renamed if symbol['name'] == 'f0' else symbol['name'],
                 'section': names.get(symbol['section'], symbol['section'])}
                for symbol in parsed['records']]
    assert symbols(original, export) == symbols(changed, export), 'renamed object symbols'
    def payload(parsed):
        return {name: {key: row[key] for key in ('type', 'flags', 'address', 'size', 'alignment', 'stride', 'data')}
                for name, row in parsed['sections'].items()
                if name not in ('', '.symtab', '.strtab', '.shstrtab') and row['type'] not in (4, 9)}
    assert payload(original) == payload(changed), 'renamed object sections'


def verify(report):
    if not isinstance(report, dict):
        report = json.loads(Path(report).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] in ('COMPILED', 'PASS')
    assert report['binding'] == source_binding()
    assert report['compiler'] == identity(report['compiler']['path'])
    assert report['compiler_qualification'] == kernel.validate_compiler(
        Path(report['compiler']['path']).parent)
    assert report['native_object_count'] == 1 and report['external_imports'] == 0
    assert report['source_inputs'] == {str(path): identity(path) for path in source_paths()}, 'source input closure'
    assert report['tools'] == {name: identity(shutil.which(name)) for name in TOOLS}, 'tool closure'
    assert set(report['predecessors']) == {'gs', 'setup'}, 'predecessor inventory'
    assert report['object_paths'] == [report['caller']['path']], 'object path inventory'
    assert report['object_sha256'] == [report['caller']['object_sha256']], 'object digest inventory'
    output = Path(report['output']).resolve()
    assert report['output'] == str(output), 'output path'
    for role, name, source, export in compile_layout():
        row = report['caller'] if role == 'caller' else report['predecessors'][role]
        verify_compile(row, output / role, name, source, export)
    assert report['caller']['source_sha256'] == report['binding']['source']['sha256'], 'caller source binding'
    assert report['retained_machine_bodies'] == retained_machine_bodies(
        report['caller'], report['predecessors'])
    assert report['stack'] == stack_bound(report['caller'])
    assert report['runtime_qualified'] is False and report['privileged_host_entries'] == 0
    assert report['guest_executions'] == 0 and report['full_linux_acceptance'] == 'HOLD'
    paths = artifact_paths(output)
    assert set(report['artifacts']) == set(paths), 'artifact inventory'
    found = {str(path.relative_to(output)) for path in output.rglob('*')
             if path.is_file() and path != output / 'report.json'}
    assert found == set(paths), 'artifact disk inventory'
    assert not any(path.is_symlink() for path in output.rglob('*')), 'artifact symlinks'
    assert report['artifacts'] == {name: identity(path) for name, path in paths.items()}, 'artifact identities'
    return report


def build(output, *, kernel_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler_dir = Path(kernel_compiler_dir).resolve()
    compiler = compiler_dir / 'compiler-rebuilt-2'
    report = dict(schema=SCHEMA, status='COMPILING', output=str(output))
    try:
        qualification = kernel.validate_compiler(compiler_dir)
        binding = source_binding()
        source_inputs = {str(path): identity(path) for path in source_paths()}
        caller = compile_source(output / 'caller', 'syscall-start', compiler,
                                SOURCE.read_bytes(), EXPORT)
        predecessors = {name: compile_source(output / name, name, compiler,
                            (ROOT / relative).read_bytes())
                        for name, relative in [('gs', author.RETAINED[0][0]),
                                               ('setup', author.RETAINED[1][0])]}
        report.update(status='COMPILED', binding=binding, compiler=identity(compiler),
            compiler_qualification=qualification, source_inputs=source_inputs,
            tools={name: identity(shutil.which(name)) for name in TOOLS},
            caller=caller, predecessors=predecessors, native_object_count=1,
            external_imports=0, object_paths=[caller['path']],
            object_sha256=[caller['object_sha256']],
            retained_machine_bodies=retained_machine_bodies(caller, predecessors),
            stack=stack_bound(caller), runtime_qualified=False, privileged_host_entries=0,
            guest_executions=0, full_linux_acceptance='HOLD')
        report['artifacts'] = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob('*')) if path.is_file()}
        verify(report)
        report['status'] = 'PASS'
        verify(report)
    except BaseException as exc:
        report.update(status='FAIL', error=repr(exc))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        report = verify(args.verify_only)
    else:
        if not args.kernel_compiler_dir or not args.output:
            parser.error('build needs --kernel-compiler-dir and --output')
        report = build(args.output, kernel_compiler_dir=args.kernel_compiler_dir)
    print(json.dumps(dict(status=report['status'], native_objects=1,
        stack=report['stack']['required_reservation_bytes'],
        preserved_body_bytes=sum(row['bytes'] for row in report['retained_machine_bodies'].values()))))


if __name__ == '__main__':
    main()
