#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind one bootcall caller and the unchanged original stop-report terminal.

This component requires the released contract-six compiler. Its linked image
is inspected as bytes only: privileged stop reporting never runs on the host.
The ordinary native prelink graph count is unchanged. Runtime ownership,
activation ordering, final image text and the complete stack remain separate
mandatory guest-runtime qualifications.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stop-start qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_bootcall as compiler_support
import bootstrap_hia_kernel as kernel_support
import bootcall_contract as contract
from hia_link_scalar_support import elf
from hia_object_snapshot import sealed_objects, verify_originals

SOURCE = ROOT / 'src/disk_init_stop_start.hepta'
ABI = ROOT / 'compatibility/disk-init-stop-start-abi.json'
EXPORT = 'native_disk_init_stop_start'
REPORT = 'native_disk_init_stop_report'
IMPORTS = {REPORT: ([1, 1], 1, 24, 1)}
EXPORTS = {EXPORT: ([7, 7, 1], 1, 30, 0)}
TERMINALS = {
    REPORT: ('src/disk_init_stop_report.hepta',
             'a4f1ab68ee152ccc259927acec70e159a05ea4f470f0e42299a781d24a0e83e4'),
}
SCHEMA = 'heptakernel.disk-init-stop-start-native.v1'
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def terminal_source(name):
    return ROOT / TERMINALS[name][0]


def source_paths():
    """Deterministic local import closure plus explicit source/lock inputs."""
    seen, pending = set(), [Path(__file__).resolve()]
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    seen.update(compiler_support.input_paths())
    seen.update((SOURCE, ABI, compiler_support.LOCK, kernel_support.LOCK,
                 ROOT / 'compatibility/disk-init-activation-abi.json'))
    seen.update(terminal_source(name) for name in TERMINALS)
    return sorted(seen)


def source_binding():
    raw = SOURCE.read_bytes()
    c = json.loads(ABI.read_bytes())
    assert c['schema'] == 'heptakernel.disk-init-stop-start-abi.v1'
    assert c['source'] == str(SOURCE.relative_to(ROOT)) and c['source_sha256'] == sha(raw)
    assert c['profile'] == contract.PROFILE == 'hepta.hia.program.bootcall.v1'
    assert c['export'] == EXPORT and c['parameters'] == ['mutbuf', 'mutbuf', 'u64']
    assert c['result'] == 'u64' and c['effects'] == ['privilege', 'read', 'write', 'trap']
    assert c['public_register_words'] == 5 and c['root_bytes'] == [512, 16]
    assert c['runtime_fields'] == dict(phase_preserved=16, fatal_status=24, stopped=120)
    assert c['observation_fields'] == dict(report_calls=0, report_status=8)
    assert c['runtime_preserved_regions'] == [[0, 24], [32, 88], [128, 384]]
    assert c['preserved_runtime_bytes'] == 496
    assert c['shape_refusal'] == -22
    assert c['counter_increment'] == 'u64 wrap'
    assert c['original_fatal_status_and_phase_bits'] == c['report_result_bits'] == 64
    assert c['publication_order'] == ['publish_original_fatal_status', 'publish_stopped_one',
        'increment_report_count', 'read_original_phase', 'call_original_stop_report',
        'publish_full_report_status']
    assert c['terminal_order'] == list(TERMINALS)
    assert c['compiler_lock'] == str(compiler_support.LOCK.relative_to(ROOT))
    assert c['caller_metadata'] == dict(section='.hia.babi', magic='HIABCW01', contract=6)
    assert (contract.SECTION, contract.MAGIC, contract.CONTRACT) == ('.hia.babi', b'HIABCW01', 6)
    assert c['original_terminal_profile'] == 'hepta.hia.program.kernel-tlb.v1'
    assert c['structural_contract_binding'] == 'exact caller ABI, original terminal source and complete native text'
    for key in ('shape_refusal_before_any_write_or_import', 'roots_pairwise_disjoint_required',
                'provider_status_never_overwrites_original_fatal_status', 'no_phase_publication',
                'no_counter_reset', 'no_raw_privileged_operations', 'no_address_extraction',
                'compiler_release_required', 'original_terminal_bodies_unchanged',
                'public_symbol_rename_only',
                'runtime_interrupt_disable_stack_alignment_restore_and_unconditional_halt_required',
                'boot_and_fault_stack_bounds_require_independent_runtime_proof'):
        assert c[key] is True
    assert not c['ordinary_native_prelink'] and c['ordinary_graphs_added'] == 0
    assert not c['physical_authority_proved_by_compiler'] and not c['runtime_qualified']
    assert c['host_privileged_terminal_executions'] == c['guest_executions'] == 0
    assert c['full_linux_acceptance'] == 'HOLD'
    original = compiler_support.qualifier.terminal_source_binding()
    expected = {
        REPORT: dict(parameters=['u64', 'u64'], effects=['privilege', 'trap'],
                     argument='preserved runtime phase and original fatal status scalars unchanged'),
    }
    assert set(c['terminals']) == set(TERMINALS)
    selected = {}
    for name, (relative, digest) in TERMINALS.items():
        signature = IMPORTS[name]
        assert contract.TERMINALS[name] == signature[:3]
        source = terminal_source(name).read_bytes()
        assert sha(source) == digest
        assert c['terminals'][name] == dict(source=relative, source_sha256=digest,
            source_export='f0', result='u64', effect_mask=signature[2], **expected[name])
        selected[name] = original['terminals'][name]
        assert selected[name]['source'] == relative and selected[name]['source_sha256'] == digest
        assert (selected[name]['parameters'], selected[name]['result'], selected[name]['effects']) == signature[:3]
    assert raw.startswith(b'hia-asm.v1 hepta.hia.program.bootcall.v1 selfhost_elf\nexports(' + EXPORT.encode() + b')\n')
    assert re.findall(rb'^fn ([A-Za-z_0-9]+)\(', raw, re.M) == [
        EXPORT.encode(), b'stop_start_read_word', b'stop_start_write_word']
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(', raw, re.M) == [name.encode() for name in TERMINALS]
    assert all(raw.count(b'"function":"' + name.encode() + b'"') == 1 for name in TERMINALS)
    assert all(token not in raw for token in (b'x86.', b'buffer.address', b'borrow.address'))
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=c,
                original_terminal_source_bindings=selected,
                original_activation_abi_sha256=original['activation_abi_sha256'])

def _compile_twice(output, compiler, source, *, name):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler = Path(compiler).resolve()
    compiler_id = identity(compiler)
    source = bytes(source)
    source_path = output / (name + '.hepta')
    source_path.write_bytes(source)
    copies = []
    for index in range(2):
        run = subprocess.run([str(compiler)], input=source, capture_output=True,
                             env={'PATH': ''}, timeout=60)
        (output / f'compile-{index}.stdout').write_bytes(run.stdout)
        (output / f'compile-{index}.stderr').write_bytes(run.stderr)
        assert run.returncode == 0 and not run.stderr and run.stdout.startswith(b'\x7fELF'), (run.returncode, run.stderr)
        copies.append(run.stdout)
    assert copies[0] == copies[1] and identity(compiler) == compiler_id
    path = output / (name + '.o')
    path.write_bytes(copies[0])
    return copies[0], dict(path=str(path), object_sha256=sha(copies[0]),
        source=identity(source_path), source_sha256=sha(source), compiler=compiler_id,
        empty_PATH_identical_compiles=2, actual_privileged_executions=0)


def compile_source(output, compiler, source, *, name='stop-start'):
    """Compile the caller or a bounded control; never execute the output."""
    raw, row = _compile_twice(output, compiler, source, name=name)
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    assert len(observed['records']) == 2 and len(observed['relocations']) == 1
    row.update(contract=observed, text_bytes=observed['text_bytes'],
               text_sha256=observed['text_sha256'])
    return row


def _run(output, name, command, **options):
    result = subprocess.run([str(item) for item in command], capture_output=True, timeout=60, **options)
    (output / (name + '.stdout')).write_bytes(result.stdout)
    (output / (name + '.stderr')).write_bytes(result.stderr)
    assert result.returncode == 0 and not result.stderr, (command, result.returncode, result.stderr)
    return result.stdout


def terminal_binding(original, renamed, name):
    """All original text is preserved; only the public ELF name changes."""
    before, after = elf(original), elf(renamed)
    assert struct.unpack_from('<HHI', original, 16) == (1, 62, 1)
    assert struct.unpack_from('<HHI', renamed, 16) == (1, 62, 1)
    assert set(before['sections']) == set(after['sections'])
    for parsed, export in ((before, 'f0'), (after, name)):
        assert {n for n, row in parsed['symbols'].items() if row['info'] >> 4 == 1} == {export}
        assert all(row['section'] for row in parsed['symbols'].values() if row['info'] >> 4 == 1)
        assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
        assert not any(row['size'] and row['flags'] & 2 and key != '.text'
                       for key, row in parsed['sections'].items())
        assert not any(key.startswith('.hia.') for key in parsed['sections'])
    text = before['sections']['.text']['data']
    assert text and text == after['sections']['.text']['data']
    old, new = before['symbols']['f0'], after['symbols'][name]
    assert {key: value for key, value in old.items() if key != 'name'} == {
        key: value for key, value in new.items() if key != 'name'}
    assert old['info'] == new['info'] == 18 and old['other'] == new['other'] == 0
    assert old['section'] == before['sections']['.text']['index']
    assert new['section'] == after['sections']['.text']['index']
    assert 0 <= old['value'] < len(text) and old['value'] + old['size'] <= len(text)
    return dict(export=name, raw_object_sha256=sha(original), object_sha256=sha(renamed),
        text_bytes=len(text), text_sha256=sha(text), entry_offset=old['value'],
        relocations=0, public_symbol_rename_only=True, whole_original_text_preserved=True)


def compile_terminal(output, compiler, name, tools):
    raw, native = _compile_twice(output, compiler, terminal_source(name).read_bytes(), name='native')
    output = Path(output).resolve()
    assert not _run(output, 'undefined', [tools['nm'], '-u', native['path']])
    named = output / 'named.o'
    assert not _run(output, 'rename', [tools['objcopy'], '--redefine-sym', 'f0=' + name,
                                     native['path'], named])
    binding = terminal_binding(raw, named.read_bytes(), name)
    return dict(path=str(named), object_sha256=sha(named.read_bytes()), export=name,
        source=identity(terminal_source(name)), source_sha256=sha(terminal_source(name).read_bytes()),
        native=native, native_binding=binding, compiler=native['compiler'],
        empty_PATH_identical_compiles=2, original_source_unchanged=True,
        public_symbol_rename_only=True, actual_privileged_executions=0)


def linked_bindings(caller, terminals, linked):
    caller_raw = Path(caller['path']).read_bytes()
    assert sha(caller_raw) == caller['object_sha256']
    assert set(terminals) == set(TERMINALS)
    result = dict(caller=contract.linked_binding(caller_raw, linked, imports=IMPORTS, exports=EXPORTS),
                  terminals={})
    final = elf(Path(linked).read_bytes())
    assert not any(row['info'] >> 4 in (1, 2) and not row['section'] for row in final['symbols'].values())
    for name, row in terminals.items():
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        original = elf(raw)
        assert terminal_binding(Path(row['native']['path']).read_bytes(), raw, name) == row['native_binding']
        before, after = original['symbols'][name], final['symbols'][name]
        assert (after['info'], after['other'], after['size']) == (before['info'], before['other'], before['size'])
        assert after['section'] == final['sections']['.text']['index']
        base = after['value'] - before['value']
        text = original['sections']['.text']['data']
        offset = base - final['sections']['.text']['address']
        assert offset >= 0 and final['sections']['.text']['data'][offset:offset + len(text)] == text
        signature = IMPORTS[name]
        result['terminals'][name] = dict(object_sha256=sha(raw), source_sha256=row['source_sha256'],
            text_bytes=len(text), text_sha256=sha(text), linked_text_base=base,
            caller_contract=6, provider_profile='hepta.hia.program.kernel-tlb.v1',
            parameters=signature[0], result=signature[1], effects=signature[2],
            whole_original_text_preserved=True, public_symbol_rename_only=True)
    result.update(ordinary_native_prelink=False, ordinary_graphs_added=0,
                  mixed_profile_native_prelink_gate_claimed=False,
                  strict_single_caller_metadata_preserved=True,
                  original_privileged_terminal_executions=0)
    return result


def link_static(output, caller, terminals, tools):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    objects = [Path(caller['path']), *(Path(terminals[name]['path']) for name in TERMINALS)]
    hashes = [caller['object_sha256'], *(terminals[name]['object_sha256'] for name in TERMINALS)]
    linked = output / 'stop-start-static-only.so'
    with sealed_objects(objects, hashes) as sealed:
        assert not _run(output, 'link', [tools['ld'], '-shared', '-Bsymbolic', '--no-undefined',
            '-z', 'noexecstack', '-o', linked, *sealed['paths']], pass_fds=sealed['descriptors'])
        verify_originals(objects, sealed['payloads'])
    assert not _run(output, 'undefined', [tools['nm'], '-u', linked])
    return dict(image=identity(linked), object_paths=list(map(str, objects)), object_sha256=hashes,
                binding=linked_bindings(caller, terminals, linked),
                sealed_objects=2, image_loaded_on_host=False, actual_privileged_executions=0)

def artifacts(output):
    output = Path(output).resolve()
    return {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob('*'))
            if path.is_file() and path != output / 'report.json'}


def build(output, *, bootcall_compiler_dir, kernel_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
        runtime_qualified=False, guest_executions=0, actual_privileged_executions=0,
        native_prelink_gate=False, unified_mixed_profile_gate_claimed=False,
        ordinary_graphs_added=0, full_linux_acceptance='HOLD')
    try:
        directories = dict(bootcall=Path(bootcall_compiler_dir).resolve(),
                           kernel=Path(kernel_compiler_dir).resolve())
        # No candidate fallback: a frozen lock and released:true report are required.
        qualifications = dict(bootcall=compiler_support.validate_compiler(directories['bootcall']),
                              kernel=kernel_support.validate_compiler(directories['kernel']))
        compilers = {name: directory / 'compiler-rebuilt-2' for name, directory in directories.items()}
        tools = {}
        for name in ('ld', 'nm', 'objcopy'):
            found = shutil.which(name)
            assert found, name
            tools[name] = Path(found).resolve()
        binding = source_binding()
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        result.update(binding=binding, source_inputs=inputs,
            compilers={name: identity(path) for name, path in compilers.items()},
            compiler_qualifications=qualifications,
            compiler=identity(compilers['bootcall']), compiler_qualification=qualifications['bootcall'],
            tools={name: identity(path) for name, path in tools.items()})
        for name, row in inputs.items():
            retained = output / 'inputs' / name
            retained.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            retained.write_bytes(raw)
        caller = compile_source(output / 'caller', compilers['bootcall'], SOURCE.read_bytes())
        result['caller'] = caller
        result['terminals'] = {}
        for name in TERMINALS:
            result['terminals'][name] = compile_terminal(output / name, compilers['kernel'], name, tools)
        result['static_link'] = link_static(output / 'static-link', caller, result['terminals'], tools)
        result.update(status='COMPILED', new_native_object_count=1, component_native_object_count=2,
            original_terminal_count=1, original_terminal_objects_preserved=True,
            original_privileged_terminals_not_executed=True, linked_image_loaded_on_host=False,
            runtime_binding_required=True,
            compile_files={path.name: identity(path) for path in sorted((output / 'caller').iterdir()) if path.is_file()})
        result['artifacts'] = artifacts(output)
        verify(result)
        result['every_source_compiler_tool_and_output_reread'] = True
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', result)
    return result


def _verify_native(row, compiler, source):
    assert identity(row['compiler']['path']) == row['compiler'] == compiler
    assert identity(row['source']['path']) == row['source']
    assert Path(row['source']['path']).read_bytes() == source
    assert row['source_sha256'] == sha(source)
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    assert row['empty_PATH_identical_compiles'] == 2 and row['actual_privileged_executions'] == 0
    directory = Path(row['path']).parent
    for index in range(2):
        assert (directory / f'compile-{index}.stdout').read_bytes() == raw
        assert (directory / f'compile-{index}.stderr').read_bytes() == b''
    return raw


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['binding'] == source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()} == set(result['source_inputs'])
    output = Path(result['output'])
    for name, row in result['source_inputs'].items():
        assert identity(ROOT / name) == row
        retained = output / 'inputs' / name
        assert len(retained.read_bytes()) == row['bytes'] and sha(retained.read_bytes()) == row['sha256']
    assert set(result['compilers']) == set(result['compiler_qualifications']) == {'bootcall', 'kernel'}
    for name, validator in (('bootcall', compiler_support), ('kernel', kernel_support)):
        row = result['compilers'][name]
        assert identity(row['path']) == row
        assert validator.validate_compiler(Path(row['path']).parent) == result['compiler_qualifications'][name]
    assert result['compiler'] == result['compilers']['bootcall']
    assert result['compiler_qualification'] == result['compiler_qualifications']['bootcall']
    assert set(result['tools']) == {'ld', 'nm', 'objcopy'}
    assert all(identity(row['path']) == row for row in result['tools'].values())
    caller = result['caller']
    raw = _verify_native(caller, result['compilers']['bootcall'], SOURCE.read_bytes())
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    assert observed == caller['contract']
    assert len(observed['records']) == 2 and len(observed['relocations']) == 1
    assert (caller['text_bytes'], caller['text_sha256']) == (observed['text_bytes'], observed['text_sha256'])
    assert set(result['compile_files']) == {'stop-start.hepta', 'stop-start.o',
        'compile-0.stdout', 'compile-0.stderr', 'compile-1.stdout', 'compile-1.stderr'}
    assert result['compile_files'] == {
        path.name: identity(path) for path in sorted((output / 'caller').iterdir()) if path.is_file()}
    assert set(result['terminals']) == set(TERMINALS)
    for name, row in result['terminals'].items():
        source = terminal_source(name).read_bytes()
        assert row['export'] == name and row['source'] == identity(terminal_source(name))
        assert row['source_sha256'] == TERMINALS[name][1] == sha(source)
        assert row['compiler'] == result['compilers']['kernel']
        original = _verify_native(row['native'], result['compilers']['kernel'], source)
        named = Path(row['path']).read_bytes()
        assert row['object_sha256'] == sha(named)
        assert row['native_binding'] == terminal_binding(original, named, name)
        assert row['empty_PATH_identical_compiles'] == 2
        assert row['original_source_unchanged'] and row['public_symbol_rename_only']
        assert row['actual_privileged_executions'] == 0
        for prefix in ('undefined', 'rename'):
            assert (Path(row['path']).parent / (prefix + '.stdout')).read_bytes() == b''
            assert (Path(row['path']).parent / (prefix + '.stderr')).read_bytes() == b''
    linked = result['static_link']
    assert identity(linked['image']['path']) == linked['image']
    paths = [caller['path'], *(result['terminals'][name]['path'] for name in TERMINALS)]
    hashes = [caller['object_sha256'], *(result['terminals'][name]['object_sha256'] for name in TERMINALS)]
    assert linked['object_paths'] == paths and linked['object_sha256'] == hashes
    assert linked['sealed_objects'] == 2 and not linked['image_loaded_on_host']
    assert linked['actual_privileged_executions'] == 0
    assert linked['binding'] == linked_bindings(caller, result['terminals'], linked['image']['path'])
    for prefix in ('link', 'undefined'):
        assert (output / 'static-link' / (prefix + '.stdout')).read_bytes() == b''
        assert (output / 'static-link' / (prefix + '.stderr')).read_bytes() == b''
    assert artifacts(output) == result['artifacts']
    assert result['new_native_object_count'] == 1 and result['component_native_object_count'] == 2
    assert result['original_terminal_count'] == 1 and result['ordinary_graphs_added'] == 0
    assert result['original_terminal_objects_preserved'] and result['original_privileged_terminals_not_executed']
    assert not result['linked_image_loaded_on_host'] and result['runtime_binding_required']
    assert not result['runtime_qualified'] and not result['native_prelink_gate']
    assert not result['unified_mixed_profile_gate_claimed']
    assert result['guest_executions'] == result['actual_privileged_executions'] == 0
    assert result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bootcall-compiler-dir', type=Path, required=True)
    parser.add_argument('--kernel-compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output, bootcall_compiler_dir=args.bootcall_compiler_dir,
                   kernel_compiler_dir=args.kernel_compiler_dir)
    print(json.dumps(dict(status=result['status'], new_objects=result['new_native_object_count'],
        static_objects=result['component_native_object_count'],
        caller_text_bytes=result['caller']['text_bytes'], ordinary_graphs_added=0,
        actual_privileged_executions=0)))


if __name__ == '__main__':
    main()
