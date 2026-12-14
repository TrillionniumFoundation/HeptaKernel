#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the exact TLS dispatcher caller with a strictly released producer.

This caller-object receipt is not a linked mixed-provider or runtime proof.
The six imports remain unresolved. No subject is loaded or called.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS dispatcher object custody requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_tlscall as compiler_support
import tlscall_contract as contract
from hia_link_scalar_support import elf
SOURCE = ROOT / 'src/disk_init_tls_dispatch.hepta'
ABI = ROOT / 'compatibility/disk-init-tls-dispatch-abi.json'
SCHEMA = 'heptakernel.disk-init-tls-dispatch-caller-native.v1'
SOURCE_SHA256 = 'f0ae14e067357a4ee5d487cbdac2e0c565d2bf66e89842b842472852e833b240'
IMPORTS = {
    'native_x86_tls_snapshot': ([7], 1, 28, 2),
    'native_x86_tls_set_commit': ([6, 7, 3, 1], 1, 62, 1),
    'native_disk_init_arch_prctl_plan': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_arch_prctl_validate': ([6, 6, 6], 1, 10, 1),
    'native_disk_init_usercopy_plan': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_usercopy': ([6, 6, 7], 1, 30, 1),
}
EXPORTS = {
    'native_disk_init_tls_owner_start': ([7, 1], 1, 30, 0),
    'native_disk_init_tls_owner_enter': ([7, 1], 1, 30, 0),
    'native_disk_init_tls_dispatch': ([7, 7, 7], 1, 62, 0),
    'native_disk_init_tls_complete': ([7, 7, 3], 1, 14, 0),
}
SCOPE = dict(subject_calls=0, privileged_calls=0, guest_boots=0,
    original_provider_compilations=0, original_provider_calls=0,
    linked_image_created=False, linked_image_loaded_on_host=False,
    complete_mixed_graph_bound=False, ordinary_native_prelink_gate=False,
    standalone_transitive_stack_proof=False, whole_image_stack_proof=False,
    physical_ownership_proved=False, current_task_authority_proved=False,
    runtime_qualified=False, default158_qualified=False, full_linux_acceptance='HOLD')
sha = lambda raw: hashlib.sha256(raw).hexdigest()
git_blob = lambda raw: hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\x00' + raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def source_paths():
    """Exact static local import closure, released lock and authored inputs."""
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
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + item.name for item in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    seen.update(compiler_support.input_paths())
    seen.update((SOURCE, ABI, compiler_support.LOCK,
        ROOT / 'docs/native-disk-init-tls-owner.md',
        ROOT / 'docs/native-disk-init-tls-dispatch.md'))
    declaration = json.loads(ABI.read_bytes())
    seen.update(ROOT / row['source'] for row in declaration['imports'].values())
    seen.update((ROOT / declaration['raw_layout']['source'],
                 ROOT / declaration['raw_layout']['capture_source']))
    seen.add(ROOT / declaration['active_gs_argument']['original_installer_source'])
    return sorted(seen)


def source_binding():
    raw = SOURCE.read_bytes()
    declaration = json.loads(ABI.read_bytes())
    assert len(raw) == 61872 and sha(raw) == SOURCE_SHA256
    assert declaration['schema'] == 'heptakernel.disk-init-tls-dispatch-abi.v2'
    assert declaration['source_bytes'] == len(raw)
    assert declaration['source_sha256'] == sha(raw)
    assert declaration['profile'] == contract.PROFILE
    assert declaration['metadata'] == dict(section=contract.SECTION,
        magic=contract.MAGIC.decode(), contract=contract.CONTRACT,
        expected_records=10, expected_import_relocations=7)
    assert set(declaration['imports']) == set(IMPORTS)
    assert set(declaration['exports']) == set(EXPORTS)
    for name, (parameters, result, effects, calls) in IMPORTS.items():
        row = declaration['imports'][name]
        assert (row['type_codes'], row['result'], row['effect_mask'],
                row['static_call_sites']) == (parameters, result, effects, calls)
        provider_raw = (ROOT / row['source']).read_bytes()
        assert sha(provider_raw) == row['source_sha256']
        assert git_blob(provider_raw) == row['source_git_blob']
    for name, (parameters, result, effects, calls) in EXPORTS.items():
        row = declaration['exports'][name]
        assert (row['type_codes'], row['result_type_code'], row['effect_mask'],
                row['static_calls_in_export_record']) == (parameters, result, effects, calls)
        assert row['machine_words'] == sum(2 if item in (6, 7) else 1 for item in parameters)
    for path_key, blob_key in (('source', 'source_git_blob'), ('capture_source', 'capture_source_git_blob')):
        assert git_blob((ROOT / declaration['raw_layout'][path_key]).read_bytes()) == declaration['raw_layout'][blob_key]
    gs = declaration['active_gs_argument']
    gs_raw = (ROOT / gs['original_installer_source']).read_bytes()
    assert sha(gs_raw) == gs['original_installer_sha256']
    assert git_blob(gs_raw) == gs['original_installer_git_blob']
    assert gs['geometry'] == [1048576, 6156272] and gs['original_resident_arena_end'] == 6156288
    assert declaration['raw_layout']['argument_1_option'] == 72
    assert declaration['raw_layout']['argument_2_value_or_pointer'] == 80
    assert declaration['dispatch']['all_twenty_plan_words_immutable_after_validation'] is True
    assert declaration['dispatch']['canonical_pending_never_cleared'] is True
    return dict(source=identity(SOURCE), abi=identity(ABI),
        original_provider_sources={name: identity(ROOT / row['source'])
                                   for name, row in declaration['imports'].items()},
        imports={name: list(spec) for name, spec in IMPORTS.items()},
        exports={name: list(spec) for name, spec in EXPORTS.items()},
        raw_capture_source=identity(ROOT / declaration['raw_layout']['capture_source']),
        raw_adapter_source=identity(ROOT / declaration['raw_layout']['source']),
        actual_gs_installer_source=identity(ROOT / gs['original_installer_source']),
        provider_object_binding_pending=True, actual_callback_binding_pending=True)

def compile_source(output, compiler, source, *, name='tls-dispatch'):
    """Two empty-PATH compiles; no output is executed.

    The low-level helper also accepts separately identified normal source
    controls. Only build() issues the released, exact-source receipt.
    """
    output, compiler = Path(output).resolve(), Path(compiler).resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert name and '/' not in name and name not in ('.', '..')
    compiler_id = identity(compiler)
    source = bytes(source)
    source_path = output / (name + '.hepta')
    source_path.write_bytes(source)
    commands, payloads = [], []
    for index in range(2):
        process = subprocess.run([str(compiler)], input=source, capture_output=True,
                                 env={'PATH': ''}, timeout=60)
        stdout, stderr = output / f'compile-{index}.stdout', output / f'compile-{index}.stderr'
        stdout.write_bytes(process.stdout)
        stderr.write_bytes(process.stderr)
        command = dict(argv=[str(compiler)], environment={'PATH': ''},
            stdin_bytes=len(source), stdin_sha256=sha(source),
            returncode=process.returncode, stdout=identity(stdout), stderr=identity(stderr),
            subject_executions=0)
        write_json(output / f'compile-{index}.json', command)
        assert process.returncode == 0 and not process.stderr and process.stdout.startswith(b'\x7fELF'), command
        commands.append(command)
        payloads.append(process.stdout)
    assert payloads[0] == payloads[1] and identity(compiler) == compiler_id
    assert source_path.read_bytes() == source
    parsed = contract.inspect_object(payloads[0], imports=IMPORTS, exports=EXPORTS)
    assert len(parsed['records']) == 10 and len(parsed['relocations']) == 7
    object_path = output / (name + '.o')
    object_path.write_bytes(payloads[0])
    return dict(path=str(object_path), object_sha256=sha(payloads[0]),
        object_bytes=len(payloads[0]), compiler=compiler_id,
        source=identity(source_path), source_sha256=sha(source),
        commands=commands, empty_PATH_identical_compiles=2,
        contract=parsed, text_bytes=parsed['text_bytes'], text_sha256=parsed['text_sha256'],
        compiler_qualification_by_this_low_level_helper=False, subject_calls=0,
        privileged_calls=0, guest_boots=0, unresolved_imports=list(IMPORTS))


def inspect_caller(row):
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256'] and len(raw) == row['object_bytes']
    observed = contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    assert observed == row['contract']
    assert observed['text_bytes'] == row['text_bytes']
    assert observed['text_sha256'] == row['text_sha256']
    return raw, elf(raw), observed


def linked_binding(caller, linked):
    """Bind only this whole object inside a separately proved mixed graph."""
    raw, _, _ = inspect_caller(caller)
    return contract.linked_binding(raw, linked, imports=IMPORTS, exports=EXPORTS)


def artifacts(output):
    output = Path(output).resolve()
    return {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob('*'))
            if path.is_file() and path != output / 'report.json'}


def build(output, *, tlscall_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), **SCOPE)
    try:
        directory = Path(tlscall_compiler_dir).resolve()
        # An absent frozen lock is a refusal. No candidate switch or fallback.
        qualification = compiler_support.validate_compiler(directory)
        compiler = directory / 'compiler-rebuilt-2'
        assert identity(compiler)['sha256'] == qualification['compiler_sha256']
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        result.update(binding=source_binding(), source_inputs=inputs,
            compiler=identity(compiler), compiler_directory=str(directory),
            compiler_qualification=qualification,
            compiler_release_lock=identity(compiler_support.LOCK),
            python=identity(Path(sys.executable).resolve()))
        for name, receipt in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert len(raw) == receipt['bytes'] and sha(raw) == receipt['sha256']
            target.write_bytes(raw)
        result['caller'] = compile_source(output / 'caller', compiler, SOURCE.read_bytes())
        result.update(status='COMPILED', native_compiler_executions=2,
            native_object_count=1, abi_records=10, external_import_symbols=6,
            external_call_sites=7, source_controls_executed=0,
            all_original_provider_inputs_retained=True)
        result['artifacts'] = artifacts(output)
        result['all_inputs_and_outputs_reread'] = True
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', result)
    return result

def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert all(result[name] == value for name, value in SCOPE.items())
    assert result['binding'] == source_binding()
    directory = Path(result['compiler_directory']).resolve()
    assert compiler_support.validate_compiler(directory) == result['compiler_qualification']
    assert result['compiler_release_lock'] == identity(compiler_support.LOCK)
    assert result['compiler'] == identity(directory / 'compiler-rebuilt-2')
    assert result['python'] == identity(Path(sys.executable).resolve())
    expected = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
    assert result['source_inputs'] == expected
    output = Path(result['output']).resolve()
    for name, receipt in expected.items():
        raw = (output / 'inputs' / name).read_bytes()
        assert len(raw) == receipt['bytes'] and sha(raw) == receipt['sha256']
    caller = result['caller']
    raw, _, observed = inspect_caller(caller)
    assert caller['compiler'] == result['compiler']
    assert caller['source'] == identity(caller['source']['path'])
    assert Path(caller['source']['path']).read_bytes() == SOURCE.read_bytes()
    assert caller['source_sha256'] == SOURCE_SHA256
    assert caller['empty_PATH_identical_compiles'] == 2
    assert caller['compiler_qualification_by_this_low_level_helper'] is False
    assert caller['subject_calls'] == caller['privileged_calls'] == caller['guest_boots'] == 0
    assert caller['unresolved_imports'] == list(IMPORTS)
    assert len(caller['commands']) == 2
    for index, command in enumerate(caller['commands']):
        base = Path(caller['path']).parent
        assert json.loads((base / f'compile-{index}.json').read_bytes()) == command
        assert command['argv'] == [result['compiler']['path']]
        assert command['environment'] == {'PATH': ''} and command['returncode'] == 0
        assert command['stdin_bytes'] == len(SOURCE.read_bytes())
        assert command['stdin_sha256'] == SOURCE_SHA256
        assert command['subject_executions'] == 0
        assert command['stdout'] == identity(base / f'compile-{index}.stdout')
        assert command['stderr'] == identity(base / f'compile-{index}.stderr')
        assert (base / f'compile-{index}.stdout').read_bytes() == raw
        assert (base / f'compile-{index}.stderr').read_bytes() == b''
    assert (result['native_compiler_executions'], result['native_object_count'],
            result['abi_records'], result['external_import_symbols'], result['external_call_sites']) == (2, 1, 10, 6, 7)
    assert result['source_controls_executed'] == 0
    assert result['all_original_provider_inputs_retained'] is True
    assert result['all_inputs_and_outputs_reread'] is True
    assert result['artifacts'] == artifacts(output)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--tlscall-compiler-dir', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args()
    if args.verify_report is not None:
        assert args.output is None and args.tlscall_compiler_dir is None
        report = json.loads(args.verify_report.read_bytes())
        verify(report)
    else:
        assert args.output is not None and args.tlscall_compiler_dir is not None
        report = build(args.output, tlscall_compiler_dir=args.tlscall_compiler_dir)
    print(json.dumps(dict(status=report['status'], schema=SCHEMA,
        object_sha256=report['caller']['object_sha256'], native_compiler_executions=2,
        abi_records=10, external_call_sites=7, **SCOPE), sort_keys=True))


if __name__ == '__main__':
    main()
