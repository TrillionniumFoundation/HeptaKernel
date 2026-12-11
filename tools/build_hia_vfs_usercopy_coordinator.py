#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the fixed privileged coordinator graph without promoting raw code.

The unchanged native gate admits only its six original VFS providers. A
separate host observer binds .hia.kabi imports to those providers and the
qualified raw copier; it is not a general native privileged-object gate.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel_views as bootstrap
import bootstrap_hia_usercopy as raw_bootstrap
import kernel_views_contract as contract
import usercopy_vfs_support as providers
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle as gate_bundle, abi_records
from hia_view_prelink24 import load_gate
from hia_object_snapshot import sealed_objects, verify_originals
from test_guest_native_syscall_setup import compile_object as compile_raw, bind, run
from test_x86_usercopy_vfs import bundle_binding
sha = contract.sha


def compile_coordinator(compiler, output):
    output.mkdir(parents=True, exist_ok=False)
    source = contract.SOURCE.read_bytes()
    (output / 'source.hepta').write_bytes(source)
    outputs = []
    for index in range(2):
        process = subprocess.run([str(compiler)], input=source, env={'PATH': ''}, capture_output=True, timeout=90)
        (output / f'compile-{index}.stdout').write_bytes(process.stdout)
        (output / f'compile-{index}.stderr').write_bytes(process.stderr)
        assert process.returncode == 0 and process.stdout.startswith(b'\x7fELF')
        outputs.append(process.stdout)
    assert outputs[0] == outputs[1]
    lock = json.loads(bootstrap.LOCK.read_bytes())
    row = contract.inspect_object(outputs[0])
    assert row['object_sha256'] == lock['coordinator_object_sha256']
    assert sha(source) == lock['coordinator_source_sha256']
    path = output / 'coordinator.o'
    path.write_bytes(outputs[0])
    (output / 'disassembly.txt').write_bytes(run('objdump', '-dr', path))
    return dict(**row, path=str(path), source_sha256=sha(source),
                source_binding=contract.source_binding(), identical_empty_path_compiles=2)


def check_raw(subject, qualification, compiler_dir):
    lock = json.loads(raw_bootstrap.LOCK.read_bytes())
    native_report = json.loads((Path(compiler_dir) / 'report.json').read_bytes())
    assert subject['raw_object_sha256'] == native_report['usercopy']['elf_sha256']
    assert subject['source_sha256'] == lock['terminal_source_sha256']
    assert subject['native_text_sha256'] == lock['terminal_text_sha256']
    parsed = contract.elf(Path(subject['object']).read_bytes())
    assert '.hia.abi' not in parsed['sections'] and '.hia.kabi' not in parsed['sections']
    exported = {name: row for name, row in parsed['symbols'].items() if row['info'] == 18}
    assert set(exported) == {'native_usercopy'} and exported['native_usercopy']['section'] == 1
    return dict(qualification=qualification, raw_object_sha256=subject['raw_object_sha256'],
                renamed_object_sha256=subject['object_sha256'], text_sha256=subject['native_text_sha256'],
                raw_sysv_registers=['rdi:user', 'rsi:resident-prefix-pointer', 'rdx:prefix-length', 'rcx:direction'],
                typed_import_parameters=[1, 7, 1], effects=30, no_ordinary_abi_added=True,
                native_pf_and_admission_bytes_unchanged=True)


def admit_snapshot(output, snapshot, bundle, coordinator, rawcopy, gate, gate_receipt):
    assert len(snapshot['payloads']) == 8
    ordinary = snapshot['payloads'][:6]
    assert snapshot['sha256'][:6] == bundle['object_sha256']
    assert snapshot['sha256'][6:] == [coordinator['object_sha256'], rawcopy['object_sha256']]
    inspected = contract.inspect_object(snapshot['payloads'][6])
    assert inspected == {key: coordinator[key] for key in inspected}
    records = [row for path in snapshot['paths'][:6] for row in abi_records(path)]
    assert len(records) == 11 and all(row['contract'] == 1 for row in records)
    edges = contract.bind_provider_signatures(inspected, records)
    observations = []
    for name, payloads, expected in (('ordinary-six', ordinary, True),
                                     ('coordinator-is-not-ordinary', [snapshot['payloads'][6]], False),
                                     ('rawcopy-is-not-ordinary', [snapshot['payloads'][7]], False)):
        payload = gate_bundle(payloads)
        code, answer, workspace = gate_call(gate, payload)
        (output / (name + '.prelink-input')).write_bytes(payload)
        (output / (name + '.prelink-output')).write_bytes(answer)
        (output / (name + '.prelink-workspace')).write_bytes(workspace)
        assert (code == 0) == expected
        if expected:
            assert answer[:8] == b'HIALVO01' and struct.unpack_from('<3Q', answer, 8) == (6, 11, 5)
            assert sorted(struct.unpack_from('<6Q', answer, 32)) == list(range(6)) and not any(answer[80:])
        else:
            assert answer == b'\xa5' * 256
        observations.append(dict(name=name, code=code, input_sha256=sha(payload),
                                 output_sha256=sha(answer), workspace_sha256=sha(workspace)))
    return dict(ordinary_objects=6, ordinary_records=11, ordinary_relocations=5,
                ordinary_gate=gate_receipt, observations=observations,
                ordinary_provider_edges=edges, privileged_objects=2,
                privileged_link_observer='host exact-source/object/signature binding',
                general_native_privileged_gate_implemented=False,
                exact_sealed_graph_sha256=snapshot['sha256'], memfd_seals=snapshot['seals'],
                no_privileged_object_promoted_to_ordinary=True)


def input_paths():
    paths = {Path(__file__).resolve(), *bootstrap.input_paths(), *raw_bootstrap.input_paths(),
             bootstrap.LOCK, raw_bootstrap.LOCK,
             *ROOT.glob('compatibility/*toolchain-lock.json'),
             ROOT / 'compatibility/linux-source-lock.json', ROOT / 'tools/vfs_read_stage.mk',
             ROOT / 'tests/usercopy_vfs_support.py', ROOT / 'tests/test_x86_usercopy_vfs.py',
             *providers.write_build.REFERENCE.iterdir()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if not filename:
            continue
        path = Path(filename).resolve()
        if path.is_relative_to(ROOT) and path.is_file() and not any(part in ('.toolchain', 'build') for part in path.parts):
            paths.add(path)
            paths.update(value.resolve() for value in vars(module).values()
                         if isinstance(value, Path) and value.is_file() and value.resolve().is_relative_to(ROOT)
                         and not any(part in ('.toolchain', 'build') for part in value.parts))
    return paths


def build_bundle(compiler_dir, usercopy_compiler_dir, views_dir, subviews_dir, core, output):
    compiler_dir, usercopy_compiler_dir, views_dir, subviews_dir, core, output = (
        Path(path).resolve() for path in (compiler_dir, usercopy_compiler_dir, views_dir, subviews_dir, core, output))
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-usercopy-coordinator-build.v1', status='FAIL',
                  full_linux_acceptance='HOLD', guest_executions=0, production=True,
                  ordinary_gate_unchanged=True, assembly_admission_copy_commit_coordinator=False)
    try:
        qualifications = dict(coordinator=bootstrap.validate_compiler(compiler_dir),
                              usercopy=raw_bootstrap.validate_compiler(usercopy_compiler_dir),
                              views=providers.write_build.views.validate_compiler(views_dir),
                              subviews=providers.write_build.subviews.validate_compiler(subviews_dir))
        paths = input_paths()
        frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        tool_paths = dict(python=Path(sys.executable).resolve(), coordinator=compiler_dir / 'compiler-rebuilt-2',
                          usercopy=usercopy_compiler_dir / 'compiler-rebuilt-2', views=views_dir / 'compiler-rebuilt-2',
                          subviews=subviews_dir / 'compiler-rebuilt-2', core=core)
        tool_paths.update({name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy', 'objdump')})
        tool_ids = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tool_paths.items()}
        report.update(qualifications=qualifications, source_inputs=frozen, tools=tool_ids)
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        bundle = providers.build_bundle(subviews_dir / 'compiler-rebuilt-2', views_dir / 'compiler-rebuilt-2', core, output / 'vfs')
        for inputs in (bundle['write']['inputs'], bundle['read']['source_inputs']):
            assert all(frozen.get(name) == value for name, value in inputs.items()), 'provider input escaped frozen graph'
        coordinator = compile_coordinator(compiler_dir / 'compiler-rebuilt-2', output / 'coordinator')
        rawcopy = compile_raw(usercopy_compiler_dir / 'compiler-rebuilt-2', raw_bootstrap.SOURCE.read_bytes(),
                              output / 'usercopy', alias='native_usercopy')
        raw_receipt = check_raw(rawcopy, qualifications['usercopy'], usercopy_compiler_dir)
        gate_dir = output / 'link-gate'
        gate_dir.mkdir()
        library, gate, gate_receipt = load_gate(gate_dir, core)
        objects = [*map(Path, bundle['object_paths']), Path(coordinator['path']), Path(rawcopy['object'])]
        hashes = [*bundle['object_sha256'], coordinator['object_sha256'], rawcopy['object_sha256']]
        linked, image = output / 'bound-graph.elf', output / 'bound-graph32.elf'
        with sealed_objects(objects, hashes) as snapshot:
            admission = admit_snapshot(gate_dir, snapshot, bundle, coordinator, rawcopy, gate, gate_receipt)
            command = ['ld', '-nostdlib', '-z', 'noexecstack', '--section-start=.text=0x100000',
                       '-e', contract.EXPORTS[0], '-o', str(linked), *map(str, snapshot['paths'])]
            process = subprocess.run(command, capture_output=True, timeout=60, pass_fds=snapshot['descriptors'])
            (output / 'link.stdout').write_bytes(process.stdout)
            (output / 'link.stderr').write_bytes(process.stderr)
            assert process.returncode == 0, process.stderr
            coordinator_binding = contract.linked_binding(snapshot['payloads'][6], linked)
            ordinary_binding = bundle_binding(linked, bundle, snapshot['payloads'][:6])
            verify_originals(objects, snapshot['payloads'])
        assert not run('nm', '-u', linked).strip()
        run('objcopy', '-O', 'elf32-i386', linked, image)
        symbols = bind(linked, image, {'usercopy': rawcopy})
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        assert tool_ids == {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tool_paths.items()}
        assert qualifications['coordinator'] == bootstrap.validate_compiler(compiler_dir)
        assert qualifications['usercopy'] == raw_bootstrap.validate_compiler(usercopy_compiler_dir)
        report.update(status='PASS', vfs=bundle, coordinator=coordinator, usercopy=rawcopy,
                      rawcopy_binding=raw_receipt, link_admission=admission,
                      coordinator_binding=coordinator_binding, ordinary_binding=ordinary_binding,
                      object_paths=[str(path) for path in objects], object_sha256=hashes,
                      linked=str(linked), image=str(image), linked_sha256=sha(linked.read_bytes()),
                      image_sha256=sha(image.read_bytes()), symbols=symbols,
                      compiler_outputs_bound_to_same_sealed_link_inputs=True,
                      all_source_inputs_reread=True, all_tool_inputs_reread=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'usercopy-compiler-dir', 'views-compiler-dir',
                 'subviews-compiler-dir', 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = build_bundle(args.compiler_dir, args.usercopy_compiler_dir, args.views_compiler_dir,
                          args.subviews_compiler_dir, args.core_compiler, args.output)
    print(json.dumps(dict(status=report['status'], objects=len(report['object_paths']),
                          coordinator_bytes=report['coordinator']['text_bytes'])))


if __name__ == '__main__':
    main()
