#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the separately locked composed HIA read/write syscall router.

The original coordinator release is validated and rebuilt unchanged first.
Its six ordinary providers and qualified raw copier are reused verbatim.  This
builder only compiles and links; it never executes a privileged guest object.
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
import build_hia_vfs_usercopy_coordinator as original_builder
import kernel_views_dispatch_contract as contract
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle as gate_bundle, abi_records
from hia_object_snapshot import sealed_objects, verify_originals
from hia_view_prelink24 import load_gate
from test_guest_native_syscall_setup import bind, run
from test_x86_usercopy_vfs import bundle_binding, image_layout

bootstrap, raw_bootstrap = original_builder.bootstrap, original_builder.raw_bootstrap
LOCK, sha = contract.LOCK, contract.sha


def input_paths():
    paths = {*original_builder.input_paths(), Path(__file__).resolve(),
             Path(contract.__file__).resolve(), contract.SOURCE, contract.BASE_SOURCE}
    if LOCK.is_file():
        paths.add(LOCK)
    return paths


def identities(paths):
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}


def compile_dispatch(compiler, output, baseline):
    output.mkdir(parents=True, exist_ok=False)
    composition = contract.source_binding()
    source = contract.composed_source()
    sources = {'original-source.hepta': contract.BASE_SOURCE.read_bytes(),
               'complete-source.hepta': contract.SOURCE.read_bytes(),
               'dispatch-function.hepta': contract.dispatcher_function(),
               'combined-source.hepta': source}
    assert sources['complete-source.hepta'] == source
    assert sha(sources['original-source.hepta']) == composition['original_source_sha256']
    assert sha(source) == composition['complete_source_sha256'] == composition['combined_source_sha256']
    assert sha(sources['dispatch-function.hepta']) == composition['dispatcher_function_sha256']
    source_artifacts = {name: dict(bytes=len(raw), sha256=sha(raw)) for name, raw in sources.items()}
    for name, raw in sources.items():
        (output / name).write_bytes(raw)
    outputs, commands = [], []
    for index in range(2):
        command = [str(compiler)]
        process = subprocess.run(command, input=source, env={'PATH': ''}, capture_output=True, timeout=90)
        (output / f'compile-{index}.stdout').write_bytes(process.stdout)
        (output / f'compile-{index}.stderr').write_bytes(process.stderr)
        commands.append(dict(command=command, environment={'PATH': ''}, exit=process.returncode,
                             input_sha256=sha(source), stdout_sha256=sha(process.stdout),
                             stderr_sha256=sha(process.stderr)))
        assert process.returncode == 0 and process.stdout.startswith(b'\x7fELF'), commands[-1]
        outputs.append(process.stdout)
    assert outputs[0] == outputs[1]
    row = contract.inspect_object(outputs[0])
    original_raw = Path(baseline['path']).read_bytes()
    assert sha(original_raw) == baseline['object_sha256']
    original = contract.original_binding(outputs[0], original_raw)
    path = output / 'dispatcher.o'
    path.write_bytes(outputs[0])
    (output / 'disassembly.txt').write_bytes(run('objdump', '-drw', path))
    assert all((output / name).read_bytes() == raw for name, raw in sources.items())
    return dict(**row, path=str(path), source_sha256=sha(source), source_binding=composition,
                source_artifacts=source_artifacts, source_artifacts_reread=True,
                original_binding=original, identical_empty_path_compiles=2, compile_commands=commands)


def proposed_lock(coordinator, baseline, qualifications):
    """Keep compiler release identity separate from this new executable graph."""
    return dict(schema='heptakernel.hia-vfs-usercopy-dispatch-lock.v1',
                profile=contract.PROFILE, metadata_section=contract.SECTION, contract=contract.CONTRACT,
                compiler_changed=False, original_coordinator_changed=False, runtime_qualification=False,
                full_linux_acceptance='HOLD', general_native_privileged_gate_implemented=False,
                original_compiler_sha256=qualifications['coordinator']['compiler_sha256'],
                original_toolchain_lock_sha256=sha(bootstrap.LOCK.read_bytes()),
                original_compiler_source_inputs_sha256=qualifications['coordinator']['source_inputs_sha256'],
                builder_sha256=sha(Path(__file__).read_bytes()),
                contract_observer_sha256=sha(Path(contract.__file__).read_bytes()),
                original_builder_sha256=sha(Path(original_builder.__file__).read_bytes()),
                composition=coordinator['source_binding'], original_binding=coordinator['original_binding'],
                dispatcher_object_sha256=coordinator['object_sha256'],
                dispatcher_text_sha256=coordinator['text_sha256'], dispatcher_text_bytes=coordinator['text_bytes'],
                metadata_records=len(coordinator['records']), external_relocations=coordinator['relocations'],
                local_dispatch_calls=coordinator['local_dispatch_calls'],
                ordinary_provider_object_sha256=baseline['vfs']['object_sha256'],
                rawcopy_object_sha256=baseline['usercopy']['object_sha256'],
                rawcopy_native_text_sha256=baseline['usercopy']['native_text_sha256'],
                ordinary_gate_unchanged=True, new_privileged_external_imports=False)


def admit_snapshot(output, snapshot, bundle, coordinator, rawcopy, gate, gate_receipt):
    """Same seven-argument interface as the frozen coordinator graph builder."""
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
                                     ('dispatcher-is-not-ordinary', [snapshot['payloads'][6]], False),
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
                ordinary_gate=gate_receipt, observations=observations, ordinary_provider_edges=edges,
                privileged_objects=2, privileged_link_observer='host exact-source/object/signature binding',
                general_native_privileged_gate_implemented=False,
                exact_sealed_graph_sha256=snapshot['sha256'], memfd_seals=snapshot['seals'],
                no_privileged_object_promoted_to_ordinary=True,
                local_dispatch_calls=inspected['local_dispatch_calls'])


def conversion_binding(linked, image):
    result, previous = {}, None
    for name, path in (('elf64', linked), ('elf32', image)):
        raw = Path(path).read_bytes()
        sections = {row['name']: row for row in image_layout(raw)['sections']}
        selected = {}
        for section_name in ('.text', contract.SECTION):
            section = sections[section_name]
            payload = raw[section['offset']:section['offset'] + section['bytes']]
            assert len(payload) == section['bytes']
            selected[section_name] = (section['address'], payload)
        if previous is not None:
            assert selected == previous
        result[name] = {key: dict(address=value[0], bytes=len(value[1]), sha256=sha(value[1]))
                        for key, value in selected.items()}
        previous = selected
    return dict(sections=result, complete_text_and_privilege_metadata_identical=True)


def build_bundle(compiler_dir, usercopy_compiler_dir, views_dir, subviews_dir, core, output, *, candidate=False):
    compiler_dir, usercopy_compiler_dir, views_dir, subviews_dir, core, output = (
        Path(path).resolve() for path in (compiler_dir, usercopy_compiler_dir, views_dir, subviews_dir, core, output))
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-usercopy-dispatch-build.v1', status='FAIL',
                  full_linux_acceptance='HOLD', guest_executions=0, production=True,
                  candidate=candidate, published_lock_matched=False, ordinary_gate_unchanged=True,
                  original_compiler_release_unchanged=True, assembly_syscall_number_routing=False,
                  runtime_qualification=False)
    try:
        assert candidate or LOCK.is_file(), 'a separately reviewed dispatcher graph lock is required'
        paths = input_paths()
        frozen = identities(paths)
        tool_paths = dict(python=Path(sys.executable).resolve(), coordinator=compiler_dir / 'compiler-rebuilt-2',
                          usercopy=usercopy_compiler_dir / 'compiler-rebuilt-2', views=views_dir / 'compiler-rebuilt-2',
                          subviews=subviews_dir / 'compiler-rebuilt-2', core=core)
        tool_paths.update({name: Path(shutil.which(name)).resolve() for name in ('ld', 'nm', 'objcopy', 'objdump')})
        tool_ids = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tool_paths.items()}
        report.update(source_inputs=frozen, tools=tool_ids)
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        baseline = original_builder.build_bundle(compiler_dir, usercopy_compiler_dir, views_dir,
                                                  subviews_dir, core, output / 'original-graph')
        assert all(frozen.get(name) == value for name, value in baseline['source_inputs'].items()), 'baseline input escaped snapshot'
        qualifications = baseline['qualifications']
        report.update(qualifications=qualifications, original_graph_report=str(output / 'original-graph/report.json'),
                      original_graph_report_sha256=sha((output / 'original-graph/report.json').read_bytes()))
        coordinator = compile_dispatch(compiler_dir / 'compiler-rebuilt-2', output / 'dispatcher', baseline['coordinator'])
        lock = proposed_lock(coordinator, baseline, qualifications)
        lock_raw = (json.dumps(lock, indent=2, sort_keys=True) + '\n').encode()
        (output / 'proposed-lock.json').write_bytes(lock_raw)
        if not candidate:
            assert json.loads(LOCK.read_bytes()) == lock, 'dispatcher graph does not match the published lock'
            report['published_lock_matched'] = True
        report.update(composition=coordinator['source_binding'], graph_lock=lock,
                      graph_lock_sha256=sha(lock_raw), published_lock_sha256=sha(LOCK.read_bytes()) if LOCK.is_file() else None)
        bundle, rawcopy = baseline['vfs'], baseline['usercopy']
        gate_dir = output / 'link-gate'
        gate_dir.mkdir()
        library, gate, gate_receipt = load_gate(gate_dir, core)
        objects = [*map(Path, bundle['object_paths']), Path(coordinator['path']), Path(rawcopy['object'])]
        hashes = [*bundle['object_sha256'], coordinator['object_sha256'], rawcopy['object_sha256']]
        linked, image = output / 'bound-graph.elf', output / 'bound-graph32.elf'
        with sealed_objects(objects, hashes) as snapshot:
            admission = admit_snapshot(gate_dir, snapshot, bundle, coordinator, rawcopy, gate, gate_receipt)
            command = ['ld', '-nostdlib', '-z', 'noexecstack', '--section-start=.text=0x100000',
                       '-e', contract.DISPATCH_EXPORT, '-o', str(linked), *map(str, snapshot['paths'])]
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
        converted = conversion_binding(linked, image)
        assert frozen == identities(paths)
        assert tool_ids == {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tool_paths.items()}
        assert qualifications['coordinator'] == bootstrap.validate_compiler(compiler_dir)
        assert qualifications['usercopy'] == raw_bootstrap.validate_compiler(usercopy_compiler_dir)
        assert qualifications['views'] == original_builder.providers.write_build.views.validate_compiler(views_dir)
        assert qualifications['subviews'] == original_builder.providers.write_build.subviews.validate_compiler(subviews_dir)
        assert sha((output / 'original-graph/report.json').read_bytes()) == report['original_graph_report_sha256']
        for name, identity in coordinator['source_artifacts'].items():
            raw = (output / 'dispatcher' / name).read_bytes()
            assert identity == dict(bytes=len(raw), sha256=sha(raw))
        report.update(status='PASS', vfs=bundle, coordinator=coordinator, usercopy=rawcopy,
                      rawcopy_binding=baseline['rawcopy_binding'], link_admission=admission,
                      coordinator_binding=coordinator_binding, ordinary_binding=ordinary_binding,
                      conversion_binding=converted,
                      object_paths=[str(path) for path in objects], object_sha256=hashes,
                      linked=str(linked), image=str(image), linked_sha256=sha(linked.read_bytes()),
                      image_sha256=sha(image.read_bytes()), symbols=symbols, link_command=command,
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
    parser.add_argument('--candidate', action='store_true', help='retain a proposed graph lock without releasing it')
    args = parser.parse_args()
    report = build_bundle(args.compiler_dir, args.usercopy_compiler_dir, args.views_compiler_dir,
                          args.subviews_compiler_dir, args.core_compiler, args.output, candidate=args.candidate)
    print(json.dumps(dict(status=report['status'], objects=len(report['object_paths']),
                         coordinator_bytes=report['coordinator']['text_bytes'],
                         published_lock_matched=report['published_lock_matched'])))


if __name__ == '__main__':
    main()
