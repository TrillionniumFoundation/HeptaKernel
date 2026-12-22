# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the unchanged 58-object runtime with six separately bound VM objects.

Original native gates remain independently verified. The composed contract-three
frame object replaces only the new standalone coordinator. No mixed gate is
claimed and no privileged entrypoint is executed by this builder.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('VM runtime binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_memory_build_support as base
import disk_init_anon_coordinator_build_support as coordinator_owner
import disk_init_vm_frame_build_support as frame_owner
import vm_views_contract as vm_contract
from hia_link_views_support import abi_records

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk = base._run, base.disk
unified, STACK_SOURCE = base.unified, base.STACK_SOURCE
EXPORTS = {**base.EXPORTS, 'bridge': frame_owner.EXPORT,
           'anon_init': coordinator_owner.EXPORTS['init'],
           'anon_syscall': coordinator_owner.EXPORTS['syscall']}


def source_paths():
    return sorted(set(base.source_paths()) | set(coordinator_owner.source_paths()) |
                  set(frame_owner.source_paths()) | {Path(__file__).resolve()})


def _sources(original, anonymous, frame):
    result = {}
    for built in (original, anonymous, frame):
        for name, row in built['source_inputs'].items():
            assert name not in result or result[name] == row
            result[name] = row
    result[str(Path(__file__).resolve())] = identity(Path(__file__).resolve())
    return result


def _new_objects(anonymous, frame):
    paths, hashes = anonymous['object_paths'], anonymous['object_sha256']
    assert len(paths) == len(hashes) == anonymous['new_object_count'] == 6
    assert paths[-1] == anonymous['coordinator']['path']
    assert hashes[-1] == anonymous['coordinator']['object_sha256']
    return paths[:-1] + [frame['native']['path']], hashes[:-1] + [frame['native']['object_sha256']]


def _ordinary_bindings(original, anonymous, frame):
    paths = (original['ordinary_graph']['object_paths'] + original['boot_graph']['object_paths'] +
             original['pmm_graph']['object_paths'] + anonymous['models']['graph']['object_paths'] +
             anonymous['ownership']['graph']['object_paths'])
    records = [row for path in paths for row in abi_records(Path(path))]
    exports = [row['name'] for row in records if row['kind'] == 2]
    assert len(exports) == len(set(exports))
    result = vm_contract.bind_ordinary_providers(frame['native']['contract'], records)
    assert {row['name'] for row in result} == set(frame_owner.IMPORTS) - set(vm_contract.TERMINALS)
    return result


def build(output, args):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-vm-runtime-native-build.v1', status='FAIL', output=str(output))
    try:
        original = base.build(output / 'base-runtime', args)
        anonymous = coordinator_owner.build(output / 'anon-coordinator', args, original,
                                            base_pmm=original['pmm'])
        frame = frame_owner.build(output / 'vm-frame', args)
        added_paths, added_hashes = _new_objects(anonymous, frame)
        sources = _sources(original, anonymous, frame)
        report = dict(original)
        report.update(schema='heptakernel.disk-init-vm-runtime-native-build.v1', status='COMPILED',
            output=str(output), base_runtime_native=original,
            base_runtime_report=identity(output / 'base-runtime/report.json'),
            anon_coordinator=anonymous, vm_frame=frame,
            anon_coordinator_report=identity(output / 'anon-coordinator/report.json'),
            vm_frame_report=identity(output / 'vm-frame/report.json'),
            source_inputs=sources, exports=EXPORTS,
            compiler_identities={**original['compiler_identities'], 'vm_views': frame['compiler']},
            toolchains={**original['toolchains'], 'vm_views': frame['compiler_qualification']},
            object_paths=original['object_paths'] + added_paths,
            object_sha256=original['object_sha256'] + added_hashes,
            new_object_paths=added_paths, new_object_sha256=added_hashes,
            base_native_object_count=58, new_native_object_count=6, linked_object_count=64,
            vm_ordinary_provider_object_count=3, vm_privileged_terminal_object_count=2,
            vm_caller_object_count=1, standalone_object_count=16,
            standalone={**original['standalone'],
                **{'anon_' + name: row for name, row in anonymous['privileged']['standalone'].items()}},
            ordinary_vm_import_bindings=_ordinary_bindings(original, anonymous, frame),
            existing_58_objects_unchanged=True, standalone_coordinator_not_linked=True,
            ordinary_graph_sizes=[32, 8, 4, 2, 1],
            vm_contract_metadata_preserved=True, assembly_frame_adapter_calls=0,
            frame_sequence_owned_by_hia=True, runtime_qualified=False,
            actual_privileged_calls=0, guest_executions=0,
            unified_mixed_profile_gate_claimed=False, mixed_profile_prelink_claimed=False,
            full_linux_acceptance='HOLD')
        base._snapshot(output, sources)
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify_build(built, *, _v2):
    assert built['schema'] == 'heptakernel.disk-init-vm-runtime-native-build.v1' and built['status'] == 'COMPILED'
    original, anonymous, frame = built['base_runtime_native'], built['anon_coordinator'], built['vm_frame']
    _v2.verify_child('disk_init_memory_build_support', original)
    coordinator_owner.verify(anonymous, original, base_pmm=original['pmm'])
    frame_owner.verify(frame)
    for field, content in (('base_runtime_report', original), ('anon_coordinator_report', anonymous),
                           ('vm_frame_report', frame)):
        assert identity(built[field]['path']) == built[field]
        assert json.loads(Path(built[field]['path']).read_bytes()) == content
    assert anonymous['base_pmm'] == original['pmm']
    assert anonymous['kernel_build_context'] == coordinator_owner._kernel_context(original)
    paths, hashes = _new_objects(anonymous, frame)
    assert built['new_object_paths'] == paths and built['new_object_sha256'] == hashes
    assert built['object_paths'] == original['object_paths'] + paths
    assert built['object_sha256'] == original['object_sha256'] + hashes
    assert len(original['object_paths']) == 58 and len(built['object_paths']) == len(set(built['object_paths'])) == 64
    assert anonymous['coordinator']['path'] not in built['object_paths']
    assert built['source_inputs'] == _sources(original, anonymous, frame)
    for name, row in built['source_inputs'].items():
        assert identity(name) == row
        assert sha((Path(built['output']) / 'inputs' / Path(name).relative_to(ROOT)).read_bytes()) == row['sha256']
    assert built['exports'] == EXPORTS
    assert built['compiler_identities'] == {**original['compiler_identities'], 'vm_views': frame['compiler']}
    assert built['toolchains'] == {**original['toolchains'], 'vm_views': frame['compiler_qualification']}
    for name in ('resource_profile', 'ordinary_graph', 'boot_graph', 'pmm_graph', 'closed_graphs', 'tools',
                 'ordinary_object_count', 'boot_object_count', 'pmm_object_count'):
        assert built[name] == original[name]
    assert built['ordinary_vm_import_bindings'] == _ordinary_bindings(original, anonymous, frame)
    assert built['standalone'] == {**original['standalone'],
        **{'anon_' + name: row for name, row in anonymous['privileged']['standalone'].items()}}
    assert len(built['standalone']) == built['standalone_object_count'] == 16
    assert (built['base_native_object_count'], built['new_native_object_count'], built['linked_object_count']) == (58, 6, 64)
    assert (built['vm_ordinary_provider_object_count'], built['vm_privileged_terminal_object_count'],
            built['vm_caller_object_count']) == (3, 2, 1)
    assert built['ordinary_graph_sizes'] == [32, 8, 4, 2, 1]
    assert built['existing_58_objects_unchanged'] and built['standalone_coordinator_not_linked']
    assert built['vm_contract_metadata_preserved'] and built['frame_sequence_owned_by_hia']
    assert built['assembly_frame_adapter_calls'] == built['actual_privileged_calls'] == built['guest_executions'] == 0
    assert not built['runtime_qualified'] and not built['unified_mixed_profile_gate_claimed']
    assert not built['mixed_profile_prelink_claimed'] and built['full_linux_acceptance'] == 'HOLD'
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def _added_text_binding(built, final):
    rows = []
    for path, digest in zip(built['new_object_paths'], built['new_object_sha256'], strict=True):
        raw = Path(path).read_bytes(); assert sha(raw) == digest
        original = object_elf(raw); text = original['sections']['.text']
        exports = {name: row for name, row in original['symbols'].items()
                   if row['info'] == 18 and row['section'] == text['index']}
        assert exports
        bases = {final['symbols'][name]['value'] - row['value'] for name, row in exports.items()}
        assert len(bases) == 1; address = bases.pop()
        wanted = bytearray(text['data']); relocations = []
        relocation = original['sections'].get('.rela.text', dict(size=0, data=b''))
        assert relocation['size'] % 24 == 0
        assert all(not row['size'] or name == '.rela.text'
                   for name, row in original['sections'].items() if row['type'] in (4, 9))
        for offset_in_section in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], offset_in_section)
            assert info & 0xffffffff == 4 and addend == -4
            assert 1 <= offset and offset + 4 <= len(wanted)
            assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
            target_name = original['records'][info >> 32]['name']
            target = final['symbols'][target_name]['value']
            displacement = target + addend - address - offset
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', wanted, offset, displacement)
            relocations.append(dict(offset=offset, target=target_name, address=target, displacement=displacement))
        assert disk.block.section_bytes_at(final, address, len(wanted)) == wanted
        rows.append(dict(path=path, object_sha256=digest, text_base=address,
            text_bytes=len(wanted), original_text_sha256=sha(text['data']),
            loaded_text_sha256=sha(wanted), exports={name: final['symbols'][name]['value'] for name in exports},
            relocations=relocations))
    assert len(rows) == 6 and sum(len(row['relocations']) for row in rows) == 11
    return rows


def linked_binding(built, linked, image, *, _v2):
    """Delegate the exact original 58-object proof, then bind all six additions."""
    _v2.require_qualified('disk_init_vm_runtime_build_support', built)
    previous = _v2.bind_child('disk_init_memory_build_support', built['base_runtime_native'], linked, image)
    caller = Path(built['vm_frame']['native']['path']).read_bytes()
    observed = vm_contract.inspect_object(caller, imports=frame_owner.IMPORTS, exports=frame_owner.EXPORTS)
    assert observed == built['vm_frame']['native']['contract']
    metadata = object_elf(caller)['sections'][vm_contract.SECTION]['data']
    images, added = [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits']
        assert final['sections'][vm_contract.SECTION]['data'] == metadata
        assert final['sections'][vm_contract.SECTION]['flags'] == 0
        additions = _added_text_binding(built, final)
        added.append(additions)
        images.append({**retained, 'native': retained['native'] + additions})
    assert added[0] == added[1]
    assert [entry['bits'] for entry in images] == [64, 32]
    assert all(len(entry['native']) == 64 for entry in images)
    caller_binding = vm_contract.linked_binding(caller, linked,
        imports=frame_owner.IMPORTS, exports=frame_owner.EXPORTS)
    result = dict(previous)
    result.update(images=images, base_runtime_binding=previous,
        base_native_object_count=58, new_native_object_count=6, total_native_object_count=64,
        original_58_native_objects_unchanged=True, complete_six_new_native_texts_bound=True,
        vm_frame_binding=caller_binding, vm_frame_metadata=dict(section=vm_contract.SECTION,
            magic=vm_contract.MAGIC.decode(), contract=vm_contract.CONTRACT,
            bytes=len(metadata), sha256=sha(metadata), identical_in_both_images=True,
            ordinary_abi_not_substituted=True),
        ordinary_vm_import_bindings=built['ordinary_vm_import_bindings'],
        independently_admitted_vm_model_objects=2, independently_admitted_vm_ownership_objects=1,
        separately_bound_privilege_objects=16, separately_bound_vm_callers=1,
        unified_mixed_profile_gate_claimed=False, mixed_profile_prelink_claimed=False)
    return result


def link_native(output, observer, linker, built):
    """Link only sealed original and added objects, then reread both ELF forms."""
    verify_build(built)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'], built['object_sha256']) as native:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked,
            *boot['paths'], *native['paths']], pass_fds=boot['descriptors'] + native['descriptors'])
        verify_originals([observer], boot['payloads'])
        verify_originals(built['object_paths'], native['payloads'])
        sealing = dict(objects=64, object_sha256=native['sha256'], seals=native['seals'],
                       observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id,
        linker=linker_id, sealed_inputs=sealing, executable_binding=proof,
        image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
