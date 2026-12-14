#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve the complete runtime98 inventory and append the actual TLS graph.

This structural mixed-contract link is independent of ordinary prelink
admission. No linked image is loaded or executed by this module.
"""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS runtime native custody requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_callback_finish_runtime_build_support as base
import disk_init_tls_dispatch_build_support as caller_support
import x86_tls_snapshot_build_support as snapshot_support
import x86_tls_set_commit_build_support as set_support
import disk_init_arch_prctl_plan_build_support as plan_support
import disk_init_usercopy_transfer_build_support as transfer_support
import disk_init_bootcall_image_binding as composition
import disk_init_tls_dispatch_binding as callback_binding
from hia_link_views_support import abi_records

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
SCHEMA = 'heptakernel.disk-init-tls-dispatch-runtime-native-build.v1'
NEW_EXPORTS = dict(tls_owner_start='native_disk_init_tls_owner_start',
    tls_owner_enter='native_disk_init_tls_owner_enter',
    tls_dispatch='native_disk_init_tls_dispatch', tls_complete='native_disk_init_tls_complete',
    tls_snapshot=snapshot_support.EXPORT, tls_set_commit=set_support.EXPORT,
    tls_arch_prctl_plan='native_disk_init_arch_prctl_plan',
    tls_arch_prctl_validate='native_disk_init_arch_prctl_validate')
assert not set(NEW_EXPORTS) & set(base.EXPORTS)
EXPORTS = {**base.EXPORTS, **NEW_EXPORTS}
NEW_OBJECT_ORDER = ('caller', 'snapshot', 'set_commit', 'arch_prctl')
PROVIDER_OBJECT_HASHES = dict(
    snapshot='5f64b0c3d229a35bcdf570f6c0234451af0b9ebea0cf318dea1819b35acb1eb1',
    set_commit='5003864fe6c4543e10da670a7b4826e27715aa6dc7ca2a0934336ab3c4d0b75a')
NEW_SECTIONS = ('.hia.tcabi', '.hia.kbuf', '.hia.ktls')


def own_source_paths():
    return {Path(__file__).resolve(), *callback_binding.source_paths(),
        *composition.source_paths(), ROOT / 'docs/native-disk-init-tls-runtime-native.md'}


def source_paths():
    return sorted(set(base.source_paths()) | set(caller_support.source_paths()) |
        set(snapshot_support.source_paths()) | set(set_support.source_paths()) |
        set(plan_support.source_paths()) | set(transfer_support.source_paths()) | own_source_paths())


def definitions(path):
    raw = Path(path).read_bytes()
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    parsed = object_elf(raw)
    text = parsed['sections']['.text']
    exports = {name: row for name, row in parsed['symbols'].items()
               if row['info'] == 18 and row['section'] == text['index']}
    assert exports and all(row['other'] == 0 for row in exports.values())
    return raw, parsed, exports


def added_rows(parts):
    return [
        dict(path=parts['caller']['caller']['path'],
             object_sha256=parts['caller']['caller']['object_sha256']),
        dict(path=parts['snapshot']['caller']['object']['path'],
             object_sha256=parts['snapshot']['caller']['object']['sha256']),
        dict(path=parts['set_commit']['caller']['object']['path'],
             object_sha256=parts['set_commit']['caller']['object']['sha256']),
        dict(path=parts['arch_prctl']['caller']['path'],
             object_sha256=parts['arch_prctl']['caller']['object_sha256'])]


def metadata_inventory(paths, hashes):
    """Bind every nonallocated HIA document in exact object link order."""
    assert len(paths) == len(hashes) == len(set(paths))
    sections = {}
    for ordinal, (path, digest) in enumerate(zip(paths, hashes, strict=True)):
        raw, parsed, _ = definitions(path)
        assert sha(raw) == digest
        for name, section in parsed['sections'].items():
            if not name.startswith('.hia.'):
                continue
            assert section['type'] == 1 and section['flags'] == 0
            assert section['alignment'] == 8 and section['size'] == len(section['data'])
            assert section['size'] > 0 and section['size'] % 8 == 0
            sections.setdefault(name, []).append(dict(ordinal=ordinal, path=str(Path(path).resolve()),
                object_sha256=digest, bytes=section['size'], sha256=sha(section['data'])))
    assert all(len(sections[name]) == 1 for name in NEW_SECTIONS)
    return dict(schema='heptakernel.disk-init-tls-all-metadata-inventory.v1',
        native_objects=[dict(path=str(Path(path).resolve()), object_sha256=digest)
            for path, digest in zip(paths, hashes, strict=True)], sections=sections,
        all_original_metadata_documents_retained=True, alignment_padding_bytes=0,
        ordinary_gate_qualification=False)


def component_sources(parts):
    result = {}
    for name, part in parts.items():
        for relative, receipt in part['source_inputs'].items():
            row = receipt['original'] if name in ('snapshot', 'set_commit') else receipt
            path = str(ROOT / relative)
            assert path not in result or result[path] == row
            result[path] = row
    return result


def resolve_original(original, symbol):
    selected = []
    for path, digest in zip(original['object_paths'], original['object_sha256'], strict=True):
        raw, parsed, exports = definitions(path)
        assert sha(raw) == digest
        if symbol in exports:
            selected.append(dict(path=path, object_sha256=digest))
    assert len(selected) == 1, ('original import provider must be unique', symbol, selected)
    return selected[0]


def import_bindings(parts, original):
    """Separate exact typed contracts from original six-scalar copy transport."""
    caller = parts['caller']['caller']
    _, _, inspected = caller_support.inspect_caller(caller)
    expected = {row['name']: row for row in inspected['records'] if row['kind'] == 1}
    assert set(expected) == set(caller_support.IMPORTS)
    old_plan = resolve_original(original, 'native_disk_init_usercopy_plan')
    old_transfer = resolve_original(original, 'native_disk_init_usercopy')
    originals = dict(usercopy_plan=old_plan, usercopy_transfer=old_transfer)
    ordinary = abi_records(Path(parts['arch_prctl']['caller']['path']))
    ordinary += abi_records(Path(old_plan['path']))
    ordinary_binding = caller_support.contract.bind_ordinary_providers(inspected, ordinary)
    assert {row['name'] for row in ordinary_binding} == {
        'native_disk_init_arch_prctl_plan', 'native_disk_init_arch_prctl_validate',
        'native_disk_init_usercopy_plan'}
    privileged = []
    for key, support in (('snapshot', snapshot_support), ('set_commit', set_support)):
        raw = Path(parts[key]['caller']['object']['path']).read_bytes()
        assert sha(raw) == PROVIDER_OBJECT_HASHES[key]
        contract = support.contract.inspect_object(raw, exports=support.EXPORTS)
        assert len(contract['records']) == 1 and not contract['relocations']
        record = contract['records'][0]
        target = expected[record['name']]
        for field in ('parameters', 'result', 'effects', 'register_words'):
            assert target[field] == record[field], (record['name'], field)
        privileged.append(dict(name=record['name'], caller_contract=9,
            provider_contract=contract['contract'], provider_section=contract['metadata_section'],
            provider_object=identity(parts[key]['caller']['object']['path']),
            signature={field: record[field] for field in ('parameters', 'result', 'effects', 'register_words')},
            whole_original_object_required=True))
    transfer = transfer_support.source_binding()
    assert transfer_support.EXPORT == 'native_disk_init_usercopy'
    contract = transfer['contract']
    assert contract['root_bytes'] == [192, 65600, 4096] and contract['effect_mask'] == 30
    assert contract['native_export'] == 'f0' and contract['linked_export'] == transfer_support.EXPORT
    assert contract['root_alignments'] == [8, 4096, 4]
    target = expected[transfer_support.EXPORT]
    assert (target['parameters'], target['result'], target['effects'],
            target['register_words']) == ([6, 6, 7], 1, 30, 6)
    raw, parsed, exported = definitions(old_transfer['path'])
    assert set(exported) == {transfer_support.EXPORT}
    assert not any(name.startswith('.hia.') for name in parsed['sections'])
    assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
    privileged.append(dict(name=transfer_support.EXPORT, caller_contract=9,
        provider_contract=None, original_source_binding=transfer,
        provider_object=identity(old_transfer['path']),
        source_six_scalar_parameters=contract['argument'],
        root_bytes=[192, 65600, 4096], root_alignments=[8, 4096, 4],
        typed_signature_is_mechanical_transport=True,
        new_provider_metadata_fabricated=False, unchanged_original_runtime98_object=True))
    assert len(privileged) == 3
    return dict(ordinary=ordinary_binding, privileged=privileged,
        reused_original_objects=originals, caller_contract=9,
        exact_import_count=6, exact_external_call_sites=7,
        actual_physical_ownership_proved=False, mixed_native_prelink_gate=False)


def verify_components(parts, paths, original):
    assert set(parts) == set(paths) == set(NEW_OBJECT_ORDER)
    caller_support.verify(parts['caller'])
    assert snapshot_support.verify(paths['snapshot']) == parts['snapshot']
    assert set_support.verify(paths['set_commit']) == parts['set_commit']
    plan_support.verify(parts['arch_prctl'])
    for name, path in paths.items():
        assert json.loads(Path(path).read_bytes()) == parts[name]
    assert parts['caller']['native_object_count'] == 1
    for name in ('snapshot', 'set_commit'):
        assert parts[name]['subject_objects'] == 1 and parts[name]['imports'] == 0
        assert parts[name]['caller']['object']['sha256'] == PROVIDER_OBJECT_HASHES[name]
    gate = parts['arch_prctl']['graph']['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity']) == (1, 2, 0, 24)
    rows = added_rows(parts)
    assert len({row['path'] for row in rows}) == 4
    assert not {row['path'] for row in rows} & set(original['object_paths'])
    for row in rows:
        assert sha(Path(row['path']).read_bytes()) == row['object_sha256']
    return import_bindings(parts, original)


def build(output, args):
    """Build all old objects, then the exact four added objects, without calls."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        original = base.build(output / 'callback-finish-runtime', args)
        assert original['linked_object_count'] == 98
        parts = {}
        parts['caller'] = caller_support.build(output / 'caller',
            tlscall_compiler_dir=args.tlscall_compiler_dir)
        parts['snapshot'] = snapshot_support.build(output / 'snapshot',
            compiler=args.kernel_buffer_compiler)
        parts['set_commit'] = set_support.build(output / 'set-commit',
            compiler_report=args.kernel_tls_compiler_report)
        parts['arch_prctl'] = plan_support.build(output / 'arch-prctl-plan',
            core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir)
        reports = dict(caller=str(output / 'caller/report.json'),
            snapshot=str(output / 'snapshot/report.json'),
            set_commit=str(output / 'set-commit/report.json'),
            arch_prctl=str(output / 'arch-prctl-plan/report.json'))
        imports = verify_components(parts, reports, original)
        added = added_rows(parts)
        paths = original['object_paths'] + [row['path'] for row in added]
        hashes = original['object_sha256'] + [row['object_sha256'] for row in added]
        assert len(paths) == len(set(paths)) == 102
        sources = dict(original['source_inputs'])
        extra = component_sources(parts)
        extra.update({str(path): identity(path) for path in source_paths()})
        for name, row in extra.items():
            assert name not in sources or sources[name] == row
            sources[name] = row
        for name, row in sources.items():
            raw = Path(name).read_bytes()
            assert sha(raw) == row['sha256']
            target = output / 'inputs' / Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        for part in (parts['snapshot'], parts['set_commit'], parts['arch_prctl']):
            for name, row in part['tools'].items():
                if name in original['tools']:
                    assert original['tools'][name] == row
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            tls_predecessor_storage='sha256-bound-json-report',
            preserved_callback_finish_runtime_report=identity(output / 'callback-finish-runtime/report.json'),
            tls_components=parts, tls_component_reports={name: identity(path) for name, path in reports.items()},
            tls_import_binding=imports, tls_callback_source_binding=callback_binding.source_binding(),
            source_inputs=sources, exports=EXPORTS, object_paths=paths, object_sha256=hashes,
            bootcall_image_inventory=composition.inventory(paths, hashes,
                original['bootcall_image_inventory']['bootcall_objects']),
            tls_all_metadata_inventory=metadata_inventory(paths, hashes),
            base_native_object_count=98, new_native_object_count=4, linked_object_count=102,
            new_object_paths=[row['path'] for row in added],
            new_object_sha256=[row['object_sha256'] for row in added],
            ordinary_graph_sizes=original['ordinary_graph_sizes'] + [1],
            tls_existing_objects_unchanged=98, tls_new_object_order=list(NEW_OBJECT_ORDER),
            tls_old_provider_objects_changed=0, tls_new_bootcall_objects=0,
            tls_actual_provider_objects_preserved=True, tls_actual_usercopy_objects_reused=True,
            tls_subject_object_compiles=8, tls_new_ordinary_graph_sizes=[1],
            tls_complete_graph_is_ordinary=False, tls_mixed_prelink_gate_qualified=False,
            tls_new_top_level_call_sites=3, tls_expected_top_level_call_sites=30,
            tls_subject_calls=0, tls_privileged_calls=0, tls_guest_boots=0,
            tls_runtime_qualified=False, tls_default158_qualified=False,
            tls_whole_image_stack_proof=False, tls_current_task_authority_proved=False,
            tls_unknown_arch_prctl_options_compatibility='HOLD')
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def read_preserved_runtime(built):
    assert built['tls_predecessor_storage'] == 'sha256-bound-json-report'
    receipt = built['preserved_callback_finish_runtime_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'callback-finish-runtime/report.json').resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    original = json.loads(raw)
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 98
    return original


def verify_build(built):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original = read_preserved_runtime(built)
    base.verify_build(original)
    reports = built['tls_component_reports']
    assert set(reports) == set(NEW_OBJECT_ORDER)
    expected_reports = dict(caller='caller', snapshot='snapshot', set_commit='set-commit', arch_prctl='arch-prctl-plan')
    for name, receipt in reports.items():
        assert Path(receipt['path']).resolve() == (Path(built['output']) / expected_reports[name] / 'report.json').resolve()
        assert identity(receipt['path']) == receipt
    parts = built['tls_components']
    imports = verify_components(parts, {name: row['path'] for name, row in reports.items()}, original)
    assert imports == built['tls_import_binding']
    assert built['tls_callback_source_binding'] == callback_binding.source_binding()
    added = added_rows(parts)
    assert built['object_paths'] == original['object_paths'] + [row['path'] for row in added]
    assert built['object_sha256'] == original['object_sha256'] + [row['object_sha256'] for row in added]
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 102
    assert (built['base_native_object_count'], built['new_native_object_count']) == (98, 4)
    assert built['new_object_paths'] == [row['path'] for row in added]
    assert built['new_object_sha256'] == [row['object_sha256'] for row in added]
    assert built['tls_new_object_order'] == list(NEW_OBJECT_ORDER)
    assert built['exports'] == EXPORTS
    assert built['ordinary_graph_sizes'] == original['ordinary_graph_sizes'] + [1]
    assert built['tls_new_ordinary_graph_sizes'] == [1]
    assert built['tls_subject_object_compiles'] == 8
    assert (built['tls_existing_objects_unchanged'], built['tls_old_provider_objects_changed'],
            built['tls_new_bootcall_objects']) == (98, 0, 0)
    assert (built['tls_new_top_level_call_sites'], built['tls_expected_top_level_call_sites']) == (3, 30)
    assert built['tls_actual_provider_objects_preserved'] is True
    assert built['tls_actual_usercopy_objects_reused'] is True
    for name in ('tls_complete_graph_is_ordinary', 'tls_mixed_prelink_gate_qualified',
            'tls_runtime_qualified', 'tls_default158_qualified',
            'tls_whole_image_stack_proof', 'tls_current_task_authority_proved'):
        assert built[name] is False
    assert built['tls_subject_calls'] == built['tls_privileged_calls'] == built['tls_guest_boots'] == 0
    assert built['tls_unknown_arch_prctl_options_compatibility'] == 'HOLD'
    sources = dict(original['source_inputs'])
    extra = component_sources(parts)
    extra.update({str(path): identity(path) for path in source_paths()})
    for name, row in extra.items():
        assert name not in sources or sources[name] == row
        sources[name] = row
    assert built['source_inputs'] == sources
    for name, row in sources.items():
        assert identity(name) == row
        copy = Path(built['output']) / 'inputs' / Path(name).relative_to(ROOT)
        assert copy.read_bytes() == Path(name).read_bytes()
        assert sha(copy.read_bytes()) == row['sha256']
    assert built['bootcall_image_inventory'] == composition.inventory(
        built['object_paths'], built['object_sha256'], original['bootcall_image_inventory']['bootcall_objects'])
    assert built['tls_all_metadata_inventory'] == metadata_inventory(built['object_paths'], built['object_sha256'])
    replaced = {'schema', 'output', 'source_inputs', 'exports', 'object_paths', 'object_sha256',
        'linked_object_count', 'ordinary_graph_sizes', 'base_native_object_count',
        'new_native_object_count', 'new_object_paths', 'new_object_sha256', 'bootcall_image_inventory'}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def image_inventory(built, bootcall_objects=None):
    selected = built['bootcall_image_inventory'] if bootcall_objects is None else bootcall_objects
    composition.verify_inventory(selected)
    prefix = [dict(path=path, object_sha256=digest) for path, digest in
              zip(built['object_paths'], built['object_sha256'], strict=True)]
    assert selected['native_objects'][:len(prefix)] == prefix
    retained = built['bootcall_image_inventory']['bootcall_objects']
    assert selected['bootcall_objects'][:len(retained)] == retained
    if bootcall_objects is None:
        assert selected == built['bootcall_image_inventory']
        assert selected['native_objects'] == prefix
    return selected


def bind_all_metadata(built, final):
    """Every original and added metadata byte, with no section substitution."""
    inventory = metadata_inventory(built['object_paths'], built['object_sha256'])
    assert inventory == built['tls_all_metadata_inventory']
    assert {name for name in final['sections'] if name.startswith('.hia.')} == set(inventory['sections'])
    result = {}
    for name, rows in inventory['sections'].items():
        data = bytearray()
        for row in rows:
            raw = Path(row['path']).read_bytes()
            assert sha(raw) == row['object_sha256']
            section = object_elf(raw)['sections'][name]
            assert len(section['data']) == row['bytes'] and sha(section['data']) == row['sha256']
            data.extend(section['data'])
        section = final['sections'][name]
        assert section['type'] == 1 and section['flags'] == 0 and section['alignment'] == 8
        assert section['data'] == data and section['size'] == len(data)
        result[name] = dict(bytes=len(data), sha256=sha(data), documents=len(rows),
                            ordered_original_objects=rows)
    return result


def bind_added_text(path, digest, final, *, expected_exports, metadata_section):
    raw, parsed, exports = definitions(path)
    assert sha(raw) == digest and set(exports) == set(expected_exports)
    text = parsed['sections']['.text']['data']
    bases = set()
    for name, symbol in exports.items():
        observed = final['symbols'][name]
        assert (observed['info'], observed['other'], observed['section'], observed['size']) == (
            symbol['info'], symbol['other'], final['sections']['.text']['index'], symbol['size'])
        bases.add(observed['value'] - symbol['value'])
    assert len(bases) == 1
    address = bases.pop()
    expected = bytearray(text)
    rel = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
    assert rel['size'] % 24 == 0
    assert all(not section['size'] or name == '.rela.text'
               for name, section in parsed['sections'].items() if section['type'] in (4, 9))
    relocations = []
    for at in range(0, rel['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', rel['data'], at)
        assert info & 0xffffffff == 4 and addend == -4
        assert 1 <= offset and offset + 4 <= len(expected)
        assert expected[offset - 1:offset + 4] == b'\xe8' + bytes(4)
        imported = parsed['records'][info >> 32]
        assert imported['section'] == 0 and imported['info'] == 18
        name = imported['name']
        symbol = final['symbols'][name]
        assert symbol['info'] == 18 and symbol['other'] == 0
        assert symbol['section'] == final['sections']['.text']['index']
        displacement = symbol['value'] + addend - address - offset
        assert -(1 << 31) <= displacement < (1 << 31)
        struct.pack_into('<i', expected, offset, displacement)
        relocations.append(dict(offset=offset, target=name, address=symbol['value'], addend=addend))
    assert disk.block.section_bytes_at(final, address, len(expected)) == expected
    metadata = parsed['sections'][metadata_section]['data']
    return dict(path=str(Path(path).resolve()), object_sha256=sha(raw),
        text_base=address, text_bytes=len(text), original_text_sha256=sha(text),
        loaded_text_sha256=sha(expected),
        exports={name: final['symbols'][name]['value'] for name in exports},
        relocations=relocations, metadata_section=metadata_section,
        complete_original_metadata_bytes=len(metadata), complete_original_metadata_sha256=sha(metadata),
        all_original_instruction_bytes_preserved_except_declared_calls=True,
        original_whole_object_retained=True)


def linked_binding(built, linked, image, bootcall_objects=None):
    verify_build(built)
    selected = image_inventory(built, bootcall_objects)
    previous = base.linked_binding(read_preserved_runtime(built), linked, image,
                                   bootcall_objects=selected)
    assert previous['total_native_object_count'] == 98
    parts = built['tls_components']
    # The original strict-single observers retain their exact ELF64 contract.
    caller_support.linked_binding(parts['caller']['caller'], linked)
    snapshot_support.contract.linked_binding(
        Path(parts['snapshot']['caller']['object']['path']).read_bytes(), linked,
        exports=snapshot_support.EXPORTS)
    set_support.contract.linked_binding(
        Path(parts['set_commit']['caller']['object']['path']).read_bytes(), linked,
        exports=set_support.EXPORTS)
    expected_sets = (set(caller_support.EXPORTS), {snapshot_support.EXPORT},
                     {set_support.EXPORT}, set(plan_support.EXPORTS))
    metadata_sections = (*NEW_SECTIONS, '.hia.abi')
    additions = added_rows(parts)
    images, graphs, documents, edges = [], [], [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits']
        assert not any(section['size'] for section in final['sections'].values() if section['type'] in (4, 9))
        rows = [bind_added_text(row['path'], row['object_sha256'], final,
                    expected_exports=exports, metadata_section=section)
                for row, exports, section in zip(additions, expected_sets, metadata_sections, strict=True)]
        all_rows = retained['native'] + rows
        assert len(all_rows) == 102
        spans = sorted((row['text_base'], row['text_base'] + row['text_bytes']) for row in all_rows)
        assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
        export_rows = {}
        for row in all_rows:
            for name, value in row['exports'].items():
                assert name not in export_rows
                export_rows[name] = (row, value)
        exact_edges = []
        for relocation in rows[0]['relocations']:
            name = relocation['target']
            provider, address = export_rows[name]
            assert relocation['address'] == address == final['symbols'][name]['value']
            assert provider['text_base'] <= address < provider['text_base'] + provider['text_bytes']
            if name == snapshot_support.EXPORT:
                expected_path = parts['snapshot']['caller']['object']['path']
            elif name == set_support.EXPORT:
                expected_path = parts['set_commit']['caller']['object']['path']
            elif name in plan_support.EXPORTS:
                expected_path = parts['arch_prctl']['caller']['path']
            elif name == 'native_disk_init_usercopy_plan':
                expected_path = built['tls_import_binding']['reused_original_objects']['usercopy_plan']['path']
            else:
                assert name == 'native_disk_init_usercopy'
                expected_path = built['tls_import_binding']['reused_original_objects']['usercopy_transfer']['path']
            assert Path(provider['path']).resolve() == Path(expected_path).resolve()
            exact_edges.append(dict(relocation, provider_object=identity(expected_path),
                                    provider_text_base=provider['text_base'],
                                    provider_text_bytes=provider['text_bytes']))
        assert len(exact_edges) == 7 and {row['target'] for row in exact_edges} == set(caller_support.IMPORTS)
        graphs.append(rows)
        documents.append(bind_all_metadata(built, final))
        edges.append(exact_edges)
        images.append({**retained, 'native': all_rows})
    assert graphs[0] == graphs[1] and documents[0] == documents[1] and edges[0] == edges[1]
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return dict(previous, images=images, base_native_object_count=98,
        new_native_object_count=4, total_native_object_count=102,
        tls_existing_objects_unchanged=98, tls_complete_added_native_text_bound=True,
        tls_added_native_rows=graphs[0], tls_all_metadata_binding=documents[0],
        tls_exact_import_edges=edges[0], tls_import_signatures=built['tls_import_binding'],
        tls_single_original_snapshot_and_set_sections=True,
        tls_metadata_preserved_in_both_images=True,
        tls_raw_transfer_signature_is_original_six_scalar_transport=True,
        tls_mixed_prelink_gate_qualified=False, tls_current_task_authority_proved=False,
        tls_runtime_qualified=False, tls_guest_boots=0, tls_default158_qualified=False)


def link_native(output, observer, linker, built):
    verify_build(built)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    observer, linker = Path(observer).resolve(), Path(linker).resolve()
    observer_id, linker_id = identity(observer), identity(linker)
    linked, image = output / 'guest.elf', output / 'guest32.elf'
    assert not linked.exists() and not image.exists()
    with sealed_objects([observer], [observer_id['sha256']]) as boot, \
            sealed_objects(built['object_paths'], built['object_sha256']) as objects:
        _run(output, 'link', [built['tools']['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', linker, '-o', linked, *boot['paths'], *objects['paths']],
            pass_fds=boot['descriptors'] + objects['descriptors'])
        verify_originals([observer], boot['payloads'])
        verify_originals(built['object_paths'], objects['payloads'])
        sealing = dict(objects=102, object_sha256=objects['sha256'], seals=objects['seals'],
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


def mixed_gate_inventory(built):
    """Select all seven original objects; the raw reference is never caller-supplied."""
    verify_build(built)
    original = read_preserved_runtime(built)
    parts = built['tls_components']
    old = built['tls_import_binding']['reused_original_objects']
    added = added_rows(parts)
    roles = dict(caller=added[0], snapshot=added[1], set_commit=added[2], arch_prctl=added[3],
        usercopy_plan=old['usercopy_plan'],
        anon_ownership=resolve_original(original, 'native_disk_init_anon_ownership'),
        raw_usercopy=old['usercopy_transfer'])
    assert len({row['path'] for row in roles.values()}) == 7
    identities = {name: identity(row['path']) for name, row in roles.items()}
    assert all(identities[name]['sha256'] == row['object_sha256'] for name, row in roles.items())
    records = dict(caller=caller_support.inspect_caller(parts['caller']['caller'])[2]['records'])
    for name, support in (('snapshot', snapshot_support), ('set_commit', set_support)):
        raw = Path(roles[name]['path']).read_bytes()
        records[name] = support.contract.inspect_object(raw, exports=support.EXPORTS)['records']
    for name in ('arch_prctl', 'usercopy_plan', 'anon_ownership'):
        records[name] = abi_records(Path(roles[name]['path']))
    assert {name: len(rows) for name, rows in records.items()} == dict(
        caller=10, snapshot=1, set_commit=1, arch_prctl=2, usercopy_plan=2, anon_ownership=1)
    owner = records['anon_ownership'][0]
    expected = dict(kind=2, name='native_disk_init_anon_ownership',
        parameters=[6, 6, 6], result=1, effects=10, register_words=6, calls=0, contract=1)
    assert {name: owner[name] for name in expected} == expected
    plan_records = records['usercopy_plan']
    assert {row['name'] for row in plan_records} == {
        'native_disk_init_usercopy_plan', 'native_disk_init_anon_ownership'}
    imported = next(row for row in plan_records if row['kind'] == 1)
    assert imported['name'] == owner['name'] and imported['calls'] == 1
    for field in ('parameters', 'result', 'effects', 'register_words', 'contract'):
        assert imported[field] == owner[field]
    counts = {}
    for name, row in roles.items():
        raw, parsed, exported = definitions(row['path'])
        assert sha(raw) == row['object_sha256']
        relocation = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
        assert relocation['size'] % 24 == 0
        counts[name] = relocation['size'] // 24
        if name == 'raw_usercopy':
            assert set(exported) == {'native_disk_init_usercopy'}
            assert not any(section.startswith('.hia.') for section in parsed['sections'])
    assert counts == dict(caller=7, snapshot=0, set_commit=0, arch_prctl=0,
                          usercopy_plan=1, anon_ownership=0, raw_usercopy=0)
    index = original['object_paths'].index(old['usercopy_transfer']['path'])
    assert original['object_sha256'][index] == old['usercopy_transfer']['object_sha256']
    reference = dict(object=identity(original['object_paths'][index]),
        original_native_report=built['preserved_callback_finish_runtime_report'],
        original_object_index=index, original_native_schema=base.SCHEMA,
        original_native_object_count=98, complete_original_build_verification_required=True,
        original_source_binding=transfer_support.source_binding(),
        caller_supplied_reference_allowed=False, actual_runtime_guest_qualification_inferred=False)
    assert reference['object'] == identities['raw_usercopy']
    for name, row in identities.items():
        assert identity(row['path']) == row
    return dict(schema='heptakernel.disk-init-tls-mixed-gate-inputs.v1',
        role_order=list(roles), objects=identities, typed_records=records,
        typed_record_count=sum(map(len, records.values())), raw_leaf_records_fabricated=0,
        external_relocation_counts=counts, external_relocations=sum(counts.values()),
        object_count=7, original_raw_reference=reference,
        input_object_bytes_unchanged=True, ordinary_metadata_projection=False,
        native_gate_executed=False, native_gate_pass=False,
        full_runtime_qualified=False, guest_executions=0)
