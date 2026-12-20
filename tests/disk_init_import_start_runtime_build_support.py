#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add one compact import coordinator to the unchanged 100-object inventory."""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start runtime qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_boot_observe_runtime_build_support as base
import disk_init_import_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall
import disk_init_ordinary_runtime_binding as ordinary_metadata

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
native_metadata_offset = base.native_metadata_offset
SOURCE, ABI, EXPORT = component.SOURCE, component.ABI, component.EXPORT
PREPARE, IMPORT = component.PREPARE, component.IMPORT
EXPORTS = {**base.EXPORTS, 'import_start': EXPORT}
SCHEMA = 'heptakernel.disk-init-import-start-runtime-native-build.v1'
RUNTIME_ABI = ROOT / 'compatibility/disk-init-import-start-runtime-abi.json'


def own_source_paths():
    return bootcall.source_paths() | ordinary_metadata.source_paths() | {
        Path(__file__).resolve(), RUNTIME_ABI, ROOT / 'docs/native-disk-init-import-start-runtime.md',
        ROOT / 'tools/build_disk_init_import_start_native.py',
        ROOT / 'tests/test_disk_init_import_start_provider_custody.py',
        ROOT / 'tests/fixtures/disk_init_import_start_provider_schema_r3.json',
        ROOT / 'tests/test_disk_init_ordinary_runtime_binding.py'}


def source_paths():
    return sorted(set(base.source_paths()) | set(component.source_paths()) | own_source_paths())


def component_sources(part):
    return {str(ROOT / name): row for name, row in part['source_inputs'].items()}


def integration_binding():
    contract = json.loads(RUNTIME_ABI.read_bytes())
    expected = dict(schema='heptakernel.disk-init-import-start-runtime-abi.v2',
        component_abi='compatibility/disk-init-import-start-abi.json',
        component_source_sha256='fa07c3c594c202542c5b0df749135027f0569d2492486984d6fbb116e35b6379',
        original_component_contract_unchanged=True, preserved_native_objects=100,
        added_native_objects=1, total_native_objects=101,
        original_provider_exports=[PREPARE, IMPORT], original_provider_objects_shared=True,
        original_provider_compiler_profiles=['disjoint', 'subviews'],
        caller_compiler_profile='compact', additional_compiler_profiles=1,
        ordinary_closed_graph=dict(objects=3, abi_records=5, relocations=2,
            exports=3, native_gate_capacity=24, metadata_bytes=1696),
        additional_ordinary_metadata_bytes=992,
        bootcall_metadata=dict(blocks=3, bytes=2656, records=8, external_calls=5),
        stack_capacity_bytes=65536, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        all_component_export_stacks_required=True, full_runtime_stack_proof_required=True,
        production_assembly_call_sites=33, replaced_assembly_provider_calls=2,
        added_assembly_coordinator_calls=1, control_root_bytes=619,
        runtime_prefix_bytes=512, request_copy_bytes=107,
        request_copy_is_explicit_new_authority=True, original_storage_section_offsets_preserved=True,
        data_and_bss_root_absolute_addresses_required_unchanged=True,
        readonly_root_absolute_addresses_preserved=False, readonly_roots_bound_at_actual_linked_addresses=True,
        physical_root_binding_required=True, production_transport_binding_required=True,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    assert contract == expected
    binding = component.source_binding()
    assert binding['source']['sha256'] == contract['component_source_sha256']
    assert binding['contract']['exact_root_bytes'] == [4194304, 619, 9024]
    assert binding['contract']['closed_graph'] == dict(objects=3, abi_records=5,
        rel32_calls=2, exports=3, native_gate_capacity=24, metadata_bytes=1696)
    return dict(contract=contract, contract_file=identity(RUNTIME_ABI),
        component_source=binding['source'], component_abi=binding['abi'],
        assembly_and_physical_binding_still_required=True, runtime_qualified=False)


def retained_provider_rows(original):
    # The 100-object report retains the disk-exec report by identity; it does
    # not copy that report's ordinary provider dictionary to its top level.
    # Both build() and verify_build() first run the unchanged predecessor
    # verifier, including its complete disk-exec/provider qualification.
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 100
    receipt = original['baseline_report']
    path = Path(receipt['path']).resolve()
    assert path.is_relative_to(Path(original['output']).resolve())
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    baseline = json.loads(raw)
    assert baseline['schema'] == 'heptakernel.ext2-vfs-disk-exec-native-build.v1'
    assert baseline['status'] == 'COMPILED'
    assert path == (Path(baseline['output']) / 'report.json').resolve()
    assert len(baseline['object_paths']) == len(baseline['object_sha256']) == baseline['linked_object_count'] == 38
    assert baseline['exports']['importer'] == original['exports']['importer'] == IMPORT
    importer = baseline['ordinary']['importer']
    for saved in (baseline, original):
        assert saved['object_paths'].count(importer['path']) == 1
        index = saved['object_paths'].index(importer['path'])
        assert saved['object_sha256'][index] == importer['object_sha256']
    assert baseline['object_paths'].index(importer['path']) == original['object_paths'].index(importer['path'])
    return {PREPARE: original['import_prepare']['caller'], IMPORT: importer}


def verify_coordinator(part, original):
    assert original['schema'] == base.SCHEMA and original['linked_object_count'] == 100
    component.verify(part)
    binding = integration_binding()
    assert part['binding']['source'] == binding['component_source']
    assert part['binding']['abi'] == binding['component_abi']
    assert original['exports']['import_prepare'] == PREPARE
    assert original['exports']['importer'] == IMPORT
    for name in ('core', 'disjoint', 'subviews'):
        assert part['compilers'][name] == original['compiler_identities'][name]
    for name in ('disjoint', 'subviews'):
        assert part['compiler_qualifications'][name] == original['toolchains'][name]
    assert 'compact' not in original['compiler_identities'] and len(original['compiler_identities']) == 11
    assert 'compact' not in original['toolchains']
    inventory = dict(zip(original['object_paths'], original['object_sha256'], strict=True))
    assert len(inventory) == len(original['object_paths']) == 100
    caller = part['caller']
    assert caller['path'] not in inventory and caller['object_sha256'] not in original['object_sha256']
    assert '.hia.babi' not in object_elf(Path(caller['path']).read_bytes())['sections']
    assert set(part['providers']) == {PREPARE, IMPORT}
    selected = retained_provider_rows(original)
    for name, profile in ((PREPARE, 'disjoint'), (IMPORT, 'subviews')):
        retained, provider = selected[name], part['providers'][name]
        assert original['object_paths'].count(retained['path']) == 1
        assert original['object_sha256'].count(retained['object_sha256']) == 1
        assert provider['path'] not in inventory
        assert inventory[retained['path']] == retained['object_sha256'] == provider['object_sha256']
        assert Path(retained['path']).read_bytes() == Path(provider['path']).read_bytes()
        source = (ROOT / component.PROVIDER_PINS[name][0]).read_bytes()
        assert Path(retained['path']).with_suffix('.hepta').read_bytes() == source
        assert Path(provider['path']).with_suffix('.hepta').read_bytes() == source
        assert retained['source_sha256'] == provider['source_sha256'] == sha(source)
        assert retained['compiler_sha256'] == provider['compiler_sha256'] == original['compiler_identities'][profile]['sha256']
    assert selected[PREPARE]['path'] != selected[IMPORT]['path']
    ordered = [caller, selected[PREPARE], selected[IMPORT]]
    gate = part['graph']['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (3, 5, 2, 24, 0)
    assert gate['admitted_object_sha256'] == [row['object_sha256'] for row in ordered]
    assert (part['subject_object_compiles'], part['native_gate_calls_with_subject_objects']) == (10, 3)
    assert set(part['stack']['exports']) == set(component.CALL_TARGETS)
    assert part['stack']['fixed_stack_bytes'] == 65536 and part['stack']['all_exports_measured'] is True
    return part


def merged_sources(original, part):
    result = dict(original['source_inputs'])
    additions = component_sources(part)
    for path in own_source_paths():
        name, row = str(path), identity(path)
        assert name not in additions or additions[name] == row
        additions[name] = row
    for name, row in additions.items():
        assert name not in result or result[name] == row
        result[name] = row
    return result


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        original = base.build(output / 'boot-observe-runtime', args)
        part = component.build(output / 'import-start', core_compiler=args.core_compiler,
            disjoint_compiler_dir=args.disjoint_compiler_dir, subviews_compiler_dir=args.subviews_compiler_dir,
            compact_compiler_dir=args.compact_compiler_dir)
        verify_coordinator(part, original)
        sources, caller = merged_sources(original, part), part['caller']
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            import_start_predecessor_storage='sha256-bound-json-report',
            preserved_boot_observe_runtime_report=identity(output / 'boot-observe-runtime/report.json'),
            import_start=part, import_start_report=identity(output / 'import-start/report.json'),
            import_start_integration_binding=integration_binding(), source_inputs=sources, exports=EXPORTS,
            object_paths=original['object_paths'] + [caller['path']],
            object_sha256=original['object_sha256'] + [caller['object_sha256']],
            compiler_identities={**original['compiler_identities'], 'compact': part['compilers']['compact']},
            toolchains={**original['toolchains'], 'compact': part['compiler_qualifications']['compact']},
            base_native_object_count=100, new_native_object_count=1, linked_object_count=101,
            new_object_paths=[caller['path']], new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=original['ordinary_graph_sizes'] + [3],
            import_start_existing_objects_unchanged=100, import_start_added_object_count=1,
            import_start_selected_provider_objects=retained_provider_rows(original),
            import_start_original_providers_shared=True, import_start_complete_component_stack_required=True,
            import_start_additional_compiler_profiles=1, import_start_new_closed_ordinary_graph=True,
            import_start_closed_graph_objects=3, import_start_closed_graph_abi_records=5,
            import_start_closed_graph_relocations=2, import_start_gate_capacity=24,
            import_start_bootcall_metadata_unchanged=True, import_start_bootcall_metadata_bytes=2656,
            import_start_bootcall_metadata_blocks=3, import_start_mixed_native_prelink_gate_claimed=False,
            import_start_runtime_qualified=False)
        for name, row in sources.items():
            target = output / 'inputs' / Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = Path(name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def read_preserved_runtime(built):
    assert built['import_start_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_boot_observe_runtime_native' not in built
    receipt = built['preserved_boot_observe_runtime_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'boot-observe-runtime/report.json').resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    original = json.loads(raw)
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert Path(original['output']).resolve() == path.parent
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 100
    return original


def bootcall_inputs(built):
    assert built['linked_object_count'] == len(built['object_paths']) == len(built['object_sha256']) == 101
    previous = base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.require_extension(previous,
        bootcall.make_inputs(built['object_paths'], built['object_sha256'], previous['callers']))


def verify_build(built):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original, part = read_preserved_runtime(built), built['import_start']
    base.verify_build(original)
    verify_coordinator(part, original)
    receipt, path = built['import_start_report'], Path(built['import_start_report']['path']).resolve()
    assert path == (Path(built['output']) / 'import-start/report.json').resolve()
    assert Path(part['output']).resolve() == path.parent
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw)) and json.loads(raw) == part
    sources = merged_sources(original, part)
    assert built['source_inputs'] == sources
    for name, row in sources.items():
        assert identity(name) == row
        assert sha((Path(built['output']) / 'inputs' / Path(name).relative_to(ROOT)).read_bytes()) == row['sha256']
    caller = part['caller']
    assert built['object_paths'] == original['object_paths'] + [caller['path']]
    assert built['object_sha256'] == original['object_sha256'] + [caller['object_sha256']]
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 101
    assert built['exports'] == EXPORTS
    assert built['ordinary_graph_sizes'] == original['ordinary_graph_sizes'] + [3]
    assert (built['base_native_object_count'], built['new_native_object_count']) == (100, 1)
    assert (built['import_start_existing_objects_unchanged'], built['import_start_added_object_count']) == (100, 1)
    assert built['new_object_paths'] == [caller['path']] and built['new_object_sha256'] == [caller['object_sha256']]
    assert built['compiler_identities'] == {**original['compiler_identities'], 'compact': part['compilers']['compact']}
    assert len(built['compiler_identities']) == 12
    assert built['toolchains'] == {**original['toolchains'], 'compact': part['compiler_qualifications']['compact']}
    assert built['import_start_additional_compiler_profiles'] == 1
    assert built['import_start_integration_binding'] == integration_binding()
    assert built['import_start_selected_provider_objects'] == retained_provider_rows(original)
    for name in ('import_start_original_providers_shared', 'import_start_complete_component_stack_required',
                 'import_start_new_closed_ordinary_graph', 'import_start_bootcall_metadata_unchanged'):
        assert built[name] is True
    assert built['import_start_mixed_native_prelink_gate_claimed'] is built['import_start_runtime_qualified'] is False
    assert (built['import_start_closed_graph_objects'], built['import_start_closed_graph_abi_records'],
        built['import_start_closed_graph_relocations'], built['import_start_gate_capacity']) == (3, 5, 2, 24)
    assert (built['import_start_bootcall_metadata_blocks'], built['import_start_bootcall_metadata_bytes']) == (3, 2656)
    previous, inputs = base.bootcall_inputs(original), bootcall_inputs(built)
    assert len(inputs['object_paths']) == 101 and inputs['callers'] == previous['callers']
    assert [row['path'] for row in inputs['callers']] == built['object_paths'][91:94]
    replaced = {'schema', 'output', 'source_inputs', 'exports', 'object_paths', 'object_sha256',
        'compiler_identities', 'toolchains', 'linked_object_count', 'ordinary_graph_sizes',
        'base_native_object_count', 'new_native_object_count', 'new_object_paths', 'new_object_sha256'}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def import_start_graph_text_binding(built, final):
    """Bind one added caller and both original providers without duplicating them."""
    rows = {EXPORT: built['import_start']['caller'], **built['import_start_selected_provider_objects']}
    result, intervals = {}, []
    for name in component.CALL_TARGETS:
        row = rows[name]
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        parsed = object_elf(raw)
        section = parsed['sections']['.text']
        assert '.hia.babi' not in parsed['sections']
        exports = {n: r for n, r in parsed['symbols'].items() if r['info'] == 18 and r['section'] == section['index']}
        assert set(exports) == {name}
        symbol, original = final['symbols'][name], exports[name]
        assert (symbol['info'], symbol['other'], symbol['size']) == (original['info'], original['other'], original['size'])
        assert symbol['section'] == final['sections']['.text']['index']
        address, wanted, calls = symbol['value'] - original['value'], bytearray(section['data']), []
        relocations = parsed['sections'].get('.rela.text', dict(size=0, data=b''))
        assert relocations['size'] == 24 * len(component.RELOCATION_TARGETS[name])
        assert all(not value['size'] or key == '.rela.text' for key, value in parsed['sections'].items() if value['type'] in (4, 9))
        for at in range(0, relocations['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocations['data'], at)
            assert info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= len(wanted)
            assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
            target = parsed['records'][info >> 32]['name']
            assert target in component.RELOCATION_TARGETS[name]
            destination = final['symbols'][target]
            assert destination['info'] == 18 and destination['other'] == 0
            assert destination['section'] == final['sections']['.text']['index']
            displacement = destination['value'] + addend - address - offset
            assert -(1 << 31) <= displacement < (1 << 31)
            struct.pack_into('<i', wanted, offset, displacement)
            calls.append(dict(offset=offset, target=target, address=destination['value'], displacement=displacement))
        assert [row['target'] for row in calls] == component.RELOCATION_TARGETS[name]
        assert disk.block.section_bytes_at(final, address, len(wanted)) == wanted
        intervals.append((address, address + len(wanted)))
        result[name] = dict(path=row['path'], object_sha256=row['object_sha256'], text_base=address,
            text_bytes=len(wanted), original_text_sha256=sha(section['data']), loaded_text_sha256=sha(wanted),
            exports={name: symbol['value']}, relocations=calls)
    intervals.sort()
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    return result


def _resolved_bootcall_inputs(built, supplied):
    expected = bootcall_inputs(built)
    return expected if supplied is None else bootcall.require_extension(expected, supplied)


def linked_binding(built, linked, image, *, bootcall_inputs=None):
    verify_build(built)
    inputs = _resolved_bootcall_inputs(built, bootcall_inputs)
    previous = base.linked_binding(read_preserved_runtime(built), linked, image, bootcall_inputs=inputs)
    images, graphs, aggregates, ordinary = [], [], [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits'] and len(retained['native']) == 100
        graph = import_start_graph_text_binding(built, final)
        for name in (PREPARE, IMPORT):
            assert [row for row in retained['native'] if name in row['exports']] == [graph[name]]
        row = graph[EXPORT]
        for old in retained['native']:
            assert row['text_base'] + row['text_bytes'] <= old['text_base'] or old['text_base'] + old['text_bytes'] <= row['text_base']
        aggregate = bootcall.bind_image(inputs, final)
        assert aggregate == previous['bootcall_aggregate']
        assert (aggregate['object_inventory_count'], aggregate['contributing_objects'], aggregate['metadata_bytes'],
            aggregate['metadata_records'], aggregate['external_call_sites']) == (len(inputs['object_paths']), 3, 2656, 8, 5)
        assert [entry['object_index'] for entry in aggregate['metadata_blocks']] == [91, 92, 93]
        metadata = ordinary_metadata.bind_image(inputs['object_paths'], inputs['object_sha256'], final)
        caller = built['import_start']['caller']
        blocks = [block for block in metadata['metadata_blocks'] if block['path'] == caller['path']]
        assert len(blocks) == 1 and blocks[0]['object_index'] == 100 and blocks[0]['bytes'] == 992
        assert blocks[0]['offset'] == native_metadata_offset(built, caller['path'])
        if len(inputs['object_paths']) == 101:
            assert metadata['metadata_blocks'][-1] == blocks[0] and blocks[0]['end'] == metadata['metadata_bytes']
        graphs.append(graph)
        aggregates.append(aggregate)
        ordinary.append(metadata)
        images.append({**retained, 'native': retained['native'] + [row]})
    assert [entry['bits'] for entry in images] == [64, 32]
    assert graphs[0] == graphs[1] and aggregates[0] == aggregates[1] and ordinary[0] == ordinary[1]
    assert all(len(entry['native']) == 101 for entry in images)
    return dict(previous, images=images, base_native_object_count=100, new_native_object_count=1,
        total_native_object_count=101, import_start_existing_objects_unchanged=100,
        import_start_complete_added_native_text_bound=True, import_start_original_providers_shared=True,
        import_start_closed_graph_objects=3, import_start_closed_graph_abi_records=5,
        import_start_closed_graph_relocations=2, import_start_gate_capacity=24,
        import_start_graph_native_text=graphs[0], import_start_binding=built['import_start']['binding'],
        import_start_integration_binding=built['import_start_integration_binding'],
        import_start_bootcall_metadata_unchanged=True, import_start_mixed_native_prelink_gate_claimed=False,
        ordinary_metadata_aggregate=ordinary[0], bootcall_aggregate=aggregates[0])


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
        sealing = dict(objects=101, object_sha256=objects['sha256'], seals=objects['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id, linker=linker_id,
        sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
