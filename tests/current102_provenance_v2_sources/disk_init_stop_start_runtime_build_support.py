# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one contract-six stop owner to the exact 91-object runtime.

The original reporter remains one of the authenticated predecessor objects.
Bootcall metadata and its single privileged relocation are bound separately
from the unchanged ordinary graphs. This builder never executes the reporter.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stop-start runtime qualification requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_callback_finish_runtime_build_support as base
import disk_init_stop_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
native_metadata_offset = base.native_metadata_offset
SOURCE, ABI, EXPORT, REPORT = component.SOURCE, component.ABI, component.EXPORT, component.REPORT
EXPORTS = {**base.EXPORTS, 'stop_start': EXPORT}
SCHEMA = 'heptakernel.disk-init-stop-start-runtime-native-build.v1'


def own_source_paths():
    return {Path(__file__).resolve(), ROOT / 'docs/native-disk-init-stop-start-runtime.md'} | bootcall.source_paths()


def source_paths():
    return sorted(set(base.source_paths()) | set(component.source_paths()) | own_source_paths())


def component_sources(part):
    return {str(ROOT / name): row for name, row in part['source_inputs'].items()}


def _source_inputs(original, part):
    sources = {}
    for inventory in (original['source_inputs'], component_sources(part),
                      {str(path): identity(path) for path in own_source_paths()}):
        for name, row in inventory.items():
            assert name not in sources or sources[name] == row, name
            sources[name] = row
    return sources


def verify_coordinator(part, original):
    """Match the independent component terminal to the one existing reporter."""
    assert original['schema'] == base.SCHEMA and original['linked_object_count'] == 91
    component.verify(part)
    assert part['new_native_object_count'] == 1 and part['component_native_object_count'] == 2
    assert part['ordinary_graphs_added'] == 0 and not part['native_prelink_gate']
    assert part['compilers']['kernel'] == original['compiler_identities']['kernel']
    assert part['compiler_qualifications']['kernel'] == original['toolchains']['kernel']
    assert all(row == original['tools'][name] for name, row in part['tools'].items())
    provider = original['standalone']['stop_report']
    assert provider == original['activation']['standalone']['stop_report']
    terminal = part['terminals'][REPORT]
    assert provider['export'] == terminal['export'] == REPORT == original['exports']['stop_report']
    assert provider['compiler'] == terminal['compiler'] == original['compiler_identities']['kernel']
    assert provider['original_source'] == terminal['source'] == identity(component.terminal_source(REPORT))
    assert provider['original_source']['sha256'] == component.TERMINALS[REPORT][1]
    assert provider['source_body_unchanged'] and provider['adaptation'] == 'public ELF symbol name only'
    assert not provider['runtime_qualified']
    raw = Path(provider['path']).read_bytes()
    compiled = Path(provider['native']['path']).read_bytes()
    assert raw == Path(terminal['path']).read_bytes()
    assert compiled == Path(terminal['native']['path']).read_bytes()
    assert sha(raw) == provider['object_sha256'] == terminal['object_sha256']
    assert component.terminal_binding(compiled, raw, REPORT) == terminal['native_binding']
    inventory = dict(zip(original['object_paths'], original['object_sha256'], strict=True))
    assert len(inventory) == len(original['object_paths']) == 91
    assert inventory[provider['path']] == provider['object_sha256']
    assert original['object_paths'].count(provider['path']) == 1
    assert original['object_sha256'].count(provider['object_sha256']) == 1
    assert part['caller']['path'] not in inventory and terminal['path'] not in inventory
    assert not original['unified_mixed_profile_gate_claimed'] and not original['mixed_profile_prelink_claimed']
    return dict(export=REPORT, existing_object=identity(provider['path']),
        independently_compiled_component_object=identity(terminal['path']),
        source=provider['original_source'], compiler=provider['compiler'],
        caller_contract=component.contract.CONTRACT,
        provider_profile='hepta.hia.program.kernel-tlb.v1',
        parameters=component.IMPORTS[REPORT][0], result=component.IMPORTS[REPORT][1],
        effects=component.IMPORTS[REPORT][2], external_call_sites=component.IMPORTS[REPORT][3],
        complete_original_object_identical=True, complete_original_compiler_output_identical=True,
        original_reporter_instances=1, new_reporter_objects=0, public_symbol_rename_only=True,
        original_privileged_terminal_executions=0, mixed_profile_native_prelink_gate_claimed=False)


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        original = base.build(output / 'callback-finish-runtime', args)
        part = component.build(output / 'stop-start',
            bootcall_compiler_dir=args.bootcall_compiler_dir,
            kernel_compiler_dir=args.kernel_compiler_dir)
        provider_binding = verify_coordinator(part, original)
        sources = _source_inputs(original, part)
        caller = part['caller']
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            stop_start_predecessor_storage='sha256-bound-json-report',
            preserved_callback_finish_runtime_report=identity(output / 'callback-finish-runtime/report.json'),
            stop_start=part, stop_start_report=identity(output / 'stop-start/report.json'),
            stop_start_privileged_import_binding=provider_binding,
            source_inputs=sources, exports=EXPORTS,
            compiler_identities={**original['compiler_identities'], 'bootcall': part['compiler']},
            toolchains={**original['toolchains'], 'bootcall': part['compiler_qualification']},
            object_paths=original['object_paths'] + [caller['path']],
            object_sha256=original['object_sha256'] + [caller['object_sha256']],
            base_native_object_count=91, new_native_object_count=1, linked_object_count=92,
            new_object_paths=[caller['path']], new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=list(original['ordinary_graph_sizes']),
            stop_start_added_object_count=1, stop_start_existing_objects_unchanged=91,
            stop_start_compiler_profile=component.contract.PROFILE,
            stop_start_new_closed_ordinary_graph=False, stop_start_ordinary_gate_groups_unchanged=True,
            stop_start_mixed_native_prelink_gate_claimed=False,
            fatal_publication_owned_by_hia=True, stop_report_observations_owned_by_hia=True,
            assembly_fatal_publications=False, assembly_stop_report_observations=False,
            stop_start_original_reporter_shared=True)
        for name, row in sources.items():
            retained = output / 'inputs' / Path(name).relative_to(ROOT)
            retained.parent.mkdir(parents=True, exist_ok=True)
            raw = Path(name).read_bytes()
            assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
            retained.write_bytes(raw)
        verify_build(report)
        report['every_source_tool_and_object_reread'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def read_preserved_runtime(built):
    """Authenticate the exact predecessor report before parsing any of its fields."""
    assert built['stop_start_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_callback_finish_runtime_native' not in built
    receipt = built['preserved_callback_finish_runtime_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'callback-finish-runtime/report.json').resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    original = json.loads(raw)
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert Path(original['output']).resolve() == path.parent
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 91
    return original


def verify_build(built, *, _v2):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original = _v2.predecessor('disk_init_stop_start_runtime_build_support', built)
    _v2.verify_child('disk_init_callback_finish_runtime_build_support', original)
    part = built['stop_start']
    assert verify_coordinator(part, original) == built['stop_start_privileged_import_binding']
    receipt = built['stop_start_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'stop-start/report.json').resolve()
    assert Path(part['output']).resolve() == path.parent
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    assert json.loads(raw) == part
    sources = _source_inputs(original, part)
    assert built['source_inputs'] == sources
    for name, row in sources.items():
        assert identity(name) == row
        retained = (Path(built['output']) / 'inputs' / Path(name).relative_to(ROOT)).read_bytes()
        assert len(retained) == row['bytes'] and sha(retained) == row['sha256']
    caller = part['caller']
    assert built['object_paths'] == original['object_paths'] + [caller['path']]
    assert built['object_sha256'] == original['object_sha256'] + [caller['object_sha256']]
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 92
    assert built['exports'] == EXPORTS and built['ordinary_graph_sizes'] == original['ordinary_graph_sizes']
    assert built['compiler_identities'] == {**original['compiler_identities'], 'bootcall': part['compiler']}
    assert built['toolchains'] == {**original['toolchains'], 'bootcall': part['compiler_qualification']}
    assert (built['base_native_object_count'], built['new_native_object_count']) == (91, 1)
    assert (built['stop_start_added_object_count'], built['stop_start_existing_objects_unchanged']) == (1, 91)
    assert built['new_object_paths'] == [caller['path']] and built['new_object_sha256'] == [caller['object_sha256']]
    assert built['stop_start_compiler_profile'] == component.contract.PROFILE
    for name in ('stop_start_ordinary_gate_groups_unchanged', 'fatal_publication_owned_by_hia',
                 'stop_report_observations_owned_by_hia', 'stop_start_original_reporter_shared'):
        assert built[name] is True
    for name in ('stop_start_new_closed_ordinary_graph', 'stop_start_mixed_native_prelink_gate_claimed',
                 'assembly_fatal_publications', 'assembly_stop_report_observations'):
        assert built[name] is False
    replaced = {'schema', 'output', 'source_inputs', 'exports', 'object_paths', 'object_sha256',
        'linked_object_count', 'ordinary_graph_sizes', 'base_native_object_count', 'new_native_object_count',
        'new_object_paths', 'new_object_sha256', 'compiler_identities', 'toolchains'}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    assert not built['runtime_qualified'] and not built['unified_mixed_profile_gate_claimed']
    assert not built['mixed_profile_prelink_claimed'] and built['actual_privileged_calls'] == built['guest_executions'] == 0
    return built


def _symbol_base(parsed, final, expected_exports):
    section = parsed['sections']['.text']
    exports = {name: row for name, row in parsed['symbols'].items()
               if row['info'] == 18 and row['section'] == section['index']}
    assert set(exports) == set(expected_exports)
    bases = set()
    for name, row in exports.items():
        target = final['symbols'][name]
        assert (target['info'], target['other'], target['size']) == (row['info'], row['other'], row['size'])
        assert target['section'] == final['sections']['.text']['index']
        bases.add(target['value'] - row['value'])
    assert len(bases) == 1
    return bases.pop(), {name: final['symbols'][name]['value'] for name in exports}


def bootcall_inputs(built):
    return bootcall.make_inputs(built['object_paths'], built['object_sha256'], [
        bootcall.caller_spec(built['stop_start']['caller'],
            imports=component.IMPORTS, exports=component.EXPORTS)])


def _resolved_bootcall_inputs(built, supplied):
    original = bootcall_inputs(built)
    return original if supplied is None else bootcall.require_extension(original, supplied)


def stop_start_text_binding(built, final, *, bootcall_inputs=None):
    """Bind the exact stop block within an authenticated complete aggregate."""
    caller = built['stop_start']['caller']
    raw = Path(caller['path']).read_bytes()
    assert sha(raw) == caller['object_sha256']
    observed = component.contract.inspect_object(raw, imports=component.IMPORTS, exports=component.EXPORTS)
    assert observed == caller['contract']
    assert len(observed['records']) == 2 and len(observed['relocations']) == 1
    aggregate = bootcall.bind_image(_resolved_bootcall_inputs(built, bootcall_inputs), final)
    caller_binding = bootcall.caller_binding(aggregate, EXPORT)
    assert caller_binding['metadata_offset'] == 0 and caller_binding['metadata_bytes'] == 672
    provider = built['standalone']['stop_report']
    provider_raw = Path(provider['path']).read_bytes()
    assert sha(provider_raw) == provider['object_sha256']
    assert provider_raw == Path(built['stop_start']['terminals'][REPORT]['path']).read_bytes()
    provider_object = object_elf(provider_raw)
    provider_section = provider_object['sections']['.text']
    provider_address, provider_exports = _symbol_base(provider_object, final, {REPORT})
    assert all(not row['size'] for row in provider_object['sections'].values() if row['type'] in (4, 9))
    assert disk.block.section_bytes_at(final, provider_address, provider_section['size']) == provider_section['data']
    provider_binding = dict(path=provider['path'], object_sha256=sha(provider_raw), text_base=provider_address,
        text_bytes=provider_section['size'], original_text_sha256=sha(provider_section['data']),
        loaded_text_sha256=sha(provider_section['data']), exports=provider_exports, relocations=[])
    address = caller_binding['text_base']
    assert address + caller_binding['text_bytes'] <= provider_address or provider_address + provider_section['size'] <= address
    assert caller_binding['relocations'][0]['target'] == REPORT
    assert caller_binding['relocations'][0]['address'] == provider_exports[REPORT]
    return {EXPORT: caller_binding, REPORT: provider_binding}


# The new caller is separately typed; this name matches existing runtime-test helpers.
stop_start_graph_text_binding = stop_start_text_binding


def linked_binding(built, linked, image, *, bootcall_inputs=None, _v2):
    _v2.require_qualified('disk_init_stop_start_runtime_build_support', built)
    aggregate_inputs = _resolved_bootcall_inputs(built, bootcall_inputs)
    previous = _v2.bind_child('disk_init_callback_finish_runtime_build_support', _v2.predecessor('disk_init_stop_start_runtime_build_support', built), linked, image)
    images, bindings, aggregates = [], [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits']
        binding = stop_start_text_binding(built, final, bootcall_inputs=aggregate_inputs)
        aggregates.append(bootcall.bind_image(aggregate_inputs, final))
        caller, provider = binding[EXPORT], binding[REPORT]
        reporters = [row for row in retained['native'] if REPORT in row['exports']]
        assert len(reporters) == 1 and reporters[0] == provider
        assert len(retained['native']) == 91
        for old in retained['native']:
            assert caller['text_base'] + caller['text_bytes'] <= old['text_base'] or old['text_base'] + old['text_bytes'] <= caller['text_base']
        bindings.append(binding)
        images.append({**retained, 'native': retained['native'] + [caller]})
    assert [row['bits'] for row in images] == [64, 32]
    assert bindings[0] == bindings[1] and all(len(row['native']) == 92 for row in images)
    assert aggregates[0] == aggregates[1]
    caller, provider = bindings[0][EXPORT], bindings[0][REPORT]
    original_binding = dict(schema='heptakernel.disk-init-stop-start-runtime-link-binding.v2',
        caller=dict(base=caller['text_base'], object_sha256=caller['object_sha256'],
            bytes=caller['text_bytes'], linked_text_sha256=caller['loaded_text_sha256'],
            only_declared_calls_relocated=True, original_privilege_metadata_preserved=True,
            metadata_offset=caller['metadata_offset'], metadata_bytes=caller['metadata_bytes']),
        terminals={REPORT:dict(object_sha256=provider['object_sha256'],
            source_sha256=component.TERMINALS[REPORT][1], text_bytes=provider['text_bytes'],
            text_sha256=provider['original_text_sha256'], linked_text_base=provider['text_base'],
            caller_contract=6, provider_profile='hepta.hia.program.kernel-tlb.v1',
            parameters=component.IMPORTS[REPORT][0], result=component.IMPORTS[REPORT][1],
            effects=component.IMPORTS[REPORT][2], whole_original_text_preserved=True,
            public_symbol_rename_only=True)},
        ordinary_native_prelink=False, ordinary_graphs_added=0,
        mixed_profile_native_prelink_gate_claimed=False,
        strict_single_caller_metadata_preserved=aggregates[0]['contributing_objects'] == 1,
        ordered_metadata_aggregate_preserved=True, original_privileged_terminal_executions=0)
    if aggregates[0]['contributing_objects'] == 1:
        reference = component.linked_bindings(built['stop_start']['caller'],
            built['stop_start']['terminals'], linked)
        assert all(original_binding['caller'][name] == value for name, value in reference['caller'].items())
        assert original_binding['terminals'] == reference['terminals']
    return dict(previous, images=images, base_native_object_count=91, new_native_object_count=1,
        total_native_object_count=92, stop_start_existing_objects_unchanged=91,
        stop_start_complete_added_native_text_bound=True, stop_start_complete_added_metadata_bound=True,
        stop_start_whole_provider_object_preserved=True, stop_start_original_reporter_shared=True,
        stop_start_text=bindings[0], stop_start_binding=built['stop_start']['binding'],
        stop_start_component_link_binding=original_binding, bootcall_aggregate=aggregates[0],
        stop_start_privileged_import_binding=built['stop_start_privileged_import_binding'],
        stop_start_ordinary_gate_groups_unchanged=True, stop_start_new_closed_ordinary_graph=False,
        stop_start_mixed_native_prelink_gate_claimed=False)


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
        sealing = dict(objects=92, object_sha256=objects['sha256'], seals=objects['seals'],
                       observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id, linker=linker_id,
        sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
