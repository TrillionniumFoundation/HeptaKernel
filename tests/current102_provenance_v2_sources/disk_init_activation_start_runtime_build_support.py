# GENERATED SOURCE UNIT: current102 provenance v2.
# Only manifest-listed functions are extracted by the private loader.
# Historical build/CLI functions in this unit are not entry points.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one bootcall activation owner to the authenticated 92-object runtime.

Both original privileged terminals are shared. The complete ordered metadata
aggregate is observed separately from the unchanged ordinary native graphs.
"""
from __future__ import annotations
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Activation-start runtime qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_stop_start_runtime_build_support as base
import disk_init_activation_start_build_support as component
import disk_init_bootcall_runtime_binding as bootcall

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
native_metadata_offset = base.native_metadata_offset
SOURCE, ABI, EXPORT = component.SOURCE, component.ABI, component.EXPORT
EXPORTS = {**base.EXPORTS, 'activation_start': EXPORT}
PROVIDERS = {component.IDT: 'idt_activate', component.TSS: 'tss_activate'}
SCHEMA = 'heptakernel.disk-init-activation-start-runtime-native-build.v1'


def own_source_paths():
    return {Path(__file__).resolve(), ROOT / 'docs/native-disk-init-activation-start-runtime.md'} | bootcall.source_paths()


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
    """Match each independently compiled terminal to its existing native object."""
    assert original['schema'] == base.SCHEMA and original['linked_object_count'] == 92
    component.verify(part)
    assert part['new_native_object_count'] == 1 and part['component_native_object_count'] == 3
    assert part['ordinary_graphs_added'] == 0 and not part['native_prelink_gate']
    for name in ('kernel', 'bootcall'):
        assert part['compilers'][name] == original['compiler_identities'][name]
        assert part['compiler_qualifications'][name] == original['toolchains'][name]
    assert all(row == original['tools'][name] for name, row in part['tools'].items())
    inventory = dict(zip(original['object_paths'], original['object_sha256'], strict=True))
    assert len(inventory) == len(original['object_paths']) == 92
    assert part['caller']['path'] not in inventory and set(part['terminals']) == set(PROVIDERS)
    bindings = {}
    for name, key in PROVIDERS.items():
        provider, terminal = original['standalone'][key], part['terminals'][name]
        assert provider == original['activation']['standalone'][key]
        assert provider['export'] == terminal['export'] == name == original['exports'][key]
        assert provider['compiler'] == terminal['compiler'] == original['compiler_identities']['kernel']
        assert provider['original_source'] == terminal['source'] == identity(component.terminal_source(name))
        assert provider['original_source']['sha256'] == component.TERMINALS[name][1]
        assert provider['source_body_unchanged'] and provider['adaptation'] == 'public ELF symbol name only'
        assert not provider['runtime_qualified']
        raw, compiled = Path(provider['path']).read_bytes(), Path(provider['native']['path']).read_bytes()
        assert raw == Path(terminal['path']).read_bytes()
        assert compiled == Path(terminal['native']['path']).read_bytes()
        assert sha(raw) == provider['object_sha256'] == terminal['object_sha256']
        assert component.terminal_binding(compiled, raw, name) == terminal['native_binding']
        assert inventory[provider['path']] == provider['object_sha256']
        assert original['object_paths'].count(provider['path']) == 1
        assert original['object_sha256'].count(provider['object_sha256']) == 1
        assert terminal['path'] not in inventory
        signature = component.IMPORTS[name]
        bindings[name] = dict(export=name, existing_object=identity(provider['path']),
            independently_compiled_component_object=identity(terminal['path']),
            source=provider['original_source'], compiler=provider['compiler'],
            caller_contract=component.contract.CONTRACT, provider_profile='hepta.hia.program.kernel-tlb.v1',
            parameters=signature[0], result=signature[1], effects=signature[2], external_call_sites=signature[3],
            complete_original_object_identical=True, complete_original_compiler_output_identical=True,
            original_terminal_instances=1, new_terminal_objects=0, public_symbol_rename_only=True,
            original_privileged_terminal_executions=0, mixed_profile_native_prelink_gate_claimed=False)
    assert not original['unified_mixed_profile_gate_claimed'] and not original['mixed_profile_prelink_claimed']
    return bindings


def read_preserved_runtime(built):
    assert built['activation_start_predecessor_storage'] == 'sha256-bound-json-report'
    assert 'preserved_stop_start_runtime_native' not in built
    receipt = built['preserved_stop_start_runtime_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'stop-start-runtime/report.json').resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    original = json.loads(raw)
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert Path(original['output']).resolve() == path.parent
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 92
    return original


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        original = base.build(output / 'stop-start-runtime', args)
        part = component.build(output / 'activation-start',
            bootcall_compiler_dir=args.bootcall_compiler_dir, kernel_compiler_dir=args.kernel_compiler_dir)
        bindings = verify_coordinator(part, original)
        sources, caller = _source_inputs(original, part), part['caller']
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            activation_start_predecessor_storage='sha256-bound-json-report',
            preserved_stop_start_runtime_report=identity(output / 'stop-start-runtime/report.json'),
            activation_start=part, activation_start_report=identity(output / 'activation-start/report.json'),
            activation_start_privileged_import_bindings=bindings,
            source_inputs=sources, exports=EXPORTS,
            object_paths=original['object_paths'] + [caller['path']],
            object_sha256=original['object_sha256'] + [caller['object_sha256']],
            base_native_object_count=92, new_native_object_count=1, linked_object_count=93,
            new_object_paths=[caller['path']], new_object_sha256=[caller['object_sha256']],
            ordinary_graph_sizes=list(original['ordinary_graph_sizes']),
            activation_start_added_object_count=1, activation_start_existing_objects_unchanged=92,
            activation_start_compiler_profile=component.contract.PROFILE,
            activation_start_new_closed_ordinary_graph=False, activation_start_ordinary_gate_groups_unchanged=True,
            activation_start_mixed_native_prelink_gate_claimed=False,
            activation_observations_owned_by_hia=True, activation_sequence_owned_by_hia=True,
            assembly_activation_observations=False, assembly_activation_sequence=False,
            activation_start_original_terminals_shared=True,
            activation_start_bootcall_metadata_bytes=1664, activation_start_bootcall_metadata_blocks=2)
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


def bootcall_inputs(built):
    return bootcall.make_inputs(built['object_paths'], built['object_sha256'], [
        bootcall.caller_spec(built['stop_start']['caller'],
            imports=base.component.IMPORTS, exports=base.component.EXPORTS),
        bootcall.caller_spec(built['activation_start']['caller'],
            imports=component.IMPORTS, exports=component.EXPORTS)])


def verify_build(built, *, _v2):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original = _v2.predecessor('disk_init_activation_start_runtime_build_support', built)
    _v2.verify_child('disk_init_stop_start_runtime_build_support', original)
    part = built['activation_start']
    assert verify_coordinator(part, original) == built['activation_start_privileged_import_bindings']
    receipt = built['activation_start_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'activation-start/report.json').resolve()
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
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 93
    assert built['exports'] == EXPORTS and built['ordinary_graph_sizes'] == original['ordinary_graph_sizes']
    assert built['compiler_identities'] == original['compiler_identities'] and built['toolchains'] == original['toolchains']
    assert (built['base_native_object_count'], built['new_native_object_count']) == (92, 1)
    assert (built['activation_start_added_object_count'], built['activation_start_existing_objects_unchanged']) == (1, 92)
    assert built['new_object_paths'] == [caller['path']] and built['new_object_sha256'] == [caller['object_sha256']]
    assert built['activation_start_compiler_profile'] == component.contract.PROFILE
    assert (built['activation_start_bootcall_metadata_bytes'], built['activation_start_bootcall_metadata_blocks']) == (1664, 2)
    aggregate = bootcall.require_extension(base.bootcall_inputs(original), bootcall_inputs(built))
    assert len(aggregate['object_paths']) == 93 and len(aggregate['callers']) == 2
    assert [row['path'] for row in aggregate['callers']] == built['object_paths'][-2:]
    for name in ('activation_start_ordinary_gate_groups_unchanged', 'activation_observations_owned_by_hia',
                 'activation_sequence_owned_by_hia', 'activation_start_original_terminals_shared'):
        assert built[name] is True
    for name in ('activation_start_new_closed_ordinary_graph', 'activation_start_mixed_native_prelink_gate_claimed',
                 'assembly_activation_observations', 'assembly_activation_sequence'):
        assert built[name] is False
    replaced = {'schema', 'output', 'source_inputs', 'exports', 'object_paths', 'object_sha256',
        'linked_object_count', 'ordinary_graph_sizes', 'base_native_object_count', 'new_native_object_count',
        'new_object_paths', 'new_object_sha256'}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    assert not built['runtime_qualified'] and not built['unified_mixed_profile_gate_claimed']
    assert not built['mixed_profile_prelink_claimed'] and built['actual_privileged_calls'] == built['guest_executions'] == 0
    return built


def _resolved_bootcall_inputs(built, supplied):
    original = bootcall_inputs(built)
    return original if supplied is None else bootcall.require_extension(original, supplied)


def activation_start_text_binding(built, final, *, bootcall_inputs=None):
    """Bind the original activation block within the complete authenticated aggregate."""
    part = built['activation_start']
    caller = part['caller']
    raw = Path(caller['path']).read_bytes()
    observed = component.contract.inspect_object(raw, imports=component.IMPORTS, exports=component.EXPORTS)
    assert sha(raw) == caller['object_sha256'] and observed == caller['contract']
    assert len(observed['records']) == 3 and len(observed['relocations']) == 2
    inputs = _resolved_bootcall_inputs(built, bootcall_inputs)
    aggregate = bootcall.bind_image(inputs, final)
    assert [(row['offset'], row['bytes'], row['records'], row['external_call_sites'])
            for row in aggregate['metadata_blocks'][:2]] == [(0, 672, 2, 1), (672, 992, 3, 2)]
    if bootcall_inputs is None:
        assert (aggregate['contributing_objects'], aggregate['metadata_bytes'],
                aggregate['metadata_records'], aggregate['external_call_sites']) == (2, 1664, 5, 3)
    caller_binding = bootcall.caller_binding(aggregate, EXPORT)
    assert caller_binding['metadata_offset'] == 672 and caller_binding['metadata_bytes'] == 992
    result = {EXPORT: caller_binding}
    spans = [(caller_binding['text_base'], caller_binding['text_base'] + caller_binding['text_bytes'])]
    for name, key in PROVIDERS.items():
        provider = built['standalone'][key]
        provider_raw = Path(provider['path']).read_bytes()
        assert sha(provider_raw) == provider['object_sha256']
        assert provider_raw == Path(part['terminals'][name]['path']).read_bytes()
        parsed = object_elf(provider_raw)
        section = parsed['sections']['.text']
        address, exports = base._symbol_base(parsed, final, {name})
        assert all(not row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
        assert disk.block.section_bytes_at(final, address, section['size']) == section['data']
        result[name] = dict(path=provider['path'], object_sha256=sha(provider_raw), text_base=address,
            text_bytes=section['size'], original_text_sha256=sha(section['data']),
            loaded_text_sha256=sha(section['data']), exports=exports, relocations=[])
        spans.append((address, address + section['size']))
    spans.sort()
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    assert [(row['target'], row['address']) for row in caller_binding['relocations']] == [
        (name, result[name]['exports'][name]) for name in PROVIDERS]
    return result


activation_start_graph_text_binding = activation_start_text_binding


def linked_binding(built, linked, image, *, bootcall_inputs=None, _v2):
    _v2.require_qualified('disk_init_activation_start_runtime_build_support', built)
    inputs = _resolved_bootcall_inputs(built, bootcall_inputs)
    previous = _v2.bind_child('disk_init_stop_start_runtime_build_support', _v2.predecessor('disk_init_activation_start_runtime_build_support', built), linked, image, bootcall_inputs=inputs)
    images, bindings, aggregates = [], [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits'] and len(retained['native']) == 92
        binding = activation_start_text_binding(built, final, bootcall_inputs=inputs)
        aggregate = bootcall.bind_image(inputs, final)
        assert aggregate == previous['bootcall_aggregate']
        caller = binding[EXPORT]
        for name in PROVIDERS:
            providers = [row for row in retained['native'] if name in row['exports']]
            assert len(providers) == 1 and providers[0] == binding[name]
        for old in retained['native']:
            assert caller['text_base'] + caller['text_bytes'] <= old['text_base'] or old['text_base'] + old['text_bytes'] <= caller['text_base']
        bindings.append(binding)
        aggregates.append(aggregate)
        images.append({**retained, 'native': retained['native'] + [caller]})
    assert [row['bits'] for row in images] == [64, 32]
    assert bindings[0] == bindings[1] and aggregates[0] == aggregates[1]
    assert all(len(row['native']) == 93 for row in images)
    assert [row['object_index'] for row in aggregates[0]['metadata_blocks'][:2]] == [91, 92]
    return dict(previous, images=images, base_native_object_count=92, new_native_object_count=1,
        total_native_object_count=93, activation_start_existing_objects_unchanged=92,
        activation_start_complete_added_native_text_bound=True, activation_start_complete_added_metadata_bound=True,
        activation_start_whole_provider_objects_preserved=True, activation_start_original_terminals_shared=True,
        activation_start_text=bindings[0], activation_start_binding=built['activation_start']['binding'],
        activation_start_privileged_import_bindings=built['activation_start_privileged_import_bindings'],
        bootcall_aggregate=aggregates[0], activation_start_ordinary_gate_groups_unchanged=True,
        activation_start_new_closed_ordinary_graph=False, activation_start_mixed_native_prelink_gate_claimed=False)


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
        sealing = dict(objects=93, object_sha256=objects['sha256'], seals=objects['seals'],
                       observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id, linker=linker_id,
        sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
