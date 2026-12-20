#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact 101-object candidate with one released timer-call owner."""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate runtime qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_runtime_build_support as base
import disk_init_timer_activate_build_support as component
import disk_init_timercall_runtime_binding as timercall
import disk_init_bootcall_runtime_binding as bootcall
import check_disk_init_timer_activate_stack as component_stack

sha, identity, image_elf, object_elf = base.sha, base.identity, base.image_elf, base.object_elf
write_json, sealed_objects, verify_originals = base.write_json, base.sealed_objects, base.verify_originals
_run, disk, unified = base._run, base.disk, base.unified
frame_owner, STACK_SOURCE = base.frame_owner, base.STACK_SOURCE
SOURCE, ABI, EXPORT, TIMER = component.SOURCE, component.ABI, component.EXPORT, component.TIMER
EXPORTS = {**base.EXPORTS, 'timer_activate': EXPORT}
SCHEMA = 'heptakernel.disk-init-timer-activate-runtime-native-build.v1'
RUNTIME_ABI = ROOT / 'compatibility/disk-init-timer-activate-runtime-abi.json'


def own_source_paths():
    return (timercall.source_paths() | set(component_stack.stack.source_paths()) | {
        Path(__file__).resolve(), Path(component_stack.__file__).resolve(), RUNTIME_ABI,
        ROOT / 'tools/build_disk_init_timer_activate_native.py',
        ROOT / 'tools/disk_init_timer_activate_layout.py',
        ROOT / 'tests/disk_init_timer_activate_transport_binding.py',
        ROOT / 'tests/test_disk_init_timer_activate_image_layout.py',
        ROOT / 'tests/test_disk_init_timercall_runtime_metadata.py',
        ROOT / 'arch/x86_64/disk_init_timer_activate_boot.S',
        ROOT / 'docs/native-disk-init-timer-activate-runtime.md'})


def source_paths():
    return sorted(set(base.source_paths()) | set(component.source_paths()) | own_source_paths())


def integration_binding():
    contract = json.loads(RUNTIME_ABI.read_bytes())
    expected = dict(schema='heptakernel.disk-init-timer-activate-runtime-abi.v1',
        component_abi='compatibility/disk-init-timer-activate-abi.json',
        component_source_sha256='0241034faa5f9a48dff1015b865cf207ad8c8d67f254d2598fb51d38c72bf580',
        caller_profile='hepta.hia.program.timercall.v1', released_compiler_required=True,
        preserved_native_objects=101, added_native_objects=1, total_native_objects=102,
        retained_provider=TIMER, original_provider_source_and_object_unchanged=True,
        original_provider_compiler_profile='hepta.hia.program.kernel-tlb.v1',
        additional_compiler_profiles=1, ordinary_graphs_added=0,
        caller_metadata=dict(section='.hia.tabi', magic='HIATMW01', contract=10, bytes=672, records=2, calls=1),
        original_bootcall_metadata=dict(blocks=3, bytes=2656, records=8, external_calls=5),
        observation=dict(symbol='timer_start_state', bytes=16, counter_offset=0, status_offset=8),
        timer_state=dict(symbol='irq_state', bytes=256, alignment=16),
        descriptor=dict(symbol='gs_descriptor', bytes=32),
        irq_stack=dict(base='irq_stack', top='irq_top', bytes=262144),
        machine_argument_words=5, full_width_status_bits=64,
        production_assembly_calls_before=33, production_assembly_calls_after=31,
        replaced_assembly_calls=3, added_assembly_calls=1,
        remaining_boot_observe_calls=3, boot_progress_calls=3,
        single_bsp_interrupts_disabled_required=True,
        no_new_resident_roots=True, storage_section_layout_unchanged=True,
        all_writable_and_four_stack_addresses_unchanged=True,
        readonly_roots_bound_at_actual_linked_addresses=True,
        standalone_component_stack_bytes=65536, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        all_four_runtime_stack_proofs_required=True, full_runtime_image_binding_required=True,
        original_guest_oracles_required=True, runtime_qualified=False, full_linux_acceptance='HOLD')
    assert contract == expected
    binding = component.source_binding()
    assert binding['source']['sha256'] == contract['component_source_sha256']
    return dict(contract=contract, contract_file=identity(RUNTIME_ABI),
        component_source=binding['source'], component_abi=binding['abi'], runtime_qualified=False)


def retained_provider(original):
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 101
    timer = original['timer']
    assert timer['schema'] == 'heptakernel.disk-init-timer-build.v1' and timer['status'] == 'COMPILED'
    row = timer['standalone']['timer_start']
    assert row == original['standalone']['timer_start']
    assert row['export'] == original['exports']['timer_start'] == TIMER
    assert timer['object_paths'].count(row['path']) == original['object_paths'].count(row['path']) == 1
    assert timer['object_sha256'][timer['object_paths'].index(row['path'])] == row['object_sha256']
    assert original['object_sha256'][original['object_paths'].index(row['path'])] == row['object_sha256']
    return row


def verify_coordinator(part, original):
    component.verify(part)
    binding = integration_binding()
    assert part['binding']['source'] == binding['component_source']
    assert part['binding']['abi'] == binding['component_abi']
    assert part['compilers']['kernel'] == original['compiler_identities']['kernel']
    assert part['compiler_qualifications']['kernel'] == original['toolchains']['kernel']
    assert all(original['tools'][name] == row for name, row in part['tools'].items())
    assert len(original['compiler_identities']) == 12 and 'timercall' not in original['compiler_identities']
    assert 'timercall' not in original['toolchains']
    retained, provider = retained_provider(original), part['terminals'][TIMER]
    assert set(part['terminals']) == {TIMER}
    assert provider['path'] not in original['object_paths'] and part['caller']['path'] not in original['object_paths']
    assert part['caller']['object_sha256'] not in original['object_sha256']
    assert original['object_sha256'].count(retained['object_sha256']) == 1
    assert retained['object_sha256'] == provider['object_sha256']
    assert Path(retained['path']).read_bytes() == Path(provider['path']).read_bytes()
    raw = Path(retained['native']['path']).read_bytes()
    assert identity(retained['native']['path']) == retained['native']
    assert raw == Path(provider['native']['path']).read_bytes()
    source = component.terminal_source(TIMER)
    assert retained['original_source'] == provider['source'] == identity(source)
    assert retained['original_source_relative'] == component.TERMINALS[TIMER][0]
    assert retained['source_body_unchanged'] is True and retained['compiler_profile'] == 'kernel'
    assert identity(retained['source']['path']) == retained['source']
    assert Path(retained['source']['path']).read_bytes() == source.read_bytes()
    assert retained['compiler'] == provider['compiler'] == original['compiler_identities']['kernel']
    assert retained['empty_path_identical_compiles'] == provider['empty_PATH_identical_compiles'] == 2
    assert retained['adaptation'] == 'public ELF symbol name only'
    assert '.hia.abi' not in object_elf(Path(part['caller']['path']).read_bytes())['sections']
    assert '.hia.babi' not in object_elf(Path(part['caller']['path']).read_bytes())['sections']
    return part


def measure_component_stack(part, decoder=None):
    """Rerun the existing analyzer over both real component objects."""
    decoder = Path(decoder or shutil.which('objdump')).resolve()
    decoder_id = identity(decoder)
    image = part['static_link']['image']
    assert identity(image['path']) == image
    bound = component.linked_bindings(part['caller'], part['terminals'], image['path'])
    assert bound == part['static_link']['binding']
    parsed = object_elf(Path(image['path']).read_bytes())
    text = parsed['sections']['.text']
    spans = [(bound['caller']['base'], bound['caller']['base'] + bound['caller']['bytes'])]
    spans += [(row['linked_text_base'], row['linked_text_base'] + row['text_bytes'])
        for row in bound['terminals'].values()]
    assert len(spans) == 2 and sorted(spans)[0][1] <= sorted(spans)[1][0]
    stack = component_stack.stack
    policy = stack.load_policy()
    instructions = stack.decode(text['data'], text['address'], str(decoder))
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    analyzer = stack.Analyzer(instructions, spans, symbols, -1, 65536)
    measured = analyzer.function(symbols[EXPORT])
    assert measured['return_sites'] > 0 and not analyzer.handoff_sites
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    required = 3 * (measured['bytes'] + 8) + 4096
    assert required <= 65536
    assert identity(decoder) == decoder_id and identity(image['path']) == image
    return dict(status='PASS', scope='standalone component with original privileged provider',
        image=image, image_binding=bound, objdump=decoder_id, policy=identity(stack.POLICY),
        function_stack_bytes=measured['bytes'], external_call_return_bytes=8,
        required_stack_bytes=required, fixed_stack_bytes=65536,
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        functions=[row for _, row in sorted(analyzer.functions.items())],
        reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites),
        full_runtime_stack_proved=False, actual_caller_debt_included=False,
        native_entries=0, guest_executions=0)


def merged_sources(original, part):
    result = dict(original['source_inputs'])
    additions = {str(ROOT / name): row for name, row in part['source_inputs'].items()}
    for path in own_source_paths():
        assert str(path) not in additions or additions[str(path)] == identity(path)
        additions[str(path)] = identity(path)
    for name, row in additions.items():
        assert name not in result or result[name] == row
        result[name] = row
    return result


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output))
    try:
        original = base.build(output / 'import-start-runtime', args)
        part = component.build(output / 'timer-activate', timercall_compiler_dir=args.timercall_compiler_dir,
            kernel_compiler_dir=args.kernel_compiler_dir)
        verify_coordinator(part, original)
        stack = measure_component_stack(part)
        sources, caller = merged_sources(original, part), part['caller']
        report = dict(original)
        report.update(schema=SCHEMA, status='COMPILED', output=str(output),
            timer_activate_predecessor_storage='sha256-bound-json-report',
            preserved_import_start_runtime_report=identity(output / 'import-start-runtime/report.json'),
            timer_activate=part, timer_activate_report=identity(output / 'timer-activate/report.json'),
            timer_activate_integration_binding=integration_binding(), timer_activate_component_stack=stack,
            timer_activate_selected_provider=retained_provider(original),
            source_inputs=sources, exports=EXPORTS,
            object_paths=original['object_paths'] + [caller['path']],
            object_sha256=original['object_sha256'] + [caller['object_sha256']],
            compiler_identities={**original['compiler_identities'], 'timercall': part['compilers']['timercall']},
            toolchains={**original['toolchains'], 'timercall': part['compiler_qualifications']['timercall']},
            base_native_object_count=101, new_native_object_count=1, linked_object_count=102,
            new_object_paths=[caller['path']], new_object_sha256=[caller['object_sha256']],
            timer_activate_existing_objects_unchanged=101, timer_activate_original_provider_shared=True,
            timer_activate_ordinary_graphs_added=0, timer_activate_metadata_bytes=672,
            timer_activate_additional_compiler_profiles=1,
            timer_activate_mixed_native_prelink_gate_claimed=False,
            timer_activate_full_runtime_stack_proved=False, timer_activate_runtime_qualified=False)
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
    assert built['timer_activate_predecessor_storage'] == 'sha256-bound-json-report'
    receipt = built['preserved_import_start_runtime_report']
    path = Path(receipt['path']).resolve()
    assert path == (Path(built['output']) / 'import-start-runtime/report.json').resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=sha(raw))
    original = json.loads(raw)
    assert original['schema'] == base.SCHEMA and original['status'] == 'COMPILED'
    assert Path(original['output']).resolve() == path.parent
    assert len(original['object_paths']) == len(original['object_sha256']) == original['linked_object_count'] == 101
    return original


def bootcall_inputs(built):
    assert built['linked_object_count'] == len(built['object_paths']) == len(built['object_sha256']) == 102
    previous = base.bootcall_inputs(read_preserved_runtime(built))
    return bootcall.require_extension(previous,
        bootcall.make_inputs(built['object_paths'], built['object_sha256'], previous['callers']))


def verify_build(built):
    assert built['schema'] == SCHEMA and built['status'] == 'COMPILED'
    original, part = read_preserved_runtime(built), built['timer_activate']
    base.verify_build(original)
    verify_coordinator(part, original)
    receipt, path = built['timer_activate_report'], Path(built['timer_activate_report']['path']).resolve()
    assert path == (Path(built['output']) / 'timer-activate/report.json').resolve()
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
    assert len(built['object_paths']) == len(set(built['object_paths'])) == built['linked_object_count'] == 102
    assert built['exports'] == EXPORTS and built['ordinary_graph_sizes'] == original['ordinary_graph_sizes']
    assert (built['base_native_object_count'], built['new_native_object_count']) == (101, 1)
    assert built['timer_activate_existing_objects_unchanged'] == 101
    assert built['new_object_paths'] == [caller['path']] and built['new_object_sha256'] == [caller['object_sha256']]
    assert built['compiler_identities'] == {**original['compiler_identities'], 'timercall': part['compilers']['timercall']}
    assert len(built['compiler_identities']) == 13
    assert built['toolchains'] == {**original['toolchains'], 'timercall': part['compiler_qualifications']['timercall']}
    assert built['timer_activate_additional_compiler_profiles'] == 1
    assert built['timer_activate_ordinary_graphs_added'] == 0 and built['timer_activate_metadata_bytes'] == 672
    assert built['timer_activate_integration_binding'] == integration_binding()
    assert built['timer_activate_selected_provider'] == retained_provider(original)
    assert built['timer_activate_original_provider_shared'] is True
    for field in ('timer_activate_mixed_native_prelink_gate_claimed', 'timer_activate_full_runtime_stack_proved',
                  'timer_activate_runtime_qualified'):
        assert built[field] is False
    assert built['timer_activate_component_stack'] == measure_component_stack(part,
        built['timer_activate_component_stack']['objdump']['path'])
    inputs, previous = bootcall_inputs(built), base.bootcall_inputs(original)
    assert len(inputs['object_paths']) == 102 and inputs['callers'] == previous['callers']
    assert [row['path'] for row in inputs['callers']] == built['object_paths'][91:94]
    replaced = {'schema', 'output', 'source_inputs', 'exports', 'object_paths', 'object_sha256',
        'compiler_identities', 'toolchains', 'linked_object_count',
        'base_native_object_count', 'new_native_object_count', 'new_object_paths', 'new_object_sha256'}
    for name, value in original.items():
        if name not in replaced:
            assert built[name] == value, name
    for path, digest in zip(built['object_paths'], built['object_sha256'], strict=True):
        assert sha(Path(path).read_bytes()) == digest
    return built


def linked_binding(built, linked, image):
    verify_build(built)
    inputs = bootcall_inputs(built)
    previous = base.linked_binding(read_preserved_runtime(built), linked, image, bootcall_inputs=inputs)
    images, metadata = [], []
    for path, retained in zip((linked, image), previous['images'], strict=True):
        final = image_elf(Path(path).read_bytes())
        assert final['bits'] == retained['bits'] and len(retained['native']) == 101
        bound = timercall.bind_image(built['object_paths'], built['object_sha256'],
            built['timer_activate']['caller'], built['timer_activate_selected_provider'], final)
        assert bound['contributor_object_index'] == 101 and bound['object_inventory_count'] == 102
        assert [row for row in retained['native'] if TIMER in row['exports']] == [bound['provider']]
        row = bound['caller']
        for old in retained['native']:
            assert row['text_base'] + row['text_bytes'] <= old['text_base'] or old['text_base'] + old['text_bytes'] <= row['text_base']
        images.append({**retained, 'native': retained['native'] + [row]})
        metadata.append(bound)
    assert [entry['bits'] for entry in images] == [64, 32] and metadata[0] == metadata[1]
    assert all(len(entry['native']) == 102 for entry in images)
    ordinary = previous['ordinary_metadata_aggregate']
    assert ordinary['object_inventory_count'] == 102 and 101 in ordinary['objects_without_ordinary_metadata']
    assert ordinary['metadata_blocks'][-1]['object_index'] == 100
    assert previous['bootcall_aggregate']['object_inventory_count'] == 102
    return dict(previous, images=images, base_native_object_count=101, new_native_object_count=1,
        total_native_object_count=102, timer_activate_existing_objects_unchanged=101,
        timer_activate_complete_added_native_text_bound=True, timer_activate_original_provider_shared=True,
        timer_activate_metadata_binding=metadata[0], timer_activate_integration_binding=integration_binding(),
        timer_activate_ordinary_metadata_unchanged=True, timer_activate_bootcall_metadata_unchanged=True,
        timer_activate_mixed_native_prelink_gate_claimed=False, timer_activate_runtime_qualified=False)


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
        sealing = dict(objects=102, object_sha256=objects['sha256'], seals=objects['seals'], observer_seals=boot['seals'])
    assert not _run(output, 'undefined', [built['tools']['nm']['path'], '-u', linked]).strip()
    _run(output, 'convert', [built['tools']['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert identity(observer) == observer_id and identity(linker) == linker_id
    proof = linked_binding(built, linked, image)
    result = dict(linked=identity(linked), image=identity(image), observer=observer_id, linker=linker_id,
        sealed_inputs=sealing, executable_binding=proof, image_frozen_monotonic_ns=time.monotonic_ns())
    write_json(output / 'link-report.json', result)
    return result
