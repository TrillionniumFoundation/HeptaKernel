#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check native terminal-exit integration in both exact runtime ELF containers.

All changed images are private static controls and remain unexecuted.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Exit publication binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as dispatch_owner
import disk_init_loader_alias_start_runtime_build_support as loader_owner
import disk_init_timer_activate_runtime_build_support as timer_owner
import disk_init_syscall_start_runtime_build_support as syscall_owner
import disk_init_import_prepare_runtime_build_support as importing
import disk_init_device_prepare_runtime_build_support as preparing
import disk_init_descriptor_start_runtime_build_support as describing
import disk_init_paging_activate_runtime_build_support as paging
import disk_init_activation_start_runtime_build_support as activating
import disk_init_stop_start_runtime_build_support as stopping
import disk_init_exit_publish_runtime_build_support as owner
import disk_init_callback_finish_runtime_build_support as completion
import disk_init_callback_observe_runtime_build_support as observation

ABI = ROOT / 'compatibility/disk-init-exit-publish-runtime-abi.json'


def exit_publish_layer(current):
    if current['schema']==owner.SCHEMA:
        return current
    if current['schema']==dispatch_owner.SCHEMA:
        assert current['linked_object_count']==101
        current=dispatch_owner.read_preserved_runtime(current)
        assert current['schema']==loader_owner.SCHEMA and current['linked_object_count']==100
    if current['schema']==loader_owner.SCHEMA:
        assert current['linked_object_count']==100
        current=loader_owner.read_preserved_runtime(current)
    if current['schema']==timer_owner.SCHEMA:
        assert current['linked_object_count']==99
        current=timer_owner.read_preserved_runtime(current)
    if current['schema']==syscall_owner.SCHEMA:
        assert current['linked_object_count']==98
        current=syscall_owner.read_preserved_runtime(current)
    if current['schema']==importing.SCHEMA:
        assert current['linked_object_count']==97
        current=importing.read_preserved_runtime(current)
    if current['schema']==preparing.SCHEMA:
        assert current['linked_object_count']==96
        current=preparing.read_preserved_runtime(current)
    if current['schema']==describing.SCHEMA:
        assert current['linked_object_count']==95
        current=describing.read_preserved_runtime(current)
    if current['schema']==paging.SCHEMA:
        assert current['linked_object_count']==94
        current=paging.read_preserved_runtime(current)
    if current['schema']==activating.SCHEMA:
        assert current['linked_object_count']==93
        current=activating.read_preserved_runtime(current)
    if current['schema']==stopping.SCHEMA:
        assert current['linked_object_count']==92
        current=stopping.read_preserved_runtime(current)
    if current['schema']==completion.SCHEMA:
        assert current['linked_object_count']==91
        current=completion.read_preserved_runtime(current)
    assert current['schema']==observation.SCHEMA and current['linked_object_count']==90
    # Each predecessor is checked before parsing; never follow a propagated copy.
    layer=observation.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==89
    return layer


def reject(name, action, controls):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        controls.append(dict(name=name, status='REJECT', exception=type(error).__name__, executed=False))
    else:
        raise AssertionError(('changed static binding accepted', name))


def run(runtime_report, output):
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.disk-init-exit-publish-runtime-binding.v1',
                  status='FAIL', runtime_report=owner.identity(runtime_report), output=str(output),
                  native_executions=0, qemu_boots=0, changed_image_executions=0,
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        built = json.loads(runtime_report.read_bytes())
        runtime.verify_runtime(built)
        layer = exit_publish_layer(built['native'])
        owner.verify_build(layer)
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 89
        predecessor = owner.read_preserved_runtime(layer)
        assert predecessor['linked_object_count'] == 88
        assert layer['object_paths'][:88] == predecessor['object_paths']
        assert layer['object_sha256'][:88] == predecessor['object_sha256']
        assert layer['ordinary_graph_sizes'] == predecessor['ordinary_graph_sizes'] + [1]
        assert layer['exit_publish_existing_objects_unchanged'] == 88
        part = layer['exit_publish']
        gate = part['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
        assert owner.identity(layer['exit_publish_report']['path']) == layer['exit_publish_report']
        contract = json.loads(ABI.read_bytes())
        assert contract['schema'] == 'heptakernel.disk-init-exit-publish-runtime-abi.v1'
        assert (contract['preserved_native_objects'], contract['current_native_objects'], contract['added_native_objects']) == (88, 89, 1)
        assert contract['original_fault_capture_kind'] == 'hia-fault-publish-v1'
        assert contract['root_modes'] == ['readbuf', 'mutbuf'] and contract['machine_argument_words'] == 4
        assert contract['process_system_context_offset'] == 79280 and contract['process_frame_context_offset'] == 13680
        physical, symbols = built['physical_binding'], built['physical_binding']['symbols']
        paths = [Path(built['executable'][key]['path']) for key in ('linked', 'image')]
        binding = runtime.exit_publish_binding(*paths, symbols)
        assert binding == built['native_exit_publish_binding']
        assert binding['root_bytes'] == contract['root_bytes'] == [32, 512]
        assert binding['argument_site'] == symbols['process_exit']
        assert binding['process_address'] == symbols['system_context'] + 79280
        assert binding['process_address'] == symbols['frame_bridge_context'] + 13680
        assert binding['runtime_address'] == symbols['exec_fetch_context'] == symbols['runtime_state']
        assert binding['coordinator_status_bits'] == contract['coordinator_status_bits'] == 64
        assert binding['success_status'] == contract['success_status'] == 0
        assert binding['terminal_bridge_status_bits'] == contract['terminal_bridge_status_bits'] == 32
        assert binding['terminal_bridge_status'] == contract['terminal_bridge_status'] == 16
        assert binding['terminal_bridge_return'] == symbols['bridge_call_return']
        is_dispatch = built['native']['schema'] == dispatch_owner.SCHEMA
        if is_dispatch:
            assert built['native']['linked_object_count'] == 101
            assert binding['terminal_selection_site'] == binding['terminal_action_site'] == \
                binding['terminal_dispatch_return'] == symbols['callback_dispatch_action_site']
            assert binding['terminal_selection_status_bits'] == binding['terminal_action_bits'] == \
                binding['terminal_bridge_result_argument_bits'] == 64
            assert binding['terminal_selection_kind'] == 'hia-callback-dispatch-v1'
            assert binding['terminal_bridge_classification_owned_by_hia'] is True
            assert binding['terminal_action'] == 16 and binding['complete_bridge_status_transported'] is True
            assert len(bytes.fromhex(binding['terminal_branch_bytes_hex'])) == 6
        for name in ('process_view_readonly', 'root_views_pairwise_disjoint', 'root_views_disjoint_from_all_stacks',
                     'root_backing_writable_nonexecutable', 'process_exit_publication_owned_by_hia',
                     'architecture_halt_retained', 'syscall_exit_stack_proof_required', 'terminal_path_only'):
            assert binding[name] is contract[name] is True
        for name in ('process_record_revalidated', 'descriptor_cleanup_performed',
                     'assembly_process_exit_publication', 'ordinary_user_return_qualified', 'nested_entry_qualified'):
            assert binding[name] is contract[name] is False
        assert binding['original_terminal_entry_preserved'] and binding['process_record_within_original_frame_context']
        assert binding['refusal_target'] == symbols['fatal_status']
        assert len(bytes.fromhex(binding['argument_bytes_hex'])) == contract['argument_bytes'] == 24
        assert len(bytes.fromhex(binding['call_bytes_hex'])) == contract['native_call_bytes'] == 5
        assert len(bytes.fromhex(binding['guard_bytes_hex'])) == contract['guard_bytes'] == 9
        assert bytes.fromhex(binding['guard_bytes_hex'])[:5] == bytes.fromhex('48 85 c0 0f 85')
        assert bytes.fromhex(binding['halt_bytes_hex']) == bytes.fromhex('fa f4 eb fd')
        assert runtime.physical_binding(paths[0]) == physical
        parsed = [runtime.elf(path.read_bytes()) for path in paths]
        graphs = [owner.exit_publish_graph_text_binding(layer, image) for image in parsed]
        assert graphs[0] == graphs[1] and set(graphs[0]) == {owner.EXPORT}
        native_row = graphs[0][owner.EXPORT]
        original = owner.object_elf(Path(part['caller']['path']).read_bytes())
        assert native_row['text_bytes'] == part['caller']['text_bytes'] == 2807
        assert native_row['metadata_bytes'] == original['sections']['.hia.abi']['size'] > 0
        assert native_row['metadata_offset'] >= 0 and not native_row['relocations']
        assert len(native_row['abi_records']) == 1
        stack = built['syscall_exit_stack_proof']
        assert stack['status'] == 'PASS' and stack['actual_exit_kind'] == 'hia-exit-publish-v1'
        assert stack['required_fault_capture_kind'] == 'hia-fault-publish-v1'
        assert stack['configured_stack_bytes'] == stack['evaluated_stack_bytes'] == contract['callback_stack_bytes'] == 262144
        assert stack['initial_stack_bytes'] == contract['callback_debt_bytes'] == 224
        assert (stack['minimum_capacity_multiple'], stack['additional_reserve_bytes']) == (3, 4096)
        assert stack['required_stack_bytes'] == 3 * stack['maximum_stack_bytes'] + 4096 <= 262144
        assert not stack['ordinary_user_return_qualified'] and stack['same_stack_fail_stop_bound']
        fault = built['fault_stack_proof']
        assert fault['status'] == 'PASS' and fault['capture_path_kind'] == 'hia-fault-publish-v1'
        assert fault['configured_stack_bytes'] == fault['evaluated_stack_bytes'] == 16384
        controls = []
        for name, change in (
                ('predecessor-sha', lambda value: value['preserved_fault_publish_runtime_report'].update(sha256='0' * 64)),
                ('predecessor-size', lambda value: value['preserved_fault_publish_runtime_report'].update(bytes=1)),
                ('unchecked-predecessor', lambda value: value.update(exit_publish_predecessor_storage='unchecked'))):
            changed = dict(layer)
            changed['preserved_fault_publish_runtime_report'] = dict(layer['preserved_fault_publish_runtime_report'])
            change(changed)
            reject(name, lambda: owner.read_preserved_runtime(changed), controls)
        site, returned = symbols['exit_publish_arguments_site'], symbols['exit_publish_call_return']
        bridge = symbols['callback_dispatch_action_site'] if is_dispatch else symbols['bridge_call_return']
        selector_prefix = 1 if is_dispatch else 0
        targets = [('process-register', site + 2), ('process-address', site + 3), ('process-length', site + 8),
                   ('runtime-register', site + 14), ('runtime-address', site + 15), ('runtime-length', site + 20),
                   ('native-call-target', symbols['exit_publish_call_site'] + 1),
                   ('guard-width', returned), ('guard-condition', returned + 4), ('guard-target', returned + 5),
                   ('terminal-status', bridge + 2 + selector_prefix), ('terminal-condition', bridge + 3 + selector_prefix), ('terminal-target', bridge + 4 + selector_prefix),
                   ('terminal-cli', symbols['exit_publish_guard_return']),
                   ('terminal-hlt', symbols['process_halt']), ('terminal-loop', symbols['process_halt'] + 1)]
        assert len(targets) == 16
        for index, (path, image) in enumerate(zip(paths, parsed, strict=True)):
            original_image = path.read_bytes()

            def corrupt(label, address, *, section_name='.text', section_offset=False):
                section = image['sections'][section_name]
                relative = address if section_offset else address - section['address']
                assert 0 <= relative < section['size']
                data = bytearray(original_image)
                data[section['offset'] + relative] ^= 1
                changed_path = output / (str(image['bits']) + '-' + label + '.elf')
                changed_path.write_bytes(data)
                return changed_path

            for label, address in targets:
                changed_path = corrupt(label, address)
                pair = list(paths)
                pair[index] = changed_path
                reject(str(image['bits']) + '-' + label,
                       lambda: runtime.exit_publish_binding(*pair, symbols), controls)
            for label, address in (('native-first-byte', native_row['text_base']),
                                   ('native-last-byte', native_row['text_base'] + native_row['text_bytes'] - 1)):
                changed_path = corrupt(label, address)
                reject(str(image['bits']) + '-' + label,
                       lambda: owner.exit_publish_graph_text_binding(layer, runtime.elf(changed_path.read_bytes())), controls)
            for label, offset in (('metadata-first-byte', native_row['metadata_offset']),
                                  ('metadata-last-byte', native_row['metadata_offset'] + native_row['metadata_bytes'] - 1)):
                changed_path = corrupt(label, offset, section_name='.hia.abi', section_offset=True)
                reject(str(image['bits']) + '-' + label,
                       lambda: owner.exit_publish_graph_text_binding(layer, runtime.elf(changed_path.read_bytes())), controls)
        for name in ('exit_publish_arguments_site', 'exit_publish_call_site', 'exit_publish_call_return',
                     'exit_publish_guard_return', 'process_state', 'exec_fetch_context', 'syscall_top', 'syscall_stack',
                     'frame_bridge_context', 'frame_bridge_context_end'):
            changed = dict(symbols)
            changed[name] += 8
            reject('symbol-' + name, lambda: runtime.exit_publish_binding(*paths, changed), controls)
        assert len(controls) == len({row['name'] for row in controls}) == 53
        assert all(row['status'] == 'REJECT' and not row['executed'] for row in controls)
        assert owner.identity(runtime_report) == result['runtime_report']
        for key, path in zip(('linked', 'image'), paths, strict=True):
            assert owner.identity(path) == built['executable'][key]
        for name, receipt in built['source_inputs'].items():
            assert owner.identity(ROOT / name) == receipt
            assert owner.sha((Path(built['output']) / 'inputs' / name).read_bytes()) == receipt['sha256']
        assert runtime.exit_publish_binding(*paths, symbols) == binding
        assert [owner.exit_publish_graph_text_binding(layer, runtime.elf(path.read_bytes())) for path in paths] == graphs
        result.update(status='PASS', rejected_controls=len(controls), controls=controls,
            native_object_count=89, current_native_object_count=built['native']['linked_object_count'],
            preserved_predecessor_objects=88, closed_graph_objects=1,
            closed_graph_abi_records=1, closed_graph_relocations=0, gate_capacity=24,
            predecessor_report=layer['preserved_fault_publish_runtime_report'],
            component_report=layer['exit_publish_report'], production_transport_binding=binding,
            complete_original_native_text_and_metadata=graphs[0], syscall_exit_stack_proof=stack,
            fault_stack_proof=fault, original_images_and_sources_preserved=True,
            all_changed_images_unexecuted=True, source_input=owner.identity(Path(__file__).resolve()),
            runtime_contract=owner.identity(ABI))
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        owner.write_json(output / 'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.runtime_report, args.output)
    print(json.dumps({key: report[key] for key in
        ('status', 'native_object_count', 'preserved_predecessor_objects',
         'rejected_controls', 'native_executions', 'qemu_boots')}))


if __name__ == '__main__':
    main()
