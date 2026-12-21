#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check exact fault-publication integration in both runtime ELF containers.

Changed images are private static controls. None is loaded or executed.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault publication binding requires assertions')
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
import disk_init_fault_publish_runtime_build_support as owner
import disk_init_callback_finish_runtime_build_support as completion
import disk_init_callback_observe_runtime_build_support as observation
import disk_init_exit_publish_runtime_build_support as terminal_exit

ABI = ROOT / 'compatibility/disk-init-fault-publish-runtime-abi.json'


def fault_publish_layer(current):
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
    if current['schema']==observation.SCHEMA:
        assert current['linked_object_count']==90
        current=observation.read_preserved_runtime(current)
    assert current['schema']==terminal_exit.SCHEMA and current['linked_object_count']==89
    # Authenticate every predecessor in order before reading its JSON fields.
    layer=terminal_exit.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==88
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
    result = dict(schema='heptakernel.disk-init-fault-publish-runtime-binding-test.v1',
                  status='FAIL', runtime_report=owner.identity(runtime_report), output=str(output),
                  native_executions=0, qemu_boots=0, changed_image_executions=0,
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        built = json.loads(runtime_report.read_bytes())
        runtime.verify_runtime(built)
        layer = fault_publish_layer(built['native'])
        owner.verify_build(layer)
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 88
        predecessor = owner.read_preserved_runtime(layer)
        assert predecessor['linked_object_count'] == 87
        assert layer['object_paths'][:87] == predecessor['object_paths']
        assert layer['object_sha256'][:87] == predecessor['object_sha256']
        assert layer['ordinary_graph_sizes'] == predecessor['ordinary_graph_sizes'] + [1]
        part = layer['fault_publish']
        gate = part['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
        assert owner.identity(layer['fault_publish_report']['path']) == layer['fault_publish_report']
        contract = json.loads(ABI.read_bytes())
        assert contract['schema'] == 'heptakernel.disk-init-fault-publish-runtime-abi.v1'
        physical = built['physical_binding']
        symbols = physical['symbols']
        paths = [Path(built['executable'][key]['path']) for key in ('linked', 'image')]
        binding = runtime.fault_publish_binding(*paths, symbols)
        assert binding == built['native_fault_publish_binding']
        assert binding['root_bytes'] == contract['root_bytes'] == [208, 256, 512]
        assert binding['control_word_order'] == ['cr2', 'cr3', 'cr0', 'cr4']
        assert binding['capture_address'] == symbols['fault_top'] - 208
        assert binding['restored_fault_rsp'] == symbols['fault_top'] - 176
        assert binding['temporary_stack_bytes_released'] == contract['restored_stack_bytes'] == 32
        assert binding['diagnostic_bits'] == 64 and binding['normal_return_is_diagnostic_not_success_status']
        assert binding['diagnostic_forwarded_unchanged_to_fatal_status']
        assert binding['mutable_roots_pairwise_disjoint'] and binding['mutable_roots_disjoint_from_all_stacks']
        assert binding['mutable_roots_writable_nonexecutable'] and binding['fault_stack_proof_required']
        assert binding['fault_record_publication_owned_by_hia'] and not binding['assembly_fault_record_publication']
        assert len(bytes.fromhex(binding['argument_bytes_hex'])) == contract['argument_bytes'] == 33
        assert len(bytes.fromhex(binding['call_bytes_hex'])) == contract['native_call_bytes'] == 5
        assert bytes.fromhex(binding['restore_bytes_hex']) == bytes.fromhex('48 83 c4 20')
        assert runtime.physical_binding(paths[0]) == physical
        parsed = [runtime.elf(path.read_bytes()) for path in paths]
        graphs = [owner.fault_publish_graph_text_binding(layer, image) for image in parsed]
        assert graphs[0] == graphs[1] and set(graphs[0]) == {owner.EXPORT}
        native_row = graphs[0][owner.EXPORT]
        assert native_row['text_bytes'] == 4699 and native_row['metadata_bytes'] == 352
        assert not native_row['relocations'] and len(native_row['abi_records']) == 1
        stack = built['fault_stack_proof']
        assert stack['status'] == 'PASS' and stack['configured_stack_bytes'] == stack['evaluated_stack_bytes'] == 16384
        assert (stack['minimum_capacity_multiple'], stack['additional_reserve_bytes']) == (3, 4096)
        assert stack['required_stack_bytes'] == 3 * stack['maximum_stack_bytes'] + 4096 <= 16384
        assert stack['capture_path_kind'] == 'hia-fault-publish-v1'
        controls = []
        for name, change in (
                ('predecessor-sha', lambda value: value['preserved_paging_start_runtime_report'].update(sha256='0' * 64)),
                ('predecessor-size', lambda value: value['preserved_paging_start_runtime_report'].update(bytes=1)),
                ('unchecked-predecessor', lambda value: value.update(fault_publish_predecessor_storage='unchecked'))):
            changed = dict(layer)
            changed['preserved_paging_start_runtime_report'] = dict(layer['preserved_paging_start_runtime_report'])
            change(changed)
            reject(name, lambda: owner.read_preserved_runtime(changed), controls)
        site = symbols['fault_publish_arguments_site']
        targets = [('capture-register', site + 2), ('capture-length', site + 4),
                   ('record-address', site + 11), ('record-length', site + 16),
                   ('runtime-address', site + 23), ('runtime-length', site + 29),
                   ('native-call-target', symbols['fault_publish_call_site'] + 1),
                   ('restore-register', symbols['fault_publish_call_return'] + 2),
                   ('restore-extent', symbols['fault_publish_call_return'] + 3),
                   ('fatal-cli', symbols['fatal_status'])]
        for index, (path, image) in enumerate(zip(paths, parsed, strict=True)):
            original = path.read_bytes()

            def corrupt(label, address, *, section_name='.text', section_offset=False):
                section = image['sections'][section_name]
                relative = address if section_offset else address - section['address']
                assert 0 <= relative < section['size']
                data = bytearray(original)
                data[section['offset'] + relative] ^= 1
                changed_path = output / (str(image['bits']) + '-' + label + '.elf')
                changed_path.write_bytes(data)
                return changed_path

            for label, address in targets:
                changed_path = corrupt(label, address)
                pair = list(paths)
                pair[index] = changed_path
                reject(str(image['bits']) + '-' + label,
                       lambda: runtime.fault_publish_binding(*pair, symbols), controls)
            for label, address in (('native-first-byte', native_row['text_base']),
                                   ('native-last-byte', native_row['text_base'] + native_row['text_bytes'] - 1)):
                changed_path = corrupt(label, address)
                reject(str(image['bits']) + '-' + label,
                       lambda: owner.fault_publish_graph_text_binding(layer, runtime.elf(changed_path.read_bytes())), controls)
            changed_path = corrupt('native-metadata', native_row['metadata_offset'] + native_row['metadata_bytes'] - 1,
                                   section_name='.hia.abi', section_offset=True)
            reject(str(image['bits']) + '-native-metadata',
                   lambda: owner.fault_publish_graph_text_binding(layer, runtime.elf(changed_path.read_bytes())), controls)
        for name in ('fault_publish_arguments_site', 'fault_publish_call_site', 'fault_publish_call_return',
                     'fault_publish_restore_return', 'fault_record', 'exec_fetch_context', 'fault_top', 'fault_stack'):
            changed = dict(symbols)
            changed[name] += 8
            reject('symbol-' + name, lambda: runtime.fault_publish_binding(*paths, changed), controls)
        assert len(controls) == 37
        assert owner.identity(runtime_report) == result['runtime_report']
        for key, path in zip(('linked', 'image'), paths, strict=True):
            assert owner.identity(path) == built['executable'][key]
        for name, receipt in built['source_inputs'].items():
            assert owner.identity(ROOT / name) == receipt
            assert owner.sha((Path(built['output']) / 'inputs' / name).read_bytes()) == receipt['sha256']
        assert runtime.fault_publish_binding(*paths, symbols) == binding
        result.update(status='PASS', rejected_controls=len(controls), controls=controls,
            native_object_count=88, current_native_object_count=built['native']['linked_object_count'],
            preserved_predecessor_objects=87, closed_graph_objects=1,
            closed_graph_abi_records=1, closed_graph_relocations=0, gate_capacity=24,
            predecessor_report=layer['preserved_paging_start_runtime_report'],
            component_report=layer['fault_publish_report'], production_transport_binding=binding,
            complete_original_native_text_and_metadata=graphs[0], fault_stack_proof=stack,
            original_images_and_sources_preserved=True,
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
