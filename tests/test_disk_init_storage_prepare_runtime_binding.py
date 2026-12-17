#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind storage preparation to admitted physical roots and actual boot bytes.

Copied-image controls call the instruction/native-text verifiers directly: a
stale whole-image receipt cannot substitute for checking the changed bytes.
This test executes no native functions and grants no guest qualification.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('Storage-preparation runtime binding requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_storage_prepare_runtime_build_support as owner

CONTEXT = 0x5f0000
CONTEXT_BYTES = 256
RUNTIME_BYTES = 512
DEVICE_RESERVATION = [0x5ef000, 0x5f1000]
STACKS = (('boot', 65536), ('fault', 16384),
          ('syscall', 262144), ('irq', 262144))


def storage_prepare_layer(current):
    """Select the exact 92-object owner from a later verified runtime."""
    if current['schema'] == owner.SCHEMA:
        return current
    receipt = current['preserved_storage_prepare_runtime_report']
    path = Path(receipt['path']).resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw), sha256=owner.sha(raw))
    layer = json.loads(raw)
    assert layer['schema'] == owner.SCHEMA and layer['status'] == 'COMPILED'
    assert layer['linked_object_count'] == 92
    return layer


def reject(name, action, controls, stage):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        controls.append(dict(name=name, status='REJECT', stage=stage,
                             exception=type(error).__name__))
    else:
        raise AssertionError(('changed storage-preparation binding accepted', name))


def boundary_binding(linked, image, symbols):
    """Check original admission through PIC and the new storage boundary.

These operate on image bytes, independently of the original image digest.
The existing checks bind the continuous admission-success handoff, PMM,
paging and CR3 guards; call_binding binds their actual direct destinations.
"""
    runtime.call_binding(linked, image, symbols)
    runtime.memory_admit_binding(linked, image, symbols)
    runtime.memory_start_binding(linked, image, symbols)
    runtime.paging_binding(linked, image, symbols)
    runtime.pic_binding(linked, image, symbols)
    return runtime.storage_prepare_binding(linked, image, symbols)


def copied_byte(path, parsed, address, output, label, *, mask=1):
    raw = bytearray(path.read_bytes())
    section = parsed['sections']['.text']
    at = section['offset'] + address - section['address']
    assert section['offset'] <= at < section['offset'] + section['size']
    if mask == 8:
        assert raw[at] == 0x48  # Clear REX.W: TEST EAX would ignore status high bits.
    raw[at] ^= mask
    target = output / f'{parsed["bits"]}-{label}.elf'
    target.write_bytes(raw)
    return target


def run(runtime_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(
        schema='heptakernel.disk-init-storage-prepare-runtime-binding.v1',
        status='FAIL', runtime_report=owner.identity(runtime_report),
        native_executions=0, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built = runtime.verify_runtime(runtime_report)
        layer = storage_prepare_layer(built['native'])
        owner.verify_build(layer)
        assert layer['schema'] == owner.SCHEMA
        assert layer['linked_object_count'] == 92
        previous = owner.read_preserved_runtime(layer)
        assert previous['linked_object_count'] == 91
        assert layer['object_paths'][:91] == previous['object_paths']
        assert layer['object_sha256'][:91] == previous['object_sha256']
        assert layer['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [1]
        assert layer['storage_prepare_existing_objects_unchanged'] == 91
        part = layer['storage_prepare']
        gate = part['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'],
                gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
        assert part['external_provider_count'] == 0
        assert owner.EXPORT == 'native_disk_init_storage_prepare'

        physical = built['physical_binding']
        symbols = physical['symbols']
        loads = physical['allocated_load_segments']
        roots = physical['resident_roots']
        paths = [Path(built['executable'][name]['path'])
                 for name in ('linked', 'image')]
        binding = boundary_binding(*paths, symbols)
        assert binding == built['native_storage_prepare_binding']
        assert binding['root_bytes'] == [CONTEXT_BYTES, RUNTIME_BYTES]
        assert binding['machine_argument_words'] == 4
        assert binding['status_bits'] == 64
        assert binding['device_context_address'] == CONTEXT
        assert binding['snapshot_arguments_preserved'] is True
        assert binding['device_clear_and_runtime_publication_owned_by_hia'] is True
        assert binding['assembly_device_context_clear'] is False
        assert binding['assembly_storage_phase_counter_publications'] is False
        assert len(bytes.fromhex(binding['argument_bytes_hex'])) == 22
        assert len(bytes.fromhex(binding['call_bytes_hex'])) == 5
        assert bytes.fromhex(binding['status_guard_bytes_hex'])[:5] == bytes.fromhex('48 85 c0 0f 85')
        assert symbols['storage_prepare_arguments_site'] == symbols['pic_mask_guard_return']
        assert symbols['storage_prepare_guard_return'] == symbols['snapshot_arguments_site']
        assert symbols['snapshot_arguments_site'] + 23 == symbols['snapshot_call_site']
        assert (symbols['memory_call_return'] < symbols['memory_start_call_site'] <
                symbols['paging_call_site'] < symbols['paging_activate_call_site'] <
                symbols['paging_activate_call_return'] < symbols['storage_prepare_call_site'] <
                symbols['snapshot_call_site'])

        views = runtime.storage_prepare_physical_views(symbols, loads, roots)
        assert views == physical['native_storage_prepare_containment']
        assert views['views'] == physical['native_storage_prepare_views']
        assert views['root_bytes'] == [CONTEXT_BYTES, RUNTIME_BYTES]
        assert views['device_context_address'] == symbols['CTX'] == CONTEXT
        assert views['device_context_bytes'] == CONTEXT_BYTES
        assert views['device_reservation'] == DEVICE_RESERVATION
        assert views['runtime_address'] == symbols['runtime_state'] == symbols['exec_fetch_context']
        assert symbols['exec_fetch_context_end'] == views['runtime_address'] + RUNTIME_BYTES
        assert views['roots_pairwise_disjoint'] is True
        assert views['all_four_active_stacks_excluded'] is True
        assert views['kernel_image_excluded'] is True
        assert views['new_resident_roots'] == 0
        assert [(row['address'], row['bytes'], row['readonly']) for row in views['views']] == [
            (CONTEXT, CONTEXT_BYTES, False), (views['runtime_address'], RUNTIME_BYTES, False)]
        reservation = [row for row in physical['ownership_reservations']
                       if row['name'] == 'device-context']
        assert reservation == [dict(name='device-context', start=DEVICE_RESERVATION[0],
                                    end=DEVICE_RESERVATION[1])]
        assert all(CONTEXT + CONTEXT_BYTES <= row['physical'] or
                   row['physical'] + row['memory_bytes'] <= CONTEXT for row in loads)

        stack = built['boot_stack_proof']
        assert stack['status'] == 'PASS' and stack['candidate_only'] is False
        assert stack['native_regions'] == built['native']['linked_object_count']
        assert stack['configured_stack_bytes'] == stack['evaluated_stack_bytes'] == 65536
        assert stack['minimum_capacity_multiple'] == 3 and stack['additional_reserve_bytes'] == 4096
        assert stack['required_stack_bytes'] == stack['maximum_stack_bytes'] * 3 + 4096 <= 65536
        assert stack['all_reachable_direct_calls_analyzed'] is True
        assert stack['interrupt_flag_cannot_be_enabled_before_handoff'] is True
        functions = [row for row in stack['functions'] if row['name'] == owner.EXPORT]
        assert len(functions) == 1
        function = functions[0]
        assert function['start'] == symbols[owner.EXPORT]
        assert function['bytes'] == part['stack']['export_stack_bytes']
        native_rows = [row for row in built['executable']['executable_binding']['images'][0]['native']
                       if owner.EXPORT in row['exports']]
        assert len(native_rows) == 1
        native_first = native_rows[0]['text_base']
        native_last = native_first + native_rows[0]['text_bytes']
        assert all(native_first <= call['target'] < native_last
                   for row in stack['functions'] if native_first <= row['start'] < native_last
                   for call in row['calls'])
        callers = [call for row in stack['functions'] for call in row['calls']
                   if call['target'] == symbols[owner.EXPORT]]
        assert len(callers) == 1
        assert callers[0]['address'] == symbols['storage_prepare_call_site']
        assert callers[0]['bound'] == callers[0]['caller_debt'] + 8 + function['bytes']

        controls = []
        predecessor_key = 'preserved_callback_finish_runtime_report'
        for label, field, value in (
                ('predecessor-digest', 'sha256', '0' * 64),
                ('predecessor-size', 'bytes', layer[predecessor_key]['bytes'] + 1),
                ('predecessor-path', 'path', str(output / 'missing.json'))):
            changed = dict(layer)
            changed[predecessor_key] = dict(layer[predecessor_key])
            changed[predecessor_key][field] = value
            reject(label, lambda: owner.read_preserved_runtime(changed), controls, 'predecessor-receipt')

        site = symbols['storage_prepare_arguments_site']
        returned = symbols['storage_prepare_call_return']
        snapshot = symbols['snapshot_arguments_site']
        targets = (
            ('device-context-pointer', site + 1),
            ('device-context-length', site + 6),
            ('runtime-pointer', site + 13),
            ('runtime-length', site + 18),
            ('storage-native-target', symbols['storage_prepare_call_site'] + 1),
            ('storage-status-width', returned),
            ('storage-status-branch', returned + 4),
            ('storage-failure-target', returned + 5),
            ('snapshot-buffer', snapshot + 1),
            ('snapshot-buffer-length', snapshot + 6),
            ('snapshot-offset', snapshot + 11),
            ('snapshot-block-count', snapshot + 13),
            ('snapshot-spin-limit', snapshot + 19),
            ('snapshot-native-target', symbols['snapshot_call_site'] + 1),
            ('admission-status-width', symbols['memory_call_return']),
            ('admission-status-branch', symbols['memory_call_return'] + 4),
            ('admission-failure-target', symbols['memory_call_return'] + 5),
            ('memory-start-status-width', symbols['memory_start_call_return']),
            ('paging-status-width', symbols['paging_call_return']),
            ('cr3-expected-root', symbols['paging_activate_arguments_site'] + 15),
            ('paging-activation-status-width', symbols['paging_activate_call_return']),
            ('paging-activation-failure-target', symbols['paging_activate_call_return'] + 5),
            ('paging-activation-native-target', symbols['paging_activate_call_site'] + 1))
        assert len(targets) == 23
        for index, path in enumerate(paths):
            original = path.read_bytes()
            image = runtime.elf(original)
            assert image['bits'] == (64, 32)[index]
            for label, address in targets:
                target = copied_byte(path, image, address, output, label,
                                     mask=8 if label.endswith('-status-width') else 1)
                pair = list(paths)
                pair[index] = target
                reject(f'{image["bits"]}-{label}',
                       lambda: boundary_binding(*pair, symbols), controls, 'actual-instruction-bytes')
            row = owner.storage_prepare_graph_text_binding(layer, image)[owner.EXPORT]
            target = copied_byte(path, image, row['text_base'], output, 'native-text')
            reject(f'{image["bits"]}-native-text',
                   lambda: owner.storage_prepare_graph_text_binding(layer, runtime.elf(target.read_bytes())),
                   controls, 'complete-native-text')
            metadata = image['sections']['.hia.abi']
            at = row['metadata_offset'] + row['metadata_bytes'] - 1
            assert 0 <= at < metadata['size']
            raw = bytearray(original)
            raw[metadata['offset'] + at] ^= 1
            target = output / f'{image["bits"]}-native-metadata.elf'
            target.write_bytes(raw)
            reject(f'{image["bits"]}-native-metadata',
                   lambda: owner.storage_prepare_graph_text_binding(layer, runtime.elf(target.read_bytes())),
                   controls, 'complete-native-abi')

        symbol_names = (
            'storage_prepare_arguments_site', 'storage_prepare_call_site',
            'storage_prepare_call_return', 'storage_prepare_guard_return',
            'snapshot_arguments_site', 'snapshot_call_site', 'snapshot_call_return',
            'pic_mask_guard_return', 'memory_call_return', 'paging_activate_call_return',
            'exec_fetch_context', 'runtime_state', 'fatal_status', owner.EXPORT)
        assert len(symbol_names) == 14
        for name in symbol_names:
            changed = dict(symbols)
            changed[name] += 1
            reject('symbol-' + name, lambda: boundary_binding(*paths, changed),
                   controls, 'actual-symbol-and-instruction-binding')

        for name, value in (
                ('runtime_state', symbols['runtime_state'] + 8),
                ('exec_fetch_context', symbols['exec_fetch_context'] + 8),
                ('exec_fetch_context_end', symbols['exec_fetch_context_end'] + 8),
                ('CTX', CONTEXT + 8),
                ('__kernel_start', CONTEXT),
                ('__kernel_end', CONTEXT + CONTEXT_BYTES)):
            changed = dict(symbols)
            changed[name] = value
            reject('physical-' + name,
                   lambda: runtime.storage_prepare_physical_views(changed, loads, roots),
                   controls, 'physical-root-containment')

        for root_name, address in (('runtime', symbols['runtime_state']), ('device-context', CONTEXT)):
            for stem, size in STACKS:
                changed = dict(symbols)
                changed[stem + '_stack'], changed[stem + '_top'] = address, address + size
                moved_roots = copy.deepcopy(roots)
                for row in moved_roots:
                    if row['name'] == stem + '_stack':
                        row.update(start=address, end=address + size, bytes=size)
                reject(f'{root_name}-overlap-{stem}',
                       lambda: runtime.storage_prepare_physical_views(changed, loads, moved_roots),
                       controls, 'physical-stack-exclusion')

        runtime_address = symbols['runtime_state']
        load_indices = [index for index, row in enumerate(loads)
                        if row['physical'] <= runtime_address < runtime_address + RUNTIME_BYTES <=
                        row['physical'] + row['memory_bytes']]
        assert len(load_indices) == 1
        load_index = load_indices[0]
        changed_loads = copy.deepcopy(loads)
        changed_loads[load_index]['flags'] = 7
        reject('runtime-load-writable-executable',
               lambda: runtime.storage_prepare_physical_views(symbols, changed_loads, roots),
               controls, 'physical-load-permissions')
        changed_loads = copy.deepcopy(loads)
        del changed_loads[load_index]
        reject('runtime-load-missing',
               lambda: runtime.storage_prepare_physical_views(symbols, changed_loads, roots),
               controls, 'physical-load-containment')
        changed_loads = copy.deepcopy(loads)
        changed_loads.append(copy.deepcopy(loads[load_index]))
        reject('runtime-load-duplicate',
               lambda: runtime.storage_prepare_physical_views(symbols, changed_loads, roots),
               controls, 'physical-load-containment')
        changed_loads = copy.deepcopy(loads)
        context_load = copy.deepcopy(loads[load_index])
        context_load.update(physical=CONTEXT, virtual=CONTEXT,
                            memory_bytes=CONTEXT_BYTES, file_bytes=CONTEXT_BYTES)
        changed_loads.append(context_load)
        reject('device-context-covered-by-pt-load',
               lambda: runtime.storage_prepare_physical_views(symbols, changed_loads, roots),
               controls, 'physical-device-reservation')

        runtime_roots = [row for row in roots if row['name'] == 'exec_fetch_context']
        assert len(runtime_roots) == 1
        changed_roots = [copy.deepcopy(row) for row in roots if row['name'] != 'exec_fetch_context']
        reject('runtime-resident-root-missing',
               lambda: runtime.storage_prepare_physical_views(symbols, loads, changed_roots),
               controls, 'physical-resident-root')
        changed_roots = copy.deepcopy(roots) + [copy.deepcopy(runtime_roots[0])]
        reject('runtime-resident-root-duplicate',
               lambda: runtime.storage_prepare_physical_views(symbols, loads, changed_roots),
               controls, 'physical-resident-root')
        changed_roots = copy.deepcopy(roots)
        for row in changed_roots:
            if row['name'] == 'exec_fetch_context':
                row['bytes'] -= 8
                row['end'] -= 8
        reject('runtime-resident-root-truncated',
               lambda: runtime.storage_prepare_physical_views(symbols, loads, changed_roots),
               controls, 'physical-resident-root')

        assert len(controls) == 88
        assert owner.identity(runtime_report) == report['runtime_report']
        for name, path in zip(('linked', 'image'), paths, strict=True):
            assert owner.identity(path) == built['executable'][name]
        for path, digest in zip(layer['object_paths'], layer['object_sha256'], strict=True):
            assert owner.sha(Path(path).read_bytes()) == digest
        for name, receipt in built['source_inputs'].items():
            assert owner.identity(runtime.ROOT / name) == receipt
        report.update(
            status='PASS', native_object_count=92, preserved_predecessor_objects=91,
            current_native_object_count=built['native']['linked_object_count'],
            rejected_controls=len(controls), controls=controls, transport=binding, physical=views,
            boot_stack={name: stack[name] for name in (
                'maximum_stack_bytes', 'required_stack_bytes', 'configured_stack_bytes',
                'minimum_capacity_multiple', 'additional_reserve_bytes', 'native_regions')},
            storage_export_stack_bytes=function['bytes'], storage_call_stack_bytes=callers[0]['bound'],
            component_report=layer['storage_prepare_report'],
            native_storage_source=part['binding']['source'],
            original_provider_objects_unchanged=True,
            original_admission_and_pic_guards_bound=True,
            original_snapshot_arguments_bound=True,
            copied_image_instruction_controls_bypass_image_receipt=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.runtime_report.resolve(), args.output)
    print(json.dumps({name: report[name] for name in (
        'status', 'native_object_count', 'preserved_predecessor_objects', 'rejected_controls')}))


if __name__ == '__main__':
    main()
