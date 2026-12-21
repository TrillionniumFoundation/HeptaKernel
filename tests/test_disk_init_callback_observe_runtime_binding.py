#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the runtime90 observer's exact transport, custody and stack evidence."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-observer runtime binding requires assertions')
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
import disk_init_callback_observe_runtime_build_support as owner
import disk_init_callback_finish_runtime_build_support as completion


def callback_observe_layer(current):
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
    assert current['schema']==completion.SCHEMA and current['linked_object_count']==91
    # Both newer owners authenticate path, byte length and digest before parse.
    layer=completion.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==90
    return layer


def reject(name, action, controls):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        controls.append(dict(name=name, status='REJECT', exception=type(error).__name__))
    else:
        raise AssertionError(('changed observer binding accepted', name))


def run(runtime_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-callback-observe-runtime-binding.v1',
        status='FAIL', runtime_report=owner.identity(runtime_report),
        native_executions=0, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built = runtime.verify_runtime(runtime_report)
        layer = callback_observe_layer(built['native'])
        owner.verify_build(layer)
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 90
        previous = owner.read_preserved_runtime(layer)
        assert previous['linked_object_count'] == 89
        assert layer['object_paths'][:89] == previous['object_paths']
        assert layer['object_sha256'][:89] == previous['object_sha256']
        assert layer['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [1]
        part = layer['callback_observe']
        gate = part['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
        physical = built['physical_binding']
        symbols = physical['symbols']
        paths = [Path(built['executable'][name]['path']) for name in ('linked', 'image')]
        binding = runtime.callback_observe_binding(*paths, symbols)
        assert binding == built['native_callback_observe_binding']
        views = runtime.callback_observe_physical_views(symbols, physical['allocated_load_segments'], physical['resident_roots'])
        assert views == physical['native_callback_observe_containment']
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots'] == 0
        stack = built['syscall_exit_stack_proof']
        assert stack['actual_callback_kind'] == 'hia-callback-observe-v1'
        assert stack['actual_exit_kind'] == 'hia-exit-publish-v1'
        assert stack['required_fault_capture_kind'] == 'hia-fault-publish-v1'
        assert stack['initial_stack_bytes'] == 224
        assert stack['callback']['observer_scalar_frame'] == symbols['syscall_top'] - 160
        assert stack['callback']['observer_scalar_rsp'] == symbols['syscall_top'] - 224
        assert stack['required_stack_bytes'] <= stack['configured_stack_bytes'] == 262144
        assert stack['minimum_capacity_multiple'] == 3 and stack['additional_reserve_bytes'] == 4096
        controls = []
        for label, field, value in (
            ('predecessor-digest', 'sha256', '0' * 64),
            ('predecessor-size', 'bytes', layer['preserved_exit_publish_runtime_report']['bytes'] + 1),
            ('predecessor-path', 'path', str(output / 'missing.json'))):
            changed = dict(layer)
            changed['preserved_exit_publish_runtime_report'] = dict(layer['preserved_exit_publish_runtime_report'])
            changed['preserved_exit_publish_runtime_report'][field] = value
            reject(label, lambda: owner.read_preserved_runtime(changed), controls)
        parsed = [runtime.elf(path.read_bytes()) for path in paths]
        targets = (
            ('saved-register-prefix', symbols['syscall_callback']),
            ('frame-full-width', symbols['callback_observe_arguments_site']),
            ('rsp-full-width', symbols['callback_observe_arguments_site'] + 3),
            ('runtime-base', symbols['callback_observe_arguments_site'] + 9),
            ('runtime-length', symbols['callback_observe_arguments_site'] + 14),
            ('captured-slot-base', symbols['callback_observe_arguments_site'] + 21),
            ('captured-slot-length', symbols['callback_observe_arguments_site'] + 26),
            ('native-target', symbols['callback_observe_call_site'] + 1),
            ('full-status-width', symbols['callback_observe_call_return']),
            ('status-branch', symbols['callback_observe_call_return'] + 5),
        )
        for index, (path, image) in enumerate(zip(paths, parsed, strict=True)):
            original = path.read_bytes()
            section = image['sections']['.text']
            for label, address in targets:
                raw = bytearray(original)
                offset = section['offset'] + address - section['address']
                assert section['offset'] <= offset < section['offset'] + section['size']
                raw[offset] ^= 1
                target = output / f'{image["bits"]}-{label}.elf'
                target.write_bytes(raw)
                pair = list(paths); pair[index] = target
                reject(f'{image["bits"]}-{label}', lambda: runtime.callback_observe_binding(*pair, symbols), controls)
            row = owner.callback_observe_graph_text_binding(layer, image)[owner.EXPORT]
            raw = bytearray(original)
            raw[section['offset'] + row['text_base'] - section['address']] ^= 1
            target = output / f'{image["bits"]}-native-text.elf'; target.write_bytes(raw)
            reject(f'{image["bits"]}-native-text',
                lambda: owner.callback_observe_graph_text_binding(layer, runtime.elf(target.read_bytes())), controls)
            metadata = image['sections']['.hia.abi']
            at = row['metadata_offset'] + row['metadata_bytes'] - 1
            assert 0 <= at < metadata['size']
            raw = bytearray(original)
            raw[metadata['offset'] + at] ^= 1
            target = output / f'{image["bits"]}-native-metadata.elf'
            target.write_bytes(raw)
            reject(f'{image["bits"]}-native-metadata',
                lambda: owner.callback_observe_graph_text_binding(layer, runtime.elf(target.read_bytes())), controls)
        for name in ('syscall_callback', 'boot_flow_end', 'callback_observe_arguments_site',
                     'callback_observe_call_site', 'callback_observe_call_return',
                     'callback_observe_guard_return', 'bridge_arguments_site'):
            changed = dict(symbols); changed[name] += 1
            reject('symbol-' + name, lambda: runtime.callback_observe_binding(*paths, changed), controls)
        for name in ('runtime_state', 'exec_fetch_context', 'exec_fetch_context_end',
                     'captured_frame', 'user_context_end'):
            changed = dict(symbols); changed[name] += 8
            reject('physical-' + name, lambda: runtime.callback_observe_physical_views(
                changed, physical['allocated_load_segments'], physical['resident_roots']), controls)
        for stem, size in (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144)):
            changed = dict(symbols)
            changed[stem + '_stack'] = symbols['runtime_state']
            changed[stem + '_top'] = symbols['runtime_state'] + size
            reject('overlap-' + stem, lambda: runtime.callback_observe_physical_views(
                changed, physical['allocated_load_segments'], physical['resident_roots']), controls)
        loads = copy.deepcopy(physical['allocated_load_segments'])
        for row in loads:
            if row['flags'] == 6:
                row['flags'] = 7
        reject('executable-writable-root', lambda: runtime.callback_observe_physical_views(
            symbols, loads, physical['resident_roots']), controls)
        assert len(controls) == 44
        assert owner.identity(runtime_report) == report['runtime_report']
        for name, path in zip(('linked', 'image'), paths, strict=True):
            assert owner.identity(path) == built['executable'][name]
        for path, digest in zip(layer['object_paths'], layer['object_sha256'], strict=True):
            assert owner.sha(Path(path).read_bytes()) == digest
        for name, receipt in built['source_inputs'].items():
            assert owner.identity(runtime.ROOT / name) == receipt
        report.update(status='PASS', native_object_count=90,
            current_native_object_count=built['native']['linked_object_count'], preserved_predecessor_objects=89,
            rejected_controls=len(controls), controls=controls, transport=binding, physical=views,
            syscall_stack={name: stack[name] for name in ('initial_stack_bytes',
                'maximum_stack_bytes', 'required_stack_bytes', 'configured_stack_bytes')},
            native_observer_source=part['binding']['source'], original_provider_objects_unchanged=True)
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
    print(json.dumps({name: report[name] for name in
        ('status', 'native_object_count', 'preserved_predecessor_objects', 'rejected_controls')}))


if __name__ == '__main__':
    main()
