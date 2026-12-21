#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the runtime91 completion owner's custody, transport and frame roots."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-completion runtime binding requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_import_prepare_runtime_build_support as importing
import disk_init_device_prepare_runtime_build_support as preparing
import disk_init_descriptor_start_runtime_build_support as describing
import disk_init_paging_activate_runtime_build_support as paging
import disk_init_activation_start_runtime_build_support as activating
import disk_init_stop_start_runtime_build_support as stopping
import disk_init_callback_finish_runtime_build_support as owner


def callback_finish_layer(current):
    if current['schema']==owner.SCHEMA:
        return current
    if current['schema']==runtime.native.SCHEMA:
        assert current['linked_object_count']==101
        current=runtime.native.read_preserved_runtime(current)
    if current['schema']==runtime.native.base.SCHEMA:
        assert current['linked_object_count']==100
        current=runtime.native.base.read_preserved_runtime(current)
    if current['schema']==runtime.native.base.base.SCHEMA:
        assert current['linked_object_count']==99
        current=runtime.native.base.base.read_preserved_runtime(current)
    if current['schema']==runtime.native.base.base.base.SCHEMA:
        assert current['linked_object_count']==98
        current=runtime.native.base.base.base.read_preserved_runtime(current)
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
    assert current['schema']==stopping.SCHEMA and current['linked_object_count']==92
    # Authenticate every predecessor before parsing its JSON fields.
    layer=stopping.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==91
    return layer


def reject(name, action, controls):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        controls.append(dict(name=name, status='REJECT', exception=type(error).__name__))
    else:
        raise AssertionError(('changed callback-completion binding accepted', name))


def run(runtime_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-callback-finish-runtime-binding.v2',
        status='FAIL', runtime_report=owner.identity(runtime_report),
        native_executions=0, guest_executions=0, runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        built = runtime.verify_runtime(runtime_report)
        layer = callback_finish_layer(built['native'])
        owner.verify_build(layer)
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 91
        previous = owner.read_preserved_runtime(layer)
        assert previous['linked_object_count'] == 90
        assert layer['object_paths'][:90] == previous['object_paths']
        assert layer['object_sha256'][:90] == previous['object_sha256']
        assert layer['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [1]
        part = layer['callback_finish']
        gate = part['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
        physical = built['physical_binding']; symbols = physical['symbols']
        paths = [Path(built['executable'][name]['path']) for name in ('linked', 'image')]
        binding = runtime.callback_dispatch_binding(*paths, symbols)
        assert binding == built['native_callback_dispatch_binding']
        views = runtime.callback_finish_physical_views(symbols, physical['allocated_load_segments'], physical['resident_roots'])
        assert views == physical['native_callback_finish_containment']
        assert views['frame_scalar'] == symbols['syscall_top'] - 160
        assert views['new_resident_roots'] == 0 and views['frame_and_runtime_pairwise_disjoint']
        assert binding['captured_frame_reloaded_after_success'] and not binding['architectural_return_is_status']
        stack = built['callback_finish_stack_proof']
        assert stack['schema'] == 'heptakernel.disk-init-callback-dispatch-stack-proof.v1'
        assert stack['callback_dispatch_transport_bound'] is True
        assert stack['captured_frame_return_restored'] and not stack['ordinary_user_return_qualified']
        assert stack['required_stack_bytes'] <= stack['configured_stack_bytes'] == 262144
        controls = []
        receipt_name = 'preserved_callback_observe_runtime_report'
        for label, field, value in (
            ('predecessor-digest', 'sha256', '0' * 64),
            ('predecessor-size', 'bytes', layer[receipt_name]['bytes'] + 1),
            ('predecessor-path', 'path', str(output / 'missing.json'))):
            changed = dict(layer); changed[receipt_name] = dict(layer[receipt_name])
            changed[receipt_name][field] = value
            reject(label, lambda: owner.read_preserved_runtime(changed), controls)
        parsed = [runtime.elf(path.read_bytes()) for path in paths]
        targets = (
            ('terminal-status', symbols['callback_dispatch_action_site'] + 3),
            ('terminal-target', symbols['callback_dispatch_action_site'] + 5),
            ('bridge-result-word', symbols['callback_dispatch_arguments_site']),
            ('frame-root', symbols['callback_dispatch_arguments_site'] + 6),
            ('frame-length', symbols['callback_dispatch_arguments_site'] + 11),
            ('runtime-root', symbols['callback_dispatch_arguments_site'] + 18),
            ('runtime-length', symbols['callback_dispatch_arguments_site'] + 23),
            ('frame-scalar-width', symbols['callback_dispatch_arguments_site'] + 27),
            ('native-target', symbols['callback_dispatch_call_site'] + 1),
            ('full-status-width', symbols['callback_dispatch_action_return']),
            ('status-refusal-target', symbols['callback_dispatch_action_return'] + 5),
            ('restored-frame-root', symbols['callback_finish_restore_frame_site'] + 3),
            ('restored-frame-width', symbols['callback_finish_restore_frame_site']),
            ('saved-register-restore', symbols['callback_finish_restore_return'] + 5),
            ('callback-ret', symbols['callback_finish_return_end'] - 1),
        )
        for index, (path, image) in enumerate(zip(paths, parsed, strict=True)):
            original = path.read_bytes(); section = image['sections']['.text']
            for label, address in targets:
                raw = bytearray(original)
                offset = section['offset'] + address - section['address']
                assert section['offset'] <= offset < section['offset'] + section['size']
                raw[offset] ^= 1
                target = output / f'{image["bits"]}-{label}.elf'; target.write_bytes(raw)
                pair = list(paths); pair[index] = target
                reject(f'{image["bits"]}-{label}', lambda: runtime.callback_dispatch_binding(*pair, symbols), controls)
            row = owner.callback_finish_graph_text_binding(layer, image)[owner.EXPORT]
            raw = bytearray(original)
            raw[section['offset'] + row['text_base'] - section['address']] ^= 1
            target = output / f'{image["bits"]}-native-text.elf'; target.write_bytes(raw)
            reject(f'{image["bits"]}-native-text',
                lambda: owner.callback_finish_graph_text_binding(layer, runtime.elf(target.read_bytes())), controls)
            metadata = image['sections']['.hia.abi']
            at = row['metadata_offset'] + row['metadata_bytes'] - 1
            assert 0 <= at < metadata['size']
            raw = bytearray(original); raw[metadata['offset'] + at] ^= 1
            target = output / f'{image["bits"]}-native-metadata.elf'; target.write_bytes(raw)
            reject(f'{image["bits"]}-native-metadata',
                lambda: owner.callback_finish_graph_text_binding(layer, runtime.elf(target.read_bytes())), controls)
        symbol_names = ('bridge_call_return', 'callback_dispatch_arguments_site',
            'callback_dispatch_call_site', 'callback_dispatch_call_return',
            'callback_dispatch_action_site', 'callback_dispatch_action_return', 'callback_dispatch_guard_return',
            'callback_finish_restore_frame_site', 'callback_finish_restore_return', 'callback_finish_return_end',
            'process_exit', 'fatal_status', 'captured_frame', 'exec_fetch_context', 'exec_fetch_context_end', 'runtime_state')
        for name in symbol_names:
            changed = dict(symbols); changed[name] += 1
            reject('symbol-' + name, lambda: runtime.callback_dispatch_binding(*paths, changed), controls)
        physical_names = ('runtime_state', 'exec_fetch_context', 'exec_fetch_context_end',
                          'captured_frame', 'user_context_end', 'syscall_stack', 'syscall_top')
        for name in physical_names:
            changed = dict(symbols); changed[name] += 8
            reject('physical-' + name, lambda: runtime.callback_finish_physical_views(
                changed, physical['allocated_load_segments'], physical['resident_roots']), controls)
        for stem, size in (('boot', 65536), ('fault', 16384), ('irq', 262144)):
            changed = dict(symbols)
            changed[stem + '_stack'] = symbols['syscall_top'] - 160
            changed[stem + '_top'] = changed[stem + '_stack'] + size
            reject('frame-overlap-' + stem, lambda: runtime.callback_finish_physical_views(
                changed, physical['allocated_load_segments'], physical['resident_roots']), controls)
        loads = copy.deepcopy(physical['allocated_load_segments'])
        for row in loads:
            if row['flags'] == 6: row['flags'] = 7
        reject('executable-writable-root', lambda: runtime.callback_finish_physical_views(
            symbols, loads, physical['resident_roots']), controls)
        expected_controls = 3 + 2 * (len(targets) + 2) + len(symbol_names) + len(physical_names) + 3 + 1
        assert len(controls) == expected_controls == 64
        assert owner.identity(runtime_report) == report['runtime_report']
        for name, path in zip(('linked', 'image'), paths, strict=True):
            assert owner.identity(path) == built['executable'][name]
        for path, digest in zip(layer['object_paths'], layer['object_sha256'], strict=True):
            assert owner.sha(Path(path).read_bytes()) == digest
        for name, receipt in built['source_inputs'].items():
            assert owner.identity(runtime.ROOT / name) == receipt
        report.update(status='PASS', current_runtime_native_object_count=built['native_linked_object_count'], native_object_count=91, preserved_predecessor_objects=90,
            rejected_controls=len(controls), controls=controls, transport=binding, physical=views,
            syscall_stack={name: stack[name] for name in ('maximum_stack_bytes', 'required_stack_bytes', 'configured_stack_bytes')},
            native_completion_source=part['binding']['source'], original_provider_objects_unchanged=True)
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
    args = parser.parse_args(); report = run(args.runtime_report.resolve(), args.output)
    print(json.dumps({name: report[name] for name in
        ('status', 'native_object_count', 'preserved_predecessor_objects', 'rejected_controls')}))


if __name__ == '__main__':
    main()
