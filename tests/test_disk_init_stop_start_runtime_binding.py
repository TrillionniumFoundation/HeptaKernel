#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check runtime92 stop coordination, exact native custody and terminal envelope.

Changed images are private byte-level controls. None is loaded or executed.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stop-start runtime binding requires assertions')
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
import disk_init_activation_start_runtime_build_support as activating
import disk_init_paging_activate_runtime_build_support as paging
import disk_init_stop_start_runtime_build_support as owner


def stop_start_layer(current):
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
    assert current['schema']==activating.SCHEMA and current['linked_object_count']==93
    layer=activating.read_preserved_runtime(current)
    assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==92
    return layer


def reject(name, action, controls):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        controls.append(dict(name=name, status='REJECT', exception=type(error).__name__, executed=False))
    else:
        raise AssertionError(('changed stop-start binding accepted', name))


def transport_controls(paths, symbols, output):
    controls = []
    arguments, returned, halt = (symbols[name] for name in
        ('stop_report_arguments_site','stop_report_call_return','halt_forever'))
    targets = (
        ('interrupt-disable', symbols['fatal_status']), ('save-r12', arguments),
        ('capture-rsp', arguments + 2), ('stack-alignment', arguments + 8),
        ('status-width', arguments + 9), ('status-register', arguments + 11),
        ('runtime-root', arguments + 15), ('runtime-length', arguments + 20),
        ('observation-root', arguments + 27), ('observation-length', arguments + 32),
        ('call-opcode', symbols['stop_report_call_site']), ('native-target', symbols['stop_report_call_site'] + 1),
        ('restore-rsp', returned), ('restore-r12', returned + 3),
        ('halt-disable', halt), ('halt-instruction', halt + 1), ('halt-loop', halt + 3))
    for index, path in enumerate(paths):
        raw = path.read_bytes(); parsed = runtime.elf(raw); section = parsed['sections']['.text']
        for name, address in targets:
            changed = bytearray(raw); offset = section['offset'] + address - section['address']
            assert section['offset'] <= offset < section['offset'] + section['size']
            changed[offset] ^= 1
            target = output / f'{parsed["bits"]}-{name}.elf'; target.write_bytes(changed)
            pair = list(paths); pair[index] = target
            reject(f'{parsed["bits"]}-{name}', lambda: runtime.stop_report_binding(*pair, symbols), controls)
    names = ('fatal_status','stop_report_arguments_site','stop_report_call_site','stop_report_call_return',
        'stop_report_restore_return','halt_forever','exec_fetch_context','exec_fetch_context_end',
        'runtime_state','stop_report_state',owner.EXPORT)
    for name in names:
        changed = dict(symbols); changed[name] += 1
        reject('symbol-' + name, lambda: runtime.stop_report_binding(*paths, changed), controls)
    changed = dict(symbols); changed['stop_report_count_site'] = arguments
    reject('assembly-observation-label', lambda: runtime.stop_report_binding(*paths, changed), controls)
    assert len(controls) == 2 * len(targets) + len(names) + 1 == 46
    return controls


def native_controls(layer, paths, output, *, bootcall_inputs=None):
    controls = []
    for path in paths:
        raw = path.read_bytes(); parsed = runtime.elf(raw); section = parsed['sections']['.text']
        rows = owner.stop_start_text_binding(layer, parsed, bootcall_inputs=bootcall_inputs)
        for name in (owner.EXPORT, owner.REPORT):
            changed = bytearray(raw); changed[section['offset'] + rows[name]['text_base'] - section['address']] ^= 1
            target = output / f'{parsed["bits"]}-{name}-text.elf'; target.write_bytes(changed)
            reject(f'{parsed["bits"]}-{name}-text',
                lambda: owner.stop_start_text_binding(layer, runtime.elf(target.read_bytes()), bootcall_inputs=bootcall_inputs), controls)
        caller = rows[owner.EXPORT]; metadata = parsed['sections'][caller['metadata_section']]
        changed = bytearray(raw); changed[metadata['offset'] + caller['metadata_bytes'] - 1] ^= 1
        target = output / f'{parsed["bits"]}-bootcall-metadata.elf'; target.write_bytes(changed)
        reject(f'{parsed["bits"]}-bootcall-metadata',
            lambda: owner.stop_start_text_binding(layer, runtime.elf(target.read_bytes()), bootcall_inputs=bootcall_inputs), controls)
        relocation = caller['relocations'][0]
        changed = bytearray(raw)
        changed[section['offset'] + caller['text_base'] - section['address'] + relocation['offset']] ^= 1
        target = output / f'{parsed["bits"]}-privileged-import.elf'; target.write_bytes(changed)
        reject(f'{parsed["bits"]}-privileged-import',
            lambda: owner.stop_start_text_binding(layer, runtime.elf(target.read_bytes()), bootcall_inputs=bootcall_inputs), controls)
    assert len(controls) == 8
    return controls


def physical_controls(physical):
    symbols, loads, roots = physical['symbols'], physical['allocated_load_segments'], physical['resident_roots']
    controls = []
    for name in ('runtime_state','exec_fetch_context','exec_fetch_context_end','stop_report_state'):
        changed = dict(symbols); changed[name] += 8
        reject('physical-' + name, lambda: runtime.stop_start_physical_views(changed, loads, roots), controls)
    for stem, size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        changed = dict(symbols); changed[stem + '_stack'] = symbols['runtime_state']
        changed[stem + '_top'] = changed[stem + '_stack'] + size
        reject('stack-overlap-' + stem, lambda: runtime.stop_start_physical_views(changed, loads, roots), controls)
    for name in ('exec_fetch_context','stop_report_state'):
        changed = copy.deepcopy(roots)
        next(row for row in changed if row['name'] == name)['bytes'] += 8
        reject('resident-size-' + name, lambda: runtime.stop_start_physical_views(symbols, loads, changed), controls)
    changed = copy.deepcopy(loads)
    for row in changed:
        if row['flags'] == 6: row['flags'] = 7
    reject('executable-writable-roots', lambda: runtime.stop_start_physical_views(symbols, changed, roots), controls)
    assert len(controls) == 11
    return controls


def run(runtime_report, output):
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-stop-start-runtime-binding.v1', status='FAIL',
        runtime_report=owner.identity(runtime_report), native_executions=0,
        guest_executions=0, changed_image_executions=0,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        built = runtime.verify_runtime(runtime_report); layer = stop_start_layer(built['native'])
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 92
        previous = owner.read_preserved_runtime(layer)
        assert previous['linked_object_count'] == 91
        assert layer['object_paths'][:91] == previous['object_paths']
        assert layer['object_sha256'][:91] == previous['object_sha256']
        assert layer['ordinary_graph_sizes'] == previous['ordinary_graph_sizes']
        assert layer['stop_start_added_object_count'] == 1 and layer['stop_start_existing_objects_unchanged'] == 91
        assert not layer['stop_start_new_closed_ordinary_graph'] and not layer['stop_start_mixed_native_prelink_gate_claimed']
        provider = layer['stop_start_privileged_import_binding']
        assert provider['complete_original_object_identical'] and provider['complete_original_compiler_output_identical']
        assert provider['original_reporter_instances'] == 1 and provider['new_reporter_objects'] == 0
        physical = built['physical_binding']; symbols = physical['symbols']
        paths = [Path(built['executable'][name]['path']) for name in ('linked','image')]
        binding = runtime.stop_report_binding(*paths, symbols)
        assert binding == built['native_stop_report_binding']
        assert binding['native_export'] == owner.EXPORT and binding['terminal_export'] == owner.REPORT
        assert binding['interrupts_disabled_before_call'] and binding['every_native_result_leads_to_halt']
        assert binding['original_rsp_and_r12_restored'] and binding['status_bits'] == 64
        views = runtime.stop_start_physical_views(symbols, physical['allocated_load_segments'], physical['resident_roots'])
        assert views == physical['native_stop_start_containment'] and views['root_bytes'] == [512,16]
        assert views['all_four_active_stacks_excluded'] and views['new_resident_roots'] == 0
        assert built['fault_path_kind'] == binding['fault_path_kind'] == 'hia-stop-start-v1'
        stack = built['fault_stack_proof']
        assert stack['fatal_path_kind'] == 'hia-stop-start-v1' and stack['fatal_root_call']['target_name'] == owner.EXPORT
        assert stack['original_stop_report_reachable']
        assert stack['required_stack_bytes'] <= stack['configured_stack_bytes'] == 16384
        assert stack['minimum_capacity_multiple'] == 3 and stack['additional_reserve_bytes'] == 4096
        assert len(built['native_call_binding']) == 25
        assert built['native_call_binding']['stop_report']['target_symbol'] == owner.EXPORT
        controls = []
        key = 'preserved_callback_finish_runtime_report'
        for label, field, value in (
            ('predecessor-digest','sha256','0' * 64),
            ('predecessor-size','bytes',layer[key]['bytes'] + 1),
            ('predecessor-path','path',str(output / 'missing.json'))):
            changed = dict(layer); changed[key] = dict(layer[key]); changed[key][field] = value
            reject(label, lambda: owner.read_preserved_runtime(changed), controls)
        controls.extend(transport_controls(paths, symbols, output))
        controls.extend(native_controls(layer, paths, output, bootcall_inputs=(dispatch_owner if built['native']['schema']==dispatch_owner.SCHEMA else loader_owner).bootcall_inputs(built['native'])))
        controls.extend(physical_controls(physical))
        assert len(controls) == 68
        assert owner.identity(runtime_report) == report['runtime_report']
        for name, path in zip(('linked','image'), paths, strict=True):
            assert owner.identity(path) == built['executable'][name]
        for path, digest in zip(layer['object_paths'], layer['object_sha256'], strict=True):
            assert owner.sha(Path(path).read_bytes()) == digest
        for name, receipt in built['source_inputs'].items(): assert owner.identity(ROOT / name) == receipt
        report.update(status='PASS', current_runtime_native_object_count=built['native_linked_object_count'], native_object_count=92, preserved_predecessor_objects=91,
            assembly_call_sites=25, rejected_controls=len(controls), controls=controls,
            transport=binding, physical=views, privileged_import_binding=provider,
            new_closed_ordinary_graphs=0, original_reporter_instances=1,
            fault_path_kind='hia-stop-start-v1',
            fault_stack={name: stack[name] for name in
                ('maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')},
            native_coordinator_source=layer['stop_start']['binding']['source'],
            native_report=layer['stop_start_report'], original_provider_objects_unchanged=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); report = run(args.runtime_report, args.output)
    print(json.dumps({name: report[name] for name in
        ('status','native_object_count','preserved_predecessor_objects','rejected_controls')}))


if __name__ == '__main__':
    main()
