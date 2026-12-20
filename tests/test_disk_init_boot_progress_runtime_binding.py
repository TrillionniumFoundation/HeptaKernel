#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check three progress calls, the retained phase4 owner and real stack debt.

Changed ELF images go directly to instruction and native-text binders. Their
original whole-image receipts do not short-circuit these rejection controls.
The unexpected entry-return path is checked statically, without executing IRET.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-progress runtime binding requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_boot_progress_runtime_build_support as owner

KIND = 'hia-boot-progress-v2'
STAGES = {'memory': 2, 'enter': 11, 'return': 14}
STACKS = (('boot', 65536), ('fault', 16384),
          ('syscall', 262144), ('irq', 262144))


def boot_progress_layer(current):
    """Require the exact v2 three-call integration layer."""
    if current['schema']==runtime.native.SCHEMA:
        assert current['linked_object_count']==100
        current=runtime.native.read_preserved_runtime(current)
    assert current['schema']==owner.SCHEMA
    assert current['status']=='COMPILED' and current['linked_object_count']==99
    return current


def reject(name, action, controls, stage):
    try:
        action()
    except (AssertionError, KeyError, ValueError) as error:
        controls.append(dict(name=name, status='REJECT', stage=stage,
                             exception=type(error).__name__))
    else:
        raise AssertionError(('changed boot-progress binding accepted', name))


def boundary_binding(linked, image, symbols):
    runtime.call_binding(linked, image, symbols)
    runtime.memory_admit_binding(linked, image, symbols, expected_progress_kind=KIND)
    runtime.memory_start_binding(linked, image, symbols, expected_progress_kind=KIND)
    runtime.timer_binding(linked, image, symbols)
    return runtime.boot_progress_binding(linked, image, symbols)


def changed_image(path, image, output, label, address, *, mask=1, replacement=None):
    raw = bytearray(path.read_bytes())
    section = image['sections']['.text']
    at = section['offset'] + address - section['address']
    size = len(replacement) if replacement is not None else 1
    assert section['offset'] <= at < at + size <= section['offset'] + section['size']
    if replacement is not None:
        raw[at:at + size] = replacement
    else:
        if mask == 8:
            assert raw[at] == 0x48  # Clearing REX.W makes TEST ignore the high 32 bits.
        raw[at] ^= mask
    target = output / f'{image["bits"]}-{label}.elf'
    target.write_bytes(raw)
    return target


def run(runtime_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-boot-progress-runtime-binding.v2',
        status='FAIL', runtime_report=owner.identity(runtime_report),
        native_executions=0, guest_executions=0, changed_image_executions=0, runtime_qualified=False,
        architectural_entry_return_executed=False, full_linux_acceptance='HOLD')
    try:
        built = runtime.verify_runtime(runtime_report)
        current_native_object_count = len(built['native']['object_paths'])
        assert current_native_object_count==100
        layer = boot_progress_layer(built['native'])
        owner.verify_build(layer)
        assert layer['schema'] == owner.SCHEMA and layer['linked_object_count'] == 99
        previous = owner.read_preserved_runtime(layer)
        assert previous['linked_object_count'] == 98
        assert layer['object_paths'][:98] == previous['object_paths']
        assert layer['object_sha256'][:98] == previous['object_sha256']
        assert layer['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [1]
        assert layer['boot_progress_existing_objects_unchanged'] == 98
        part = layer['boot_progress']
        gate = part['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'],
                gate['object_capacity'], gate['code']) == (1, 1, 0, 24, 0)
        assert part['external_provider_count'] == 0
        assert owner.EXPORT == 'native_disk_init_boot_progress'

        physical = built['physical_binding']
        symbols = physical['symbols']
        loads, roots = physical['allocated_load_segments'], physical['resident_roots']
        paths = [Path(built['executable'][key]['path']) for key in ('linked', 'image')]
        binding = boundary_binding(*paths, symbols)
        assert binding == built['native_boot_progress_binding']
        assert binding['native_export'] == owner.EXPORT
        assert binding['root_bytes'] == [512] and binding['machine_argument_words'] == 3
        assert binding['events'] == list(STAGES.values()) and binding['call_sites'] == 3
        assert binding['status_bits'] == 64 and binding['boot_progress_owned_by_hia'] is True
        assert binding['assembly_phase_or_stage_counter_publications'] is False
        assert binding['original_provider_arguments_reloaded'] is True
        assert binding['unexpected_entry_return_diagnostic'] == 1
        assert set(binding['calls']) == set(STAGES)
        for stage, event in STAGES.items():
            row = runtime.boot_progress_site_binding(*paths, symbols, stage)
            assert row == binding['calls'][stage]
            assert row['kind'] == KIND and row['stage'] == stage and row['event'] == event
            assert row['root_bytes'] == [512] and row['machine_argument_words'] == 3
            assert row['status_bits'] == 64
            assert len(bytes.fromhex(row['argument_bytes_hex'])) == 17
            assert len(bytes.fromhex(row['call_bytes_hex'])) == 5
            assert row['expected_component_status'] == (1 if stage == 'return' else 0)
            assert row['unconditional_fatal_after_return'] is (stage == 'return')
            assert row['full_runtime_view_and_event_bound'] is True
            assert row['assembly_phase_or_stage_counter_publications'] is False
            guard = bytes.fromhex(row['status_guard_bytes_hex'])
            if stage == 'return':
                assert len(guard) == 5 and guard[0] == 0xe9
                assert row['prior_status_guard_bytes_hex'] == ''
                assert row['following_arguments_and_call_bytes_hex'] == ''
                assert symbols['return_progress_arguments_site'] == symbols['enter_call_return']
                assert symbols['return_progress_guard_return'] == symbols['exec_start_refusal']
            else:
                assert len(guard) == 9 and guard[:5] == bytes.fromhex('48 85 c0 0f 85')
                assert len(bytes.fromhex(row['prior_status_guard_bytes_hex'])) == (34 if stage == 'enter' else 9)
                assert len(bytes.fromhex(row['following_arguments_and_call_bytes_hex'])) == {
                    'memory': 37 + 5, 'enter': 7 + 5}[stage]
        assert symbols['memory_progress_guard_return'] == symbols['memory_start_arguments_site']
        assert 'snapshot_progress_call_site' not in symbols
        assert binding['retained_phase4_binding']==built['native_import_prepare_binding']
        assert binding['retained_phase4_owner']==runtime.native.EXPORTS['import_prepare']
        assert binding['retained_phase4_calls']==1 and binding['new_phase4_progress_calls']==0
        assert binding['all_four_original_boot_boundaries_bound'] is True
        assert binding['legacy_four_progress_call_runtime_claimed'] is False
        assert binding['integration_contract']==owner.integration_binding()
        assert binding['integration_contract']==layer['boot_progress_integration_binding']
        assert part['runtime_qualified'] is False
        assert part['binding']['contract']['all_four_actual_boot_boundaries_require_binding'] is True
        assert symbols['enter_progress_guard_return'] == symbols['enter_arguments_site']

        calls = runtime.call_binding(*paths, symbols)
        expected_calls,expected_exports=34,28
        assert len(calls)==expected_calls and set(calls)==set(runtime.CALLS)
        export_counts=Counter(row['target_symbol'] for row in calls.values())
        assert export_counts==Counter(runtime.CALLS.values())
        assert len(export_counts)==expected_exports and export_counts[owner.EXPORT]==3
        assert export_counts[runtime.native.EXPORTS['import_prepare']]==1
        assert export_counts[runtime.native.EXPORTS['boot_observe']]==5
        assert all(count==1 for export,count in export_counts.items()
                   if export not in (owner.EXPORT,runtime.native.EXPORTS['boot_observe']))
        assert {name for name, row in calls.items() if row['target_symbol'] == owner.EXPORT} == {
            stage + '_progress' for stage in STAGES}

        views = runtime.boot_progress_physical_views(symbols, loads, roots)
        assert views == physical['native_boot_progress_containment']
        assert views['views'] == physical['native_boot_progress_views'] == [dict(
            name='runtime', address=symbols['runtime_state'], bytes=512, readonly=False)]
        assert views['root_bytes'] == [512]
        assert views['runtime_address'] == symbols['exec_fetch_context'] == symbols['runtime_state']
        assert symbols['exec_fetch_context_end'] == views['runtime_address'] + 512
        assert views['all_four_active_stacks_excluded'] is True and views['new_resident_roots'] == 0
        assert views['runtime_preserved_bytes_by_event'] == {'2': 504, '11': 496, '14': 504}
        assert views['retained_phase4_owner']==runtime.native.EXPORTS['import_prepare']
        assert views['retained_phase4_preserved_bytes']==496

        stack = built['boot_stack_proof']
        assert stack['status'] == 'PASS' and stack['candidate_only'] is False
        assert stack['native_regions'] == current_native_object_count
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
        assert len(callers) == 3
        call_addresses = {symbols[stage + '_progress_call_site']: stage for stage in STAGES}
        assert {call['address'] for call in callers} == set(call_addresses)
        for call in callers:
            assert call['bound'] == call['caller_debt'] + 8 + function['bytes'] <= stack['maximum_stack_bytes']
        call_bounds = {call_addresses[call['address']]: call['bound'] for call in callers}

        controls = []
        predecessor_key = 'preserved_callback_dispatch_runtime_report'
        for label, field, value in (
                ('predecessor-digest', 'sha256', '0' * 64),
                ('predecessor-size', 'bytes', layer[predecessor_key]['bytes'] + 1),
                ('predecessor-path', 'path', str(output / 'missing.json'))):
            changed = dict(layer)
            changed[predecessor_key] = dict(layer[predecessor_key])
            changed[predecessor_key][field] = value
            reject(label, lambda: owner.read_preserved_runtime(changed), controls, 'predecessor-receipt')

        targets = []
        for stage in STAGES:
            prefix = stage + '_progress'
            site, returned = symbols[prefix + '_arguments_site'], symbols[prefix + '_call_return']
            for label, address in (
                    ('runtime-pointer', site + 3), ('runtime-length', site + 8),
                    ('event', site + 13), ('native-target', symbols[prefix + '_call_site'] + 1)):
                targets.append((stage + '-' + label, address, 1, None))
            if stage == 'return':
                targets.append(('return-rax-overwrite', returned, 1, bytes.fromhex('b8 00 00 00 00')))
                targets.append(('return-fatal-target', returned + 1, 1, None))
            else:
                targets.extend(((stage + '-status-width', returned, 8, None),
                    (stage + '-status-branch', returned + 4, 1, None),
                    (stage + '-failure-target', returned + 5, 1, None)))
        for label, address in (
                ('memory-prior-status-width', symbols['memory_call_return']),
                ('snapshot-prior-status-width', symbols['snapshot_call_return']),
                ('timer-prior-status-width', symbols['timer_start_status_observe_call_return'])):
            targets.append((label, address, 8, None))
        for prefix, address, offsets in (
                ('memory-provider', symbols['memory_start_arguments_site'], (3, 8, 15, 20, 27, 33)),
                ('import-provider', symbols['import_arguments_site'], (1, 6, 13, 18, 25, 31))):
            for index, offset in enumerate(offsets):
                targets.append((prefix + '-argument-' + str(index + 1), address + offset, 1, None))
        targets.append(('enter-original-frame', symbols['enter_arguments_site'] + 3, 1, None))
        site=symbols['import_prepare_arguments_site']
        returned=symbols['import_prepare_call_return']
        for label,address,mask in (
                ('phase4-runtime-pointer',site+3,1),('phase4-runtime-length',site+8,1),
                ('phase4-native-target',symbols['import_prepare_call_site']+1,1),
                ('phase4-status-width',returned,8),('phase4-status-branch',returned+4,1),
                ('phase4-failure-target',returned+5,1)):
            targets.append((label,address,mask,None))
        assert len(targets) == 42

        for image_index, path in enumerate(paths):
            original = path.read_bytes()
            image = runtime.elf(original)
            assert image['bits'] == (64, 32)[image_index]
            for label, address, mask, replacement in targets:
                target = changed_image(path, image, output, label, address,
                                       mask=mask, replacement=replacement)
                pair = list(paths)
                pair[image_index] = target
                reject(f'{image["bits"]}-{label}', lambda: boundary_binding(*pair, symbols),
                       controls, 'actual-instruction-bytes')
            row = owner.boot_progress_graph_text_binding(layer, image)[owner.EXPORT]
            target = changed_image(path, image, output, 'native-text', row['text_base'])
            reject(f'{image["bits"]}-native-text',
                   lambda: owner.boot_progress_graph_text_binding(layer, runtime.elf(target.read_bytes())),
                   controls, 'complete-native-text')
            metadata = image['sections']['.hia.abi']
            at = row['metadata_offset'] + row['metadata_bytes'] - 1
            assert 0 <= at < metadata['size']
            raw = bytearray(original)
            raw[metadata['offset'] + at] ^= 1
            target = output / f'{image["bits"]}-native-metadata.elf'
            target.write_bytes(raw)
            reject(f'{image["bits"]}-native-metadata',
                   lambda: owner.boot_progress_graph_text_binding(layer, runtime.elf(target.read_bytes())),
                   controls, 'complete-native-abi')

        symbol_names = [stage + '_progress' + suffix for stage in STAGES
                        for suffix in ('_arguments_site', '_call_site', '_call_return', '_guard_return')]
        symbol_names += ['exec_fetch_context', 'runtime_state', owner.EXPORT, 'fatal_status',
            'memory_call_return', 'snapshot_call_return', 'timer_start_guard_return', 'enter_call_return',
            'memory_start_arguments_site', 'import_arguments_site', 'enter_arguments_site', 'exec_start_refusal']
        symbol_names += ['import_prepare_arguments_site','import_prepare_call_site',
            'import_prepare_call_return','import_prepare_guard_return']
        assert len(symbol_names) == 28
        for name in symbol_names:
            changed = dict(symbols)
            changed[name] += 1
            reject('symbol-' + name, lambda: boundary_binding(*paths, changed),
                   controls, 'actual-symbol-and-instruction-binding')

        for name in ('runtime_state', 'exec_fetch_context', 'exec_fetch_context_end'):
            changed = dict(symbols)
            changed[name] += 8
            reject('physical-' + name,
                   lambda: runtime.boot_progress_physical_views(changed, loads, roots),
                   controls, 'physical-root-containment')
        for stem, size in STACKS:
            changed = dict(symbols)
            address = symbols['runtime_state']
            changed[stem + '_stack'], changed[stem + '_top'] = address, address + size
            moved_roots = copy.deepcopy(roots)
            for row in moved_roots:
                if row['name'] == stem + '_stack':
                    row.update(start=address, end=address + size, bytes=size)
            reject('runtime-overlap-' + stem,
                   lambda: runtime.boot_progress_physical_views(changed, loads, moved_roots),
                   controls, 'physical-stack-exclusion')
        address = symbols['runtime_state']
        load_indices = [index for index, row in enumerate(loads)
                       if row['physical'] <= address < address + 512 <= row['physical'] + row['memory_bytes']]
        assert len(load_indices) == 1
        load_index = load_indices[0]
        changed_loads = copy.deepcopy(loads)
        changed_loads[load_index]['flags'] = 7
        reject('runtime-load-writable-executable',
               lambda: runtime.boot_progress_physical_views(symbols, changed_loads, roots),
               controls, 'physical-load-permissions')
        changed_loads = copy.deepcopy(loads)
        del changed_loads[load_index]
        reject('runtime-load-missing',
               lambda: runtime.boot_progress_physical_views(symbols, changed_loads, roots),
               controls, 'physical-load-containment')
        changed_loads = copy.deepcopy(loads) + [copy.deepcopy(loads[load_index])]
        reject('runtime-load-duplicate',
               lambda: runtime.boot_progress_physical_views(symbols, changed_loads, roots),
               controls, 'physical-load-containment')
        runtime_roots = [row for row in roots if row['name'] == 'exec_fetch_context']
        assert len(runtime_roots) == 1
        changed_roots = [copy.deepcopy(row) for row in roots if row['name'] != 'exec_fetch_context']
        reject('runtime-resident-root-missing',
               lambda: runtime.boot_progress_physical_views(symbols, loads, changed_roots),
               controls, 'physical-resident-root')
        changed_roots = copy.deepcopy(roots) + [copy.deepcopy(runtime_roots[0])]
        reject('runtime-resident-root-duplicate',
               lambda: runtime.boot_progress_physical_views(symbols, loads, changed_roots),
               controls, 'physical-resident-root')
        changed_roots = copy.deepcopy(roots)
        for row in changed_roots:
            if row['name'] == 'exec_fetch_context':
                row['bytes'] -= 8
                row['end'] -= 8
        reject('runtime-resident-root-truncated',
               lambda: runtime.boot_progress_physical_views(symbols, loads, changed_roots),
               controls, 'physical-resident-root')
        for name in ('memory_admit_binding', 'memory_start_binding'):
            check = getattr(runtime, name)
            for kind in ('original-assembly-boot-progress-v1','hia-boot-progress-v1'):
                reject(name + '-wrong-progress-kind-' + kind,
                       lambda: check(*paths, symbols, expected_progress_kind=kind),
                       controls, 'explicit-progress-kind')

        assert len(controls) == 136
        assert owner.identity(runtime_report) == report['runtime_report']
        for name, path in zip(('linked', 'image'), paths, strict=True):
            assert owner.identity(path) == built['executable'][name]
        for path, digest in zip(layer['object_paths'], layer['object_sha256'], strict=True):
            assert owner.sha(Path(path).read_bytes()) == digest
        for name, receipt in built['source_inputs'].items():
            assert owner.identity(runtime.ROOT / name) == receipt
        report.update(status='PASS', native_object_count=99, preserved_predecessor_objects=98,
            current_native_object_count=current_native_object_count,
            current_runtime_native_object_count=current_native_object_count,source_inputs=built['source_inputs'],
            rejected_controls=len(controls), controls=controls, transport=binding, physical=views,
            boot_stack={name: stack[name] for name in ('maximum_stack_bytes', 'required_stack_bytes',
                'configured_stack_bytes', 'minimum_capacity_multiple', 'additional_reserve_bytes', 'native_regions')},
            boot_progress_export_stack_bytes=function['bytes'], boot_progress_call_stack_bytes=call_bounds,
            actual_boot_progress_call_sites=3, actual_all_native_call_sites=expected_calls,
            component_report=layer['boot_progress_report'], native_progress_source=part['binding']['source'],
            retained_phase4_call_sites=1,new_phase4_progress_calls=0,
            all_four_original_boot_boundaries_bound=True,legacy_four_progress_call_runtime_claimed=False,
            phase4_compatibility=layer['boot_progress_integration_binding'],
            original_provider_objects_unchanged=True, all_provider_arguments_reloaded=True,
            unexpected_entry_return_status_not_overwritten=True,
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

