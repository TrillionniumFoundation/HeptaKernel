#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the descriptor-start campaign to one unchanged source and runtime."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor-start campaign qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/native-disk-init-descriptor-start.yml'
SOURCE = ROOT / 'src/disk_init_descriptor_start.hepta'
NAMES = ('host', 'transport', 'binding', 'paging-activate-binding',
         'activation-binding', 'stop-binding', 'paging-binding', 'pages-binding',
         'cr3-refusal', 'boot-stack', 'fault-stack', 'exit-stack', 'callback-stack',
         'stop-paths', 'normal', 'process', 'readonly', 'timer', 'provider',
         'aggregate-controls', 'activation-observer')


def identity(path):
    path = Path(path).resolve()
    before = path.stat()
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(65536), b''):
            digest.update(block)
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns), path
    return dict(path=str(path), bytes=before.st_size, sha256=digest.hexdigest())


def authenticated(receipt):
    path = Path(receipt['path']).resolve()
    raw = path.read_bytes()
    assert receipt == dict(path=str(path), bytes=len(raw),
                           sha256=hashlib.sha256(raw).hexdigest()), path
    return json.loads(raw)


def check_count_inventory(expected, reports):
    assert expected['schema'] == 'heptakernel.descriptor-start-ci-counts.v1'
    assert set(expected['campaigns']) == {'host', 'transport', 'binding'}
    for name, fields in expected['campaigns'].items():
        assert isinstance(fields, dict) and fields, name
        for key, count in fields.items():
            assert isinstance(count, int) and not isinstance(count, bool) and count >= 0
            assert reports[name]['report'][key] == count, (name, key, count)
    assert any(value > 0 for value in expected['campaigns']['host'].values())
    assert any(value > 0 for value in expected['campaigns']['transport'].values())
    assert expected['campaigns']['binding']['rejected_controls'] > 0


def check_compiler_profiles(native, previous):
    roles = {'core', 'kernel', 'views', 'subviews', 'disjoint', 'capture',
             'frame', 'vm_views', 'user_views', 'anoncall', 'bootcall'}
    assert set(native['compiler_identities']) == roles
    assert native['compiler_identities'] == previous['compiler_identities']
    assert set(native['toolchains']) == roles - {'core'}
    assert native['toolchains'] == previous['toolchains']
    for field in ('compilers', 'compiler_qualifications'):
        assert set(native['timer'][field]) == {'kernel', 'irq'}
        assert native['timer'][field] == previous['timer'][field]
    assert native['timer']['compilers']['kernel'] == native['compiler_identities']['kernel']
    assert native['timer']['compiler_qualifications']['kernel'] == native['toolchains']['kernel']
    profiles = {**native['compiler_identities'], 'irq': native['timer']['compilers']['irq']}
    assert len(profiles) == 12
    for receipt in profiles.values():
        assert identity(receipt['path']) == receipt
    irq_lock_identity = identity(ROOT / 'compatibility/hia-irq-user-toolchain-lock.json')
    irq_lock = authenticated(irq_lock_identity)
    irq_qualification = native['timer']['compiler_qualifications']['irq']
    assert set(irq_qualification) == {'lock_sha256', 'commit', 'profile', 'artifacts',
                                     'qualification_report_sha256', 'overlay_sha256'}
    assert irq_qualification['profile'] == irq_lock['profile'] == 'hia-asm.v1 hepta.hia.program.irq-user.v1 selfhost_elf'
    assert irq_qualification['lock_sha256'] == irq_lock_identity['sha256']
    for key in ('commit', 'overlay_sha256'):
        assert irq_qualification[key] == irq_lock[key], key
    assert irq_qualification['artifacts']['compiler-rebuilt-2'] == profiles['irq']['sha256'] == irq_lock['compiler_sha256']
    irq_report_identity = identity(Path(profiles['irq']['path']).parent / 'report.json')
    assert irq_qualification['qualification_report_sha256'] == irq_report_identity['sha256']
    return dict(top_level_compiler_identity_count=11, compiler_profile_count=12,
                compiler_identities=profiles,
                timer_compiler_qualifications=native['timer']['compiler_qualifications'],
                supporting_identities=[irq_lock_identity, irq_report_identity])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--report-prefix', type=Path, required=True)
    parser.add_argument('--expected-counts', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert Path.cwd().resolve() == ROOT
    assert re.fullmatch('[0-9a-f]{40}', args.source_commit)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    assert commit == args.source_commit
    subprocess.run(['git', 'diff', '--exit-code'], check=True)
    subprocess.run(['git', 'diff', '--cached', '--exit-code'], check=True)
    runtime_identity = identity(args.runtime_report)
    built = authenticated(runtime_identity)
    native = built['native']
    assert built['status'] == 'BUILT'
    assert built['native_linked_object_count'] == native['linked_object_count'] == 95
    assert len(built['native_call_binding']) == 24
    assert native['descriptor_start_existing_objects_unchanged'] == 94
    assert native['descriptor_start_added_object_count'] == 1
    assert native['descriptor_start_compiler_profile'] == 'hepta.hia.program.disjoint.v1'
    assert native['descriptor_start_new_closed_ordinary_graph'] is True
    assert native['descriptor_start_closed_graph_objects'] == 2
    assert native['descriptor_observations_owned_by_hia'] is True
    assert native['assembly_descriptor_observation_publications'] is False
    assert native['descriptor_start_predecessor_storage'] == 'sha256-bound-json-report'
    previous_receipt = native['preserved_paging_activate_runtime_report']
    previous = authenticated(previous_receipt)
    assert previous['linked_object_count'] == 94
    assert native['object_paths'][:94] == previous['object_paths']
    assert native['object_sha256'][:94] == previous['object_sha256']
    assert native['compiler_identities'] == previous['compiler_identities']
    assert native['toolchains'] == previous['toolchains']
    compiler_profiles = check_compiler_profiles(native, previous)
    assert native['ordinary_graph_sizes'] == previous['ordinary_graph_sizes'] + [2]
    assert built['closed_ordinary_graphs'] == native['ordinary_graph_sizes']
    component = authenticated(native['descriptor_start_report'])
    assert component == native['descriptor_start']
    for key in ('paging_activate_report', 'activation_start_report', 'stop_start_report'):
        assert native[key] == previous[key]
        assert authenticated(native[key]) == native[key.removesuffix('_report')]
    source_identity = identity(SOURCE)
    assert any(row == source_identity for row in component['source_inputs'].values())
    transport_binding = built['native_descriptor_start_binding']
    assert transport_binding['root_bytes'] == [2128, 4216, 72]
    assert transport_binding['provider_root_bytes'] == [2128, 4200, 72]
    assert transport_binding['coordinator_status_bits'] == 64
    assert transport_binding['provider_status_bits'] == 32
    assert transport_binding['counter_offset'] == 4200
    assert transport_binding['status_offset'] == 4208
    assert transport_binding['assembly_count_or_status_publications'] is False
    physical = built['physical_binding']
    symbols = physical['symbols']
    assert symbols['descriptor_state'] == symbols['idt'] + 4200
    assert symbols['descriptor_state'] % 8 == 0
    assert symbols['tss'] == symbols['idt'] + 4096
    views = physical['native_descriptor_start_views']
    expected_views = [(symbols['descriptor_request'], 2128, True),
                      (symbols['idt'], 4216, False), (symbols['gdt'], 72, False)]
    assert sorted((v['address'], v['bytes'], v['readonly']) for v in views) == sorted(expected_views)
    intervals = sorted((address, address + size) for address, size, _ in expected_views)
    assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
    table_start, table_end = symbols['idt'], symbols['idt'] + 4216
    roots = physical['resident_roots']
    table_roots = [r for r in roots if r['start'] < table_end and table_start < r['end']]
    assert [(r['name'], r['start'], r['bytes']) for r in table_roots] == [
        ('idt', table_start, 4200), ('descriptor_state', table_start + 4200, 16)]
    old_slot = symbols['user_context'] + 1200
    assert symbols['stop_report_state'] + 16 == old_slot
    assert symbols['elf_pages_state'] == old_slot + 16
    assert not any(r['start'] < old_slot + 16 and old_slot < r['end'] for r in roots)
    for name, capacity in (('boot', 65536), ('fault', 16384), ('syscall', 262144), ('irq', 262144)):
        first, last = symbols[name + '_stack'], symbols[name + '_top']
        assert last - first == capacity
        assert all(end <= first or last <= start for start, end in intervals)
    assert built['native_call_binding']['descriptors']['target_symbol'] == 'native_disk_init_descriptor_start'
    executable = built['executable']['executable_binding']
    assert executable['total_native_object_count'] == 95
    assert executable['base_native_object_count'] == 94
    assert executable['new_native_object_count'] == 1
    assert [row['bits'] for row in executable['images']] == [64, 32]
    assert all(len(row['native']) == 95 for row in executable['images'])
    aggregate = executable['bootcall_aggregate']
    assert aggregate['schema'] == 'heptakernel.disk-init-bootcall-runtime-aggregate.v1'
    assert aggregate['metadata_section'] == '.hia.babi'
    assert aggregate['metadata_magic'] == 'HIABCW01' and aggregate['contract'] == 6
    assert (aggregate['metadata_bytes'], aggregate['metadata_records'],
            aggregate['external_call_sites'], aggregate['contributing_objects'],
            aggregate['object_inventory_count']) == (2656, 8, 5, 3, 95)
    blocks = aggregate['metadata_blocks']
    assert [(r['object_index'], r['offset'], r['end'], r['bytes'],
             r['records'], r['external_call_sites']) for r in blocks] == [
        (91, 0, 672, 672, 2, 1), (92, 672, 1664, 992, 3, 2),
        (93, 1664, 2656, 992, 3, 2)]
    for row in blocks:
        assert row['path'] == native['object_paths'][row['object_index']]
        assert row['object_sha256'] == native['object_sha256'][row['object_index']]
        assert row['magic'] == 'HIABCW01'
        assert (row['version'], row['record_bytes'], row['contract']) == (1, 320, 6)
    for key in ('exact_input_inventory_order_bound', 'metadata_contributor_link_order_bound',
                'complete_metadata_section_bound', 'all_metadata_ranges_contiguous',
                'no_unaccounted_metadata_bytes', 'complete_caller_texts_bound',
                'only_declared_calls_relocated', 'original_metadata_headers_preserved',
                'every_original_object_reread', 'ordinary_abi_not_substituted'):
        assert aggregate[key] is True, key
    assert aggregate['mixed_profile_native_prelink_gate_claimed'] is False
    assert aggregate['runtime_qualified'] is False
    assert aggregate['guest_executions'] == aggregate['privileged_host_executions'] == 0
    capacities = dict(boot=65536, fault=16384, syscall_exit=262144, callback_finish=262144)
    for name, capacity in capacities.items():
        proof = built[name + '_stack_proof']
        assert proof['status'] == 'PASS'
        assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
        assert proof['required_stack_bytes'] == 3 * proof['maximum_stack_bytes'] + 4096 <= capacity
        assert proof['configured_stack_bytes'] == capacity
    assert built['boot_stack_proof']['candidate_only'] is False
    reports = {}
    for name in NAMES:
        receipt = identity(str(args.report_prefix) + '-' + name + '/report.json')
        value = authenticated(receipt)
        assert value['status'] == 'PASS' and value['full_linux_acceptance'] == 'HOLD', name
        reports[name] = dict(receipt=receipt, report=value)
    for name in set(NAMES) - {'host', 'transport', 'aggregate-controls', 'activation-observer'}:
        assert reports[name]['report']['runtime_report'] == runtime_identity, name
    for name in ('host', 'transport', 'binding'):
        assert reports[name]['report']['native_report'] == native['descriptor_start_report'], name
    counts_identity = identity(args.expected_counts)
    expected_counts = authenticated(counts_identity)
    check_count_inventory(expected_counts, reports)
    transport = reports['transport']['report']
    assert transport['native_object'] == component['caller']
    assert transport['provider_status_bits'] == 32 and transport['coordinator_status_bits'] == 64
    for name in ('production_transport_copied_verbatim', 'provider_upper_32_bits_deliberately_nonzero',
                 'provider_effects_preserved_on_refusal', 'previous_status_visible_until_provider_return',
                 'activation_admission_only_after_zero', 'all_root_guards_preserved',
                 'original_loaded_native_text_unchanged'):
        assert transport[name] is True, name
    assert transport['original_provider_object_linked'] is False
    assert transport['descriptor_activation_executed'] is False
    assert transport['runtime_qualified'] is False
    for name in ('root_bytes', 'provider_root_bytes', 'coordinator_status_bits',
                 'provider_status_bits', 'counter_offset', 'status_offset',
                 'assembly_count_or_status_publications'):
        assert transport['production_transport_binding'][name] == transport_binding[name], name
    binding = reports['binding']['report']
    assert binding['native_object_count'] == 95 and binding['preserved_predecessor_objects'] == 94
    assert binding['assembly_call_sites'] == 24
    assert len(binding['controls']) == binding['rejected_controls']
    assert len({row['name'] for row in binding['controls']}) == len(binding['controls'])
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in binding['controls'])
    for name, objects, preserved, rejected, component_key in (
            ('paging-activate-binding', 94, 93, 98, 'paging_activate_report'),
            ('activation-binding', 93, 92, 81, 'activation_start_report'),
            ('stop-binding', 92, 91, 68, 'stop_start_report')):
        value = reports[name]['report']
        assert value['native_object_count'] == objects
        assert value['preserved_predecessor_objects'] == preserved
        assert value['current_runtime_native_object_count'] == 95
        assert value['assembly_call_sites'] == 24 and value['rejected_controls'] == rejected
        assert value['native_report'] == native[component_key]
    for name, objects, preserved in (('paging-binding', 87, 86), ('pages-binding', 85, 84)):
        value = reports[name]['report']
        assert value['native_object_count'] == objects and value['preserved_predecessor_objects'] == preserved
        assert value['rejected_controls'] == 62 and value['qemu_boots'] == 0
        assert value['original_images_and_sources_preserved'] is True
        assert value['boot_stack_proof'] == built['boot_stack_proof']
    assert reports['paging-binding']['report']['current_runtime_native_object_count'] == 95
    for name, proof_name in (('boot-stack', 'boot'), ('fault-stack', 'fault'),
                             ('exit-stack', 'syscall_exit'), ('callback-stack', 'callback_finish')):
        checked = authenticated(reports[name]['report']['proof'])
        if name == 'boot-stack':
            assert checked['candidate_only'] is True and checked['evaluated_stack_bytes'] == 65536
            assert {**checked, 'candidate_only': False} == built['boot_stack_proof']
        else:
            assert checked == built[proof_name + '_stack_proof'], name
    control = reports['aggregate-controls']['report']
    assert control['component_reports'] == dict(stop=native['stop_start_report'],
        activation=native['activation_start_report'], paging=native['paging_activate_report'])
    assert (control['rejected_controls'], control['changed_elf_controls'],
            control['implicit_extension_rejections'], control['inventory_rejections']) == (105, 88, 4, 13)
    assert control['bounded_object_inventory_count'] == 8
    assert control['complete_runtime_checked'] is False
    assert control['native_executions'] == control['guest_executions'] == control['privileged_host_executions'] == 0
    for key in ('same_binding_in_elf64_and_elf32', 'historical_two_caller_default_preserved',
                'historical_extension_requires_explicit_complete_inputs',
                'original_object_files_unchanged', 'all_input_identities_reread'):
        assert control[key] is True, key
    rejected = authenticated(control['controls'])
    assert len(rejected) == len({row['name'] for row in rejected}) == 105
    assert all(row['status'] == 'REJECT' for row in rejected)
    cr3 = reports['cr3-refusal']['report']
    assert cr3['original_image'] == built['executable']['image']
    assert cr3['actual_guest_executions'] == cr3['native_cr3_refusals'] == len(cr3['results']) == 4
    assert all(row['status'] == 'PASS' for row in cr3['results'])
    assert cr3['unchanged_native_object_count'] == 95
    assert cr3['actual_syscalls'] == cr3['device_initialization_calls'] == 0
    assert cr3['original_runtime_reverified'] is True and cr3['all_sources_tools_and_images_reread'] is True
    for name in ('stop-paths', 'normal', 'process', 'readonly', 'timer'):
        assert reports[name]['report']['runtime_image'] == built['executable']['image'], name
    stop = reports['stop-paths']['report']
    assert stop['actual_guest_executions'] == stop['delivered_exceptions'] == stop['native_stop_report_calls'] == 4
    assert len(stop['results']) == 4 and all(row['status'] == 'PASS' for row in stop['results'])
    assert stop['bounded_cpl3_fail_stop_qualified'] is True
    assert stop['unchanged_native_object_count'] == 95 and stop['exact_debug_bytes_compared'] == 264
    assert stop['actual_syscalls'] == 0
    for name, count, qualification in (('normal', 12, 'runtime_qualified'),
                                       ('process', 6, 'process_runtime_qualified'),
                                       ('readonly', 12, 'runtime_qualified')):
        guest = reports[name]['report']
        assert guest['boots'] == len(guest['results']) == count and guest[qualification] is True, name
        assert all(row['status'] == 'PASS' for row in guest['results']), name
    assert reports['normal']['report']['readonly_media'] is False
    assert reports['readonly']['report']['readonly_media'] is True
    timer = reports['timer']['report']
    assert timer['boots'] == len(timer['results']) == 4 and timer['default_timer_runtime_qualified'] is True
    assert timer['scheduler_qualified'] is False and timer['nested_nmi_smp_or_fpu_qualified'] is False
    assert timer['one_runtime_image_for_all_cases'] is True and timer['runtime_irq_quota'] is False
    for row in timer['results']:
        assert row['status'] == 'PASS' and row['hardware_irq_origin_checked'] is True
        assert row['disk_unchanged'] is True and len(row['machine']['snapshots']) == 2
        assert row['additional_idle_irqs'] >= 8 and row['workload_irq_events'] >= 2
    for key in ('actual_syscalls', 'completed_returns', 'actual_cpl3_irqs', 'additional_idle_irqs'):
        assert timer[key] == sum(row[key] for row in timer['results']), key
    assert timer['observer_controls'] == sum(len(row['observer_controls']) for row in timer['results']) > 0
    provider = reports['provider']['report']
    assert provider['actual_runtime_graph'] is True and provider['native_graph'] == native['boot_graph']
    assert provider['native_calls'] == len(provider['cases']) == provider['accepted_calls'] + provider['refusal_calls']
    assert provider['actual_guest_executions'] == 0 and provider['privileged_activation_qualified'] is False
    assert provider['guards']['status'] == 'PASS' and provider['guards']['native_calls'] == 9
    assert len(provider['compiled_controls']) == 6 and all(row['detected'] for row in provider['compiled_controls'])
    for key in ('complete_roots_and_canaries_compared', 'all256_targets_controlled',
                'all4200_initial_table_bytes_controlled', 'irq32_ist0_all_other_vectors_ist1',
                'distinct_rsp0_irq_and_ist1_fault_stacks', 'irq_stack_size_alignment_extent_and_overlap_refusals',
                'complete_gdt_bit_controls', 'loaded_native_text_unchanged'):
        assert provider[key] is True, key
    observer = reports['activation-observer']['report']
    assert observer['test_methods'] == 6 and observer['native_executions'] == observer['guest_executions'] == 0
    assert observer['source'] == identity(ROOT / 'tests/test_disk_init_activation_observer.py')
    assert observer['observer'] == identity(ROOT / 'tests/disk_init_activation_support.py')
    assert built['runtime_qualified'] is False and built['full_linux_acceptance'] == 'HOLD'
    for key in ('linked', 'image'):
        assert identity(built['executable'][key]['path']) == built['executable'][key]
    for relative, receipt in built['source_inputs'].items():
        assert not Path(relative).is_absolute() and '..' not in Path(relative).parts
        assert identity(ROOT / relative) == receipt
        captured = (Path(built['output']) / 'inputs' / relative).read_bytes()
        assert len(captured) == receipt['bytes'] and hashlib.sha256(captured).hexdigest() == receipt['sha256']
    assert identity(args.runtime_report) == runtime_identity
    assert identity(args.expected_counts) == counts_identity
    for name, row in reports.items():
        assert identity(row['receipt']['path']) == row['receipt'], name
    for receipt in list(compiler_profiles['compiler_identities'].values()) + compiler_profiles['supporting_identities']:
        assert identity(receipt['path']) == receipt
    guest_boots = sum(reports[name]['report']['boots'] for name in ('normal', 'process', 'readonly', 'timer'))
    guest_boots += cr3['actual_guest_executions'] + stop['actual_guest_executions']
    assert guest_boots == 42
    result = dict(schema='heptakernel.disk-init-descriptor-start-runtime-ci.v1', status='PASS',
        source_commit=commit, workflow=identity(WORKFLOW), checker=identity(__file__),
        expected_counts=counts_identity, runtime=runtime_identity, native_objects=95,
        compiler_profile_inventory=compiler_profiles,
        preserved_predecessor_objects=94, preserved_paging_activate_runtime_report=previous_receipt,
        assembly_call_sites=24, source=source_identity, bootcall_aggregate=aggregate,
        descriptor_binding=transport_binding,
        descriptor_physical=physical['native_descriptor_start_containment'],
        stacks={name: built[name + '_stack_proof'] for name in capacities},
        reports=reports, campaign_count=len(NAMES), actual_guest_boots=guest_boots,
        descriptor_start_runtime_qualified=True, complete_runtime_matrix_qualified=False,
        full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
    args.output.mkdir(parents=True, exist_ok=False)
    report_path = args.output / 'report.json'
    report_path.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', source_commit=commit, native_objects=95,
        campaigns=len(NAMES), actual_guest_boots=guest_boots, report=identity(report_path)), sort_keys=True))


if __name__ == '__main__':
    main()
