#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged owned-open disk workload on an explicit current103 image."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import time
from types import FunctionType, ModuleType
if sys.flags.optimize or not __debug__:
    raise SystemExit('Current103 owned-open qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_path_stat_root_current_runtime_support as current
import test_disk_init_owned_open_runtime as original
from hia_link_views_support import abi_records
oracle, support, common = original.oracle, original.support, current.common
require, same, integer = current.require, current.same, current.integer
read_json, read_receipt, file_identity = current.read_json, current.read_receipt, current.file_identity
sha, write_json, receipt = current.sha, current.write_json, current.receipt
SCHEMA = 'heptakernel.disk-init-path-stat-root-current-owned-open-runtime-qualification.v1'
ANCESTOR_SCHEMA = 'heptakernel.current103-owned-open-ancestor-binding.v1'
PINS = {
    'tests/test_disk_init_owned_open_runtime.py': '0a46503e5615bd3e9b37570dd574d4993e066d9ecd33169da3089110b0d1eaae',
    'tests/disk_init_owned_open_runtime_support.py': 'b54d8034b5288ca9b8f02752f0578a06eb7be96c8279b38894e9a14b55cee53e',
    'tests/disk_init_runtime_open_profile.py': 'dcc7cfe1d0be46a8bb256713138f7cc4b15c08e18a9e9555e192c278aed4c208',
    'tests/disk_init_open_normalized_runtime_support.py': 'bc23f777507ba98cf35eb36a0345601f23adce1f8741e3917766a1d38a859958',
    'tests/disk_init_open_normalized_runtime_selection.py': '88325b950693cf6a80426cc6458143f6846f6964422de2d310db3beeb7c23474',
    'tests/disk_init_path_stat_root_current_runtime_support.py': 'f6dd24bc48a5c7aaa5c1b4bef6fd2f94349e873db942fa0f3c7d30ff87106a23',
}
FALSE_CLAIMS = current.FALSE_CLAIMS + ('normalized_open_qualified', 'runtime_test_oracle',
    'runtime_syscall_quota', 'development_filtered', 'ordinary_root_open_route_qualified')
PROVIDER_SPECS = {
    'native_vfs_open_packet': ([6, 6, 7], 3, 14),
    'vfs_open_syscalls': ([6, 7, 7], 3, 14),
    'native_vfs_legacy_open': ([7, 7, 7], 3, 14),
}
PROVIDER_IMPORTS = {'native_vfs_open_packet': (), 'vfs_open_syscalls': (),
                    'native_vfs_legacy_open': ('vfs_open_syscalls',)}
PROVIDER_SLOTS = {'native_vfs_open_packet': 23, 'vfs_open_syscalls': 3, 'native_vfs_legacy_open': 13}
OPEN_TOTAL_FIELDS = ('open_calls', 'owned_open_calls', 'legacy_open_calls', 'open_syscall_calls',
    'openat_syscall_calls', 'successful_owned_opens', 'owned_open_refusals',
    'owned_read_calls', 'owned_write_calls')
TOTAL_FIELDS = current.TOTAL_FIELDS + OPEN_TOTAL_FIELDS
_run_case, _observe = original.run_case, original.observe
_program, _expected, _plan = oracle.user_program, oracle.expected, oracle.plan
_JOURNAL_BASE, _PROGRAM_BASE = current.journal_binding, current.program_binding


def case_matrix():
    return current.case_matrix('metadata')


def program_plan(variant):
    require(type(variant) is str and variant in ('a', 'b'), 'Unknown original owned-open workload')
    rows = [dict(row) for row in _plan(variant)]; names = []
    for row in rows:
        value = bytes.fromhex(row.get('path_hex', ''))
        if value:
            require(len(value) <= oracle.PATH_BYTES, 'Original pathname exceeds its slot')
            if value not in names:
                names.append(value)
            row['action'] |= len(value) << 40 | names.index(value) << 48
    return rows, b''.join(name.ljust(oracle.PATH_BYTES, b'\0') for name in names)


def predictions(machine, symbols, fixture):
    return original.common.predictions(machine, symbols, fixture, memory_oracle=oracle)


def _reader(function, **overrides):
    namespace = dict(function.__globals__); namespace.update(overrides)
    result = FunctionType(function.__code__, namespace, function.__name__,
                          function.__defaults__, function.__closure__)
    result.__kwdefaults__ = function.__kwdefaults__
    return result


journal_binding = _reader(_JOURNAL_BASE, _predictions=predictions, oracle=oracle)
program_binding = _reader(_PROGRAM_BASE, program_plan=program_plan, oracle=oracle)
launch_binding, active_context_tail = current.launch_binding, current.active_context_tail


def oracle_binding():
    rows = {}
    for name, digest in PINS.items():
        row = file_identity(ROOT / name)
        require(row['sha256'] == digest, 'Unchanged owned-open source differs: ' + name)
        rows[name] = row
    require(oracle.selected() is False, 'Current103 requires the original frozen-open model')
    binding = oracle.binding()
    require(binding['profile'] == 'frozen-open' and binding['original_native_open_owner_objects_reused'] is True and
            binding['guest_execution_credit_transferred'] is False, 'Open model selection differs')
    require(original.support is current.support and original.common is current.original,
            'Original open observer module identity differs')
    require(original.oracle is oracle, 'Original open oracle module was rebound')
    require(_run_case is original.run_case and _observe is original.observe and
            _program is oracle.user_program and _expected is oracle.expected and _plan is oracle.plan,
            'Original open function aliases differ')
    for name in ('run_case', 'observe'):
        require(getattr(original, name).__globals__ is vars(original), 'Original open runner globals differ')
    for name in ('user_program', 'plan', 'expected_open', 'expected'):
        require(getattr(oracle.retained, name).__globals__ is vars(oracle.retained),
                'Retained complete open oracle globals differ')
    require(oracle.expected.__globals__ is vars(oracle), 'Selected open wrapper globals differ')
    for reader, base, key, value in (
            (journal_binding, _JOURNAL_BASE, '_predictions', predictions),
            (program_binding, _PROGRAM_BASE, 'program_plan', program_plan)):
        require(reader.__code__ is base.__code__ and reader.__globals__ is not base.__globals__ and
                reader.__globals__[key] is value and reader.__globals__['oracle'] is oracle,
                'Isolated artifact reader binding differs')
    require(current.journal_binding is _JOURNAL_BASE and current.program_binding is _PROGRAM_BASE,
            'Published current103 readers were replaced')
    require([len(_plan(v)) for v in ('a', 'b')] == [29, 27], 'Original open workload count differs')
    require(all((r['nr'] & 0xffffffff) not in (4, 6, 79, 262)
                for v in ('a', 'b') for r in _plan(v)), 'Open cohort unexpectedly enters root-stat/getcwd')
    return dict(sources=rows, selected_model=binding, original_globals_mutated=False,
        original_program_generator='disk_init_owned_open_runtime_support.user_program',
        original_case_runner='test_disk_init_owned_open_runtime.run_case',
        original_observer='test_disk_init_owned_open_runtime.observe',
        original_memory_oracle='disk_init_owned_open_runtime_support.expected',
        isolated_artifact_reader_code_identical=True, planned_syscalls=112,
        ordinary_root_open_route_exercised=False, guest_execution_credit_transferred=False)


def contract_record(records, name, kind, contract, calls):
    require(name in PROVIDER_SPECS, 'Unknown open provider contract')
    found = [row for row in records if row.get('name') == name and row.get('kind') == kind]
    require(len(found) == 1, 'Expected one open provider record: ' + name)
    row = found[0]; parameters, result, effects = PROVIDER_SPECS[name]
    same(row['parameters'], parameters, 'Open parameter signature differs')
    for key, value in (('kind', kind), ('contract', contract), ('calls', calls),
                       ('result', result), ('effects', effects), ('register_words', 2 * len(parameters))):
        integer(row[key], value, 'open contract ' + name + ' ' + key)
    return row


def provider_contract(records, name):
    imports = PROVIDER_IMPORTS[name]
    require(len(records) == len(imports) + 1, 'Open provider ABI record inventory differs')
    require([r['name'] for r in records if r['kind'] == 2] == [name] and
            sorted(r['name'] for r in records if r['kind'] == 1) == sorted(imports),
            'Open provider import/export inventory differs')
    return dict(export=contract_record(records, name, 2, 1, 0),
                imports={n: contract_record(records, n, 1, 1, 1) for n in imports})


def open_ancestor_binding(image, base=None):
    base = current.ancestor_binding(image) if base is None else base
    require(base['active_native_objects'] == 103 and base['original_native_objects'] == 101 and
            base['original_101_gate_required'] is True, 'Complete current103 ancestor binding is missing')
    same(base['original_native_report'], image['inputs']['original'], 'Open ancestor receipt differs')
    paths, hashes = image['inventory']['object_paths'], image['inventory']['object_sha256']
    require(len(paths) == len(hashes) == len(set(paths)) == 103, 'Open native inventory differs')
    saved_images = image['executable_binding']['images']
    require(len(saved_images) == 2 and all(len(r['native']) == 103 for r in saved_images),
            'Both complete current103 images are required')
    first = saved_images[0]['native']
    provider_indices, contracts = {}, {}
    for name, required_slot in PROVIDER_SLOTS.items():
        found = [slot for slot, row in enumerate(first[:101]) if name in row['exports']]
        require(found == [required_slot], 'Retained open provider slot differs: ' + name)
        slot = found[0]; raw = Path(paths[slot]).read_bytes()
        require(sha(raw) == hashes[slot], 'Retained open provider bytes differ: ' + name)
        contracts[name] = provider_contract(abi_records(Path(paths[slot])), name)
        require(Path(paths[slot]).read_bytes() == raw, 'Open provider changed during ABI readback')
        provider_indices[name] = slot
    old_raw = Path(paths[75]).read_bytes()
    require(sha(old_raw) == hashes[75], 'Retained open caller bytes differ')
    old_contract = current.retained.userviews_contract.inspect_object(old_raw,
        imports=current.old_caller.IMPORTS, exports=current.old_caller.EXPORTS)
    caller_contracts = {}
    for label, records in (('retained', old_contract['records']),
                           ('active', base['successor_contracts']['owned']['records'])):
        caller_contracts[label] = {name: contract_record(records, name, 1, 4, 1)
                                  for name in PROVIDER_SPECS}
    route_slots = {'vm': (63, 'native_disk_init_vm_frame'),
                   'frame': (26, 'native_vfs_frame_bridge'),
                   'dispatch': (22, 'native_linux_vfs_dispatch')}
    for label, (slot, name) in route_slots.items():
        require([i for i, row in enumerate(first[:101]) if name in row['exports']] == [slot],
                'Retained legacy-open route slot differs: ' + label)
    edges = (
        ('retained', 'native_vfs_open_packet', 1), ('active', 'native_vfs_open_packet', 1),
        ('retained', 'vfs_open_syscalls', 1), ('active', 'vfs_open_syscalls', 1),
        ('retained', 'native_vfs_legacy_open', 1), ('active', 'native_vfs_legacy_open', 1),
        ('active', 'native_disk_init_vm_frame', 1), ('vm', 'native_vfs_frame_bridge', 1),
        ('frame', 'native_vfs_open_packet', 2), ('frame', 'native_linux_vfs_dispatch', 2),
        ('dispatch', 'vfs_open_syscalls', 1), ('dispatch', 'native_vfs_legacy_open', 1),
        ('native_vfs_legacy_open', 'vfs_open_syscalls', 1),
    )
    images = []
    for image_name, saved in zip(('linked', 'image'), saved_images, strict=True):
        final = current.retained.current.current.image_elf(read_receipt(image[image_name]))
        integer(final['bits'], 64 if image_name == 'linked' else 32, 'open final image bits')
        integer(saved['bits'], final['bits'], 'saved open image bits')
        slots = {'retained': 75, 'active': 102, **provider_indices,
                 **{label: value[0] for label, value in route_slots.items()}}
        bound = {label: current.bound_text(paths[slot], hashes[slot], final, saved['native'][slot])
                 for label, slot in slots.items()}
        linked_edges = []
        for label, target, count in edges:
            rows = [r for r in bound[label]['relocations'] if r['target'] == target]
            address = final['symbols'][target]['value']
            require(len(rows) == count and all(r['address'] == address for r in rows),
                    'Actual open call edge differs: ' + label + ' -> ' + target)
            linked_edges.append(dict(caller=label, target=target, calls=count, address=address,
                                     operands=[r['offset'] for r in rows]))
        for name, imports in PROVIDER_IMPORTS.items():
            require(len(bound[name]['relocations']) == len(imports) and
                    sorted(r['target'] for r in bound[name]['relocations']) == sorted(imports),
                    'Complete open provider import closure differs')
        images.append(dict(image=image[image_name], bits=final['bits'],
                           objects=bound, call_edges=linked_edges))
    same(images[0]['objects'], images[1]['objects'], 'ELF32 complete open text bindings differ')
    same(images[0]['call_edges'], images[1]['call_edges'], 'ELF32 open call edges differ')
    selected_source = oracle.binding()['selected_source']
    name = str(Path(selected_source['path']).relative_to(ROOT))
    require(name in image['source_inputs'], 'Frozen open owner source is absent from the image')
    same(image['source_inputs'][name], selected_source, 'Image selects a different open owner source')
    return dict(schema=ANCESTOR_SCHEMA, original_native_report=image['inputs']['original'],
        current_native_objects=103, original_native_objects=101,
        provider_indices=provider_indices, provider_contracts=contracts,
        caller_contracts=caller_contracts, images=images, original_provider_bodies_bound=True,
        retained_and_active_callers_share_open_providers=True,
        legacy_vm_frame_route_retained=True, ordinary_root_object_used_for_open=False,
        full_provider_import_closure_bound=True, original_101_gate_required=True,
        original_graph_and_current_transport_verification_required=True,
        guest_execution_credit_transferred=False)


def prerequisites(image_path, transport_path):
    binding = oracle_binding()
    inputs = current.prerequisites(image_path, transport_path)
    inputs['open_oracle_binding'] = binding
    inputs['open_ancestor_binding'] = open_ancestor_binding(inputs['image'], inputs['stat_ancestor_binding'])
    return inputs


def source_records(image, proof):
    rows = current.source_records(image, proof)
    paths = {Path(__file__).resolve(),
             ROOT / 'tests/test_disk_init_path_stat_root_current_owned_open_runtime.py',
             ROOT / 'tests/test_disk_init_path_stat_root_current_owned_open_runtime_support.py',
             ROOT / 'tests/test_disk_init_getcwd_owned_current_stat_runtime_support.py',
             ROOT / 'tests/test_disk_init_getcwd_owned_current_runtime_support.py'}
    modules, seen = [original, oracle], set()
    while modules:
        module = modules.pop()
        if id(module) in seen:
            continue
        seen.add(id(module)); name = getattr(module, '__file__', None)
        if name is None:
            continue
        path = Path(name).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():
            continue
        paths.add(path)
        modules.extend(v for v in vars(module).values() if isinstance(v, ModuleType))
    for path in sorted(paths):
        require(path.is_relative_to(ROOT) and not path.is_symlink(), 'Open source is outside the repository')
        name = str(path.relative_to(ROOT)); row = file_identity(path)
        if name in rows:
            same(rows[name], row, 'Open source identity collision')
        rows[name] = row
    return dict(sorted(rows.items()))


def capture_inputs(output, inputs):
    root = Path(output) / 'inputs'; root.mkdir()
    rows = source_records(inputs['image'], inputs['proof'])
    for name, row in rows.items():
        path = root / 'source' / name; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(read_receipt(row))
    for name in ('image', 'transport'):
        (root / (name + '-report.json')).write_bytes(read_receipt(inputs[name + '_report']))
    return rows



def check_inputs(report, *, full=False):
    image_raw = read_receipt(report['image_report']); proof_raw = read_receipt(report['transport_report'])
    image, proof = read_json(image_raw), read_json(proof_raw)
    same(proof['image_report'], report['image_report'], 'Saved open transport/image ancestry differs')
    same(current.observer_view(image, proof), report['observer_view'], 'Saved open observer view differs')
    same(current.oracle_binding(), report['stat_oracle_binding'], 'Underlying stat observer source differs')
    base = current.ancestor_binding(image)
    same(base, report['stat_ancestor_binding'], 'Complete current103 ancestor differs')
    same(oracle_binding(), report['open_oracle_binding'], 'Unchanged complete open oracle differs')
    same(open_ancestor_binding(image, base), report['open_ancestor_binding'], 'Complete open provider binding differs')
    rows = source_records(image, proof)
    same(rows, report['source_inputs'], 'Complete open source inventory differs')
    root = Path(report['output']) / 'inputs'
    expected = {'image-report.json', 'transport-report.json'} | {'source/' + n for n in rows}
    found = set()
    for path in root.rglob('*'):
        require(not path.is_symlink(), 'Open input snapshot contains a symlink')
        if path.is_file():
            found.add(str(path.relative_to(root)))
    require(found == expected, 'Open input snapshot inventory differs')
    for name, row in rows.items():
        require((root / 'source' / name).read_bytes() == read_receipt(row), 'Open input snapshot changed')
    require((root / 'image-report.json').read_bytes() == image_raw and
            (root / 'transport-report.json').read_bytes() == proof_raw, 'Open prerequisite snapshot changed')
    if full:
        verified = prerequisites(report['image_report']['path'], report['transport_report']['path'])
        for name in ('image_report', 'transport_report', 'stat_oracle_binding', 'stat_ancestor_binding',
                     'open_oracle_binding', 'open_ancestor_binding'):
            same(verified[name], report[name], 'Recomputed open prerequisite differs: ' + name)
        same(verified['view'], report['observer_view'], 'Recomputed open observer view differs')
    require(read_receipt(report['image_report']) == image_raw and
            read_receipt(report['transport_report']) == proof_raw, 'Open prerequisite changed during readback')
    return report['observer_view']

def check_case(output, case, result, report, view, *, replay):
    output = Path(output)
    require(result.get('status') == 'PASS', 'Original open case did not pass')
    same(result['case'], case, 'Open case inventory differs')
    same(result['runtime_image'], view['executable']['image'], 'Open case image differs')
    program, fixture, machine = result['program'], result['fixture'], result['machine']
    frozen = report['all_inputs_frozen_monotonic_ns']
    raw = program_binding(output, program, case, frozen)
    same(fixture['program'], program, 'Open fixture/program metadata differ')
    require(fixture['image'] == str(output / 'disk/ext2.img'), 'Open disk belongs to another case')
    same(read_json((output / 'disk/runtime-fixture.json').read_bytes()), fixture, 'Saved open fixture differs')
    same(read_json((output / 'machine.json').read_bytes()), machine, 'Saved open machine differs')
    integer(fixture['block_size'], case['block_size'], 'open ext2 block size')
    require(fixture['missing_second'] is False and result['program_created_after_runtime_and_observer_freeze'] is True and
            result['disk_unchanged'] is True and result['external_qmp_quit'] is True and
            result['guest_memory_or_register_mutation'] is False, 'Original open execution scope differs')
    require(machine['started_monotonic_ns'] > program['created_monotonic_ns'] and
            machine['finished_monotonic_ns'] >= machine['stopped_monotonic_ns'] >= machine['started_monotonic_ns'],
            'Open machine predates its input freeze')
    disk = Path(fixture['image']).read_bytes()
    require(sha(disk) == fixture['image_sha256'] == result['disk_before_sha256'] == result['disk_after_sha256'],
            'Open backing disk changed')
    integer(result['backing_disk_bytes_compared'], len(disk), 'open backing disk bytes')
    module = None
    if case['module_bytes']:
        module = output / 'module.bin'
        require(result['module']['path'] == str(module), 'Open module belongs to another case')
        integer(len(read_receipt(result['module'])), case['module_bytes'], 'open boot module bytes')
    else:
        require(result['module'] is None, 'Unexpected open boot module')
    launch = launch_binding(output, case, machine, report['tools']['qemu']['path'],
                            view['executable']['image'], fixture, module)
    journal = journal_binding(output, case, machine, view, fixture)
    observations = result['observations']
    same(read_json((output / 'observations.json').read_bytes()), observations, 'Saved open observations differ')
    if replay:
        with tempfile.TemporaryDirectory(prefix='hepta-current103-open-replay-') as name:
            destination = Path(name)
            for filename in ('debug.log', 'hardware.log'):
                (destination / filename).write_bytes((output / filename).read_bytes())
            observed = _observe(destination, view, fixture, machine, module)
            same(observed, observations, 'Unchanged complete open oracle replay differs')
            for filename in ('expected-calls.json', 'expected-memory.json', 'expected-open-calls.json'):
                require((destination / filename).read_bytes() == (output / filename).read_bytes(),
                        'Open independent replay output differs: ' + filename)
    check_observations(case, observations)
    require(raw == read_receipt({k: program[k] for k in ('path', 'bytes', 'sha256')}),
            'Open program changed during readback')
    tail = active_context_tail(machine, view)
    return dict(launch=launch, journal=journal, original_oracle_replayed=replay, **tail)



def planned_counts(variant):
    rows = _plan(variant)
    opening = [r for r in rows if r['nr'] & 0xffffffff in (2, 257)]
    owned = [r for r in opening if oracle.owned_path_start(
        r['rdi'] if r['nr'] & 0xffffffff == 2 else r['rsi'])]
    io = [r for r in rows if r['nr'] & 0xffffffff in (0, 1)]
    values = dict(actual_syscalls=len(rows), completed_returns=len(rows),
        open_calls=len(opening), owned_open_calls=len(owned), legacy_open_calls=len(opening) - len(owned),
        open_syscall_calls=sum(r['nr'] & 0xffffffff == 2 for r in opening),
        openat_syscall_calls=sum(r['nr'] & 0xffffffff == 257 for r in opening),
        successful_owned_opens=sum(r['expected_result'] >= 0 for r in owned),
        owned_open_refusals=sum(r['expected_result'] < 0 for r in owned),
        owned_pathname_calls=len(owned),
        owned_pathname_successes=sum(r['expected_result'] >= 0 for r in owned),
        owned_read_calls=sum(r['nr'] & 0xffffffff == 0 for r in io),
        owned_write_calls=sum(r['nr'] & 0xffffffff == 1 for r in io),
        native_copied_bytes=sum(max(0, r['expected_result']) for r in io),
        actual_positive_transfers=sum(r['expected_result'] > 0 for r in io),
        errno_returns=sum(r.get('expected_result', 0) < 0 for r in rows),
        complete_return_register_bytes_compared=160 * len(rows),
        exact_intermediate_snapshot_bytes=sum(r['snapshot_count'] for r in rows),
        complete_initial_user_frame_bytes_compared=24576,
        complete_vfs_context_bytes_compared=13712, complete_private_request_bytes_compared=136,
        complete_plan_bytes_compared=192, whole_vm_publication_bytes_compared=128 + 544 + 8192 + 4096,
        actual_supervisor_page_faults=0)
    for name in ('metadata_calls', 'owned_stat_calls', 'legacy_metadata_calls',
                 'successful_metadata_calls', 'stat_calls', 'lstat_calls', 'newfstatat_calls',
                 'owned_pathname_legacy_outputs', 'partial_metadata_transfers',
                 'zero_prefix_refusals', 'metadata_refusals', 'planner_refusals',
                 'two_segment_transfers', 'noncontiguous_two_segment_transfers',
                 'complete_stat_record_bytes_compared'):
        values[name] = 0
    return values


def check_observations(case, observations):
    require(observations.get('status') == 'PASS' and observations.get('full_linux_acceptance') == 'HOLD',
            'Open observation status differs')
    for name, value in planned_counts(case['variant']).items():
        integer(observations.get(name), value, 'Fixed original open case ' + name)
    for name in ('original_integer_registers_preserved', 'legacy_copy_window_retained',
                 'expected_physical_addresses_from_loader_and_requests', 'all_anonymous_pages_released',
                 'initial_six_frames_retained', 'all_transferred_physical_pages_observed_in_full',
                 'permission_failures_checked_before_data_access', 'canonical_state_compared_at_final_observation',
                 'file_cursor_checked_via_seek_returns', 'open_failures_preserve_canonical_state',
                 'open_packet_and_original_register_snapshot_restored', 'original_native_open_owner_objects_reused',
                 'full_width_errno_returns_checked', 'final_all_descriptors_closed',
                 'bounded_owned_open_qualified', 'path_input_owned_usercopy_qualified'):
        require(observations.get(name) is True, 'Missing original open observation: ' + name)
    for name in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
                 'complete_per_call_kernel_state_observed', 'general_usercopy_or_linux_compatibility_qualified',
                 'path_metadata_output_usercopy_qualified', 'stat_abi_from_independent_specification',
                 'full_stat_required_for_zero_return', 'partial_prefix_retained_with_efault',
                 'complete_metadata_packet_restore_checked', 'only_selected_legacy_output_record_changes',
                 'complete_stage_snapshot_and_metadata_tail_checked'):
        require(observations.get(name) is False, 'Unsupported open observation: ' + name)
    same(observations.get('open_model_selection'), oracle.binding(), 'Original complete open model differs')
    for name in TOTAL_FIELDS:
        require(type(observations.get(name)) is int and observations[name] >= 0, 'Invalid open total: ' + name)
    require(observations['complete_anonymous_physical_bytes_compared'] > 0 and
            observations['complete_anonymous_physical_bytes_compared'] % 4096 == 0,
            'Complete anonymous open pages were not observed')


def totals(results):
    require(len(results) == 4, 'The complete four-case owned-open cohort is required')
    for case, result in zip(case_matrix(), results, strict=True):
        same(result['case'], case, 'Fixed open case order differs')
        require(result['status'] == 'PASS', 'An original open case failed')
        check_observations(case, result['observations'])
    values = {name: sum(r['observations'][name] for r in results) for name in TOTAL_FIELDS}
    for name, wanted in (('actual_syscalls', 112), ('completed_returns', 112),
                         ('open_calls', 54), ('owned_open_calls', 50), ('legacy_open_calls', 4)):
        integer(values[name], wanted, 'Complete original open total ' + name)
    for name in ('open_syscall_calls', 'openat_syscall_calls', 'owned_read_calls', 'owned_write_calls',
                 'successful_owned_opens', 'owned_open_refusals',
                 'pathname_noncontiguous_transfers', 'pathname_short_captures'):
        require(values[name] > 0, 'Missing original open coverage: ' + name)
    return dict(values, boots=4, guest_executions=4, confirmed_guest_executions=4, owned_getcwd_syscalls=0)


def run(args):
    output = Path(args.output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), validator=file_identity(__file__),
        profile='frozen-open', bounded_owned_open_qualified=False, path_input_owned_usercopy_qualified=False,
        bounded_owned_stat_qualified=False, bounded_ordinary_root_stat_qualified=False,
        full_linux_acceptance='HOLD', native_object_count=103, original_101_retained=True,
        one_runtime_image_for_all_cases=True, complete_current_and_transport_verified=False,
        all_sources_tools_images_and_disks_reread=False, case_attempts=0, guest_executions=0,
        confirmed_guest_executions=0, results=[], case_bindings=[], privileged_host_executions=0,
        **dict.fromkeys(FALSE_CLAIMS, False))
    def save():
        write_json(output / 'report.json', report)
    try:
        inputs = prerequisites(args.image_report, args.transport_report)
        report.update({name: inputs[name] for name in ('image_report', 'transport_report',
            'stat_oracle_binding', 'stat_ancestor_binding', 'open_oracle_binding', 'open_ancestor_binding')})
        report.update(observer_view=inputs['view'], complete_current_and_transport_verified=True)
        report['source_inputs'] = capture_inputs(output, inputs)
        report['tools'], report['qemu_binding'] = common.tool_records(args.qemu, args.qemu_binary)
        commands = []
        version = original.command(output, 'qemu-version', [args.qemu, '--version'], commands)
        require(b'10.0.13' in version, 'Qualified open QEMU version differs')
        report.update(commands=commands, all_inputs_frozen_monotonic_ns=time.monotonic_ns()); save()
        for case in case_matrix():
            report['case_attempts'] += 1
            # A failure inside the unchanged runner may precede or follow QEMU
            # startup. Preserve unknown execution count instead of inventing zero.
            report['guest_executions'] = None; save()
            try:
                result = _run_case(output / case['name'], case, args, inputs['view'],
                                   report['all_inputs_frozen_monotonic_ns'])
            except BaseException:
                path = output / case['name'] / 'report.json'
                if path.is_file():
                    report['failed_case'] = file_identity(path)
                raise
            report['results'].append(result)
            report['guest_executions'] = report['confirmed_guest_executions'] = len(report['results'])
            report['case_bindings'].append(check_case(output / case['name'], case, result, report,
                                                     inputs['view'], replay=False)); save()
        report.update(totals(report['results']))
        check_inputs(report, full=True); common.check_tools(report)
        require(len({row['runtime_image']['sha256'] for row in report['results']}) == 1,
                'Open cases did not use a single current image')
        write_json(output / 'artifact-manifest.json', common.artifacts(output))
        report['artifact_manifest'] = file_identity(output / 'artifact-manifest.json')
        common.check_manifest(report)
        report.update(status='PASS', bounded_owned_open_qualified=True,
                      path_input_owned_usercopy_qualified=True,
                      all_sources_tools_images_and_disks_reread=True)
    except BaseException as error:
        report.update(status='FAIL', bounded_owned_open_qualified=False,
                      path_input_owned_usercopy_qualified=False, error=repr(error)); raise
    finally:
        save()
    return report


def verify_saved(path):
    path = Path(path).resolve(); raw = path.read_bytes(); report = read_json(raw)
    require(report.get('schema') == SCHEMA and report.get('status') == 'PASS',
            'Expected completed current103 owned-open qualification')
    require(path == Path(report['output']) / 'report.json' and str(Path(report['output']).resolve()) == report['output'],
            'Saved open qualification path differs')
    require(report.get('profile') == 'frozen-open', 'Saved open profile differs')
    for name in FALSE_CLAIMS + ('bounded_owned_stat_qualified', 'bounded_ordinary_root_stat_qualified'):
        require(report.get(name) is False, 'Unsupported saved open qualification: ' + name)
    for name in ('original_101_retained', 'one_runtime_image_for_all_cases',
                 'complete_current_and_transport_verified', 'all_sources_tools_images_and_disks_reread',
                 'bounded_owned_open_qualified', 'path_input_owned_usercopy_qualified'):
        require(report.get(name) is True, 'Missing saved open condition: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Saved open scope differs')
    integer(report.get('native_object_count'), 103, 'open image object count')
    integer(report.get('case_attempts'), 4, 'open case attempts')
    integer(report.get('privileged_host_executions'), 0, 'open privileged host executions')
    same(report['validator'], file_identity(__file__), 'Open qualification verifier changed')
    view = check_inputs(report, full=True); common.check_tools(report); common.check_manifest(report)
    require(len(report['results']) == len(report['case_bindings']) == 4, 'Saved open case inventory differs')
    for case, result, saved in zip(case_matrix(), report['results'], report['case_bindings'], strict=True):
        output = Path(report['output']) / case['name']
        same(read_json((output / 'report.json').read_bytes()), result, 'Saved open case report differs')
        observed = check_case(output, case, result, report, view, replay=True)
        same(dict(observed, original_oracle_replayed=False), saved, 'Saved open launch/journal binding differs')
    for name, value in totals(report['results']).items():
        integer(report.get(name), value, name)
    check_inputs(report); common.check_tools(report); common.check_manifest(report)
    require(path.read_bytes() == raw, 'Open report changed during saved replay')
    return dict(schema=SCHEMA + '.replay', status='PASS', report=receipt(path, raw),
        saved_guest_executions=4, new_guest_executions=0, new_compiler_invocations=0,
        unchanged_full_oracle_replays=4, bounded_owned_open_qualified=True,
        path_input_owned_usercopy_qualified=True, ordinary_root_open_route_qualified=False,
        default_runtime_integrated=False, runtime_qualified=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image-report', 'transport-report', 'qemu', 'qemu-binary', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args(argv)
    if args.verify_only is not None:
        require(all(getattr(args, name) is None for name in ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')),
                'Saved open replay accepts no execution arguments')
        result = verify_saved(args.verify_only)
    else:
        names = ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')
        require(all(getattr(args, name) is not None for name in names),
                'Open execution requires current image/transport reports, fixed QEMU and a fresh output')
        for name in names:
            setattr(args, name, getattr(args, name).resolve())
        report = run(args)
        result = dict(status=report['status'], report=file_identity(Path(report['output']) / 'report.json'),
            bounded_owned_open_qualified=report['bounded_owned_open_qualified'], boots=report['boots'],
            actual_syscalls=report['actual_syscalls'], open_calls=report['open_calls'],
            owned_open_calls=report['owned_open_calls'], legacy_open_calls=report['legacy_open_calls'],
            native_copied_bytes=report['native_copied_bytes'], full_linux_acceptance='HOLD')
    print(json.dumps(result, sort_keys=True)); return result
