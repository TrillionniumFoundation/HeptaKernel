#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Statically bind the complete ext2 CI matrix to one verified runtime.

Existing guest boots and live transport calls remain attributed to their
original campaign reports. This consumer executes neither kind of subject.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('CI receipt qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/native-ext2-vfs-syscall.yml'
ORIGINAL_TARGETS_SHA256 = '5778b8777c877ea5775b127de497d5639f28e4b1558d8d5e43608e3d17e4eb7c'
ADDED_TARGETS = (
    'test-disk-init-callback-dispatch-binding',
    'verify-disk-init-callback-dispatch-binding',
    'test-disk-init-callback-finish-stack',
    'test-disk-init-callback-finish-binding',
    'test-disk-init-callback-finish-transport',
)
ORIGINAL_TARGETS = ('test-native-disk-init-callback-observe',
 'test-disk-init-callback-observe-transport',
 'test-disk-init-callback-observe-binding',
 'test-native-disk-init-exit-publish',
 'test-disk-init-exit-publish-transport',
 'test-disk-init-exit-publish-binding',
 'test-disk-init-syscall-exit-stack',
 'test-native-disk-init-fault-publish',
 'test-disk-init-fault-publish-transport',
 'test-disk-init-fault-publish-binding',
 'test-disk-init-fault-stack',
 'test-disk-init-paging-start-binding',
 'test-native-disk-init-paging-start',
 'test-disk-init-anon-start-binding',
 'test-native-disk-init-anon-start',
 'test-disk-init-pages-start-binding',
 'test-disk-init-context-start-binding',
 'test-disk-init-stack-start-binding',
 'test-disk-init-resource-layout',
 'test-disk-init-arena-entry',
 'test-disk-init-boot-stack',
 'test-native-disk-init-exec-fetch',
 'test-native-disk-init-exec-prepare',
 'test-native-disk-init-exec-start',
 'test-disk-init-exec-start-binding',
 'test-disk-init-exec-fetch-runtime',
 'test-native-disk-boot-memory',
 'test-native-disk-init-user-paging',
 'test-native-disk-init-descriptors',
 'test-native-disk-init-elf-pages',
 'test-native-disk-init-user-context',
 'test-native-disk-init-elf-layout',
 'test-native-disk-init-start-stack',
 'test-native-vfs-fstat',
 'test-disk-init-runtime-cache',
 'test-native-vfs-frame-bridge',
 'test-disk-init-runtime',
 'test-disk-init-runtime-readonly',
 'test-disk-init-process',
 'test-disk-init-cr3-refusal',
 'test-disk-init-stop-paths',
 'test-disk-init-timer',
 'test-native-disk-init-pmm',
 'test-native-disk-init-memory-admit',
 'test-disk-init-memory-admit-binding',
 'test-native-disk-init-memory-start',
 'test-disk-init-memory-start-binding',
 'test-native-disk-init-user-memory-claim',
 'test-disk-init-pmm-runtime',
 'test-disk-init-loader-alias-retire-reference',
 'test-disk-init-loader-alias-retire-refusal',
 'test-native-disk-init-anon-model',
 'test-native-disk-init-anon-ownership',
 'test-native-disk-init-anon-coordinator',
 'test-native-disk-init-anon-zero-readers',
 'test-disk-init-anon-runtime',
 'test-disk-init-mprotect-runtime',
 'test-disk-init-mprotect-faults',
 'test-native-disk-init-usercopy-plan',
 'test-native-vfs-path-stat',
 'test-native-vfs-newfstatat',
 'test-disk-init-path-stat-runtime',
 'test-disk-init-newfstatat-runtime',
 'test-disk-init-usercopy-runtime',
 'test-disk-init-owned-fstat-runtime',
 'test-disk-init-owned-pio-runtime',
 'test-disk-init-owned-stat-runtime',
 'test-disk-init-owned-stat-metadata',
 'test-disk-init-owned-path-caller',
 'test-disk-init-owned-path-runtime',
 'test-disk-init-owned-open-caller',
 'test-disk-init-owned-open-runtime',
 'test-disk-init-owned-iovec-caller',
 'test-disk-init-owned-iovec-runtime',
 'test-disk-init-owned-piov-caller',
 'test-disk-init-owned-piov-runtime',
 'test-disk-init-owned-piov2-caller',
 'test-disk-init-owned-piov2-runtime',
 'test-disk-init-owned-fionread-caller',
 'test-disk-init-owned-fionread-runtime',
 'test-disk-init-ioctl-cloexec-caller',
 'test-disk-init-ioctl-cloexec-runtime')
RUNTIME_TARGETS = ORIGINAL_TARGETS + ADDED_TARGETS

DISPATCH_GROUPS = dict(custody=12, inventory=14, object=10, transport=172,
                       complete_text_and_abi=18, physical=17)
QEMU_SHA256 = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def passed_report(path, status='PASS'):
    path = Path(path).resolve()
    raw = path.read_bytes()
    report = json.loads(raw)
    assert report['status'] == status
    return report, dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def checked_json(row):
    assert identity(row['path']) == row
    return json.loads(Path(row['path']).read_bytes())


def counts(value, **expected):
    for name, number in expected.items():
        assert type(value[name]) is int and value[name] == number, (name, value[name], number)


def control_rows(report, count, field='rejected_controls', *, executed=False):
    counts(report, **{field: count})
    rows = report['controls']
    assert len(rows) == len({row['name'] for row in rows}) == count
    assert all(row['status'] == 'REJECT' for row in rows)
    if executed:
        assert all(row['executed'] is False for row in rows)


def matrix_targets(text):
    lines = [line.strip() for line in text.splitlines()
             if line.strip().startswith(('make test-native-disk-init-callback-observe ',
                                         'make -j1 test-native-disk-init-callback-observe '))]
    assert len(lines) == 1
    words = shlex.split(lines[0].removesuffix('\\').rstrip())
    targets = tuple(words[2:] if words[1] == '-j1' else words[1:])
    assert targets == RUNTIME_TARGETS
    assert len(targets) == len(set(targets)) == 87
    assert sha(('\n'.join(targets[:82]) + '\n').encode()) == ORIGINAL_TARGETS_SHA256
    return targets


def bind_sources(sources, root, *, required=None, retained=None):
    assert sources
    if required is not None:
        assert set(required) <= set(sources)
        assert all(sources[name] == row for name, row in required.items())
    for name, row in sources.items():
        relative = Path(name)
        assert not relative.is_absolute() and '..' not in relative.parts
        path = root / relative
        assert not path.is_symlink() and path.resolve().is_relative_to(root.resolve())
        assert identity(path) == row, ('changed source', name)
        if retained is not None:
            saved = retained / relative
            assert not saved.is_symlink() and saved.resolve().is_relative_to(retained.resolve())
            raw = saved.read_bytes()
            assert (len(raw), sha(raw)) == (row['bytes'], row['sha256'])


def bind_dispatch(built, runtime_id, dispatch, replay, dispatch_id, checker_id, previous):
    native = built['native']
    counts(built, native_linked_object_count=101)
    counts(native, linked_object_count=101)
    assert dispatch['schema'] == 'heptakernel.disk-init-callback-dispatch-runtime-binding.v1'
    assert dispatch['status'] == 'PASS' and dispatch['runtime_report'] == runtime_id
    assert dispatch['checker'] == checker_id and dispatch['native_report'] == native['callback_dispatch_report']
    counts(dispatch, native_object_count=101, current_runtime_native_object_count=101,
           preserved_predecessor_objects=100, shared_provider_index=90, assembly_call_sites=25,
           fixed_timercall_input_inventory=99, current_bootcall_input_inventory=101,
           unchanged_bootcall_metadata_bytes=2656, unchanged_timercall_metadata_bytes=672,
           native_executions=0, guest_executions=0, privileged_host_executions=0, changed_image_executions=0)
    assert dispatch['control_groups'] == DISPATCH_GROUPS
    control_rows(dispatch, 243, executed=True)
    assert dispatch['source_inputs'] == built['source_inputs']
    for name in ('original_100_objects_preserved', 'original_provider_row_and_path_shared',
                 'original_images_objects_and_sources_preserved', 'complete_default_stack_proofs_recomputed'):
        assert dispatch[name] is True
    assert dispatch['provider_recompiled'] is False and dispatch['runtime_qualified'] is False
    assert dispatch['full_linux_acceptance'] == 'HOLD'
    assert dispatch['preserved_predecessor_report'] == native['preserved_loader_alias_start_runtime_report']
    counts(previous, linked_object_count=100)
    assert native['object_paths'][:100] == previous['object_paths']
    assert native['object_sha256'][:100] == previous['object_sha256']
    provider = native['callback_finish']['caller']
    assert native['object_paths'][90] == provider['path']
    assert native['object_sha256'][90] == provider['object_sha256']
    assert native['object_paths'].count(provider['path']) == 1
    assert built['executable']['executable_binding']['timercall_aggregate']['object_inventory_count'] == 99
    assert replay['status'] == 'VERIFIED' and replay['saved_report'] == dispatch_id
    counts(replay, replayed_static_controls=243, native_executions=0, guest_executions=0,
           privileged_host_executions=0, unchanged_saved_artifacts=len(dispatch['artifacts']))
    assert replay['runtime_qualified'] is False and replay['full_linux_acceptance'] == 'HOLD'


def bind_finish(built, runtime_id, binding, stack, transport, proof):
    native = built['native']
    counts(built, native_linked_object_count=101)
    assert binding['schema'] == 'heptakernel.disk-init-callback-finish-runtime-binding.v2'
    assert binding['runtime_report'] == stack['runtime_report'] == runtime_id
    counts(binding, current_runtime_native_object_count=101, native_object_count=91,
           preserved_predecessor_objects=90, native_executions=0, guest_executions=0)
    control_rows(binding, 64)
    assert binding['runtime_qualified'] is False and binding['full_linux_acceptance'] == 'HOLD'
    assert binding['original_provider_objects_unchanged'] is True
    assert binding['native_completion_source'] == native['callback_finish']['binding']['source']
    assert binding['transport'] == built['native_callback_dispatch_binding']
    assert binding['physical'] == built['physical_binding']['native_callback_finish_containment']
    assert stack['schema'] == 'heptakernel.disk-init-callback-finish-stack-controls.v2'
    control_rows(stack, 26, 'rejection_controls')
    counts(stack, guest_executions=0, changed_images_executed=0, complete_original_proof_passes=1)
    for row in stack['controls']:
        counts(row, guest_executions=0, changed_images_executed=0)
    assert stack['dispatch_and_original_finish_provider_bound'] is True
    assert stack['original_normal_ret_controls_retained'] is True
    assert stack['runtime_qualified'] is False and stack['full_linux_acceptance'] == 'HOLD'
    assert proof == built['callback_finish_stack_proof']
    assert proof['schema'] == 'heptakernel.disk-init-callback-dispatch-stack-proof.v1'
    assert proof['status'] == 'PASS' and proof['captured_frame_return_restored'] is True
    assert proof['callback_dispatch_transport_bound'] is True and proof['original_finish_provider_shared'] is True
    counts(proof, configured_stack_bytes=262144, minimum_capacity_multiple=3, additional_reserve_bytes=4096)
    assert proof['required_stack_bytes'] == 3 * proof['maximum_stack_bytes'] + 4096 <= 262144
    assert proof['ordinary_user_return_qualified'] is False
    assert binding['syscall_stack'] == {name: proof[name] for name in
                                      ('maximum_stack_bytes', 'required_stack_bytes', 'configured_stack_bytes')}
    assert transport['schema'] == 'heptakernel.disk-init-callback-finish-transport.v2'
    assert transport['native_report'] == native['callback_dispatch_report']
    assert transport['shared_finish_provider'] == native['callback_finish']['caller']
    counts(transport, native_entries=103, dispatcher_entries=103, finish_entries=96,
           normal_host_returns=96, excluded_branch_entries=7, guest_executions=0,
           privileged_calls=0, frame_bridge_calls=0)
    assert len(transport['excluded_branches']) == 7
    for name in ('production_callback_suffix_copied_verbatim', 'captured_frame_return_restored',
                 'frame_and_runtime_guards_preserved', 'original_loaded_native_text_unchanged',
                 'finish_entries_follow_bound_dispatch_control_flow'):
        assert transport[name] is True
    assert transport['runtime_qualified'] is False and transport['full_linux_acceptance'] == 'HOLD'


def expected_runtime_cases():
    rows = []
    for board in ('pc', 'q35'):
        for variant, block_size in (('a', 1024), ('b', 4096)):
            rows.append(dict(name=board+'-'+variant, board=board, variant=variant, block_size=block_size,
                             kind='positive', ram_mib=64, module_bytes=1024 if variant=='b' else 0))
        for kind in ('missing-second', 'bad-elf', 'bad-layout'):
            rows.append(dict(name=board+'-'+kind, board=board, variant='a', block_size=1024,
                             kind=kind, ram_mib=64))
    rows += [dict(name='pc-low-ram', board='pc', variant='a', block_size=1024, kind='low-ram', ram_mib=8),
             dict(name='q35-module-overlap', board='q35', variant='a', block_size=1024,
                  kind='module-overlap', ram_mib=64, module_bytes=2*1024*1024)]
    return rows


def bind_guest(report, kind, built, runtime_id):
    assert kind in ('normal', 'readonly', 'process')
    counts(built, native_linked_object_count=101)
    assert report['status'] == 'PASS' and report['runtime_report'] == runtime_id
    assert report['runtime_image'] == built['executable']['image']
    assert report['full_linux_acceptance'] == 'HOLD'
    assert report['all_inputs_frozen_monotonic_ns'] > built['image_frozen_monotonic_ns']
    process = kind == 'process'
    expected = [(f'{board}-{number}-{status}', board, number, status)
                for board in ('pc', 'q35') for number, status in ((60, 0), (60, 257), (231, -1))]
    if process:
        assert report['schema'] == 'heptakernel.disk-init-process-qualification.v1'
        assert report['process_runtime_qualified'] is True and report['full_linux_exit_qualified'] is False
        assert report['single_init_process'] is True
        names = [row[0] for row in expected]
    else:
        assert report['schema'] == 'heptakernel.disk-init-runtime-qualification.v1'
        assert report['runtime_qualified'] is True and report['development_filtered'] is False
        assert report['readonly_media'] is (kind == 'readonly')
        assert report['one_runtime_image_for_all_cases'] is True
        expected = expected_runtime_cases()
        assert [row['case'] for row in report['results']] == expected
        names = [row['name'] for row in expected]
    counts(report, boots=6 if process else 12)
    observed = [row['name'] if process else row['case']['name'] for row in report['results']]
    assert observed == names and len(set(observed)) == report['boots']
    calls = returns = 0
    for row, wanted in zip(report['results'], expected, strict=True):
        assert row['status'] == 'PASS' and row['disk_unchanged'] is True
        machine, observation = row['machine'], row['observations']
        assert observation['status'] == 'PASS'
        assert machine['image'] == built['executable']['image']
        assert machine['readonly_media'] is (kind == 'readonly')
        assert machine['returncode'] == 0
        assert machine['started_monotonic_ns'] > report['all_inputs_frozen_monotonic_ns']
        assert machine['finished_monotonic_ns'] > machine['started_monotonic_ns']
        command = machine['command']
        assert command.count('-kernel') == 1
        assert command[command.index('-kernel')+1] == built['executable']['image']['path']
        assert command.count('-machine') == 1
        assert command[command.index('-machine')+1] == (wanted[1] if process else wanted['board'])
        for field in ('actual_syscalls', 'completed_returns'):
            assert type(observation[field]) is int and observation[field] >= 0
        assert observation['completed_returns'] <= observation['actual_syscalls']
        if process:
            assert machine['stopped_reason'] == 'process-exited'
            assert observation['terminating_syscall'] == wanted[2] and observation['exit_status'] == (wanted[3] & 255)
            counts(observation, actual_syscalls=25, completed_returns=24, process_exit_returns=0)
        else:
            assert row['runtime_image'] == built['executable']['image']
            assert observation['build_runtime_image_sha256'] == built['executable']['image']['sha256']
            positive = wanted['kind'] == 'positive'
            assert machine['stopped_reason'] == ('user-owned-pause-loop' if positive else 'runtime-fail-stop')
            if positive:
                assert observation['actual_syscalls'] == row['program']['actual_syscall_goal']
                assert observation['completed_returns'] == observation['actual_syscalls']
            else:
                counts(observation, actual_syscalls=0, completed_returns=0)
        calls += observation['actual_syscalls']
        returns += observation['completed_returns']
    counts(report, actual_syscalls=calls, completed_returns=returns)
    return dict(boots=report['boots'], actual_syscalls=calls, completed_returns=returns,
                additional_guest_executions=0)


def bind_guest_files(report, path, root, built):
    output = Path(report['output']).resolve()
    assert path.resolve() == output / 'report.json'
    bind_sources(report['source_inputs'], root, required=built['source_inputs'], retained=output / 'inputs')
    for row in report['tools'].values():
        assert identity(row['path']) == row
    assert report['tools']['qemu_binary']['sha256'] == QEMU_SHA256
    for row in report['results']:
        assert identity(row['machine']['command'][0]) == report['tools']['qemu']
    bind_guest_artifacts(report, path)


def bind_guest_artifacts(report, path):
    output = Path(report['output']).resolve()
    assert path.resolve() == output / 'report.json'
    manifest = report['artifact_manifest']
    manifest_path = output / 'artifact-manifest.json'
    raw = manifest_path.read_bytes()
    assert manifest['path'] == str(manifest_path) and manifest['sha256'] == sha(raw)
    assert manifest['all_artifacts_reread'] is True
    declared = json.loads(raw)
    files = {}
    for item in sorted(output.rglob('*')):
        assert not item.is_symlink()
        if item.is_file() and item.name not in ('report.json', 'artifact-manifest.json'):
            content = item.read_bytes()
            files[str(item.relative_to(output))] = dict(bytes=len(content), sha256=sha(content))
    assert files == declared and len(files) == manifest['files']
    for row in report['results']:
        name = row.get('name') or row['case']['name']
        directory = output / name
        assert json.loads((directory / 'report.json').read_bytes()) == row
        assert json.loads((directory / 'machine.json').read_bytes()) == row['machine']
        if 'case' in row:
            assert json.loads((directory / 'observations.json').read_bytes()) == row['observations']


def bind_callback_files(root, built, runtime_id):
    paths = {name: root / ('build/disk-init-' + stem + '/report.json') for name, stem in (
        ('dispatch', 'callback-dispatch-binding'), ('replay', 'callback-dispatch-binding-replay'),
        ('binding', 'callback-finish-binding'), ('stack', 'callback-finish-stack'),
        ('transport', 'callback-finish-transport'))}
    reports, receipts = {}, {}
    for name, path in paths.items():
        reports[name], receipts[name] = passed_report(path, 'VERIFIED' if name == 'replay' else 'PASS')
    previous = checked_json(built['native']['preserved_loader_alias_start_runtime_report'])
    bind_dispatch(built, runtime_id, reports['dispatch'], reports['replay'], receipts['dispatch'],
                  identity(root / 'tests/test_disk_init_callback_dispatch_runtime_binding.py'), previous)
    dispatch_output = paths['dispatch'].parent
    assert reports['dispatch']['output'] == str(dispatch_output)
    assert not any(path.is_symlink() for path in dispatch_output.rglob('*'))
    files = {str(path.relative_to(dispatch_output)): identity(path)
             for path in sorted(dispatch_output.rglob('*')) if path.is_file() and path != paths['dispatch']}
    assert files == reports['dispatch']['artifacts']
    proof = checked_json(reports['stack']['proof'])
    bind_finish(built, runtime_id, reports['binding'], reports['stack'], reports['transport'], proof)
    bind_sources(reports['stack']['source_inputs'], root, retained=paths['stack'].parent / 'inputs')
    bind_sources(reports['transport']['source_inputs'], root)
    for name in ('fixture_source', 'fixture_observer', 'library', 'traces'):
        row = reports['transport'][name]
        assert identity(row['path']) == row
    return dict(reports=receipts, dispatch_controls=243, dispatch_saved_controls=243,
                callback_stack_controls=26, legacy_finish_binding_controls=64,
                transport_dispatcher_entries=103, transport_finish_entries=96,
                transport_excluded_entries=7, static_control_native_executions=0,
                static_control_guest_executions=0, saved_replay_native_executions=0,
                saved_replay_guest_executions=0)


def legacy_receipt(source_commit):
    path = Path('build/disk-init-runtime/report.json')
    raw = path.read_bytes()
    built = json.loads(raw)
    image = built['executable']['image']
    image_bytes = Path(image['path']).read_bytes()
    assert len(image_bytes) == image['bytes']
    assert hashlib.sha256(image_bytes).hexdigest() == image['sha256']
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    native = built['native']
    runtime_identity = identity(path)
    assert native['linked_object_count'] == 101
    assert native['callback_observe_existing_objects_unchanged'] == 89
    exit_layer_receipt = native['preserved_exit_publish_runtime_report']
    assert identity(exit_layer_receipt['path']) == exit_layer_receipt
    exit_layer = json.loads(Path(exit_layer_receipt['path']).read_bytes())
    assert exit_layer['linked_object_count'] == 89
    assert exit_layer['exit_publish_existing_objects_unchanged'] == 88
    assert native['object_paths'][:89] == exit_layer['object_paths']
    assert native['object_sha256'][:89] == exit_layer['object_sha256']
    assert native['exit_publish_report'] == exit_layer['exit_publish_report']
    assert native['exit_publish_existing_objects_unchanged'] == 88
    assert native['fault_publish_existing_objects_unchanged'] == 87
    fault_layer_receipt = native['preserved_fault_publish_runtime_report']
    assert identity(fault_layer_receipt['path']) == fault_layer_receipt
    fault_layer = json.loads(Path(fault_layer_receipt['path']).read_bytes())
    assert fault_layer['linked_object_count'] == 88
    assert fault_layer['fault_publish_existing_objects_unchanged'] == 87
    assert native['object_paths'][:88] == fault_layer['object_paths']
    assert native['object_sha256'][:88] == fault_layer['object_sha256']
    assert native['fault_publish_report'] == fault_layer['fault_publish_report']
    host = json.loads(Path('build/disk-init-anon-start-host/report.json').read_bytes())
    binding = json.loads(Path('build/disk-init-anon-start-binding/report.json').read_bytes())
    assert host['status'] == binding['status'] == 'PASS'
    paging_host = json.loads(Path('build/disk-init-paging-start-host/report.json').read_bytes())
    paging_binding = json.loads(Path('build/disk-init-paging-start-binding/report.json').read_bytes())
    assert paging_host['status'] == paging_binding['status'] == 'PASS'
    exit_host, exit_host_receipt = passed_report('build/disk-init-exit-publish-host/report.json')
    exit_transport, exit_transport_receipt = passed_report('build/disk-init-exit-publish-transport/report.json')
    exit_binding, exit_binding_receipt = passed_report('build/disk-init-exit-publish-binding/report.json')
    syscall_controls, syscall_controls_receipt = passed_report('build/disk-init-syscall-exit-stack-host/report.json')
    assert exit_host['schema'] == 'heptakernel.disk-init-exit-publish-host.v1'
    assert exit_transport['schema'] == 'heptakernel.disk-init-exit-publish-transport.v1'
    assert exit_binding['schema'] == 'heptakernel.disk-init-exit-publish-runtime-binding.v1'
    assert syscall_controls['schema'] == 'heptakernel.disk-init-syscall-exit-stack-controls.v3'
    exit_component = native['exit_publish_report']
    assert identity(exit_component['path']) == exit_component
    assert exit_host['native_report'] == exit_transport['native_report'] == exit_component
    assert exit_host['unmodified_coordinator_entries'] == 240
    assert exit_host['unmodified_normal_returns'] == 238
    assert exit_host['unmodified_fault_observation_entries'] == 2
    assert exit_host['compiled_normal_return_controls'] == 22
    assert exit_host['compiled_order_fault_controls'] == 3
    assert exit_host['compiled_variant_entries'] == 25
    assert exit_host['total_native_coordinator_calls'] == 265
    assert exit_host['guest_executions'] == 0 and exit_host['privileged_operations'] is False
    assert exit_transport['native_entries'] == exit_transport['normal_host_returns'] == 227
    assert exit_transport['ordinary_transport_calls'] == 216 and exit_transport['shape_refusal_calls'] == 11
    assert exit_transport['native_entries'] == exit_transport['ordinary_transport_calls'] + exit_transport['shape_refusal_calls']
    assert exit_binding['runtime_report'] == syscall_controls['runtime_report'] == runtime_identity
    assert exit_binding['component_report'] == exit_component
    assert exit_binding['native_object_count'] == 89 and exit_binding['preserved_predecessor_objects'] == 88
    assert exit_binding['current_native_object_count'] == 101
    assert exit_binding['rejected_controls'] == 53
    assert syscall_controls['rejection_controls'] == len(syscall_controls['controls']) == 70
    assert syscall_controls['actual_exit_kind'] == 'hia-exit-publish-v1'
    assert syscall_controls['actual_callback_kind'] == syscall_controls['expected_callback_kind'] == 'hia-callback-observe-v1'
    assert identity(syscall_controls['proof']['path']) == syscall_controls['proof']
    syscall_proof = json.loads(Path(syscall_controls['proof']['path']).read_bytes())
    assert syscall_proof == built['syscall_exit_stack_proof'] == exit_binding['syscall_exit_stack_proof']
    assert syscall_proof['schema'] == 'heptakernel.disk-init-syscall-exit-stack-proof.v3'
    assert syscall_proof['actual_dispatch_kind'] == syscall_proof['expected_dispatch_kind'] == 'hia-callback-dispatch-v1'
    assert syscall_proof['dispatch_peak_stack_bytes'] == syscall_proof['component_bounds']['callback_dispatch'] == 224 + 8 + syscall_proof['dispatch_transitive_bound_bytes']
    assert syscall_proof['status'] == 'PASS'
    assert syscall_proof['actual_exit_kind'] == syscall_proof['expected_exit_kind'] == 'hia-exit-publish-v1'
    assert syscall_proof['actual_callback_kind'] == syscall_proof['expected_callback_kind'] == 'hia-callback-observe-v1'
    assert syscall_proof['required_fault_capture_kind'] == 'hia-fault-publish-v1'
    assert syscall_proof['observer_transitive_bound_bytes'] > 0
    assert syscall_proof['component_bounds']['callback_observation'] == 224 + 8 + syscall_proof['observer_transitive_bound_bytes']
    assert syscall_proof['configured_stack_bytes'] == syscall_proof['evaluated_stack_bytes'] == 262144
    assert syscall_proof['initial_stack_bytes'] == 224
    assert syscall_proof['captured_frame_bytes'] == 160 and syscall_proof['callback_entry_debt'] == 168
    assert syscall_proof['callback_local_bytes'] == 56
    assert syscall_proof['minimum_capacity_multiple'] == 3 and syscall_proof['additional_reserve_bytes'] == 4096
    assert syscall_proof['required_stack_bytes'] == 3 * syscall_proof['maximum_stack_bytes'] + 4096 <= 262144
    assert syscall_proof['all_reachable_native_calls_analyzed'] is True
    assert syscall_proof['return_addresses_included'] is True
    assert syscall_proof['raw_frame_root_preserves_parent_call_frame'] is True
    assert syscall_proof['ordinary_user_return_qualified'] is False
    assert syscall_proof['images'] == {key:built['executable'][key] for key in ('linked', 'image')}
    observer_host, observer_host_receipt = passed_report('build/disk-init-callback-observe-host/report.json')
    observer_transport, observer_transport_receipt = passed_report('build/disk-init-callback-observe-transport/report.json')
    observer_binding, observer_binding_receipt = passed_report('build/disk-init-callback-observe-binding/report.json')
    assert observer_host['schema'] == 'heptakernel.disk-init-callback-observe-host.v1'
    assert observer_transport['schema'] == 'heptakernel.disk-init-callback-observe-transport.v1'
    assert observer_binding['schema'] == 'heptakernel.disk-init-callback-observe-runtime-binding.v1'
    observer_component = native['callback_observe_report']
    assert identity(observer_component['path']) == observer_component
    assert observer_host['native_report'] == observer_transport['native_report'] == observer_component
    assert observer_host['unmodified_coordinator_entries'] == 1330
    assert observer_host['unmodified_normal_returns'] == 1326
    assert observer_host['unmodified_fault_observation_entries'] == 4
    assert observer_host['compiled_normal_return_entries'] == 36
    assert observer_host['compiled_order_fault_entries'] == 4
    assert observer_host['compiled_variant_entries'] == 40
    assert observer_host['total_native_coordinator_entries'] == 1370
    assert observer_host['total_normal_returns'] == 1362 and observer_host['total_deliberate_host_faults'] == 8
    assert observer_host['guest_executions'] == observer_host['privileged_host_executions'] == 0
    assert observer_transport['native_entries'] == observer_transport['normal_host_returns'] == 97
    assert observer_transport['privileged_calls'] == observer_transport['frame_bridge_calls'] == observer_transport['guest_executions'] == 0
    assert observer_transport['production_callback_prefix_copied_verbatim'] is True
    assert observer_transport['expected_rsp_derived_before_callback_call'] is True
    assert observer_binding['runtime_report'] == runtime_identity
    assert observer_binding['native_object_count'] == 90 and observer_binding['current_native_object_count'] == 101
    assert observer_binding['preserved_predecessor_objects'] == 89
    assert observer_binding['rejected_controls'] == len(observer_binding['controls']) == 44
    assert observer_binding['native_executions'] == observer_binding['guest_executions'] == 0
    assert observer_binding['transport'] == built['native_callback_observe_binding']
    assert observer_binding['physical'] == built['physical_binding']['native_callback_observe_containment']
    assert observer_binding['physical']['all_four_active_stacks_excluded'] is True
    assert observer_binding['physical']['new_resident_roots'] == 0
    assert observer_binding['native_observer_source'] == native['callback_observe']['binding']['source']
    assert observer_binding['original_provider_objects_unchanged'] is True
    assert observer_binding['syscall_stack'] == {key:syscall_proof[key] for key in (
        'initial_stack_bytes','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}
    assert syscall_proof['callback']['observer_scalar_frame'] == built['physical_binding']['symbols']['syscall_top'] - 160
    assert syscall_proof['callback']['observer_scalar_rsp'] == built['physical_binding']['symbols']['syscall_top'] - 224
    fault_host, fault_host_receipt = passed_report('build/disk-init-fault-publish-host/report.json')
    fault_transport, fault_transport_receipt = passed_report('build/disk-init-fault-publish-transport/report.json')
    fault_binding, fault_binding_receipt = passed_report('build/disk-init-fault-publish-binding/report.json')
    fault_stack_controls, fault_stack_controls_receipt = passed_report('build/disk-init-fault-stack-host/report.json')
    assert fault_host['native_report'] == native['fault_publish_report']
    assert fault_host['unmodified_coordinator_calls'] == 446
    assert fault_host['compiled_normal_return_calls'] == 32
    assert fault_host['total_native_coordinator_calls'] == 478
    assert fault_stack_controls['schema'] == 'heptakernel.disk-init-fault-stack-controls.v2'
    assert fault_stack_controls['capture_path_kind'] == 'hia-fault-publish-v1'
    assert fault_stack_controls['rejection_controls'] == 40
    assert fault_binding['native_object_count'] == 88
    assert fault_binding['current_native_object_count'] == 101
    assert fault_binding['preserved_predecessor_objects'] == 87
    assert fault_binding['runtime_report'] == runtime_identity
    assert fault_binding['component_report'] == fault_layer['fault_publish_report']
    assert native['paging_start_existing_objects_unchanged'] == 86
    stack = built['boot_stack_proof']
    fault_stack = built['fault_stack_proof']
    assert fault_stack['schema'] == 'heptakernel.disk-init-fault-stack-proof.v2'
    assert fault_stack['status'] == 'PASS'
    assert fault_stack['capture_path_kind'] == 'hia-fault-publish-v1'
    report = dict(schema='heptakernel.coordinated-runtime-ci-receipt.v1',
        status='OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX',
        runtime_target_count=len(RUNTIME_TARGETS),
        requested_runtime_targets=list(RUNTIME_TARGETS),
        source_commit=source_commit,
        build_report_sha256=hashlib.sha256(raw).hexdigest(),
        image=image, native_object_count=native['linked_object_count'],
        preserved_predecessor_objects=native['callback_observe_existing_objects_unchanged'],
        preserved_exit_predecessor_objects=native['exit_publish_existing_objects_unchanged'],
        preserved_exit_runtime_report=exit_layer_receipt,
        preserved_fault_predecessor_objects=native['fault_publish_existing_objects_unchanged'],
        preserved_fault_runtime_report=fault_layer_receipt,
        preserved_paging_predecessor_objects=native['paging_start_existing_objects_unchanged'],
        preserved_vm_dependency_objects=native['anon_start_preserved_vm_dependency_objects'],
        source_inputs=len(built['source_inputs']),
        ordinary_graph_sizes=native['ordinary_graph_sizes'],
        boot_stack={key:stack[key] for key in ('configured_stack_bytes',
            'required_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')},
        anon_start_host={key:host[key] for key in ('actual_coordinator_calls',
            'observed_controlled_import_calls','controlled_shape_refusals',
            'compiled_normal_return_controls','actual_privileged_provider_calls','guest_executions')},
        anon_start_binding_controls=binding['rejected_controls'],
        paging_start_host={key:paging_host[key] for key in ('actual_coordinator_calls',
            'original_provider_admitted_calls','observed_controlled_import_calls',
            'original_graph_shape_refusals','controlled_graph_shape_refusals',
            'compiled_normal_return_controls','guest_executions')},
        paging_start_binding_controls=paging_binding['rejected_controls'],
        callback_observe_component=observer_component,
        callback_observe_host={key:observer_host[key] for key in ('unmodified_coordinator_entries',
            'unmodified_normal_returns','unmodified_fault_observation_entries',
            'compiled_normal_return_entries','compiled_order_fault_entries','compiled_variant_entries',
            'total_native_coordinator_entries','total_normal_returns','total_deliberate_host_faults','guest_executions')},
        callback_observe_host_report=observer_host_receipt,
        callback_observe_transport_report=observer_transport_receipt,
        callback_observe_transport_returns=observer_transport['normal_host_returns'],
        callback_observe_binding_report=observer_binding_receipt,
        callback_observe_binding_controls=observer_binding['rejected_controls'],
        exit_publish_component=exit_component,
        exit_publish_host={key:exit_host[key] for key in ('unmodified_coordinator_entries',
            'unmodified_normal_returns','unmodified_fault_observation_entries',
            'compiled_normal_return_controls','compiled_order_fault_controls',
            'compiled_variant_entries','total_native_coordinator_calls','guest_executions')},
        exit_publish_transport={key:exit_transport[key] for key in ('ordinary_transport_calls',
            'shape_refusal_calls','native_entries','normal_host_returns')},
        exit_publish_host_report=exit_host_receipt,
        exit_publish_transport_report=exit_transport_receipt,
        exit_publish_binding_report=exit_binding_receipt,
        exit_publish_binding_controls=exit_binding['rejected_controls'],
        syscall_exit_stack_controls_report=syscall_controls_receipt,
        syscall_exit_stack_controls=syscall_controls['rejection_controls'],
        syscall_exit_stack_proof_report=syscall_controls['proof'],
        syscall_exit_stack={key:syscall_proof[key] for key in ('configured_stack_bytes',
            'maximum_stack_bytes','required_stack_bytes','minimum_capacity_multiple',
            'additional_reserve_bytes','actual_exit_kind','actual_callback_kind','required_fault_capture_kind')},
        fault_publish_component=native['fault_publish_report'],
        fault_publish_host={key:fault_host[key] for key in ('unmodified_coordinator_calls',
            'unmodified_admitted_shape_returns','unmodified_shape_refusals',
            'compiled_normal_return_calls','total_native_coordinator_calls',
            'actual_fault_entries','guest_executions')},
        fault_publish_host_report=fault_host_receipt,
        fault_publish_transport_report=fault_transport_receipt,
        fault_publish_binding_report=fault_binding_receipt,
        fault_stack_controls_report=fault_stack_controls_receipt,
        fault_stack={key:fault_stack[key] for key in ('configured_stack_bytes',
            'required_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes')},
        full_linux_acceptance='HOLD', full_hia_rewrite_complete=False)
    return report, built


def producer_source_inputs():
    """Enumerate the production import graph without later consumer modules.

    Some historical builders discover inputs through sys.modules. The CI
    consumer has its own identity and must not silently become a build input
    when checking a report produced before this consumer was imported.
    """
    program = (
        'import json,pathlib,sys\n'
        'root=pathlib.Path(sys.argv[1]).resolve()\n'
        'sys.path[:0]=[str(root/"tools"),str(root/"tests")]\n'
        'import build_disk_init_runtime as runtime\n'
        'assert runtime.ROOT == root\n'
        'assert pathlib.Path(runtime.__file__).resolve() == root/"tools/build_disk_init_runtime.py"\n'
        'rows={str(p.relative_to(root)):runtime.identity(p) for p in runtime.source_paths()}\n'
        'print(json.dumps(rows,sort_keys=True))\n'
    )
    process = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program, str(ROOT)],
                             capture_output=True, timeout=300)
    assert process.returncode == 0, process.stderr.decode(errors='replace')
    assert process.stderr == b''
    return json.loads(process.stdout)


def qualify(source_commit, output):
    assert Path.cwd().resolve() == ROOT
    observed = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    assert source_commit == observed
    subprocess.run(['git', 'diff', '--exit-code'], check=True)
    subprocess.run(['git', 'diff', '--cached', '--exit-code'], check=True)
    requested = matrix_targets(WORKFLOW.read_text())
    sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
    import build_disk_init_runtime as runtime
    runtime_path = ROOT / 'build/disk-init-runtime/report.json'
    built = runtime.verify_runtime(runtime_path)
    runtime_id = identity(runtime_path)
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    counts(built, native_linked_object_count=101)
    counts(built['native'], linked_object_count=101)
    expected_inputs = producer_source_inputs()
    expected_sources = set(expected_inputs)
    assert built['source_inputs'] == expected_inputs
    bind_sources(built['source_inputs'], ROOT, retained=Path(built['output']) / 'inputs')
    report, previous_read = legacy_receipt(source_commit)
    assert previous_read == built and report['build_report_sha256'] == runtime_id['sha256']
    callback = bind_callback_files(ROOT, built, runtime_id)
    guests = {}
    for name, directory in (('normal', 'disk-init-runtime-guest'),
                            ('readonly', 'disk-init-runtime-readonly-guest'),
                            ('process', 'disk-init-process-guest')):
        path = ROOT / 'build' / directory / 'report.json'
        guest, receipt = passed_report(path)
        result = bind_guest(guest, name, built, runtime_id)
        bind_guest_files(guest, path, ROOT, built)
        assert identity(path) == receipt
        guests[name] = dict(report=receipt, **result)
    assert sum(row['boots'] for row in guests.values()) == 30
    assert identity(runtime_path) == runtime_id
    assert identity(built['executable']['image']['path']) == built['executable']['image']
    bind_sources(built['source_inputs'], ROOT, retained=Path(built['output']) / 'inputs')
    report.update(schema='heptakernel.coordinated-runtime-ci-receipt.v2',
        runtime_report=runtime_id, workflow=identity(WORKFLOW), checker=identity(__file__),
        runtime_target_count=len(requested), requested_runtime_targets=list(requested),
        preserved_original_target_count=82, original_targets_sha256=ORIGINAL_TARGETS_SHA256,
        added_runtime_targets=list(ADDED_TARGETS), callback_dispatch_completion=callback,
        guest_campaigns=guests, existing_guest_boots=30,
        additional_native_executions=0, additional_guest_executions=0,
        source_closure_scope='isolated-production-runtime-imports',
        source_inputs_rechecked=len(expected_sources), all_guest_source_snapshots_rechecked=True,
        all_guest_machine_images_bound=True, all_guest_artifact_manifests_rechecked=True)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output', type=Path, default=ROOT / 'build/disk-init-coordination-summary')
    args = parser.parse_args()
    report = qualify(args.source_commit, args.output)
    print(json.dumps({name: report[name] for name in ('status', 'source_commit', 'runtime_target_count',
        'native_object_count', 'existing_guest_boots', 'additional_native_executions',
        'additional_guest_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()
