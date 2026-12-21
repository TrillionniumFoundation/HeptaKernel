#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject mixed or invented CI receipts using synthetic data, without subjects."""
from __future__ import annotations
import ast
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import qualify_ext2_runtime101_ci as ci


def marker(name):
    return dict(path='/synthetic/' + name, bytes=1, sha256='a' * 64)


def fixture():
    runtime_id = marker('runtime101.json')
    image = marker('runtime101.elf')
    paths = ['/synthetic/object-' + str(i) for i in range(101)]
    hashes = [str(i).zfill(64) for i in range(101)]
    provider = dict(path=paths[90], object_sha256=hashes[90])
    native = dict(linked_object_count=101, object_paths=paths, object_sha256=hashes,
        callback_dispatch_report=marker('dispatch.json'),
        preserved_loader_alias_start_runtime_report=marker('runtime100.json'),
        callback_finish=dict(caller=provider, binding=dict(source=marker('finish.hepta'))))
    proof = dict(schema='heptakernel.disk-init-callback-dispatch-stack-proof.v1', status='PASS',
        captured_frame_return_restored=True, callback_dispatch_transport_bound=True,
        original_finish_provider_shared=True, configured_stack_bytes=262144,
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        maximum_stack_bytes=1000, required_stack_bytes=7096, ordinary_user_return_qualified=False)
    built = dict(native_linked_object_count=101, native=native, image_frozen_monotonic_ns=100,
        executable=dict(image=image, executable_binding=dict(timercall_aggregate=dict(object_inventory_count=99))),
        source_inputs={'src/example.hepta': marker('example.hepta')},
        callback_finish_stack_proof=proof, native_callback_dispatch_binding={'bound': True},
        physical_binding=dict(native_callback_finish_containment={'disjoint': True}))
    previous = dict(linked_object_count=100, object_paths=paths[:100], object_sha256=hashes[:100])
    checker, dispatch_id = marker('checker.py'), marker('dispatch-binding.json')
    dispatch = dict(schema='heptakernel.disk-init-callback-dispatch-runtime-binding.v1', status='PASS',
        runtime_report=runtime_id, checker=checker, native_report=native['callback_dispatch_report'],
        native_object_count=101, current_runtime_native_object_count=101, preserved_predecessor_objects=100,
        shared_provider_index=90, assembly_call_sites=25, fixed_timercall_input_inventory=99,
        current_bootcall_input_inventory=101, unchanged_bootcall_metadata_bytes=2656,
        unchanged_timercall_metadata_bytes=672, native_executions=0, guest_executions=0,
        privileged_host_executions=0, changed_image_executions=0, control_groups=ci.DISPATCH_GROUPS,
        rejected_controls=243, controls=[dict(name='control-'+str(i), status='REJECT', executed=False) for i in range(243)],
        source_inputs=built['source_inputs'], original_100_objects_preserved=True,
        original_provider_row_and_path_shared=True, original_images_objects_and_sources_preserved=True,
        complete_default_stack_proofs_recomputed=True, provider_recompiled=False,
        runtime_qualified=False, full_linux_acceptance='HOLD',
        preserved_predecessor_report=native['preserved_loader_alias_start_runtime_report'], artifacts={})
    replay = dict(status='VERIFIED', saved_report=dispatch_id, replayed_static_controls=243,
        native_executions=0, guest_executions=0, privileged_host_executions=0,
        unchanged_saved_artifacts=0, runtime_qualified=False, full_linux_acceptance='HOLD')
    binding = dict(schema='heptakernel.disk-init-callback-finish-runtime-binding.v2', status='PASS',
        runtime_report=runtime_id, current_runtime_native_object_count=101, native_object_count=91,
        preserved_predecessor_objects=90, native_executions=0, guest_executions=0,
        rejected_controls=64, controls=[dict(name='binding-'+str(i), status='REJECT') for i in range(64)],
        runtime_qualified=False, full_linux_acceptance='HOLD', original_provider_objects_unchanged=True,
        native_completion_source=native['callback_finish']['binding']['source'],
        transport=built['native_callback_dispatch_binding'],
        physical=built['physical_binding']['native_callback_finish_containment'],
        syscall_stack={key: proof[key] for key in ('maximum_stack_bytes', 'required_stack_bytes', 'configured_stack_bytes')})
    stack = dict(schema='heptakernel.disk-init-callback-finish-stack-controls.v2', status='PASS',
        runtime_report=runtime_id, rejection_controls=26,
        controls=[dict(name='stack-'+str(i), status='REJECT', guest_executions=0, changed_images_executed=0) for i in range(26)],
        guest_executions=0, changed_images_executed=0, complete_original_proof_passes=1,
        dispatch_and_original_finish_provider_bound=True, original_normal_ret_controls_retained=True,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    transport = dict(schema='heptakernel.disk-init-callback-finish-transport.v2', status='PASS',
        native_report=native['callback_dispatch_report'], shared_finish_provider=provider,
        native_entries=103, dispatcher_entries=103, finish_entries=96, normal_host_returns=96,
        excluded_branch_entries=7, guest_executions=0, privileged_calls=0, frame_bridge_calls=0,
        excluded_branches=list(range(7)), production_callback_suffix_copied_verbatim=True,
        captured_frame_return_restored=True, frame_and_runtime_guards_preserved=True,
        original_loaded_native_text_unchanged=True, finish_entries_follow_bound_dispatch_control_flow=True,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    values = dict(built=built, runtime_id=runtime_id, previous=previous, checker_id=checker,
        dispatch_id=dispatch_id, dispatch=dispatch, replay=replay, binding=binding,
        stack=stack, transport=transport, proof=proof)
    return {name: copy.deepcopy(value) for name, value in values.items()}


def guest_fixture(kind, context):
    built, runtime_id = context['built'], context['runtime_id']
    image = built['executable']['image']
    process = kind == 'process'
    report = dict(status='PASS', runtime_report=runtime_id, runtime_image=image,
        full_linux_acceptance='HOLD', all_inputs_frozen_monotonic_ns=200, results=[])
    if process:
        report.update(schema='heptakernel.disk-init-process-qualification.v1',
            process_runtime_qualified=True, full_linux_exit_qualified=False, single_init_process=True)
        cases = [(f'{board}-{number}-{status}', board, number, status)
                 for board in ('pc', 'q35') for number, status in ((60, 0), (60, 257), (231, -1))]
    else:
        report.update(schema='heptakernel.disk-init-runtime-qualification.v1', runtime_qualified=True,
            development_filtered=False, readonly_media=kind=='readonly', one_runtime_image_for_all_cases=True)
        cases = ci.expected_runtime_cases()
    for case in cases:
        machine = dict(image=image, readonly_media=kind=='readonly', returncode=0,
            started_monotonic_ns=300, finished_monotonic_ns=400,
            command=['qemu', '-kernel', image['path'], '-machine', case[1] if process else case['board']])
        if process:
            machine['stopped_reason'] = 'process-exited'
            observation = dict(status='PASS', actual_syscalls=25, completed_returns=24,
                process_exit_returns=0, terminating_syscall=case[2], exit_status=case[3]&255)
            row = dict(name=case[0], status='PASS', machine=machine, observations=observation, disk_unchanged=True)
        else:
            positive = case['kind']=='positive'
            machine['stopped_reason'] = 'user-owned-pause-loop' if positive else 'runtime-fail-stop'
            observation = dict(status='PASS', actual_syscalls=2 if positive else 0,
                completed_returns=2 if positive else 0, build_runtime_image_sha256=image['sha256'])
            row = dict(case=case, status='PASS', machine=machine, observations=observation,
                       disk_unchanged=True, runtime_image=image, program=dict(actual_syscall_goal=2))
        report['results'].append(row)
    report.update(boots=len(cases), actual_syscalls=sum(row['observations']['actual_syscalls'] for row in report['results']),
                  completed_returns=sum(row['observations']['completed_returns'] for row in report['results']))
    return copy.deepcopy(report)


def change(value, path, replacement):
    for key in path[:-1]:
        value = value[key]
    value[path[-1]] = replacement


def dispatch_check(value):
    ci.bind_dispatch(**{name: value[name] for name in (
        'built', 'runtime_id', 'dispatch', 'replay', 'dispatch_id', 'checker_id', 'previous')})


def finish_check(value):
    ci.bind_finish(**{name: value[name] for name in (
        'built', 'runtime_id', 'binding', 'stack', 'transport', 'proof')})


class ReceiptTests(unittest.TestCase):
    def test_production_source_closure_excludes_later_consumer_imports(self):
        # Both this test and the consumer are already imported here. The
        # production enumeration must occur in its own real import context.
        sources = ci.producer_source_inputs()
        self.assertNotIn('tools/qualify_ext2_runtime101_ci.py', sources)
        self.assertNotIn('tests/test_ext2_runtime101_ci.py', sources)
        self.assertIn('tools/check_disk_init_syscall_exit_stack.py', sources)
        self.assertEqual(sources['tools/build_disk_init_runtime.py'],
                         ci.identity(ROOT/'tools/build_disk_init_runtime.py'))

    def test_original_inline_receipt_guards_are_preserved_in_order(self):
        # Canonical ordered AST of the 116 top-level-body assertions at e4587fa1.
        # The original remaining assertion is passed_report's default PASS gate.
        tree = ast.parse(Path(ci.__file__).read_bytes())
        legacy = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'legacy_receipt')
        assertions = [ast.dump(node, include_attributes=False) for statement in legacy.body
                      for node in ast.walk(statement) if isinstance(node, ast.Assert)]
        self.assertEqual(len(assertions), 116)
        self.assertEqual(ci.sha(json.dumps(assertions, separators=(',', ':')).encode()),
                         '4cc9bd7004bb63c1d821b30bd1cb52fac0c1ace8a8e7d078146993e72f193acd')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'report.json'
            for status in ('FAIL', 'VERIFIED'):
                path.write_text(json.dumps(dict(status=status)))
                with self.assertRaises(AssertionError):
                    ci.passed_report(path)
            path.write_text(json.dumps(dict(status='PASS')))
            ci.passed_report(path)

    def test_complete_callback_receipts_and_zero_execution_replay(self):
        value = fixture()
        dispatch_check(value)
        finish_check(value)

    def test_dispatch_rejects_mixed_custody_inventory_and_fake_replay(self):
        mutations = [
            (('built', 'native_linked_object_count'), 100),
            (('dispatch', 'runtime_report'), marker('runtime100.json')),
            (('dispatch', 'native_report'), marker('other-component.json')),
            (('dispatch', 'checker'), marker('other-checker.py')),
            (('dispatch', 'source_inputs'), {}),
            (('dispatch', 'preserved_predecessor_objects'), 99),
            (('dispatch', 'shared_provider_index'), 91),
            (('dispatch', 'assembly_call_sites'), 26),
            (('dispatch', 'control_groups', 'transport'), 171),
            (('dispatch', 'controls', 0, 'name'), 'control-1'),
            (('dispatch', 'controls', 0, 'status'), 'PASS'),
            (('dispatch', 'controls', 0, 'executed'), True),
            (('dispatch', 'changed_image_executions'), 1),
            (('dispatch', 'provider_recompiled'), True),
            (('dispatch', 'fixed_timercall_input_inventory'), 100),
            (('dispatch', 'unchanged_bootcall_metadata_bytes'), 2655),
            (('dispatch', 'unchanged_timercall_metadata_bytes'), 671),
            (('previous', 'object_sha256', 99), 'f'*64),
            (('built', 'native', 'object_paths', 90), '/synthetic/recompiled-finish'),
            (('replay', 'saved_report'), marker('unrelated-binding.json')),
            (('replay', 'replayed_static_controls'), 242),
            (('replay', 'native_executions'), 243),
            (('replay', 'guest_executions'), 1),
            (('replay', 'unchanged_saved_artifacts'), 1),
        ]
        for path, replacement in mutations:
            with self.subTest(path=path):
                value = fixture()
                change(value, path, replacement)
                with self.assertRaises(AssertionError):
                    dispatch_check(value)

    def test_finish_rejects_wrong_provider_stack_or_transport_accounting(self):
        mutations = [
            (('binding', 'runtime_report'), marker('runtime100.json')),
            (('binding', 'current_runtime_native_object_count'), 100),
            (('binding', 'rejected_controls'), 63),
            (('binding', 'controls', 0, 'status'), 'PASS'),
            (('binding', 'native_completion_source'), marker('changed.hepta')),
            (('stack', 'rejection_controls'), 25),
            (('stack', 'controls', 0, 'changed_images_executed'), 1),
            (('stack', 'original_normal_ret_controls_retained'), False),
            (('proof', 'minimum_capacity_multiple'), 1),
            (('proof', 'configured_stack_bytes'), 262143),
            (('transport', 'native_report'), marker('other-component.json')),
            (('transport', 'shared_finish_provider'), {}),
            (('transport', 'dispatcher_entries'), 96),
            (('transport', 'finish_entries'), 103),
            (('transport', 'normal_host_returns'), 103),
            (('transport', 'guest_executions'), 1),
        ]
        for path, replacement in mutations:
            with self.subTest(path=path):
                value = fixture()
                change(value, path, replacement)
                with self.assertRaises(AssertionError):
                    finish_check(value)

    def test_guest_cohorts_keep_existing_boots_separate_from_static_checks(self):
        value = fixture()
        observed = {}
        for kind in ('normal', 'readonly', 'process'):
            report = guest_fixture(kind, value)
            observed[kind] = ci.bind_guest(report, kind, value['built'], value['runtime_id'])
        self.assertEqual([observed[k]['boots'] for k in observed], [12, 12, 6])
        self.assertEqual(sum(row['additional_guest_executions'] for row in observed.values()), 0)

    def test_guest_rejects_old_images_duplicate_cases_and_invented_counts(self):
        mutations = [
            (('runtime_report',), marker('runtime100.json')),
            (('runtime_image',), marker('runtime100.elf')),
            (('boots',), 1),
            (('actual_syscalls',), 999999),
            (('completed_returns',), 999999),
            (('all_inputs_frozen_monotonic_ns',), 99),
            (('results', 0, 'machine', 'image'), marker('runtime100.elf')),
            (('results', 0, 'machine', 'command', 2), '/synthetic/runtime100.elf'),
            (('results', 0, 'machine', 'returncode'), 1),
            (('results', 0, 'machine', 'started_monotonic_ns'), 199),
            (('results', 0, 'observations', 'actual_syscalls'), -1),
        ]
        for kind in ('normal', 'readonly', 'process'):
            for path, replacement in mutations:
                with self.subTest(kind=kind, path=path):
                    value = fixture()
                    report = guest_fixture(kind, value)
                    change(report, path, replacement)
                    with self.assertRaises(AssertionError):
                        ci.bind_guest(report, kind, value['built'], value['runtime_id'])
            report = guest_fixture(kind, value)
            report['results'][1] = copy.deepcopy(report['results'][0])
            with self.assertRaises(AssertionError):
                ci.bind_guest(report, kind, value['built'], value['runtime_id'])
        for kind in ('normal', 'readonly'):
            for field, replacement in (('readonly_media', kind!='readonly'), ('development_filtered', True)):
                value = fixture()
                report = guest_fixture(kind, value)
                report[field] = replacement
                with self.assertRaises(AssertionError):
                    ci.bind_guest(report, kind, value['built'], value['runtime_id'])

    def test_source_and_retained_snapshot_must_both_match(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, retained = root/'source', root/'retained'
            source.mkdir(); retained.mkdir()
            (source/'unit.hepta').write_bytes(b'unit-source')
            (retained/'unit.hepta').write_bytes(b'unit-source')
            mapping = {'unit.hepta': ci.identity(source/'unit.hepta')}
            ci.bind_sources(mapping, source, required=mapping, retained=retained)
            with self.assertRaises(AssertionError):
                ci.bind_sources(mapping, source, required={'missing': marker('missing')})
            (retained/'unit.hepta').write_bytes(b'old-source')
            with self.assertRaises(AssertionError):
                ci.bind_sources(mapping, source, required=mapping, retained=retained)
            (retained/'unit.hepta').write_bytes(b'unit-source')
            (source/'unit.hepta').write_bytes(b'changed-source')
            with self.assertRaises(AssertionError):
                ci.bind_sources(mapping, source, retained=retained)

    def test_all_original_targets_keep_order_and_every_new_gate_is_required(self):
        self.assertEqual(len(ci.matrix_targets(ci.WORKFLOW.read_text())), 87)
        changes = [ci.RUNTIME_TARGETS[:-1], ci.RUNTIME_TARGETS[1:],
                   (ci.RUNTIME_TARGETS[1], ci.RUNTIME_TARGETS[0], *ci.RUNTIME_TARGETS[2:]),
                   (*ci.RUNTIME_TARGETS[:-1], ci.RUNTIME_TARGETS[0])]
        for targets in changes:
            with self.subTest(targets=targets[:2]):
                text = 'make -j1 '+' '.join(targets)+' \\\n'
                with self.assertRaises(AssertionError):
                    ci.matrix_targets(text)


    def test_retained_artifacts_and_each_machine_record_are_rechecked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = root/'pc-60-0'; case.mkdir()
            row = dict(name='pc-60-0', status='PASS', machine={'image': marker('runtime101.elf')})
            def write(path, value):
                path.write_text(json.dumps(value, sort_keys=True)+'\n')
            write(case/'report.json', row)
            write(case/'machine.json', row['machine'])
            (case/'qmp.jsonl').write_bytes(b'{"synthetic-observation":true}\n')
            report = dict(output=str(root), results=[row])
            def record_manifest():
                records = {}
                for path in sorted(root.rglob('*')):
                    if path.is_file() and path.name not in ('report.json', 'artifact-manifest.json'):
                        raw = path.read_bytes()
                        records[str(path.relative_to(root))] = dict(bytes=len(raw), sha256=ci.sha(raw))
                path = root/'artifact-manifest.json'; write(path, records)
                report['artifact_manifest'] = dict(path=str(path), sha256=ci.sha(path.read_bytes()),
                                                   files=len(records), all_artifacts_reread=True)
            record_manifest()
            ci.bind_guest_artifacts(report, root/'report.json')
            (case/'qmp.jsonl').write_bytes(b'changed')
            with self.assertRaises(AssertionError):
                ci.bind_guest_artifacts(report, root/'report.json')
            record_manifest()
            write(case/'machine.json', {'image': marker('runtime100.elf')})
            record_manifest()
            with self.assertRaises(AssertionError):
                ci.bind_guest_artifacts(report, root/'report.json')
            write(case/'machine.json', row['machine']); record_manifest()
            (case/'unrecorded.bin').write_bytes(b'extra')
            with self.assertRaises(AssertionError):
                ci.bind_guest_artifacts(report, root/'report.json')


if __name__ == '__main__':
    unittest.main(verbosity=2)
