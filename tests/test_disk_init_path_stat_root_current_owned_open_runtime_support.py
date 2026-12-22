#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Current103 owned-open boundaries; real input assembly, zero native or guest credit."""
from __future__ import annotations
import copy
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_path_stat_root_current_owned_open_runtime_support as subject
import test_disk_init_getcwd_owned_current_stat_runtime_support as journal_fixtures


def contract_row(name, kind=1, contract=4, calls=None):
    parameters, result, effects = subject.PROVIDER_SPECS[name]
    return dict(name=name, kind=kind, contract=contract, parameters=list(parameters),
        result=result, effects=effects, register_words=2 * len(parameters),
        calls=(1 if kind == 1 else 0) if calls is None else calls)


def observation_fixture(case):
    """Invented structural rows; never a guest receipt."""
    result = dict.fromkeys(subject.TOTAL_FIELDS, 0)
    result.update(subject.planned_counts(case['variant']))
    result.update(status='PASS', full_linux_acceptance='HOLD',
        complete_anonymous_physical_bytes_compared=8192,
        pathname_noncontiguous_transfers=1, pathname_short_captures=1,
        open_model_selection=subject.oracle.binding())
    for name in ('original_integer_registers_preserved', 'legacy_copy_window_retained',
        'expected_physical_addresses_from_loader_and_requests', 'all_anonymous_pages_released',
        'initial_six_frames_retained', 'all_transferred_physical_pages_observed_in_full',
        'permission_failures_checked_before_data_access', 'canonical_state_compared_at_final_observation',
        'file_cursor_checked_via_seek_returns', 'open_failures_preserve_canonical_state',
        'open_packet_and_original_register_snapshot_restored', 'original_native_open_owner_objects_reused',
        'full_width_errno_returns_checked', 'final_all_descriptors_closed', 'bounded_owned_open_qualified',
        'path_input_owned_usercopy_qualified'):
        result[name] = True
    for name in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
        'complete_per_call_kernel_state_observed', 'general_usercopy_or_linux_compatibility_qualified',
        'path_metadata_output_usercopy_qualified', 'stat_abi_from_independent_specification',
        'full_stat_required_for_zero_return', 'partial_prefix_retained_with_efault',
        'complete_metadata_packet_restore_checked', 'only_selected_legacy_output_record_changes',
        'complete_stage_snapshot_and_metadata_tail_checked'):
        result[name] = False
    return result


def graph_fixture(root):
    """Plain bytes and invented link rows; mocks are explicit, with no native credit."""
    paths, hashes, native, records = [], [], [], {}
    names = {3: 'vfs_open_syscalls', 13: 'native_vfs_legacy_open', 23: 'native_vfs_open_packet',
        22: 'native_linux_vfs_dispatch', 26: 'native_vfs_frame_bridge', 63: 'native_disk_init_vm_frame',
        75: 'native_disk_init_usercopy_frame', 101: 'native_vfs_frame_path_stat_root_bridge',
        102: 'native_disk_init_path_stat_root_owned_frame'}
    addresses = {name: 0x100000 + slot * 4096 for slot, name in names.items()}
    edges = {
        75: [('native_vfs_open_packet', 1), ('vfs_open_syscalls', 1), ('native_vfs_legacy_open', 1)],
        102: [('native_vfs_open_packet', 1), ('vfs_open_syscalls', 1), ('native_vfs_legacy_open', 1),
              ('native_disk_init_vm_frame', 1)],
        63: [('native_vfs_frame_bridge', 1)],
        26: [('native_vfs_open_packet', 2), ('native_linux_vfs_dispatch', 2)],
        22: [('vfs_open_syscalls', 1), ('native_vfs_legacy_open', 1)],
        13: [('vfs_open_syscalls', 1)],
    }
    for index in range(103):
        path = root / (str(index) + '.synthetic')
        path.write_bytes(('not native object ' + str(index)).encode())
        paths.append(str(path)); hashes.append(subject.sha(path.read_bytes()))
        relocations = []
        for target, count in edges.get(index, []):
            for _ in range(count):
                relocations.append(dict(offset=1 + 5 * len(relocations), target=target,
                    address=addresses[target], displacement=0))
        native.append(dict(path=str(path), object_sha256=hashes[-1],
            exports={names[index]: addresses[names[index]]} if index in names else {},
            relocations=relocations))
    for name, slot in subject.PROVIDER_SLOTS.items():
        records[paths[slot]] = [contract_row(name, 2, 1, 0)] + [
            contract_row(target, 1, 1, 1) for target in subject.PROVIDER_IMPORTS[name]]
    caller = dict(records=[contract_row(name) for name in subject.PROVIDER_SPECS])
    root_report = root / 'ancestor.json'; subject.write_json(root_report, {'synthetic': True})
    source = subject.oracle.binding()['selected_source']
    image = dict(inputs={'original': subject.file_identity(root_report)},
        inventory=dict(object_paths=paths, object_sha256=hashes),
        executable_binding={'images': [dict(bits=bits, native=copy.deepcopy(native)) for bits in (64, 32)]},
        source_inputs={str(Path(source['path']).relative_to(subject.ROOT)): source})
    for name, bits in (('linked', 64), ('image', 32)):
        path = root / name; path.write_text(str(bits)); image[name] = subject.file_identity(path)
    base = dict(active_native_objects=103, original_native_objects=101, original_101_gate_required=True,
        original_native_report=image['inputs']['original'], successor_contracts={'owned': caller})
    def elf(raw):
        return dict(bits=int(raw), symbols={n: {'value': a} for n, a in addresses.items()})
    def bound(path, digest, final, row):
        if subject.sha(Path(path).read_bytes()) != digest:
            raise ValueError('synthetic actual bytes changed')
        return copy.deepcopy(row)
    return image, base, caller, records, elf, bound


class CurrentOwnedOpenBoundaries(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='hepta-current103-open-source-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def graph_context(self, caller, records, elf, bound):
        context = ExitStack()
        context.enter_context(mock.patch.object(subject, 'abi_records', side_effect=lambda p: records[str(p)]))
        context.enter_context(mock.patch.object(subject.current.retained.userviews_contract,
                                               'inspect_object', return_value=caller))
        context.enter_context(mock.patch.object(subject.current.retained.current.current, 'image_elf', side_effect=elf))
        context.enter_context(mock.patch.object(subject.current, 'bound_text', side_effect=bound))
        return context

    def test_original_functions_and_private_reader_globals_are_preserved(self):
        old_journal = dict(subject.current.journal_binding.__globals__)
        old_program = dict(subject.current.program_binding.__globals__)
        binding = subject.oracle_binding()
        self.assertFalse(binding['original_globals_mutated'])
        self.assertFalse(binding['ordinary_root_open_route_exercised'])
        self.assertIs(subject._run_case, subject.original.run_case)
        self.assertIs(subject._observe, subject.original.observe)
        self.assertIs(subject._program, subject.oracle.retained.user_program)
        self.assertIs(subject.journal_binding.__code__, subject.current.journal_binding.__code__)
        self.assertIsNot(subject.journal_binding.__globals__, subject.current.journal_binding.__globals__)
        with mock.patch.object(subject.original.common, 'predictions', return_value=('seam',)) as predictor:
            self.assertEqual(subject.predictions({}, {}, {}), ('seam',))
            self.assertIs(predictor.call_args.kwargs['memory_oracle'], subject.oracle)
        self.assertEqual(subject.current.journal_binding.__globals__, old_journal)
        self.assertEqual(subject.current.program_binding.__globals__, old_program)

    def test_normalized_selection_and_replaced_function_are_refused(self):
        with mock.patch.object(subject.oracle, 'selected', return_value=True):
            with self.assertRaisesRegex(ValueError, 'frozen-open'):
                subject.oracle_binding()
        with mock.patch.object(subject, '_run_case', lambda *a: None):
            with self.assertRaisesRegex(ValueError, 'function aliases'):
                subject.oracle_binding()

    def test_original_runner_oracle_global_rebinding_is_refused(self):
        alternate = ModuleType('alternate_owned_open_oracle')
        alternate.__dict__.update(vars(subject.oracle))
        alternate.expected = lambda *args: {'substituted': True}
        self.assertIsNot(alternate.expected, subject.oracle.expected)
        with mock.patch.object(subject.original, 'oracle', alternate):
            self.assertIs(subject._run_case.__globals__['oracle'], alternate)
            self.assertIs(subject._observe.__globals__['oracle'], alternate)
            with self.assertRaisesRegex(ValueError, 'oracle module was rebound'):
                subject.oracle_binding()
        self.assertIs(subject.original.oracle, subject.oracle)

    def test_four_original_plans_geometry_and_counts_are_exact(self):
        cases = subject.case_matrix()
        self.assertEqual([c['name'] for c in cases], ['pc-a', 'pc-b', 'q35-a', 'q35-b'])
        self.assertEqual([c['ram_mib'] for c in cases], [64, 32, 64, 32])
        self.assertEqual([c['block_size'] for c in cases], [1024, 4096, 1024, 4096])
        self.assertEqual([c['module_bytes'] for c in cases], [0, 1024, 0, 1024])
        for variant in ('a', 'b'):
            rows, paths = subject.program_plan(variant)
            self.assertEqual(len(rows), len(subject.oracle.retained.plan(variant)))
            for row in rows:
                self.assertNotIn(row['nr'] & 0xffffffff, (4, 6, 79, 262))
                name = bytes.fromhex(row.get('path_hex', ''))
                if name:
                    length, slot = (row['action'] >> 40) & 255, (row['action'] >> 48) & 255
                    self.assertEqual(length, len(name))
                    self.assertEqual(paths[slot * 64:slot * 64 + length], name)
        counts = [subject.planned_counts(c['variant']) for c in cases]
        for name, wanted in (('actual_syscalls', 112), ('open_calls', 54), ('owned_open_calls', 50),
                ('legacy_open_calls', 4), ('successful_owned_opens', 26), ('owned_open_refusals', 24),
                ('owned_read_calls', 8), ('owned_write_calls', 6), ('native_copied_bytes', 558)):
            self.assertEqual(sum(r[name] for r in counts), wanted)
        for variant in ('c', 'e', '', None, 0):
            with self.assertRaises(ValueError):
                subject.program_plan(variant)

    def test_two_real_input_elfs_complete_predictions_and_modified_inputs(self):
        initial = subject.original.pmm_observer.reference.reference(
            [(0, 64 * 1024 * 1024, 1, 1)], [], kernel_start=0x100000, kernel_end=0x300000)
        claimed = subject.original.pmm_observer.claim_reference.reference(initial)
        original_expected = subject.oracle.retained.expected
        for case in subject.case_matrix()[:2]:
            output = self.root / case['name']; output.mkdir()
            frozen = time.monotonic_ns()
            program = subject._program(output / 'program', frozen, case['variant'])
            raw = subject.program_binding(output, program, case, frozen)
            self.assertTrue(raw.startswith(b'\x7fELF'))
            self.assertLessEqual(program['code_file_bytes'], 4096)
            files = {}
            for name, size, stride in (('alpha', 2399, 37), ('beta', 3073, 43)):
                path = output / (name + '.bin'); payload = bytes((i * stride + 17) & 255 for i in range(size))
                path.write_bytes(payload)
                files['/vfs/' + name + '.bin'] = dict(payload_path=str(path), size=size, sha256=subject.sha(payload))
            predicted = subject._expected(dict(program=program, files=files), initial, claimed)
            wanted = subject.planned_counts(case['variant']); rows = predicted['rows']
            self.assertEqual(len(rows), wanted['actual_syscalls'])
            self.assertEqual(sum(r['path_owned'] for r in rows), wanted['owned_open_calls'])
            self.assertEqual(sum(r['owned_io'] for r in rows), wanted['owned_read_calls'] + wanted['owned_write_calls'])
            self.assertFalse(any(predicted['vm'].frames))
            for planned, observed in zip(subject._plan(case['variant']), rows, strict=True):
                if 'expected_result' in planned:
                    self.assertEqual(observed['signed_result'], planned['expected_result'], planned['label'])
            original_program = copy.deepcopy(program)
            for key, message in (('syscall_plan', 'binary syscall plan'), ('pathname_inputs', 'binary pathname')):
                path = Path(program[key]['path']); before = path.read_bytes()
                changed = bytearray(before); changed[0] ^= 1; path.write_bytes(changed)
                program[key] = subject.file_identity(path)
                subject.write_json(output / 'program/program.json', program)
                with self.assertRaisesRegex(ValueError, message):
                    subject.program_binding(output, program, case, frozen)
                path.write_bytes(before); program = copy.deepcopy(original_program)
                subject.write_json(output / 'program/program.json', program)
            program['commands'][1]['argv'][4] = '-Ttext=0x20000100'
            subject.write_json(output / 'program/commands.json', program['commands'])
            subject.write_json(output / 'program/program.json', program)
            with self.assertRaisesRegex(ValueError, 'actual argv'):
                subject.program_binding(output, program, case, frozen)
        self.assertIs(subject.oracle.retained.expected, original_expected)

    def test_provider_signatures_dependency_closure_and_privilege_are_exact(self):
        for name in subject.PROVIDER_SPECS:
            rows = [contract_row(name, 2, 1, 0)] + [
                contract_row(n, 1, 1, 1) for n in subject.PROVIDER_IMPORTS[name]]
            subject.provider_contract(rows, name)
            for key, value in (('result', 1), ('effects', 15), ('register_words', 3), ('contract', 4), ('calls', 1)):
                changed = copy.deepcopy(rows); changed[0][key] = value
                with self.assertRaises(ValueError):
                    subject.provider_contract(changed, name)
            with self.assertRaises(ValueError):
                subject.provider_contract(rows + [copy.deepcopy(rows[0])], name)
        legacy = [contract_row('native_vfs_legacy_open', 2, 1, 0), contract_row('vfs_open_syscalls', 1, 1, 1)]
        with self.assertRaises(ValueError):
            subject.provider_contract(legacy[:1], 'native_vfs_legacy_open')
        legacy[1]['calls'] = 2
        with self.assertRaises(ValueError):
            subject.provider_contract(legacy, 'native_vfs_legacy_open')
        with self.assertRaises(ValueError):
            subject.contract_record([contract_row('vfs_open_syscalls', contract=1)], 'vfs_open_syscalls', 1, 4, 1)

    def test_actual_slot_edge_and_provider_inventory_mutations_are_refused(self):
        image, base, caller, records, elf, bound = graph_fixture(self.root)
        with self.graph_context(caller, records, elf, bound):
            result = subject.open_ancestor_binding(image, base)
            self.assertEqual(result['provider_indices'], {'native_vfs_open_packet': 23, 'vfs_open_syscalls': 3, 'native_vfs_legacy_open': 13})
            self.assertEqual(len(result['images'][0]['call_edges']), 13)
            self.assertFalse(result['ordinary_root_object_used_for_open'])
            self.assertTrue(result['legacy_vm_frame_route_retained'])
            for slot, mutation in ((99, 'duplicate-export'), (102, 'wrong-target'), (26, 'lost-call'), (13, 'extra-import')):
                changed = copy.deepcopy(image); row = changed['executable_binding']['images'][0]['native'][slot]
                if mutation == 'duplicate-export':
                    row['exports']['vfs_open_syscalls'] = 0x700000
                elif mutation == 'wrong-target':
                    row['relocations'][0]['address'] += 1
                elif mutation == 'lost-call':
                    row['relocations'].pop()
                else:
                    row['relocations'].append(dict(offset=99, target='native_vfs_open_packet', address=0x117000, displacement=0))
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    subject.open_ancestor_binding(changed, base)
            provider = Path(image['inventory']['object_paths'][3]); provider.write_bytes(b'changed object')
            with self.assertRaisesRegex(ValueError, 'bytes differ'):
                subject.open_ancestor_binding(image, base)

    def test_totals_refuse_lost_return_cross_profile_and_overclaimed_stat(self):
        results = [dict(status='PASS', case=c, observations=observation_fixture(c)) for c in subject.case_matrix()]
        self.assertEqual(subject.totals(results)['actual_syscalls'], 112)
        for key, value in (('completed_returns', 28), ('path_metadata_output_usercopy_qualified', True),
                           ('original_native_open_owner_objects_reused', False), ('owned_open_calls', True)):
            changed = copy.deepcopy(results); changed[0]['observations'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.totals(changed)
        with self.assertRaises(ValueError):
            subject.totals(results[:1])
        changed = copy.deepcopy(results); changed[0]['case']['variant'] = 'c'
        with self.assertRaises(ValueError):
            subject.totals(changed)

    def test_wrong_image_and_missing_full_transport_fail_before_any_case(self):
        image = self.root / 'image.json'
        subject.write_json(image, dict(schema='heptakernel.disk-init-getcwd-owned-current-linked-image.v1', status='LINKED'))
        transport = SimpleNamespace(verify=mock.Mock(side_effect=ValueError('missing full ancestor')))
        args = SimpleNamespace(image_report=image, transport_report=self.root / 'proof.json',
            qemu=self.root / 'qemu', qemu_binary=self.root / 'qemu-bin', output=self.root / 'failed')
        with mock.patch.object(subject.current, '_owners', return_value=(SimpleNamespace(), transport)), \
             mock.patch.object(subject, 'oracle_binding', return_value=subject.oracle_binding()), \
             mock.patch.object(subject, '_run_case') as execute:
            with self.assertRaisesRegex(ValueError, 'current103'):
                subject.run(args)
            execute.assert_not_called(); transport.verify.assert_not_called()
            failed = json.loads((args.output / 'report.json').read_text())
            self.assertEqual((failed['case_attempts'], failed['guest_executions'], failed['results']), (0, 0, []))
            self.assertFalse(failed['bounded_owned_open_qualified'])
            subject.write_json(image, dict(schema=subject.current.IMAGE_SCHEMA, status='LINKED'))
            with mock.patch.object(subject.current, 'observer_view') as view:
                with self.assertRaisesRegex(ValueError, 'missing full ancestor'):
                    subject.prerequisites(image, args.transport_report)
                view.assert_not_called()
            execute.assert_not_called(); transport.verify.assert_called_once()

    def test_sources_include_original_open_oracle_and_new_entrypoints(self):
        with mock.patch.object(subject.current, 'source_records', return_value={}):
            rows = subject.source_records({}, {})
        for name in list(subject.PINS)[:5] + [
            'tests/disk_init_path_stat_root_current_owned_open_runtime_support.py',
            'tests/test_disk_init_path_stat_root_current_owned_open_runtime.py',
            'tests/test_disk_init_path_stat_root_current_owned_open_runtime_support.py']:
            self.assertIn(name, rows)
            self.assertEqual(subject.file_identity(subject.ROOT / name), rows[name])

    def test_complete_open_snapshot_inventory_and_full_reverification(self):
        image = self.root / 'image.json'; subject.write_json(image, {'synthetic': 'image'})
        image_row = subject.file_identity(image)
        proof = self.root / 'proof.json'; subject.write_json(proof, {'image_report': image_row})
        source = self.root / 'new-open.py'; source.write_bytes(b'complete open source')
        rows = {'tests/new-open.py': subject.file_identity(source)}
        output = self.root / 'case'; (output / 'inputs/source/tests').mkdir(parents=True)
        (output / 'inputs/source/tests/new-open.py').write_bytes(source.read_bytes())
        (output / 'inputs/image-report.json').write_bytes(image.read_bytes())
        (output / 'inputs/transport-report.json').write_bytes(proof.read_bytes())
        report = dict(output=str(output), image_report=image_row, transport_report=subject.file_identity(proof),
            observer_view={'synthetic': 'view'}, stat_oracle_binding={'synthetic': 'stat oracle'},
            stat_ancestor_binding={'synthetic': 'stat ancestor'}, open_oracle_binding={'synthetic': 'open oracle'},
            open_ancestor_binding={'synthetic': 'open ancestor'}, source_inputs=rows)
        verified = {n: report[n] for n in ('image_report', 'transport_report', 'stat_oracle_binding',
                                          'stat_ancestor_binding', 'open_oracle_binding', 'open_ancestor_binding')}
        verified['view'] = report['observer_view']
        with mock.patch.object(subject.current, 'observer_view', return_value=report['observer_view']), \
             mock.patch.object(subject.current, 'oracle_binding', return_value=report['stat_oracle_binding']), \
             mock.patch.object(subject.current, 'ancestor_binding', return_value=report['stat_ancestor_binding']), \
             mock.patch.object(subject, 'oracle_binding', return_value=report['open_oracle_binding']), \
             mock.patch.object(subject, 'open_ancestor_binding', return_value=report['open_ancestor_binding']), \
             mock.patch.object(subject, 'source_records', return_value=rows), \
             mock.patch.object(subject, 'prerequisites', return_value=verified) as full:
            self.assertEqual(subject.check_inputs(report, full=True), report['observer_view'])
            full.assert_called_once_with(str(image), str(proof))
            snapshot = output / 'inputs/source/tests/new-open.py'; snapshot.write_bytes(b'changed open source')
            with self.assertRaisesRegex(ValueError, 'snapshot changed'):
                subject.check_inputs(report)
            snapshot.write_bytes(source.read_bytes())
            (output / 'inputs/untracked').write_bytes(b'extra')
            with self.assertRaisesRegex(ValueError, 'snapshot inventory'):
                subject.check_inputs(report)

    def test_private_journal_reader_binds_dumps_and_rejects_write_commands(self):
        case, machine, view, records, prediction = journal_fixtures.journal_fixture(self.root)
        original_predictions = subject.current.journal_binding.__globals__['_predictions']
        with mock.patch.dict(subject.journal_binding.__globals__, {'_predictions': lambda *a: prediction}):
            result = subject.journal_binding(self.root, case, machine, view, {})
            self.assertEqual(result['guest_memory_or_register_writes'], 0)
            self.assertTrue(result['complete_dump_request_response_binding'])
            changed = copy.deepcopy(records)
            request = next(row for row in changed if row['kind'] == 'request' and row['value']['execute'] == 'human-monitor-command')
            request['value']['arguments']['command-line'] = 'write 0x100000 0'
            (self.root / 'qmp.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in changed))
            with self.assertRaisesRegex(ValueError, 'read-only vocabulary'):
                subject.journal_binding(self.root, case, machine, view, {})
        self.assertIs(subject.current.journal_binding.__globals__['_predictions'], original_predictions)

    def test_saved_replay_rechecks_third_open_file_without_modifying_artifacts(self):
        case = subject.case_matrix()[0]; output = self.root / case['name']
        (output / 'program').mkdir(parents=True); (output / 'disk').mkdir()
        path = output / 'program/init.elf'; path.write_bytes(b'synthetic open input')
        program = dict(subject.file_identity(path), created_monotonic_ns=2)
        disk = output / 'disk/ext2.img'; disk.write_bytes(b'synthetic open disk')
        fixture = dict(program=program, image=str(disk), image_sha256=subject.sha(disk.read_bytes()),
                       block_size=1024, missing_second=False)
        machine = dict(started_monotonic_ns=3, stopped_monotonic_ns=4, finished_monotonic_ns=5)
        observations = observation_fixture(case)
        image = dict(path='/synthetic/current103.elf', bytes=1, sha256='a' * 64)
        result = dict(status='PASS', case=case, runtime_image=image, program=program, fixture=fixture,
            machine=machine, observations=observations, module=None,
            program_created_after_runtime_and_observer_freeze=True, disk_unchanged=True,
            external_qmp_quit=True, guest_memory_or_register_mutation=False,
            disk_before_sha256=fixture['image_sha256'], disk_after_sha256=fixture['image_sha256'],
            backing_disk_bytes_compared=len(disk.read_bytes()))
        for name, value in (('disk/runtime-fixture.json', fixture), ('machine.json', machine), ('observations.json', observations)):
            subject.write_json(output / name, value)
        expected_files = {'expected-calls.json': b'calls', 'expected-memory.json': b'memory',
                          'expected-open-calls.json': b'original complete open calls'}
        for name, raw in dict(expected_files, **{'debug.log': b'', 'hardware.log': b'observer'}).items():
            (output / name).write_bytes(raw)
        destinations = []
        def observe(destination, actual_view, actual_fixture, actual_machine, module):
            destinations.append(destination)
            self.assertNotEqual(destination, output)
            self.assertEqual((destination / 'hardware.log').read_bytes(), b'observer')
            for name, raw in expected_files.items():
                (destination / name).write_bytes(raw)
            return copy.deepcopy(observations)
        report = dict(all_inputs_frozen_monotonic_ns=1, tools={'qemu': {'path': '/not/executed'}})
        before = subject.common.artifacts(output)
        with mock.patch.object(subject, 'program_binding', return_value=path.read_bytes()), \
             mock.patch.object(subject, 'launch_binding', return_value={}), \
             mock.patch.object(subject, 'journal_binding', return_value={}), \
             mock.patch.object(subject, 'active_context_tail', return_value={'tail_bytes': 40960}), \
             mock.patch.object(subject, '_observe', side_effect=observe):
            bound = subject.check_case(output, case, result, report, dict(executable={'image': image}), replay=True)
            self.assertTrue(bound['original_oracle_replayed'])
            self.assertEqual(subject.common.artifacts(output), before)
            (output / 'expected-open-calls.json').write_bytes(b'changed open evidence')
            changed = subject.common.artifacts(output)
            with self.assertRaisesRegex(ValueError, 'expected-open-calls.json'):
                subject.check_case(output, case, result, report, dict(executable={'image': image}), replay=True)
            self.assertEqual(subject.common.artifacts(output), changed)
        self.assertEqual(len(destinations), 2)
        self.assertTrue(all(not p.exists() for p in destinations))

    def test_saved_mode_refuses_old_schema_and_execution_arguments(self):
        path = self.root / 'old.json'; subject.write_json(path, {'schema': subject.current.SCHEMA, 'status': 'PASS'})
        with self.assertRaisesRegex(ValueError, 'current103 owned-open'):
            subject.verify_saved(path)
        with mock.patch.object(subject, 'run') as run, mock.patch.object(subject, 'verify_saved') as replay:
            with self.assertRaisesRegex(ValueError, 'no execution arguments'):
                subject.main(['--verify-only', str(path), '--qemu', '/not/run'])
        run.assert_not_called(); replay.assert_not_called()

    def test_entrypoint_starts_and_has_no_partial_profile_mode(self):
        path = subject.ROOT / 'tests/test_disk_init_path_stat_root_current_owned_open_runtime.py'
        command = [sys.executable, '-I', '-S', '-B', str(path)]
        result = subprocess.run(command + ['--help'], capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'--transport-report', result.stdout)
        for option in ('--smoke', '--profile'):
            result = subprocess.run(command + [option], capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b'unrecognized arguments', result.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
