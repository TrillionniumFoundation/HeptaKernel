#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Current103 oracle/refusal tests: two real input ELF assemblies, zero native/guest runs."""
from __future__ import annotations
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_path_stat_root_current_runtime_support as subject


def root_observations(case):
    """Synthetic structural specimen; never counted as guest evidence."""
    rows = subject.root_plan(case['variant']); metadata = rows[:-1]
    positives = [r for r in metadata if r['expected_errno'] == 0]
    roots = [r for r in positives if r.get('expected_inode') == 3]
    result = dict.fromkeys(subject.TOTAL_FIELDS + subject.ROOT_TOTAL_FIELDS, 0)
    result.update(status='PASS', full_linux_acceptance='HOLD',
        actual_syscalls=len(rows), completed_returns=len(rows), metadata_calls=len(metadata),
        legacy_metadata_calls=len(metadata), successful_metadata_calls=len(positives),
        stat_calls=sum((r['nr'] & 0xffffffff) == 4 for r in metadata),
        lstat_calls=sum((r['nr'] & 0xffffffff) == 6 for r in metadata),
        newfstatat_calls=sum((r['nr'] & 0xffffffff) == 262 for r in metadata),
        complete_stat_record_bytes_compared=144 * len(positives),
        complete_return_register_bytes_compared=160 * len(rows),
        exact_intermediate_snapshot_bytes=sum(r['snapshot_count'] for r in rows),
        ordinary_metadata_refusals=sum(r['expected_errno'] < 0 for r in metadata),
        ordinary_root_records=len(roots), ordinary_root_record_bytes_compared=144 * len(roots),
        errno_returns=sum(r['expected_errno'] < 0 for r in metadata), actual_supervisor_page_faults=0)
    for key in ('ordinary_root_metadata_qualified', 'original_integer_registers_preserved',
                'legacy_copy_window_retained', 'expected_physical_addresses_from_loader_and_requests',
                'all_anonymous_pages_released', 'initial_six_frames_retained',
                'all_transferred_physical_pages_observed_in_full', 'permission_failures_checked_before_data_access',
                'stat_abi_from_independent_specification', 'canonical_state_compared_at_final_observation',
                'full_stat_required_for_zero_return', 'only_selected_legacy_output_record_changes'):
        result[key] = True
    for key in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
                'complete_per_call_kernel_state_observed', 'general_usercopy_or_linux_compatibility_qualified',
                'path_metadata_output_usercopy_qualified', 'path_input_owned_usercopy_qualified',
                'file_cursor_checked_via_seek_returns', 'partial_prefix_retained_with_efault',
                'complete_metadata_packet_restore_checked', 'complete_stage_snapshot_and_metadata_tail_checked'):
        result[key] = False
    return result


def component_inputs(index, row):
    base = subject.COPY; raw = bytearray([0x31 + index]) * 4096
    raw[32:40] = b'alpha\0\0\0'; raw[64:72] = b'beta\0\0\0\0'; raw[30:32] = b'//'
    nr = row['nr'] & 0xffffffff
    output = row['rdx'] if nr == 262 else row['rsi']
    path = row['rsi'] if nr == 262 else row['rdi']
    if row['fill_count']:
        at = output - 16 - base
        raw[at:at + row['fill_count']] = subject.rw.patterned(row['fill_count'], index)
    name = bytes.fromhex(row['path_hex'])
    if name:
        at = path - base
        assert 0 <= at and at + len(name) <= 4096
        raw[at:at + len(name)] = name
    registers = dict(subject.support.raw.SEEDS,
        **{k: row[k] for k in ('rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9')},
        rax=row['nr'], rcx=0, r11=0x202, rsp=subject.support.USER_RSP)
    request = subject.words(*(registers[k] for k in subject.support.raw.SAVED_ORDER)) + subject.support.host.namespace()
    state = subject.root_reference.old.state_of(subject.root_reference.old.Model())
    return request, bytes(raw), state


class CurrentRootSourceBoundaries(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_original_memory_predictor_statements_and_globals_are_preserved(self):
        binding = subject.oracle_binding()
        self.assertTrue(binding['memory_predictor_statements_identical'])
        self.assertFalse(binding['original_globals_mutated'])
        self.assertIs(subject.oracle.expected.__globals__, vars(subject.oracle))
        self.assertIs(subject.expected.__globals__, vars(subject))
        self.assertIs(subject.oracle.path_reference, subject.root_reference.old)
        with mock.patch.object(subject, 'path_reference', subject.root_reference.old):
            with self.assertRaisesRegex(ValueError, 'predictor dependency'):
                subject.oracle_binding()

    def test_existing_regression_plans_are_returned_unchanged(self):
        for variant in ('a', 'b', 'c', 'd'):
            self.assertEqual(subject.plan(variant), subject.oracle.plan(variant))
            self.assertIs(subject.oracle_for_variant(variant), subject.oracle)
        for variant in ('e', 'f'):
            self.assertIs(subject.oracle_for_variant(variant), subject)

    def test_root_plan_bounds_and_ordinary_dispatch_are_explicit(self):
        for variant, calls, metadata in (('e', 14, 13), ('f', 19, 18)):
            rows = subject.plan(variant)
            self.assertEqual(len(rows), calls)
            self.assertEqual(sum((r['nr'] & 0xffffffff) in (4, 6, 262) for r in rows), metadata)
            self.assertEqual(rows[-1]['nr'] & 0xffffffff, 39)
            slots = []
            for row in rows[:-1]:
                nr = row['nr'] & 0xffffffff
                out = row['rdx'] if nr == 262 else row['rsi']
                path = row['rsi'] if nr == 262 else row['rdi']
                self.assertLessEqual(subject.COPY, out)
                self.assertLess(out, subject.COPY + 4096)
                self.assertFalse(subject.owned_path_start(path))
                self.assertLessEqual(len(bytes.fromhex(row['path_hex'])), 64)
                if row['snapshot_count']:
                    self.assertGreaterEqual(out - 16, subject.COPY)
                    self.assertLessEqual(out - 16 + row['snapshot_count'], subject.COPY + 4096)
                    slots.append(row['snapshot_slot'])
            self.assertEqual(slots, list(range(len(slots))))
            self.assertLess(len(slots) * 192, subject.oracle.STACK_BUFFER - subject.support.STACK - 16)

    def test_case_profiles_and_invalid_values_are_separated(self):
        for profile, variants in subject.PROFILES.items():
            cases = subject.case_matrix(profile)
            self.assertEqual(len(cases), 4)
            self.assertEqual([c['variant'] for c in cases], list(variants) * 2)
            self.assertEqual([c['board'] for c in cases], ['pc', 'pc', 'q35', 'q35'])
            self.assertEqual([c['ram_mib'] for c in cases], [64, 32, 64, 32])
            self.assertEqual([c['block_size'] for c in cases], [1024, 4096, 1024, 4096])
            self.assertEqual([c['module_bytes'] for c in cases], [0, 1024, 0, 1024])
        for value in (None, '', 'ordinary', 'all', 1, True):
            with self.assertRaises(ValueError):
                subject.profile_variants(value)

    def test_component_predictions_cover_errors_and_discriminate_old_provider(self):
        differences = []
        for variant in ('e', 'f'):
            for index, row in enumerate(subject.plan(variant)[:-1]):
                before = component_inputs(index, row)
                model = subject.at_reference if row['nr'] & 0xffffffff == 262 else subject.root_reference
                prediction = model.expected(*before)
                self.assertEqual(prediction['signed_status'], row['expected_errno'], row['label'])
                self.assertEqual(prediction['after'][0], before[0])
                self.assertEqual(prediction['after'][2], before[2])
                if row['expected_errno']:
                    self.assertEqual(prediction['after'], before)
                else:
                    self.assertEqual(prediction['inode'], row['expected_inode'])
                    record = subject.record_from_prediction(model, prediction)
                    self.assertEqual(len(record), 144)
                    out = row['rdx'] if row['nr'] & 0xffffffff == 262 else row['rsi']
                    at = out - subject.COPY
                    self.assertEqual(prediction['after'][1], before[1][:at] + record + before[1][at + 144:])
                if model is subject.root_reference:
                    old = subject.root_reference.old.expected(*before)
                    if (old['status'], old['after']) != (prediction['status'], prediction['after']):
                        differences.append(row['label'])
        self.assertEqual(len(differences), 15)

    def test_root_record_is_independent_and_not_regular_inode_three(self):
        record = subject.root_reference.root_stat_bytes()
        self.assertEqual(record, subject.at_reference.cwd_stat_bytes())
        self.assertEqual(len(record), 144)
        self.assertEqual(struct.unpack_from('<QQQ', record), (1, 3, 2))
        self.assertEqual(struct.unpack_from('<I', record, 24)[0], 0o40755)
        self.assertEqual(struct.unpack_from('<QQQ', record, 40), (0, 96, 4096))
        self.assertEqual(record[72:], bytes(72))
        with self.assertRaises(ValueError):
            subject.record_from_prediction(subject.root_reference, dict(phase='root', inode=1, size=96))

    def test_two_real_process_elfs_and_complete_memory_predictions(self):
        initial = subject.original.pmm_observer.reference.reference(
            [(0, 64 * 1024 * 1024, 1, 1)], [], kernel_start=0x100000, kernel_end=0x300000)
        claimed = subject.original.pmm_observer.claim_reference.reference(initial)
        globals_before = {n: getattr(subject.oracle, n) for n in ('expected', 'plan', 'user_program', 'path_reference')}
        for case in subject.case_matrix()[:2]:
            output = self.root / case['name']; output.mkdir()
            frozen = time.monotonic_ns()
            program = subject.user_program(output / 'program', frozen, case['variant'])
            raw = subject.program_binding(output, program, case, frozen)
            self.assertTrue(raw.startswith(b'\x7fELF'))
            self.assertLessEqual(program['code_file_bytes'], 4096)
            files = {}
            for name, size, stride in (('alpha', 2399, 37), ('beta', 3073, 43)):
                path = output / (name + '.bin')
                payload = bytes((i * stride + 17) & 255 for i in range(size))
                path.write_bytes(payload)
                files['/vfs/' + name + '.bin'] = dict(payload_path=str(path), size=size, sha256=subject.sha(payload))
            fixture = dict(program=program, files=files)
            observed = subject.expected(fixture, initial, claimed)
            self.assertEqual(len(observed['rows']), len(subject.plan(case['variant'])))
            self.assertEqual([r['signed_result'] for r in observed['rows']],
                             [r['expected_errno'] for r in subject.plan(case['variant'])])
            self.assertFalse(any(observed['vm'].frames))
            self.assertTrue(all(not r['owned_stat'] and not r['path_owned'] for r in observed['rows']))
            with self.assertRaises(AssertionError):
                subject.oracle.expected(fixture, initial, claimed)
            self.assertEqual(subject.program_binding(output, json.loads(json.dumps(program)), case, frozen), raw)
        for name, value in globals_before.items():
            self.assertIs(getattr(subject.oracle, name), value)

    def test_encoded_plan_and_path_inputs_are_recomputed(self):
        for variant in ('e', 'f'):
            rows, names = subject.program_plan(variant)
            self.assertEqual(len(rows), len(subject.plan(variant)))
            for row in rows:
                name = bytes.fromhex(row['path_hex'])
                if name:
                    size = (row['action'] >> 40) & 255
                    slot = (row['action'] >> 48) & 255
                    self.assertEqual(size, len(name))
                    self.assertEqual(names[slot * 64:slot * 64 + size], name)
        with self.assertRaises(ValueError):
            subject.program_plan('g')

    def test_root_observation_totals_reject_lost_return_and_overclaimed_usercopy(self):
        results = []
        for case in subject.case_matrix():
            observations = root_observations(case)
            subject.check_observations(case, observations)
            results.append(dict(case=case, status='PASS', observations=observations))
            for key, value in (('completed_returns', observations['completed_returns'] - 1),
                               ('ordinary_root_records', observations['ordinary_root_records'] + 1),
                               ('path_metadata_output_usercopy_qualified', True),
                               ('file_cursor_checked_via_seek_returns', True)):
                with self.assertRaises(ValueError):
                    subject.check_observations(case, dict(observations, **{key: value}))
        totals = subject.totals(results)
        self.assertEqual((totals['guest_executions'], totals['actual_syscalls'], totals['metadata_calls']), (4, 66, 62))
        self.assertEqual((totals['ordinary_metadata_refusals'], totals['ordinary_root_records']), (30, 22))
        with self.assertRaises(ValueError):
            subject.totals(results[:3])

    def test_complete_active_context_tail_rejects_actual_changed_byte(self):
        memory = bytearray(122880); start = 0x100000
        path = self.root / 'kernel.bin'; path.write_bytes(memory)
        view = dict(physical_binding=dict(symbols={'__kernel_start': start, 'system_context': start}))
        row = dict(address=start, bytes=len(memory), file=subject.file_identity(path))
        machine = dict(dumps={'kernel-memory': row})
        observed = subject.active_context_tail(machine, view)
        self.assertEqual(observed['complete_active_context_tail_bytes_compared'], 40960)
        memory[-1] = 1; path.write_bytes(memory); row['file'] = subject.file_identity(path)
        with self.assertRaisesRegex(ValueError, 'context tail'):
            subject.active_context_tail(machine, view)

    def test_wrong_image_refused_before_any_guest_case(self):
        image = self.root / 'image.json'
        subject.write_json(image, dict(schema='heptakernel.disk-init-getcwd-owned-current-linked-image.v1', status='LINKED'))
        transport = SimpleNamespace(verify=mock.Mock(side_effect=AssertionError('must not be reached')))
        args = SimpleNamespace(profile='root', image_report=image, transport_report=self.root / 'transport.json',
            qemu=self.root / 'qemu', qemu_binary=self.root / 'qemu-bin', output=self.root / 'failed')
        with mock.patch.object(subject, '_owners', return_value=(SimpleNamespace(), transport)), \
             mock.patch.object(subject, 'oracle_binding', return_value={}), \
             mock.patch.object(subject, '_run_case') as execute:
            with self.assertRaisesRegex(ValueError, 'current103'):
                subject.run(args)
        execute.assert_not_called(); transport.verify.assert_not_called()
        report = json.loads((args.output / 'report.json').read_text())
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(report['case_attempts'], 0)
        self.assertEqual(report['results'], [])
        self.assertFalse(report['bounded_ordinary_root_stat_qualified'])
        self.assertFalse(report['complete_current_and_transport_verified'])

    def test_transport_failure_is_not_replaced_by_structural_view(self):
        image = self.root / 'image.json'
        subject.write_json(image, dict(schema=subject.IMAGE_SCHEMA, status='LINKED'))
        transport = SimpleNamespace(verify=mock.Mock(side_effect=ValueError('full ancestor missing')))
        with mock.patch.object(subject, '_owners', return_value=(SimpleNamespace(), transport)), \
             mock.patch.object(subject, 'oracle_binding', return_value={}), \
             mock.patch.object(subject, 'observer_view') as view:
            with self.assertRaisesRegex(ValueError, 'full ancestor missing'):
                subject.prerequisites(image, self.root / 'proof.json')
        view.assert_not_called(); transport.verify.assert_called_once()

    def test_saved_mode_cannot_change_profile_or_start_execution(self):
        for extra in ('--profile', '--output', '--qemu'):
            with self.assertRaises(ValueError):
                subject.main(['--verify-only', str(self.root / 'saved.json'), extra, 'root'])
        report = self.root / 'saved.json'
        subject.write_json(report, dict(schema='old', status='PASS'))
        with self.assertRaises(ValueError):
            subject.verify_saved(report)

    def test_entrypoint_help_runs_in_isolated_python(self):
        result = subprocess.run([sys.executable, '-I', '-S', '-B',
            str(subject.ROOT / 'tests/test_disk_init_path_stat_root_current_runtime.py'), '--help'],
            capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b'owned-paths', result.stdout)
        self.assertIn(b'root', result.stdout)

    def test_current103_observer_view_requires_full_counts_layout_and_active_route(self):
        import copy
        import test_disk_init_getcwd_owned_current_runtime_support as specimens
        image, proof, _, _ = specimens.image_pair(self.root)
        old_export = specimens.subject.EXPORT
        image.update(schema=subject.IMAGE_SCHEMA, linked_object_count=103,
                     preserved_object_count=101, appended_object_count=2)
        for saved in image['executable_binding']['images']:
            saved['native'].append({})
        symbols = image['static_proofs']['physical_binding']['symbols']
        symbols[subject.EXPORT] = symbols.pop(old_export)
        binding = proof['proof']['bindings']
        binding['native_call_binding']['bridge']['target_symbol'] = subject.EXPORT
        binding['native_callback_observe_binding']['next_native_export'] = subject.EXPORT
        binding['native_anonymous_binding']['frame_export'] = subject.EXPORT
        proof['schema'] = 'heptakernel.disk-init-path-stat-root-current-transport-proof.v1'
        owner = SimpleNamespace(SCHEMA=proof['schema'])
        with mock.patch.object(subject, '_owners', return_value=(None, owner)):
            view = subject.observer_view(image, proof)
            self.assertEqual(view['native_object_count'], 103)
            self.assertEqual(view['active_bridge'], subject.EXPORT)
            self.assertFalse(view['legacy_runtime_report'])
            mutations = [
                lambda i,p: i.update(linked_object_count=102),
                lambda i,p: i.update(preserved_object_count=100),
                lambda i,p: i.update(appended_object_count=1),
                lambda i,p: i['executable_binding']['images'][1]['native'].pop(),
                lambda i,p: p.update(complete_current_image_verified=False),
                lambda i,p: p.update(all_sources_and_inputs_reread=False),
                lambda i,p: p['proof'].update(original_transport_bindings=28),
                lambda i,p: p['proof'].update(all_four_stack_proofs_recomputed=False),
                lambda i,p: p['proof'].update(original_101_object_gate_required=False),
                lambda i,p: p['proof'].update(original_globals_mutated=True),
                lambda i,p: p['proof']['bindings']['native_call_binding']['bridge'].update(target_symbol=old_export),
                lambda i,p: p['proof']['physical_binding']['symbols'].update(system_context_end=symbols['system_context_end']-1),
            ]
            for index, mutate in enumerate(mutations):
                changed_image, changed_proof = copy.deepcopy((image, proof))
                mutate(changed_image, changed_proof)
                with self.subTest(index=index), self.assertRaises(ValueError):
                    subject.observer_view(changed_image, changed_proof)

    def test_verified_transport_for_another_image_is_refused(self):
        image = self.root / 'image.json'
        subject.write_json(image, dict(schema=subject.IMAGE_SCHEMA, status='LINKED'))
        wrong = dict(subject.file_identity(image), sha256='f'*64)
        transport = SimpleNamespace(verify=mock.Mock(return_value=(
            dict(image_report=wrong), dict(path='synthetic-proof',bytes=0,sha256='0'*64))))
        with mock.patch.object(subject, '_owners', return_value=(None, transport)), \
             mock.patch.object(subject, 'oracle_binding', return_value={}), \
             mock.patch.object(subject, 'observer_view') as view:
            with self.assertRaisesRegex(ValueError, 'another successor image'):
                subject.prerequisites(image, self.root / 'proof.json')
        view.assert_not_called()


if __name__ == '__main__':
    unittest.main()
