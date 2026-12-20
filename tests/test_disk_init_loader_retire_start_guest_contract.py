#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check runtime103 guest selection, source custody and stopped-RAM observers."""
from __future__ import annotations

import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement guest contract checks require assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import test_disk_init_loader_retire_start_guest as subject


class LoaderRetirementGuestContract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='heptakernel-103-guest-')
        self.path = Path(self.temporary.name) / 'stopped-kernel-memory.bin'
        first, size = 0x100000, 0x20000
        self.symbols = dict(__kernel_start=first, __kernel_end=first + size,
            pml4=first + 0x1000, paging_request=first + 0x8000,
            loader_alias_retire_state=first + 0x9000,
            loader_alias_retire_receipt=first + 0x9010,
            anon_init_state=first + 0x9050,
            irq_state=first + 0xa000, timer_start_state=first + 0xa100,
            pmm_init_state=first + 0xa110)
        self.payload = bytearray(b'\xa7' * size)
        self.payload[0x9000:0x9010] = subject.support.words(1, 0)
        pml4 = self.symbols['pml4']
        self.payload[0x9010:0x9050] = subject.support.words(
            int.from_bytes(b'HKLDR001', 'little'), 1, pml4,
            subject.support.LOADER_ALIAS, 5, pml4, pml4, 0)
        self.payload[0xa100:0xa110] = subject.support.words(1, 0)
        self.path.write_bytes(self.payload)
        self.binding = dict(native_export='native_disk_init_loader_retire_start',
            root_bytes=[320, 24576, 64, 16], machine_argument_words=4,
            observation_root='loader_alias_retire_state', observation_bytes=16,
            status_bits=64, complete_original_status_published_by_hia=True,
            original_retirement_helper_called_once=True,
            assembly_observation_publications=False, obsolete_three_call_sites_absent=True)
        self.built = dict(physical_binding=dict(symbols=self.symbols),
            native_loader_alias_retire_binding=self.binding)
        self.machine = dict(cpu=dict(cr3=pml4), dumps={'kernel-memory':
            dict(address=first, bytes=size, file=subject.identity(self.path))})

    def tearDown(self):
        self.temporary.cleanup()

    def refresh(self, payload):
        self.path.write_bytes(payload)
        self.machine['dumps']['kernel-memory']['file'] = subject.identity(self.path)

    def test_original_fourteen_cases_and_eighteen_snapshots_preserved(self):
        contract = subject.source_contract()
        self.assertEqual((contract['guest_boots'], contract['stopped_guest_snapshots']), (14, 18))
        self.assertTrue(contract['original104_metadata_controls_required'])
        self.assertTrue(contract['all_original_transport_controls_required'])
        self.assertTrue(contract['all_original_timer_component_controls_required'])
        self.assertFalse(contract['runtime_verifier_reassigned'])
        self.assertFalse(contract['full_runtime_matrix_qualified'])
        for name in subject.source_guard.ALIASES:
            self.assertIs(getattr(subject, name), getattr(subject.prior, name))
        self.assertEqual(subject.cases(), subject.prior.retained_guest.cases())
        projection = contract['exact_retained_campaign_projection']
        self.assertTrue(projection['exact_original_run_recovered'])
        self.assertTrue(projection['original_run_complete_ast_recovered'])
        self.assertEqual(projection['permitted_run_substitutions'], 7)
        self.assertEqual(projection['native_entries'], 0)
        self.assertEqual(projection['guest_executions'], 0)

    def test_source_projection_rejects_weakened_original_oracles(self):
        guard = subject.source_guard
        old = (ROOT / guard.ORIGINAL).read_bytes()
        current = (ROOT / guard.CURRENT).read_bytes()
        metadata = (ROOT / guard.METADATA).read_bytes()
        for before, after in (
                (b'assert syscalls - returns == 6', b'assert syscalls - returns == 5'),
                (b"assert len(machines) == 2 and len(row['observer_controls']) == 8",
                 b'assert len(machines) == 2'),
                (b"metadata_result['rejected_controls'] == 104", b"metadata_result['rejected_controls'] == 56"),
                (b'cases = prior.cases', b'cases = lambda: []'),
                (b'run_process_case = prior.run_process_case', b'run_process_case = prior.run')):
            with self.subTest(before=before):
                self.assertEqual(current.count(before), 1)
                with self.assertRaises(AssertionError):
                    guard.compare(old, current.replace(before, after, 1), metadata)
        with self.assertRaises(AssertionError):
            guard.compare(old + b'\n', current, metadata)
        with self.assertRaises(AssertionError):
            guard.compare(old, current, metadata + b'\n')

    def test_complete_old_and_new_declared_source_closures_retained(self):
        older = ROOT / 'tests/fixtures/declared102-input.bin'
        newer = ROOT / 'tests/fixtures/declared103-input.bin'
        with (mock.patch.object(subject.prior, 'source_paths', return_value=[older]),
                mock.patch.object(subject.runtime, 'source_paths', return_value=[newer]),
                mock.patch.object(subject.prior.runtime.native.base.component,
                    'python_closure', return_value=set())):
            paths = subject.source_paths()
        self.assertEqual(paths, sorted(set(paths)))
        self.assertTrue({older, newer, Path(subject.source_guard.__file__).resolve(),
            Path(__file__).resolve()} <= set(paths))

    def test_full_retirement_state_receipt_and_live_root_checked(self):
        before = self.path.read_bytes()
        result = subject.observe_loader_retire(self.built, self.machine)
        self.assertEqual((result['bytes'], result['receipt_bytes']), (16, 64))
        self.assertEqual((result['full_u64_counter'], result['full_u64_status']), (1, 0))
        self.assertTrue(result['original_retirement_observer']['same_root'])
        self.assertEqual(result['original_retirement_observer']['retired_leaf_indices'], list(range(1552, 1557)))
        self.assertEqual(result['publication_native_export'], 'native_disk_init_loader_retire_start')
        self.assertFalse(result['actual_internal_terminal_calls_directly_traced'])
        self.assertFalse(result['physical_frame_release_or_smp_qualified'])
        self.assertEqual(self.path.read_bytes(), before)

    def test_every_state_and_receipt_byte_compared_after_digest_refresh(self):
        for offset in range(80):
            with self.subTest(offset=offset):
                changed = bytearray(self.payload)
                changed[0x9000 + offset] ^= 1
                self.refresh(changed)
                with self.assertRaises(AssertionError):
                    subject.observe_loader_retire(self.built, self.machine)

    def test_full_width_status_and_counter_cannot_be_truncated(self):
        for count, status in ((1 << 32 | 1, 0), (1, 1 << 32), (0, 0), (2, 0)):
            with self.subTest(count=count, status=status):
                changed = bytearray(self.payload)
                changed[0x9000:0x9010] = subject.support.words(count, status)
                self.refresh(changed)
                with self.assertRaises(AssertionError):
                    subject.observe_loader_retire(self.built, self.machine)

    def test_real_root_extent_identity_alignment_and_live_cr3_required(self):
        for name in ('__kernel_start', '__kernel_end', 'paging_request', 'pml4',
                'loader_alias_retire_state', 'loader_alias_retire_receipt', 'anon_init_state'):
            with self.subTest(name=name):
                changed = copy.deepcopy(self.built)
                changed['physical_binding']['symbols'][name] += 1
                with self.assertRaises(AssertionError):
                    subject.observe_loader_retire(changed, self.machine)
        changed = copy.deepcopy(self.machine)
        changed['dumps']['kernel-memory']['file']['sha256'] = '0' * 64
        with self.assertRaises(AssertionError):
            subject.observe_loader_retire(self.built, changed)
        changed = copy.deepcopy(self.machine)
        changed['cpu']['cr3'] += 4096
        with self.assertRaises(AssertionError):
            subject.observe_loader_retire(self.built, changed)
        self.refresh(self.payload[:-1])
        self.machine['dumps']['kernel-memory']['bytes'] -= 1
        with self.assertRaises(AssertionError):
            subject.observe_loader_retire(self.built, self.machine)

    def test_previous_assembly_publication_cannot_obtain_hia_status_binding(self):
        for name, value in (
                ('native_export', 'native_disk_init_loader_alias_retire'),
                ('root_bytes', [320, 24576, 64]),
                ('observation_root', 'timer_start_state'),
                ('observation_bytes', 8), ('status_bits', 32),
                ('complete_original_status_published_by_hia', False),
                ('assembly_observation_publications', True)):
            with self.subTest(name=name):
                changed = copy.deepcopy(self.built)
                changed['native_loader_alias_retire_binding'][name] = value
                with self.assertRaises(AssertionError):
                    subject.observe_loader_retire(changed, self.machine)

    def test_inherited_timer_observer_still_compares_all_sixteen_bytes(self):
        self.assertEqual(subject.observe_timer(self.built, self.machine)['bytes'], 16)
        for offset in range(16):
            with self.subTest(offset=offset):
                changed = bytearray(self.payload)
                changed[0xa100 + offset] ^= 1
                self.refresh(changed)
                with self.assertRaises(AssertionError):
                    subject.observe_timer(self.built, self.machine)


if __name__ == '__main__':
    unittest.main(verbosity=2)
