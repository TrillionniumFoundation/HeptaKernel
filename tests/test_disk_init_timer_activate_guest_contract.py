#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check runtime102 campaign selection and complete stopped-RAM observations."""
from __future__ import annotations
import copy
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer guest contract checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import test_disk_init_timer_activate_guest as subject


class TimerGuestContract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='heptakernel-102-guest-')
        self.path = Path(self.temporary.name) / 'stopped-kernel-memory.bin'
        first = 0x100000
        self.symbols = dict(__kernel_start=first, __kernel_end=first + 4096,
            irq_state=first + 1792, timer_start_state=first + 2048, pmm_init_state=first + 2064)
        self.payload = bytearray(b'\xa7' * 4096)
        self.payload[2048:2064] = subject.support.words(1, 0)
        self.path.write_bytes(self.payload)
        self.built = dict(physical_binding=dict(symbols=self.symbols))
        self.machine = dict(dumps={'kernel-memory': dict(address=first, bytes=4096,
            file=subject.identity(self.path))})

    def tearDown(self):
        self.temporary.cleanup()

    def refresh(self, payload):
        self.path.write_bytes(payload)
        self.machine['dumps']['kernel-memory']['file'] = subject.identity(self.path)

    def test_original_campaign_and_observers_are_reused(self):
        contract = subject.source_contract()
        self.assertEqual(contract['guest_boots'], 14)
        self.assertIs(subject.cases, subject.retained_guest.cases)
        self.assertIs(subject.observe_request, subject.retained_guest.observe_request)
        self.assertIs(subject.run_process_case, subject.retained_guest.run_process_case)
        self.assertEqual(contract['original_metadata_controls'], 56)
        self.assertEqual(contract['additional_timer_metadata_controls'], 48)
        self.assertFalse(contract['runtime_verifier_reassigned'])
        self.assertFalse(contract['full_runtime_matrix_qualified'])
        projection = contract['retained_guest_source_projection']
        self.assertTrue(projection['exact_original_whole_file_recovered'])
        self.assertEqual(set(projection['retained_six_functions']), set(subject.retained_guest_source.RETAINED))

    def test_all_declared_prerequisite_sources_are_frozen(self):
        transport_extra = ROOT / 'tests/fixtures/declared_transport_input_for_test.c'
        timer_extra = ROOT / 'tests/fixtures/declared_timer_input_for_test.c'
        transport_paths = [subject.transport.HARNESS, transport_extra]
        timer_paths = [subject.timer_component.DOUBLE, timer_extra]
        # New declared non-Python inputs must propagate without a fixture allowlist.
        # The real, full source closure is also enumerated by the source preflight.
        with (mock.patch.object(subject.runtime, 'source_paths', return_value=[]),
                mock.patch.object(subject.retained_guest.runtime, 'source_paths', return_value=[]),
                mock.patch.object(subject.normal, 'source_paths', return_value=[]),
                mock.patch.object(subject.transport, 'source_paths', return_value=transport_paths),
                mock.patch.object(subject.timer_component, 'source_paths', return_value=timer_paths),
                mock.patch.object(subject.runtime.native.base.component, 'python_closure', return_value=set())):
            paths = subject.source_paths()
        self.assertEqual(paths, sorted(set(paths)))
        self.assertTrue(set(transport_paths) <= set(paths))
        self.assertTrue(set(timer_paths) <= set(paths))
        self.assertTrue(subject.transport.HARNESS.is_file())
        self.assertTrue(subject.timer_component.DOUBLE.is_file())

    def test_retained_guest_projection_rejects_observer_or_closure_changes(self):
        guard = subject.retained_guest_source
        current = (ROOT / guard.CURRENT).read_bytes()
        self.assertEqual(guard.sha(guard.restore_original(current)), guard.ORIGINAL_SHA256)
        for before, after in ((b'    return rows\n', b'    return []\n'),
                (b'    paths |= set(transport.source_paths())\n', b''),
                (guard.ADDED_SET_CHECK.encode(), b'')):
            with self.subTest(before=before):
                self.assertEqual(current.count(before), 1)
                with self.assertRaises(AssertionError):
                    guard.restore_original(current.replace(before, after))

    def test_full_observation_and_input_unchanged(self):
        result = subject.observe_timer(self.built, self.machine)
        self.assertEqual((result['bytes'], result['full_u64_counter'], result['full_u64_status']), (16, 1, 0))
        self.assertEqual(self.path.read_bytes(), self.payload)
        self.assertFalse(result['actual_internal_terminal_calls_directly_traced'])

    def test_every_counter_and_status_byte_checked_after_digest_refresh(self):
        for offset in range(16):
            with self.subTest(offset=offset):
                changed = bytearray(self.payload)
                changed[2048 + offset] ^= 1
                self.refresh(changed)
                with self.assertRaises(AssertionError):
                    subject.observe_timer(self.built, self.machine)

    def test_real_root_extent_and_source_identity_required(self):
        for name in ('__kernel_start', '__kernel_end', 'irq_state', 'timer_start_state', 'pmm_init_state'):
            with self.subTest(name=name):
                changed = copy.deepcopy(self.built)
                changed['physical_binding']['symbols'][name] += 1
                with self.assertRaises(AssertionError):
                    subject.observe_timer(changed, self.machine)
        changed = copy.deepcopy(self.machine)
        changed['dumps']['kernel-memory']['file']['sha256'] = '0' * 64
        with self.assertRaises(AssertionError):
            subject.observe_timer(self.built, changed)
        self.refresh(self.payload[:-1])
        self.machine['dumps']['kernel-memory']['bytes'] = 4095
        with self.assertRaises(AssertionError):
            subject.observe_timer(self.built, self.machine)

    def make(self, *arguments):
        result = subprocess.run(['make', '-n', '--no-print-directory', *arguments],
            cwd=ROOT, capture_output=True, text=True, check=True)
        return shlex.split(result.stdout.replace('\\\n', ''))

    def test_make_fresh_build_keeps_all_fourteen_producers(self):
        argv = self.make('disk-init-timer-activate-runtime', 'PYTHON=python3')
        self.assertEqual(argv[:5], ['python3', '-I', '-S', '-B', 'tools/build_disk_init_timer_activate_runtime.py'])
        flags = [word for word in argv[5:] if word.startswith('--')]
        self.assertEqual(set(flags), {'--' + name for name in subject.runtime.COMPILERS} | {'--output'})
        self.assertEqual(len(flags), 15)

    def test_make_saved_native_custody_has_no_compiler_argument(self):
        report = '/tmp/current runtime102/report.json'
        argv = self.make('disk-init-timer-activate-runtime', 'PYTHON=python3',
            'DISK_INIT_TIMER_ACTIVATE_NATIVE_REPORT=' + report)
        self.assertEqual(argv[:7], ['python3', '-I', '-S', '-B',
            'tools/build_disk_init_timer_activate_runtime.py', '--native-report', report])
        self.assertEqual(argv[7:], ['--output', 'build/disk-init-timer-activate-runtime'])

    def test_original_runtime101_make_target_unchanged(self):
        argv = self.make('disk-init-import-start-runtime', 'PYTHON=python3')
        self.assertEqual(argv[:3], ['python3', '-B', 'tools/build_disk_init_import_start_runtime.py'])
        flags = [word for word in argv[3:] if word.startswith('--')]
        self.assertEqual(set(flags), {'--' + name for name in subject.runtime.retained.COMPILERS} | {'--output'})
        self.assertNotIn('--timercall-compiler-dir', flags)


if __name__ == '__main__':
    unittest.main(verbosity=2)
