#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source and ordinary-buffer tests; no native, guest or process qualification."""
from __future__ import annotations

import copy
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('Guest source checks require Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_disk_init_import_start_guest as subject


class GuestContract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='heptakernel-101-guest-')
        self.path = Path(self.temporary.name) / 'kernel-memory.bin'
        first, control, readonly = 0x100000, 0x100100, 0x100600
        self.symbols = {
            '__kernel_start': first, '__kernel_end': first + 2048,
            'runtime_state': control, 'exec_fetch_context': control,
            'import_start_control': control, 'exec_fetch_context_end': control + 512,
            'import_start_request_copy': control + 512,
            'import_start_request_copy_end': control + 619,
            'import_start_control_end': control + 619,
            'import_request': readonly, 'import_request_end': readonly + 107,
        }
        self.payload = bytearray(b'\xa7' * 2048)
        for address in (control + 512, readonly):
            self.payload[address - first:address - first + 107] = subject.layout.REQUEST
        self.path.write_bytes(self.payload)
        self.built = dict(physical_binding=dict(symbols=self.symbols))
        self.machine = dict(dumps={'kernel-memory': dict(address=first, bytes=2048,
            file=subject.identity(self.path))})

    def tearDown(self):
        self.temporary.cleanup()

    def refresh(self, payload):
        self.path.write_bytes(payload)
        self.machine['dumps']['kernel-memory']['file'] = subject.identity(self.path)

    def test_retained_observers_and_complete_normal_plan(self):
        contract = subject.source_contract()
        self.assertEqual(contract['guest_boots'], 14)
        self.assertFalse(contract['runtime_verifier_reassigned'])
        self.assertFalse(contract['full_runtime_matrix_qualified'])
        self.assertEqual({(c['number'], c['exit_status']) for c in subject.cases()
            if c['cohort'] == 'process'}, {(60, 0), (60, 257), (231, -1)})
        self.assertEqual({(c['variant'], c['block_size']) for c in subject.cases()
            if c['cohort'] in ('normal', 'timer')}, {('a', 1024), ('b', 4096)})

    def test_transport_non_python_inputs_are_in_the_guest_closure(self):
        paths = subject.source_paths()
        self.assertEqual(paths, sorted(set(paths)))
        self.assertTrue(all(path.is_file() for path in paths))
        self.assertIn(ROOT / 'tests/fixtures/disk_init_import_start_transport.c', paths)
        self.assertTrue(set(subject.transport.source_paths()) <= set(paths))

    def test_complete_two_request_copies_and_unchanged_buffer(self):
        result = subject.observe_request(self.built, self.machine)
        self.assertEqual(result['complete_request_bytes_compared'], 214)
        self.assertEqual(result['explicit_writable_authority_bytes'], 107)
        self.assertEqual(self.path.read_bytes(), self.payload)
        self.assertEqual(set(result['records']), {'import_request', 'import_start_request_copy'})

    def test_every_request_byte_checked_after_new_file_identity(self):
        first = self.symbols['__kernel_start']
        for name in ('import_request', 'import_start_request_copy'):
            for offset in range(107):
                with self.subTest(name=name, offset=offset):
                    changed = bytearray(self.payload)
                    changed[self.symbols[name] - first + offset] ^= 1
                    self.refresh(changed)
                    with self.assertRaises(AssertionError):
                        subject.observe_request(self.built, self.machine)

    def test_request_authority_boundaries_remain_exact(self):
        for name in ('runtime_state', 'exec_fetch_context', 'import_start_control',
            'exec_fetch_context_end', 'import_start_request_copy',
            'import_start_request_copy_end', 'import_start_control_end', 'import_request_end'):
            with self.subTest(name=name):
                changed = copy.deepcopy(self.built)
                changed['physical_binding']['symbols'][name] += 1
                with self.assertRaises(AssertionError):
                    subject.observe_request(changed, self.machine)

    def test_saved_memory_identity_and_extent_are_required(self):
        changed = copy.deepcopy(self.machine)
        changed['dumps']['kernel-memory']['file']['sha256'] = '0' * 64
        with self.assertRaises(AssertionError):
            subject.observe_request(self.built, changed)
        changed = copy.deepcopy(self.machine)
        changed['dumps']['kernel-memory']['address'] += 1
        with self.assertRaises(AssertionError):
            subject.observe_request(self.built, changed)
        self.refresh(self.payload[:-1])
        self.machine['dumps']['kernel-memory']['bytes'] = 2047
        with self.assertRaises(AssertionError):
            subject.observe_request(self.built, self.machine)

    def make_command(self, *arguments):
        result = subprocess.run(['make', '-n', '--no-print-directory', *arguments],
            cwd=ROOT, text=True, capture_output=True, check=True)
        # Make's continued recipe is one ordinary shell command.
        return shlex.split(result.stdout.replace('\\\n', ''))

    def test_make_fresh_build_retains_all_thirteen_producer_arguments(self):
        argv = self.make_command('disk-init-import-start-runtime', 'PYTHON=python3')
        self.assertEqual(argv[:3], ['python3', '-B', 'tools/build_disk_init_import_start_runtime.py'])
        flags = [word for word in argv[3:] if word.startswith('--')]
        self.assertEqual(set(flags), {'--' + name for name in subject.runtime.COMPILERS} | {'--output'})
        self.assertEqual(len(flags), 14)

    def test_make_report_reuse_does_not_add_compiler_arguments(self):
        path = '/tmp/source native report/report.json'
        argv = self.make_command('disk-init-import-start-runtime', 'PYTHON=python3',
            'DISK_INIT_IMPORT_START_NATIVE_REPORT=' + path)
        self.assertEqual(argv[:5], ['python3', '-B', 'tools/build_disk_init_import_start_runtime.py',
            '--native-report', path])
        self.assertEqual(argv[5:], ['--output', 'build/disk-init-import-start-runtime'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
