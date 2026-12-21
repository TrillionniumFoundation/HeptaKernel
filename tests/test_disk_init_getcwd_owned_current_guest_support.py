#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Current guest preparation controls; synthetic descriptors grant no guest credit."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_current_guest_support as guest


class OracleDerivationTests(unittest.TestCase):
    def test_complete_oracle_is_pinned_and_invertible(self):
        result = guest.oracle_derivation()
        self.assertEqual(result['guest_executions'], 0)
        self.assertTrue(all(row['full_inverse_equal'] for row in result['functions'].values()))
        self.assertEqual(result['functions']['observe']['replacements'], 1)
        self.assertEqual(result['functions']['run_case']['replacements'], 0)
        self.assertEqual(result['current_descriptor_observer'], 'disk_init_runtime_support.observe_descriptors')

    def test_any_historical_oracle_byte_change_is_rejected(self):
        read = Path.read_bytes; path = Path(guest.historical.__file__).resolve()
        def changed(candidate):
            raw = read(candidate)
            return raw + b'\n' if candidate == path else raw
        with mock.patch.object(Path, 'read_bytes', changed):
            with self.assertRaisesRegex(ValueError, 'Pinned historical oracle changed'):
                guest.oracle_derivation()

    def test_runtime_descriptor_observer_change_is_rejected(self):
        read = Path.read_bytes; path = Path(guest.support.__file__).resolve()
        def changed(candidate):
            raw = read(candidate)
            return raw + b'\n' if candidate == path else raw
        with mock.patch.object(Path, 'read_bytes', changed):
            with self.assertRaisesRegex(ValueError, 'Current runtime observer changed'):
                guest.oracle_derivation()

    def test_derived_observation_cannot_lose_a_memory_comparison(self):
        read = Path.read_bytes; path = Path(guest.__file__).resolve()
        def changed(candidate):
            raw = read(candidate)
            return raw.replace(b"compare(get('saved',128),last['saved']", b"compare(get('saved',128),bytes(128)") if candidate == path else raw
        with mock.patch.object(Path, 'read_bytes', changed):
            with self.assertRaisesRegex(ValueError, 'Complete derived function differs: observe'):
                guest.oracle_derivation()

    def test_old_descriptor_observer_cannot_return(self):
        read = Path.read_bytes; path = Path(guest.__file__).resolve()
        def changed(candidate):
            raw = read(candidate)
            if candidate == path:
                raw = raw.replace(b'descriptors=support.observe_descriptors(get,symbols,True);activation=',
                                  b'descriptors=historical.observe_descriptors(get,symbols,True);activation=')
            return raw
        with mock.patch.object(Path, 'read_bytes', changed):
            with self.assertRaisesRegex(ValueError, 'Complete derived function differs: observe'):
                guest.oracle_derivation()

    def test_source_inventory_ignores_unrelated_loaded_modules(self):
        before = guest.source_paths(); unrelated = ModuleType('unrelated_current_guest_test')
        unrelated.__file__ = __file__
        with mock.patch.dict(sys.modules, {unrelated.__name__: unrelated}):
            self.assertEqual(before, guest.source_paths())
        self.assertIn(Path(guest.__file__).resolve(), before)
        self.assertIn(Path(guest.current.__file__).resolve(), before)

    def test_original_current_image_refusal_propagates(self):
        with mock.patch.object(guest.current, 'verify', side_effect=ValueError('102 image refused')) as verifier:
            with self.assertRaisesRegex(ValueError, '102 image refused'):
                guest.candidate_layout({})
            verifier.assert_called_once_with({})

    def test_four_guest_totals_are_exact(self):
        self.totals = dict(actual_syscalls=102, completed_returns=102, getcwd_syscalls=58,
            owned_positive_transfers=22, native_owned_bytes=44, incomplete_plan_refusals=8,
            two_segment_transfers=4, noncontiguous_two_segment_transfers=2, errno_returns=34,
            complete_return_register_bytes_compared=16320)
        guest.qualify_totals(self.totals, False)
        for name in self.totals:
            with self.subTest(name=name):
                changed = dict(self.totals); changed[name] -= 1
                with self.assertRaises(ValueError):
                    guest.qualify_totals(changed, False)

    def test_boolean_counts_or_nonboolean_filter_cannot_pass(self):
        with self.assertRaises(ValueError):
            guest.qualify_totals({'actual_syscalls': True}, False)
        with self.assertRaises(ValueError):
            guest.qualify_totals({}, 1)


@unittest.skipUnless(shutil.which('as'), 'Actual current observer assembly requires GNU as')
class CurrentDescriptorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='current-owned-descriptors-')
        cls.addClassCleanup(cls.temporary.cleanup)
        target = Path(cls.temporary.name) / 'observer.o'
        subprocess.run([shutil.which('as'), '--64', '-o', str(target), str(guest.author.BOOT)],
                       capture_output=True, check=True)
        cls.symbols = {name: row['value'] for name, row in guest.current.current.object_elf(target.read_bytes())['symbols'].items()}

    def test_actual_current_observer_has_relocated_descriptor_owner(self):
        guest.descriptor_geometry(self.symbols)
        self.assertNotEqual(self.symbols['descriptor_state'], self.symbols['user_context'] + 1248)

    def test_historical_descriptor_location_is_rejected(self):
        changed = dict(self.symbols, descriptor_state=self.symbols['user_context'] + 1248)
        with self.assertRaisesRegex(ValueError, 'not after the TSS'):
            guest.descriptor_geometry(changed)

    def test_changed_reserved_slot_is_rejected(self):
        changed = dict(self.symbols, descriptor_state_reserved=self.symbols['user_context'] + 1248)
        with self.assertRaisesRegex(ValueError, 'reserved slot differs'):
            guest.descriptor_geometry(changed)


class PreparationJournalTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='current-owned-command-controls-')
        self.addCleanup(self.temporary.cleanup); self.output = Path(self.temporary.name)
        self.report = dict(output=str(self.output), commands=[], tools={'as': {'path': '/bin/as'}, 'qemu': {'path': '/qualified/run-qemu'}})
        inputs = [('reassemble-observer', ['/bin/as', '--64', '-o', str(self.output / 'observer-reassembled.o'), str(guest.author.BOOT)]),
                  ('qemu-version', ['/qualified/run-qemu', '--version'])]
        for label, argv in inputs:
            stdout, stderr = self.output / (label + '.stdout'), self.output / (label + '.stderr')
            stdout.write_bytes(b'QEMU emulator version 10.0.13\n' if label == 'qemu-version' else b''); stderr.write_bytes(b'')
            self.report['commands'].append(dict(argv=argv, cwd=str(guest.ROOT), environment=None, input_sha256=None,
                exit=0, stdout=str(stdout), stdout_sha256=guest.sha(stdout.read_bytes()), stderr=str(stderr), stderr_sha256=guest.sha(b'')))
        self.save()

    def save(self):
        (self.output / 'commands.json').write_text(json.dumps(self.report['commands']))

    def test_actual_argv_and_complete_command_streams_are_bound(self):
        guest.command_binding(self.report)

    def test_qemu_wrapper_substitution_is_rejected_even_with_updated_journal(self):
        self.report['commands'][1]['argv'][0] = '/other-qemu'; self.save()
        with self.assertRaisesRegex(ValueError, 'argv differs'):
            guest.command_binding(self.report)

    def test_observer_source_substitution_is_rejected_even_with_updated_journal(self):
        self.report['commands'][0]['argv'][-1] = str(guest.historical.boot_author.SOURCE); self.save()
        with self.assertRaisesRegex(ValueError, 'argv differs'):
            guest.command_binding(self.report)

    def test_boolean_exit_or_changed_stream_cannot_pass(self):
        self.report['commands'][0]['exit'] = False; self.save()
        with self.assertRaises(ValueError):
            guest.command_binding(self.report)
        self.report['commands'][0]['exit'] = 0; self.save()
        (self.output / 'qemu-version.stdout').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'stream differs'):
            guest.command_binding(self.report)


if __name__ == '__main__':
    unittest.main()
