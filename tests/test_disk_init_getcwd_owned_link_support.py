#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real binutils on synthetic ELF; mocked provenance gives no HIA qualification."""
from __future__ import annotations

import copy
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_getcwd_owned_link_support as support
import test_disk_init_getcwd_owned_selection as selection_fixtures
from test_disk_init_getcwd_owned_provider_binding import encoded_object


REAL_POPEN = subprocess.Popen
AVAILABLE = all(shutil.which(name) for name in ('ld', 'nm', 'objcopy'))
LINKER = b'''ENTRY(_start)
SECTIONS {
  . = 0x100000;
  __kernel_start = .;
  .text : { *(.text) }
  . = ALIGN(4096);
  __kernel_end = .;
  .hia.abi 0 (INFO) : { *(.hia.abi) }
  .hia.vabi 0 (INFO) : { *(.hia.vabi) }
  .hia.uabi 0 (INFO) : { *(.hia.uabi) }
  /DISCARD/ : { *(.note.GNU-stack) }
}
'''


@unittest.skipUnless(AVAILABLE, 'Synthetic link tests require GNU ld, nm and objcopy')
class OwnedGetcwdLinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        selection_fixtures.OwnedSelectionTests.setUpClass()

    def setUp(self):
        fixture = selection_fixtures.OwnedSelectionTests('test_synthetic_selection_retains_all_64_and_adds_13_in_order')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture, self.root = fixture, fixture.root
        # Fill omitted old VM imports with INT3-only symbol definitions. These
        # fixture objects contain no provider implementation and are never run.
        present = set(support.provider_binding.ordinary_owner.EXPORTS)
        for path in fixture.original['object_paths']:
            present.update(support.selection_owner.runtime_owner._object_exports(Path(path).read_bytes()))
        missing = sorted(set(support.provider_binding.vm_owner.IMPORTS) - present)
        self.assertLessEqual(len(missing), 53)
        for index, name in enumerate(missing):
            raw = encoded_object({name: ([], 1, 0, 0)}, {}, contract=None)
            path = self.root / ('vm-' + str(index) + '.o')
            path.write_bytes(raw)
            position = fixture.original['object_paths'].index(str(path))
            fixture.original['object_sha256'][position] = support.digest(raw)
        fixture.original['tools'] = {name: support.identity(Path(shutil.which(name)).resolve())
                                     for name in ('ld', 'nm', 'objcopy')}
        fixture.write_reports()
        self.selected = fixture.select()
        self.selection_path = fixture.save('selection.json', support.selection_owner._json_bytes(self.selected))
        self.observer = fixture.save('observer.o', encoded_object({'_start': ([], 1, 0, 0)},
            {support.candidate_owner.author.EXPORT: ([], 1, 0, 1)}, contract=None))
        self.linker = fixture.save('observer.ld', LINKER)
        # Keep real seals, selection, parsers, binutils and complete added-text
        # binding. Only provenance and the original VM qualification are mocked.
        fixture.patches.enter_context(mock.patch.object(subprocess, 'Popen', REAL_POPEN))
        self.original_proof = fixture.patches.enter_context(mock.patch.object(
            support.original_owner, 'linked_binding', side_effect=self.synthetic_original_proof))

    def synthetic_original_proof(self, original, linked, image):
        images = []
        for path in (linked, image):
            final = support.original_owner.image_elf(Path(path).read_bytes())
            rows = []
            for object_path, expected in zip(original['object_paths'], original['object_sha256'], strict=True):
                raw = Path(object_path).read_bytes()
                parsed = support.original_owner.object_elf(raw)
                text = parsed['sections']['.text']
                exports = {name: row for name, row in parsed['symbols'].items()
                           if row['info'] == 18 and row['section'] == text['index']}
                name, symbol = next(iter(exports.items()))
                rows.append(dict(path=object_path, object_sha256=expected,
                    text_base=final['symbols'][name]['value'] - symbol['value'], text_bytes=len(text['data']),
                    fixture='synthetic old VM object; qualification mocked'))
            images.append(dict(bits=final['bits'], native=rows))
        return dict(images=images, fixture='mocked original VM proof, not native qualification')

    def build(self, name='linked'):
        return support.build(self.root / name, self.selection_path, self.observer, self.linker)

    def reject_saved(self, report, change, pattern=None):
        mutated = copy.deepcopy(report)
        change(mutated)
        with self.assertRaisesRegex((ValueError, AssertionError, KeyError, OSError), pattern or '.'):
            support.verify(mutated)

    def test_real_link_retains_77_inputs_and_binds_46_added_calls(self):
        report = self.build()
        self.assertEqual(report['status'], 'LINKED')
        self.assertEqual(len(report['sealed_inputs']['object_sha256']), 77)
        self.assertEqual(report['executable_binding']['candidate_external_call_sites'], 37)
        self.assertEqual([row['bits'] for row in report['executable_binding']['images']], [64, 32])
        for image in report['executable_binding']['images']:
            self.assertEqual(len(image['native']), 77)
            self.assertEqual(sum(len(row['relocations']) for row in image['native'][64:]), 46)
        self.assertEqual(len(report['commands']), 3)
        self.assertEqual(report['commands'][0]['command'][7],
                         '/proc/self/fd/' + str(report['sealed_inputs']['observer_and_linker_descriptors'][1]))
        self.assertTrue(all(part.startswith('/proc/self/fd/') for part in report['commands'][0]['command'][10:]))
        self.assertEqual(len(report['observer_direct_calls']), 1)
        self.assertTrue(report['observer_linked_calls']['direct_call_sites_bound'])
        self.assertFalse(report['observer_linked_calls']['complete_observer_semantics_qualified'])
        self.assertEqual(set(report['executable_binding']['complete_hia_metadata']),
                         {'.hia.abi', '.hia.vabi', '.hia.uabi'})
        self.assertEqual(len(report['executable_binding']['native_text_intervals']), 77)

    def test_real_tools_never_promote_synthetic_inputs_to_native_provenance(self):
        with mock.patch.object(support.provider_binding, '_candidate_identity',
                               wraps=self.fixture.actual_candidate_identity):
            with self.assertRaisesRegex(ValueError, 'Exact owned getcwd object identity differs'):
                self.build()
        retained = json.loads((self.root / 'linked/link-report.json').read_bytes())
        self.assertEqual(retained['status'], 'FAIL')
        self.assertEqual(retained['commands'], [])

    def test_original_64_object_proof_is_called_and_old_35_call_path_is_not(self):
        report = self.build()
        self.assertGreaterEqual(self.original_proof.call_count, 1)
        for call in self.original_proof.call_args_list:
            self.assertEqual(call.args[0], self.fixture.original)
        self.assertEqual(report['candidate_external_call_sites'], 37)
        for guard in self.fixture.execution_guards[2:]:
            guard.assert_not_called()

    def test_saved_readback_runs_no_native_tool_compiler_or_loader(self):
        report = self.build()
        with mock.patch.object(subprocess, 'Popen', side_effect=AssertionError('readback executed a process')):
            self.assertIs(support.verify(report), report)

    def test_unexecuted_scope_remains_explicit(self):
        report = self.build()
        for name in support.FALSE_CLAIMS:
            self.assertIs(report[name], False)
        for name in support.ZERO_COUNTS:
            self.assertIs(type(report[name]), int)
            self.assertEqual(report[name], 0)
        self.assertEqual(report['full_linux_acceptance'], 'HOLD')
        self.assertTrue(report['linked_image_verified'])

    def test_failure_of_original_proof_cannot_be_replaced_by_added_text_success(self):
        with mock.patch.object(support.original_owner, 'linked_binding', side_effect=ValueError('original proof refused')):
            with self.assertRaisesRegex(ValueError, 'original proof refused'):
                self.build()
        retained = json.loads((self.root / 'linked/link-report.json').read_bytes())
        self.assertEqual(retained['status'], 'FAIL')
        self.assertEqual(len(retained['commands']), 3)

    def test_existing_output_directory_is_never_reused(self):
        directory = self.root / 'already-there'
        directory.mkdir()
        marker = directory / 'marker'
        marker.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            self.build('already-there')
        self.assertEqual(marker.read_bytes(), b'keep')
        self.assertEqual(list(directory.iterdir()), [marker])

    def test_observer_must_import_and_call_the_new_owned_entry(self):
        self.observer.write_bytes(encoded_object({'_start': ([], 1, 0, 0)}, {}, contract=None))
        with self.assertRaises((ValueError, KeyError)):
            self.build()
        self.assertFalse((self.root / 'linked/guest.elf').exists())

    def test_wrong_observer_call_opcode_is_refused_before_link(self):
        raw = bytearray(self.observer.read_bytes())
        parsed = support.original_owner.object_elf(raw)
        offset = struct.unpack_from('<Q', parsed['sections']['.rela.text']['data'])[0]
        raw[parsed['sections']['.text']['offset'] + offset - 1] = 0xe9
        self.observer.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'Observer caller operand differs'):
            self.build()

    def test_unselected_observer_import_is_refused_before_link(self):
        self.observer.write_bytes(encoded_object({'_start': ([], 1, 0, 0)},
            {support.candidate_owner.author.EXPORT: ([], 1, 0, 1),
             'unselected_native_function': ([], 1, 0, 1)}, contract=None))
        with self.assertRaisesRegex(ValueError, 'Observer import is absent from the 77-object graph'):
            self.build()
        self.assertFalse((self.root / 'linked/commands.json').exists())

    def test_current_native_tool_identity_cannot_be_replaced(self):
        self.fixture.original['tools']['ld']['sha256'] = '0' * 64
        self.fixture.write_reports()
        self.selection_path.write_bytes(support.selection_owner._json_bytes(self.fixture.select()))
        with self.assertRaisesRegex(ValueError, 'Recorded input bytes differ'):
            self.build()
        self.assertFalse((self.root / 'linked/commands.json').exists())

    def test_link_failure_retains_exit_code_and_original_stderr(self):
        self.linker.write_bytes(b'invalid linker syntax\n')
        with self.assertRaisesRegex(ValueError, 'Native tool failed or timed out: link'):
            self.build()
        report = json.loads((self.root / 'linked/link-report.json').read_bytes())
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(len(report['commands']), 1)
        self.assertNotEqual(report['commands'][0]['exit_code'], 0)
        self.assertTrue(Path(report['commands'][0]['stderr']['path']).read_bytes())

    def test_timeout_retains_failure_and_partial_streams(self):
        with mock.patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired(
                ['synthetic-timeout'], 90, output=b'partial stdout', stderr=b'partial stderr')):
            with self.assertRaisesRegex(ValueError, 'Native tool failed or timed out'):
                self.build()
        report = json.loads((self.root / 'linked/link-report.json').read_bytes())
        self.assertTrue(report['commands'][0]['timed_out'])
        self.assertIsNone(report['commands'][0]['exit_code'])
        self.assertEqual(Path(report['commands'][0]['stdout']['path']).read_bytes(), b'partial stdout')

    def test_readback_rejects_false_counts_and_unsupported_runtime_claims(self):
        report = self.build()
        for field, value in (('native_calls', True), ('linker_invocations', True),
                             ('candidate_external_call_sites', 35), ('linked_object_count', 76),
                             ('runtime_qualified', True), ('mixed_profile_prelink_claimed', True),
                             ('full_linux_acceptance', 'PASS'), ('linked_image_verified', False)):
            with self.subTest(field=field):
                self.reject_saved(report, lambda changed: changed.__setitem__(field, value))

    def test_readback_rejects_altered_command_and_descriptor_inventory(self):
        report = self.build()
        self.reject_saved(report, lambda changed: changed['commands'][0]['command'].__setitem__(0, '/bin/true'))
        self.reject_saved(report, lambda changed: changed['sealed_inputs'].__setitem__('seals', 0))
        self.reject_saved(report, lambda changed: changed['sealed_inputs']['native_descriptors'].__setitem__(0, True))
        self.reject_saved(report, lambda changed: changed['sealed_inputs']['object_sha256'].reverse())

    def test_readback_rejects_selection_receipt_whitespace_changes(self):
        report = self.build()
        self.selection_path.write_bytes(self.selection_path.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'Original selection receipt differs'):
            support.verify(report)

    def test_readback_rejects_captured_source_or_tool_log_changes(self):
        report = self.build()
        snapshot = Path(report['input_snapshots']['observer.o']['path'])
        before = snapshot.read_bytes()
        snapshot.write_bytes(before + b'x')
        with self.assertRaisesRegex(ValueError, 'Recorded input bytes differ'):
            support.verify(report)
        snapshot.write_bytes(before)
        Path(report['commands'][0]['stderr']['path']).write_bytes(b'modified')
        with self.assertRaisesRegex(ValueError, 'Recorded input bytes differ'):
            support.verify(report)

    def test_linked_caller_byte_change_is_detected_by_real_image_parser(self):
        report = self.build()
        path = Path(report['linked']['path'])
        raw = bytearray(path.read_bytes())
        parsed = support.original_owner.image_elf(raw)
        symbol, text = parsed['symbols'][support.candidate_owner.author.EXPORT], parsed['sections']['.text']
        raw[text['offset'] + symbol['value'] - text['address']] ^= 1
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'Linked added text differs'):
            support.linked_binding(self.selected, path, report['image']['path'])

    def test_user_view_metadata_change_is_not_hidden_by_valid_native_text(self):
        report = self.build()
        path = Path(report['image']['path'])
        raw = bytearray(path.read_bytes())
        section = support.original_owner.image_elf(raw)['sections']['.hia.uabi']
        raw[section['offset']] ^= 1
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'User-view contract was changed'):
            support.linked_binding(self.selected, report['linked']['path'], path)

    def test_ordinary_metadata_byte_change_is_refused(self):
        report = self.build()
        path = Path(report['linked']['path'])
        raw = bytearray(path.read_bytes())
        section = support.original_owner.image_elf(raw)['sections']['.hia.abi']
        raw[section['offset'] + section['size'] - 1] ^= 1
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'Complete ordered HIA metadata differs'):
            support.linked_binding(self.selected, path, report['image']['path'])

    def test_added_export_section_must_be_the_executable_text_section(self):
        report = self.build()
        final = support.original_owner.image_elf(Path(report['linked']['path']).read_bytes())
        final['symbols'][support.candidate_owner.author.EXPORT]['section'] = final['sections']['.hia.uabi']['index']
        with self.assertRaisesRegex(ValueError, 'Linked export identity differs'):
            support._added_text_binding(self.selected, final)

    def test_final_observer_direct_call_operand_is_bound(self):
        report = self.build()
        path = Path(report['linked']['path'])
        raw = bytearray(path.read_bytes())
        final = support.original_owner.image_elf(raw)
        call = report['observer_linked_calls']['images'][0]['calls'][0]
        text = final['sections']['.text']
        raw[text['offset'] + call['call_address'] - text['address'] + 1] ^= 1
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'Final observer call does not target'):
            support.observer_linked_calls(self.observer.read_bytes(), path, report['image']['path'])

    def test_overlapping_original_and_added_whole_text_intervals_are_refused(self):
        report = self.build()
        rows = copy.deepcopy(report['executable_binding']['images'][0]['native'])
        rows[-2]['text_base'] = rows[0]['text_base']
        final = support.original_owner.image_elf(Path(report['linked']['path']).read_bytes())
        with self.assertRaisesRegex(ValueError, 'Original and added native object text overlaps'):
            support._native_ranges(rows, final)

    def test_saved_proof_change_is_rebuilt_and_refused(self):
        report = self.build()
        self.reject_saved(report, lambda changed: changed['executable_binding']['images'][0]['native'][-2]
                          .__setitem__('text_bytes', 1), 'Complete image proof readback differs')

    def test_added_rel32_overflow_is_refused(self):
        report = self.build()
        final = support.original_owner.image_elf(Path(report['linked']['path']).read_bytes())
        target = next(iter(support.candidate_owner.IMPORTS))
        final['symbols'][target]['value'] = 1 << 40
        with self.assertRaises((ValueError, AssertionError)):
            support._added_text_binding(self.selected, final)

    def test_cli_link_and_saved_readback_emit_json(self):
        with mock.patch('sys.stdout', new_callable=io.StringIO) as stdout:
            support.main(['--output', str(self.root / 'cli-linked'), '--selection-report', str(self.selection_path),
                          '--observer', str(self.observer), '--linker', str(self.linker)])
        observed = json.loads(stdout.getvalue())
        self.assertEqual(observed['status'], 'LINKED')
        with mock.patch('sys.stdout', new_callable=io.StringIO) as stdout:
            support.main(['--verify-report', str(self.root / 'cli-linked/link-report.json')])
        self.assertEqual(json.loads(stdout.getvalue()), observed)

    def test_cli_refuses_mixed_readback_and_build_arguments(self):
        with mock.patch('sys.stderr', new_callable=io.StringIO), self.assertRaises(SystemExit) as error:
            support.main(['--verify-report', 'report.json', '--output', 'out'])
        self.assertEqual(error.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
