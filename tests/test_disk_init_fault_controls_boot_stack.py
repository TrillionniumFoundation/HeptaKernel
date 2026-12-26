#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay controls use static fixtures; no HIA subject or guest executes."""
from __future__ import annotations
import ast
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_boot_stack_support as support
import test_disk_init_boot_stack as original


class CatalogControls(unittest.TestCase):
    def test_original_complete_fixture_catalog_and_independent_bounds(self):
        rows = support.catalog(original)
        self.assertEqual(len(rows), len({row['name'] for row in rows}))
        self.assertEqual(len(rows), 42)
        self.assertEqual([row['bound'] for row in rows[:5]], [8312, 48, 288, 128, 112])
        self.assertEqual(sum(row['boot'] for row in rows), 3)
        self.assertEqual(sum(row['status'] == 'REJECT' for row in rows), 37)
        self.assertIn('call entry', next(row for row in rows if row['name'] == 'mutual-recursion')['source'])

    def test_fixture_expression_reader_cannot_execute_arbitrary_calls(self):
        for code in ("open('/tmp/should-not-exist', 'w')", "__import__('os').system('false')",
                     "str(12)", "'text'.upper()", "[x for x in range(2)]", "1 + 2"):
            with self.assertRaises(ValueError):
                support.text_expression(ast.parse(code, mode='eval').body, {})
        value = support.text_expression(ast.parse("s.replace('x', 'z', 1) + '!'", mode='eval').body, {'s': 'xx'})
        self.assertEqual(value, 'zx!')

    def test_candidate_report_is_passed_to_direct_original_main(self):
        selection = dict(original_observer=dict(path='/old/tests/test_disk_init_boot_stack.py'),
            runtime_selection=dict(runtime_report=dict(path='/candidate102/report.json')))
        self.assertEqual(support.command(selection, '/usr/bin/python3', '/new/controls'),
            ['/usr/bin/python3', '-I', '-S', '-B', '/old/tests/test_disk_init_boot_stack.py',
             '--runtime-report', '/candidate102/report.json', '--output', '/new/controls'])

    def test_complete_image_derivation_preserves_the_other_container(self):
        raw = bytes(range(256)) * 2
        parsed = dict(bits=64, sections={'.text': dict(offset=64, address=0x100000, size=128)})
        control = dict(loader_entry=False, both=False, address=0x100010, after_hex='fbe8')
        changed = support.derive_image(raw, parsed, control, 0, {})
        self.assertEqual(changed, raw[:80] + b'\xfb\xe8' + raw[82:])
        self.assertEqual(support.derive_image(raw, parsed, control, 1, {}), raw)
        for address in (0xfffff, 0x100080):
            with self.assertRaises(ValueError):
                support.derive_image(raw, parsed, dict(control, address=address), 0, {})

    def test_loader_entry_mutation_is_confined_to_elf32_entry_bytes(self):
        raw = bytes(range(256))
        parsed = dict(bits=32, sections={'.text': dict(offset=64, address=0x100000, size=128)})
        control = dict(loader_entry=True)
        changed = support.derive_image(raw, parsed, control, 1, {'_start': 0x100000})
        self.assertEqual(changed, raw[:24] + struct.pack('<I', 0x100001) + raw[28:])
        self.assertEqual(support.derive_image(raw, parsed, control, 0, {'_start': 0x100000}), raw)


class AssembledReadbackControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assembler = Path(shutil.which('as') or '').resolve()
        cls.objdump = Path(shutil.which('objdump') or '').resolve()
        if not cls.assembler.is_file() or not cls.objdump.is_file():
            raise RuntimeError('Real assembler and decoder are required')
        cls.temporary = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temporary.name)
        cls.entries = [row for row in support.catalog(original) if row['name'] in
            ('positive-transitive-probes', 'unknown-rsp-write', 'unbalanced-return')]
        for entry in cls.entries:
            original.assembled(cls.directory, entry['name'], entry['source'], cls.assembler, cls.objdump, boot=entry['boot'])

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def replay(self, entry):
        return support.replay_fixture(original, entry, self.directory, str(self.assembler), str(self.objdump))

    def test_actual_compiled_controls_replay_without_reassembly_or_artifact_changes(self):
        before = support.native.census(self.directory)
        run = original.subprocess.run
        commands = []
        def decode_only(argv, *args, **kwargs):
            self.assertEqual(Path(argv[0]).resolve(), self.objdump)
            commands.append(list(map(str, argv)))
            return run(argv, *args, **kwargs)
        with mock.patch.object(original.subprocess, 'run', side_effect=decode_only):
            observed = [self.replay(entry) for entry in self.entries]
        self.assertEqual([row['status'] for row in observed], ['PASS', 'REJECT', 'REJECT'])
        self.assertEqual(len(commands), 3)
        self.assertEqual(support.native.census(self.directory), before)

    def test_altered_source_and_assembler_argument_do_not_replay(self):
        entry = self.entries[0]
        with self.assertRaisesRegex(ValueError, 'source differs'):
            self.replay(dict(entry, source=entry['source'] + '\n'))
        with self.assertRaisesRegex(ValueError, 'assembler command'):
            support.replay_fixture(original, entry, self.directory, '/wrong/as', str(self.objdump))

    def test_resigned_saved_result_cannot_replace_the_recomputed_proof(self):
        entry = self.entries[0]
        path = self.directory / entry['name'] / 'result.json'
        old = path.read_bytes()
        try:
            changed = json.loads(old); changed['bound'] += 8
            path.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'proof record differs'):
                self.replay(entry)
        finally:
            path.write_bytes(old)

    def test_a_valid_object_cannot_be_used_as_a_named_refusal(self):
        with self.assertRaisesRegex(ValueError, 'semantic result'):
            self.replay(dict(self.entries[0], status='REJECT', reason='unmodeled stack pointer mutation'))


if __name__ == '__main__':
    unittest.main()
