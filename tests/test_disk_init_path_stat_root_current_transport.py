#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ELF call-map refusals and source/proof admission; zero native execution."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_path_stat_root_current_transport as author
import check_disk_init_path_stat_root_current_transport as proof
import disk_init_path_stat_root_current_transport_bindings as bindings


class DerivationTests(unittest.TestCase):
    def test_complete_source_derivation_preserves_every_function_body(self):
        result = author.check()
        self.assertEqual(result['original_transport_bindings'], 29)
        original_text = author.ORIGINAL.read_text()
        derived_text = author.BINDINGS.read_text()
        original = {n.name: ast.get_source_segment(original_text, n) for n in ast.parse(original_text).body
                    if isinstance(n, ast.FunctionDef) and n.name in author.FUNCTIONS}
        derived = {n.name: ast.get_source_segment(derived_text, n) for n in ast.parse(derived_text).body
                   if isinstance(n, ast.FunctionDef)}
        self.assertEqual(set(derived), set(author.FUNCTIONS))
        for name in author.FUNCTIONS:
            self.assertEqual(derived[name].replace('OWNED_EXPORT', author.prior.BRIDGE), original[name])

    def test_change_outside_selected_functions_invalidates_the_whole_source_pin(self):
        raw = author.ORIGINAL.read_bytes().replace(b'import argparse,json', b'import argparse, json', 1)
        self.assertNotEqual(raw, author.ORIGINAL.read_bytes())
        with self.assertRaisesRegex(ValueError, 'Complete original runtime builder differs'):
            author.prior.rendered(raw)

    def test_all_original_transport_assertions_are_in_the_29_binding_plan(self):
        plan = author.binding_plan(author.ORIGINAL.read_bytes())
        self.assertEqual(plan, bindings.BINDING_PLAN)
        self.assertEqual(len(plan), 29)
        self.assertEqual(len([name for _, name in plan if name not in author.FUNCTIONS]), 26)
        self.assertIn(('native_syscall_start_binding', 'syscall_start_binding'), plan)
        self.assertIn(('native_stop_report_binding', 'stop_report_binding'), plan)
        self.assertIn(('native_loader_alias_retire_binding', 'loader_alias_retire_binding'), plan)

    def test_private_call_map_changes_only_bridge_and_keeps_original_globals(self):
        before = copy.deepcopy(proof.original.CALLS)
        self.assertIsNot(bindings.CALLS, proof.original.CALLS)
        self.assertEqual(set(bindings.CALLS), set(before))
        self.assertEqual([name for name in before if before[name] != bindings.CALLS[name]], ['bridge'])
        self.assertEqual(bindings.CALLS['bridge'], author.EXPORT)
        self.assertEqual(proof.original.CALLS, before)

    def test_changed_derived_predicate_is_rejected(self):
        raw = author.BINDINGS.read_bytes()
        changed = raw.replace(b'assert end==site+5', b'assert end==site+4', 1)
        real_read = Path.read_bytes
        def read(path):
            return changed if path == author.BINDINGS else real_read(path)
        with mock.patch.object(Path, 'read_bytes', read), self.assertRaisesRegex(ValueError, 'Complete derived root-stat transport source differs'):
            author.check()


    def test_both_stack_and_top_level_proof_derived_sources_are_sealed(self):
        real_read = Path.read_bytes
        for target in (author.CALLBACK, author.CHECKER):
            changed = target.read_bytes() + b'\n# unreviewed proof change\n'
            def read(path):
                return changed if path == target else real_read(path)
            with self.subTest(target=target.name), mock.patch.object(Path, 'read_bytes', read), \
                    self.assertRaisesRegex(ValueError, 'Complete derived root-stat transport source differs'):
                author.check()

    def test_generated_source_retains_all_four_proofs_and_separate_runtime_scope(self):
        result = author.check()
        self.assertEqual(result['linked_object_count'], 103)
        self.assertEqual(result['observer_calls'], 25)
        self.assertEqual(result['stack_margin_multiple'], 3)
        self.assertEqual(result['additional_reserve_bytes'], 4096)
        self.assertTrue(result['callback_policy_unchanged'])
        self.assertTrue(result['complete_ancestor_inverses'])
        for field in ('runtime_qualified', 'default_runtime_integrated', 'original_globals_mutated'):
            self.assertIs(result[field], False)
        self.assertEqual(result['guest_executions'], 0)
        self.assertEqual(result['compiler_invocations'], 0)


AVAILABLE = all(shutil.which(name) for name in ('as', 'ld', 'objcopy'))


@unittest.skipUnless(AVAILABLE, 'Call-map regressions need GNU binutils')
class ImageBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='path-stat-root-current-transport-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        lines = ['.section .text,"ax",@progbits', '.globl _start', '_start:']
        for name, target in bindings.CALLS.items():
            lines += [f'.globl {name}_call_site,{name}_call_return',
                      f'{name}_call_site:', f'call {target}', f'{name}_call_return:', 'nop']
        lines += ['int3']
        for target in sorted(set(bindings.CALLS.values()) | {proof.original.CALLS['bridge']}):
            lines += [f'.globl {target}', f'{target}:', 'ret']
        lines += ['.section .note.GNU-stack,"",@progbits']
        source = cls.root / 'fixture.S'
        source.write_text('\n'.join(lines) + '\n')
        obj = cls.root / 'fixture.o'
        cls.images = [cls.root / 'image64.elf', cls.root / 'image32.elf']
        commands = [
            [shutil.which('as'), '--64', '-o', str(obj), str(source)],
            [shutil.which('ld'), '-nostdlib', '-e', '_start', '-Ttext', '0x100000', '-o', str(cls.images[0]), str(obj)],
            [shutil.which('objcopy'), '-O', 'elf32-i386', str(cls.images[0]), str(cls.images[1])]]
        for command in commands:
            subprocess.run(command, check=True, capture_output=True)
        cls.raw = [path.read_bytes() for path in cls.images]
        cls.parsed = [bindings.elf(raw) for raw in cls.raw]
        cls.symbols = {name: row['value'] for name, row in cls.parsed[0]['symbols'].items()}

    def altered(self, index, address, new):
        section = self.parsed[index]['sections']['.text']
        at = section['offset'] + address - section['address']
        raw = bytearray(self.raw[index])
        raw[at:at + len(new)] = new
        target = self.root / 'changed.elf'
        target.write_bytes(raw)
        pair = list(self.images)
        pair[index] = target
        return pair

    def test_both_real_elf_formats_bind_all_25_calls_to_the_current_target(self):
        before = copy.deepcopy(proof.original.CALLS)
        result = bindings.call_binding(*self.images, self.symbols)
        self.assertEqual(len(result), 25)
        self.assertEqual(result['bridge']['target_symbol'], author.EXPORT)
        for name, target in bindings.CALLS.items():
            self.assertEqual(result[name]['target'], self.symbols[target])
        self.assertEqual(proof.original.CALLS, before)

    def test_retarget_to_retained_old_bridge_is_rejected_in_each_format(self):
        site = self.symbols['bridge_call_site']
        target = self.symbols[proof.original.CALLS['bridge']]
        call = b'\xe8' + struct.pack('<i', target - site - 5)
        for index in range(2):
            pair = self.altered(index, site, call)
            with self.subTest(index=index), self.assertRaises(AssertionError):
                bindings.call_binding(*pair, self.symbols)

    def test_every_retained_nonbridge_call_still_rejects_a_wrong_opcode(self):
        for name in bindings.CALLS:
            if name == 'bridge':
                continue
            for index in range(2):
                pair = self.altered(index, self.symbols[name + '_call_site'], b'\xe9')
                with self.subTest(name=name, index=index), self.assertRaises(AssertionError):
                    bindings.call_binding(*pair, self.symbols)

    def test_legacy_function_cannot_accept_the_new_call_by_relabeling_the_report(self):
        with self.assertRaises(AssertionError):
            proof.original.call_binding(*self.images, self.symbols)

    def test_wrong_return_boundary_is_still_rejected(self):
        changed = dict(self.symbols)
        changed['bridge_call_return'] += 1
        with self.assertRaises(AssertionError):
            bindings.call_binding(*self.images, changed)


class ReportAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='path-stat-root-current-proof-admission-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.report = dict(schema=proof.SCHEMA, status='PASS', output=str(self.root),
            validator=proof.identity(proof.__file__), complete_current_image_verified=True,
            all_sources_and_inputs_reread=True, full_linux_acceptance='HOLD',
            **dict.fromkeys(proof.FALSE_CLAIMS, False), **dict.fromkeys(proof.ZERO_COUNTS, 0))

    def test_no_qualification_flag_can_be_set_or_boolean_encoded_as_integer(self):
        proof.check_envelope(self.report, self.root / 'report.json')
        for name in proof.FALSE_CLAIMS:
            for value in (True, 0, None):
                changed = dict(self.report, **{name: value})
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    proof.check_envelope(changed, self.root / 'report.json')
        for name in proof.ZERO_COUNTS:
            with self.subTest(name=name), self.assertRaises(ValueError):
                proof.check_envelope(dict(self.report, **{name: False}), self.root / 'report.json')

    def test_missing_full_owner_verification_cannot_be_promoted_by_status(self):
        for name in ('complete_current_image_verified', 'all_sources_and_inputs_reread'):
            for value in (False, 1, None):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    proof.check_envelope(dict(self.report, **{name: value}), self.root / 'report.json')

    def test_copied_report_filename_is_not_the_recorded_output(self):
        with self.assertRaisesRegex(ValueError, 'Proof report path differs'):
            proof.check_envelope(self.report, self.root / 'copied' / 'report.json')

    def test_duplicate_json_keys_and_nonfinite_constants_are_rejected(self):
        for raw in (b'{"status":"FAIL","status":"PASS"}', b'{"count":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                proof.read_json(raw)

    def test_image_only_source_change_after_full_owner_check_cannot_pass(self):
        static = self.root / 'static.py'
        dependency = self.root / 'image-only.py'
        static.write_bytes(b'# standalone proof input\n')
        dependency.write_bytes(b'# original current image dependency\n')
        image = dict(source_inputs={'image-only.py': proof.identity(dependency)})
        image_path = self.root / 'image.json'
        image_path.write_text(json.dumps(image))
        output = self.root / 'out'
        def changed_after_verify(report):
            dependency.write_bytes(b'# dependency changed during the additional proof\n')
            return {'static_fixture': True}
        with mock.patch.object(proof, 'ROOT', self.root), \
                mock.patch.object(proof, 'source_paths', return_value={static}), \
                mock.patch.object(proof.current, 'verify', return_value=image) as original_check, \
                mock.patch.object(proof, 'prove', side_effect=changed_after_verify), \
                self.assertRaises(ValueError):
            proof.build(output, image_path)
        original_check.assert_called_once()
        failed = json.loads((output / 'report.json').read_bytes())
        self.assertEqual(failed['status'], 'FAIL')
        self.assertIs(failed['complete_current_image_verified'], True)
        self.assertIs(failed['all_sources_and_inputs_reread'], False)

    def test_conflicting_image_and_proof_source_receipts_are_rejected(self):
        source = self.root / 'shared.py'
        source.write_bytes(b'# original shared input\n')
        row = proof.identity(source)
        row['sha256'] = '0' * 64
        with mock.patch.object(proof, 'ROOT', self.root), \
                mock.patch.object(proof, 'source_paths', return_value={source}), \
                self.assertRaises(ValueError):
            proof.sources(dict(source_inputs={'shared.py': row}))


if __name__ == '__main__':
    unittest.main()
