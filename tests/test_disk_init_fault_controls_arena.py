#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source derivation and complete oracle controls; synthetic data earns no guest credit."""
from __future__ import annotations
import ast
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_arena_support as support


def unit_oracle():
    raw = (ROOT / support.ORIGINAL).read_bytes()
    _, _, saved = support.original_parts(raw)
    nodes = []
    for node in ast.parse(raw.decode()).body:
        if isinstance(node, ast.FunctionDef) and node.name in ('cases', 'expected'):
            nodes.append(node)
        if isinstance(node, ast.Assign):
            names = {c.id for target in node.targets for c in ast.walk(target) if isinstance(c, ast.Name)}
            if names and names <= {'HIGH', 'GS', 'SETUP', 'STRIDE', 'GDT'}:
                nodes.append(node)
    module = types.SimpleNamespace(struct=struct)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<unit-original-cases>', 'exec'), module.__dict__)
    exec(compile(saved, '<unit-complete-arena-oracle>', 'exec'), module.__dict__)
    return module


def unit_record(module, limit):
    rows = module.cases()
    symbols = {name: dict(value=value) for name, value in
               (('stack_top', 0x738000), ('cases', 0x700000), ('records', 0x701000))}
    raw = bytearray(b'HKEA0001' + struct.pack('<Q', len(rows)))
    for index, row in enumerate(rows):
        status, msrs, memory = module.expected(row, limit)
        flags = 0x202 if row['arguments'][4] == 1 else 2
        words = [*row['arguments'], status, flags, symbols['stack_top']['value'], *msrs,
            0x1032547698badcfe, 0x0123456789abcdef, symbols['cases']['value'] + index * 40,
            symbols['records']['value'] + index * module.STRIDE, index, 0xaa55aa55aa55aa55]
        raw.extend(struct.pack('<20Q', *words) + memory)
    return bytes(raw), rows, symbols


class Derivation(unittest.TestCase):
    def test_whole_source_inverse(self):
        raw = (ROOT / support.ORIGINAL).read_bytes()
        derived, saved, contract = support.derive(raw)
        inverse = derived.decode()
        for row in reversed(contract['changes']):
            self.assertEqual(inverse.count(row['after']), row['count'])
            inverse = inverse.replace(row['after'], row['before'])
        self.assertEqual(inverse.encode(), raw)
        self.assertTrue(contract['complete_original_inverse'])
        self.assertFalse(contract['original_main_executed'])

    def test_complete_catalog_oracle_and_image_checker_preserved(self):
        raw = (ROOT / support.ORIGINAL).read_bytes()
        derived, saved, contract = support.derive(raw)
        functions, inline, independent = support.original_parts(raw)
        for body in functions.values():
            self.assertIn(body, derived)
        self.assertIn(inline, derived)
        self.assertEqual(saved, independent)
        self.assertTrue(contract['complete_original_oracle_preserved'])

    def test_source_drift_rejected(self):
        raw = (ROOT / support.ORIGINAL).read_bytes()
        for changed in (raw + b'\n', b'# altered\n' + raw, raw[:-1]):
            with self.assertRaisesRegex(ValueError, 'source identity differs'):
                support.derive(changed)

    def test_snapshot_path_containment_and_collision(self):
        paths = [support.snapshot_name('/a/observer.py'), support.snapshot_name('/b/observer.py')]
        self.assertNotEqual(*paths)
        self.assertTrue(all(not Path(p).is_absolute() and '..' not in p for p in paths))


class CompleteOracle(unittest.TestCase):
    def setUp(self):
        self.module = unit_oracle()
        self.raw, self.rows, self.symbols = unit_record(self.module, 0x5df000)

    def observe(self, raw):
        return self.module.observe_saved(raw, self.rows, 'unit-arena', 0x5df000, self.symbols)

    def reject(self, offset, mask=1):
        changed = bytearray(self.raw)
        changed[offset] ^= mask
        with self.assertRaises(AssertionError):
            self.observe(bytes(changed))

    def test_all_49_rows_for_both_limits(self):
        for limit in (0x400000, 0x5df000):
            raw, rows, symbols = unit_record(self.module, limit)
            result = self.module.observe_saved(raw, rows, 'unit-profile', limit, symbols)
            self.assertEqual(len(result), 49)
            self.assertEqual(len(raw), 12952)
            self.assertEqual([r['label'] for r in result], [r['label'] for r in rows])

    def test_stream_header_and_geometry(self):
        self.reject(0)
        self.reject(8)
        with self.assertRaises(AssertionError):
            self.observe(self.raw[:-1])
        with self.assertRaises(AssertionError):
            self.observe(self.raw + b'\x00')

    def test_all_input_arguments_and_status(self):
        for word in range(6):
            self.reject(16 + word * 8)

    def test_interrupt_flag_and_caller_stack(self):
        self.reject(16 + 49, 2)
        self.reject(16 + 56)

    def test_all_six_msrs(self):
        for index in range(6):
            self.reject(16 + 64 + index * 8)

    def test_all_six_callee_registers(self):
        for index in range(6):
            self.reject(16 + 112 + index * 8)

    def test_every_subject_and_guard_byte(self):
        for index in range(104):
            self.reject(16 + 160 + index)

    def test_last_record_is_observed(self):
        self.reject(16 + 48 * self.module.STRIDE + 40)
        self.reject(len(self.raw) - 1)

    def test_complete_saved_mutation_catalog(self):
        result = support.oracle_controls(self.module, self.raw, self.rows, 'unit-arena', 0x5df000, self.symbols)
        self.assertEqual(len(result), 127)
        self.assertEqual(len({r['name'] for r in result}), 127)
        self.assertTrue(all(r['status'] == 'REJECT' and r['new_guest_executions'] == 0 for r in result))


class Inventory(unittest.TestCase):
    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'real').write_bytes(b'original')
            (root / 'alias').symlink_to(root / 'real')
            with self.assertRaisesRegex(ValueError, 'symbolic link'):
                support.census(root)


if __name__ == '__main__':
    unittest.main()
