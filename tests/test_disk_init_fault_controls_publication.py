#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Control catalog, complete-file mutation, and immutable replay tests."""
from __future__ import annotations
import ast
import copy
from pathlib import Path
import sys
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools')]
import disk_init_fault_controls_publication_support as support


class Symbols(dict):
    def __missing__(self, name):
        self[name] = 0x100000 + 0x100 * len(self)
        return self[name]


def arguments(kind):
    symbols = Symbols()
    graph = dict(text_base=0x120000, text_bytes=2807, metadata_offset=96, metadata_bytes=352)
    layer = {name: dict(bytes=100) for name in ('preserved_exit_publish_runtime_report',
        'preserved_fault_publish_runtime_report', 'preserved_paging_start_runtime_report')}
    catalog = support.plan(kind, symbols, graph, layer, Path('/test/static-controls'))
    return symbols, graph, layer, catalog


def expression(node, names):
    """Read only literal/subscript/addition expressions in the unchanged old test."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return names[node.id]
    if isinstance(node, ast.Subscript):
        return expression(node.value, names)[expression(node.slice, names)]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [expression(item, names) for item in node.elts]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return expression(node.left, names) + expression(node.right, names)
    raise ValueError('Unsupported expression in original control catalog')


class PublicationControls(unittest.TestCase):
    def test_all_original_transport_offsets_and_order_are_preserved(self):
        for kind in support.KINDS:
            with self.subTest(kind=kind):
                symbols, _, _, catalog = arguments(kind)
                tree = ast.parse((ROOT / 'tests' / ('test_disk_init_' + kind + '_runtime_binding.py')).read_text())
                original = [node.value for node in ast.walk(tree) if isinstance(node, ast.Assign) and
                            any(isinstance(target, ast.Name) and target.id == 'targets' for target in node.targets)]
                self.assertEqual(len(original), 1)
                names = dict(symbols=symbols, site=symbols[kind + '_arguments_site'],
                    returned=symbols[kind + '_call_return'], bridge=symbols['callback_dispatch_action_site'], selector_prefix=1)
                expected = expression(original[0], names)
                for bits in (64, 32):
                    actual = [[row['name'].removeprefix(str(bits) + '-'), row['location']] for row in catalog
                              if row['mode'] == 'image' and row['checker'] == 'transport' and row['bits'] == bits]
                    self.assertEqual(actual, expected)

    def test_closed_catalog_cannot_drop_metadata_roots_or_predecessors(self):
        expected = dict(callback_observe=(44, 24, 7, 10), exit_publish=(53, 40, 10, 0), fault_publish=(37, 26, 8, 0))
        for kind, counts in expected.items():
            catalog = arguments(kind)[3]
            self.assertEqual(len(catalog), len({row['name'] for row in catalog}))
            self.assertEqual(sum(row['mode'] == 'layer' for row in catalog), 3)
            self.assertEqual((len(catalog), sum(row['mode'] == 'image' for row in catalog),
                              sum(row['mode'] == 'symbol' for row in catalog),
                              sum(row['mode'].startswith('physical-') for row in catalog)), counts)
            for bits in (64, 32):
                self.assertTrue(any(row['mode'] == 'image' and row['bits'] == bits and
                                    row['section'] == '.hia.abi' for row in catalog))
        with self.assertRaisesRegex(ValueError, 'Unknown publication'):
            support.plan('unregistered', {}, {}, {}, '/test')

    def test_image_mutation_preserves_every_byte_outside_the_selected_bit(self):
        raw = bytes(range(256)) * 8
        image = dict(bits=64, sections={'.text': dict(type=1, offset=128, size=512, address=0x100000)})
        for relative in (False, True):
            for offset in (0, 255, 511):
                control = dict(bits=64, section='.text', section_relative=relative,
                               location=offset if relative else 0x100000 + offset)
                changed, proof = support.image_mutation(raw, image, control)
                self.assertEqual(len(changed), len(raw))
                self.assertEqual([i for i in range(len(raw)) if raw[i] != changed[i]], [128 + offset])
                self.assertEqual(raw[128 + offset] ^ changed[128 + offset], 1)
                self.assertEqual(proof['complete_file_bytes_compared'], len(raw))
                self.assertEqual(proof['address'], 0x100000 + offset)

    def test_malformed_elf_section_or_format_is_not_a_valid_negative(self):
        raw = bytes(range(256))
        image = dict(bits=64, sections={'.hia.abi': dict(type=1, offset=32, size=64, address=0x200000)})
        control = dict(bits=64, section='.hia.abi', section_relative=True, location=63)
        for fields in ({'type': 8}, {'offset': -1}, {'offset': 250}, {'size': 0}):
            altered = copy.deepcopy(image)
            altered['sections']['.hia.abi'].update(fields)
            with self.assertRaises(ValueError):
                support.image_mutation(raw, altered, control)
        for fields in ({'location': -1}, {'location': 64}, {'bits': 32}):
            with self.assertRaises(ValueError):
                support.image_mutation(raw, image, dict(control, **fields))

    def test_saved_mutations_are_read_only_and_reject_unrelated_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'control.elf'
            expected = bytes(range(256))
            support.control_file(path, expected, True)
            before = path.stat().st_mtime_ns
            self.assertEqual(support.control_file(path, expected, False), support.identity(path))
            self.assertEqual(path.stat().st_mtime_ns, before)
            with self.assertRaises(FileExistsError):
                support.control_file(path, expected, True)
            path.write_bytes(expected + b'\0')
            with self.assertRaisesRegex(ValueError, 'declared single byte'):
                support.control_file(path, expected, False)
            self.assertEqual(path.read_bytes(), expected + b'\0')

    def test_symbolic_links_and_missing_saved_controls_are_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            original, linked, missing = (Path(tmp) / name for name in ('original', 'linked', 'missing'))
            original.write_bytes(b'control')
            linked.symlink_to(original)
            with self.assertRaisesRegex(ValueError, 'symbolic link'):
                support.control_file(linked, b'control', False)
            with self.assertRaises(FileNotFoundError):
                support.control_file(missing, b'control', False)
            self.assertFalse(missing.exists())

    def test_source_receipt_cannot_impersonate_its_frozen_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'original.py'
            source.write_bytes(b'unchanged source')
            output = root / 'campaign'
            (output / 'inputs').mkdir(parents=True)
            snapshot = output / 'inputs' / '0000-original.py'
            snapshot.write_bytes(source.read_bytes())
            sources = {str(source): support.identity(source)}
            snapshots = {str(source): support.identity(snapshot)}
            support.input_snapshots(sources, snapshots, output)
            with self.assertRaisesRegex(ValueError, 'snapshot path role'):
                support.input_snapshots(sources, sources, output)
            snapshot.unlink()
            with self.assertRaises(FileNotFoundError):
                support.input_snapshots(sources, snapshots, output)
            self.assertFalse(snapshot.exists())

    def test_admission_or_infrastructure_errors_never_count_as_refusals(self):
        with self.assertRaisesRegex(ValueError, 'was accepted'):
            support.rejected(lambda: dict(status='PASS'))
        def error(kind):
            raise kind('controlled')
        for kind in (FileNotFoundError, OSError, RuntimeError):
            with self.assertRaises(kind):
                support.rejected(lambda: error(kind))
        for kind in (AssertionError, KeyError, ValueError):
            self.assertEqual(support.rejected(lambda: error(kind)), kind.__name__)

    def test_native_fault_control_capture_scope_is_explicit_and_original_is_unchanged(self):
        original = dict(architecture_capture_and_control_reads_remain_in_assembly=True,
                        root_bytes=[208, 256, 512])
        previous = copy.deepcopy(original)
        changed = support.candidate_binding('fault_publish', original)
        self.assertEqual(original, previous)
        self.assertFalse(changed['architecture_capture_and_control_reads_remain_in_assembly'])
        self.assertTrue(changed['architecture_frame_capture_remains_in_assembly'])
        self.assertTrue(changed['control_register_capture_owned_by_hia'])
        with self.assertRaises(ValueError):
            support.candidate_binding('fault_publish', changed)
        self.assertEqual(support.candidate_binding('exit_publish', original), original)


if __name__ == '__main__':
    unittest.main()
