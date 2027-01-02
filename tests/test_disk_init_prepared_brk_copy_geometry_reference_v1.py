#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure byte-data tests for post-retirement brk copy-table geometry.

No native library, compiler, guest, HIA evaluator, raw address, or permission
operation is used. Fixture changes affect ordinary Python bytes only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disk_init_prepared_brk_copy_geometry_reference_v1 as model

MAX, NX = (1 << 64) - 1, 1 << 63
OBSERVATIONS = []


def fixture(root=0x200000, copy_first=0x240000, high=0x358000, *, parent_a=0, leaf_ad=0):
    # Literal producer geometry is specified independently of model helpers.
    header = struct.pack('<8Q', 3, 0x100000, high, root, 0, 0, 0, copy_first)
    directory = [(index * 2097152) | 131 | leaf_ad for index in range(512)]
    directory[3] = (root + 12288) | 7 | parent_a
    copy = [0] * 512
    copy[0] = copy_first | (1 << 63) | 7 | leaf_ad
    copy[1] = (copy_first + 4096) | (1 << 63) | 7 | leaf_ad
    copy[511] = 0x7ff000 | (1 << 63) | 3 | leaf_ad
    return header, struct.pack('<512Q', *directory), struct.pack('<512Q', *copy)


def word(raw, slot):
    return struct.unpack_from('<Q', raw, slot * 8)[0]


def changed(raw, slot, value):
    after = bytearray(raw)
    struct.pack_into('<Q', after, slot * 8, value)
    return bytes(after)


def replace_root(roots, root, value):
    return tuple(value if index == root else raw for index, raw in enumerate(roots))


class CopyGeometryValueModelTest(unittest.TestCase):
    def check(self, name, roots, accepted, reason=None):
        result = model.reference(*roots)
        self.assertIs(result['accepted'], accepted, (name, result))
        if reason is not None:
            self.assertEqual(result['reason'], reason, (name, result))
        if accepted:
            self.assertEqual(result['inspected_entries'], 1024)
            self.assertIsNone(result['mismatch'])
        OBSERVATIONS.append(dict(id=name, accepted=accepted, reason=result['reason'],
            inspected_entries=result['inspected_entries'], root_bytes=list(map(len, roots)),
            before_sha256=[hashlib.sha256(raw).hexdigest() for raw in roots]))
        return result

    def test_reviewed_source_binding(self):
        binding = model.source_binding()
        self.assertEqual(binding['sha256'],
            '5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec')
        self.assertEqual(binding['bytes'], 44188)
        self.assertEqual(len(binding['functions']), 9)
        self.assertEqual(binding['source_evaluations'], 0)
        self.assertEqual(binding['facts']['retired_loader_slots'], [16, 17, 18, 19, 20])

    def test_producer_literal_and_previous_wrong_frame(self):
        raw = (model.ROOT / model.SOURCE).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), model.SOURCE_SHA256)
        begin = raw.index(b'fn retire_expected(')
        end = raw.index(b'\nend\n', begin) + 5
        body = raw[begin:end]
        guard = re.search(rb'^block guard\([^\n]*\)\n([\s\S]*?)(?=^block )', body, re.M)
        self.assertIsNotNone(guard)
        literal = re.search(rb'const\(\) \{"value":(\d+)\}', guard[1])
        self.assertIsNotNone(literal)
        producer_entry = int(literal[1])
        self.assertEqual(producer_entry, 0x80000000007ff003)
        self.assertEqual(model.SUPERVISOR_ENTRY, producer_entry)
        roots = fixture()
        self.assertEqual(word(roots[2], 511), producer_entry)
        self.check('producer-literal/correct-snapshot', roots, True)
        self.check('producer-literal/reject-prior-off-by-page',
            replace_root(roots, 2, changed(roots[2], 511, 0x800000 | NX | 3)),
            False, 'supervisor-leaf')

    def test_positive_literal_geometry_and_hardware_bits(self):
        plain = fixture()
        self.assertEqual(word(plain[1], 3), 0x203007)
        self.assertEqual(word(plain[2], 0), 0x8000000000240007)
        self.assertEqual(word(plain[2], 1), 0x8000000000241007)
        self.assertEqual(word(plain[2], 511), 0x80000000007ff003)
        for parent_a in (0, 0x20):
            for leaf_ad in (0, 0x20, 0x40, 0x60):
                self.check(f'positive/bits/{parent_a}/{leaf_ad}',
                    fixture(parent_a=parent_a, leaf_ad=leaf_ad), True)
        header, pd, pt = plain
        for slot in range(512):
            pd = changed(pd, slot, word(pd, slot) | (0x20 if slot == 3 else (0, 0x20, 0x40, 0x60)[slot % 4]))
        for slot, bits in ((0, 0x20), (1, 0x40), (511, 0x60)):
            pt = changed(pt, slot, word(pt, slot) | bits)
        self.check('positive/mixed-accessed-dirty', (header, pd, pt), True)

    def test_protected_extent_boundaries(self):
        for name, args in (
            ('adjacent-after-root', dict(root=0x100000, copy_first=0x106000, high=0x108000)),
            ('adjacent-before-root', dict(root=0x102000, copy_first=0x100000, high=0x108000)),
            ('root-upper-edge', dict(root=0x5d9000, copy_first=0x100000, high=0x5df000)),
            ('copy-upper-edge', dict(root=0x100000, copy_first=0x5dd000, high=0x5df000)),
        ):
            self.check('positive/' + name, fixture(**args), True)

    def test_reject_pre_retirement_and_wrong_parent_mapping(self):
        original = fixture()
        for value, label in ((0x600083, 'obsolete-identity-huge'),
                              (0x202007, 'wrong-table-offset'),
                              (0x204007, 'other-table-offset')):
            self.check('parent/' + label, replace_root(original, 1, changed(original[1], 3, value)),
                       False, 'copy-parent')
        for slot in range(16, 21):
            old_leaf = (0xc03000 + (slot - 16) * 4096) | NX | 3
            roots = replace_root(original, 2, changed(original[2], slot, old_leaf))
            result = self.check(f'retired-loader/{slot}', roots, False, 'retired-loader-alias')
            self.assertEqual(result['mismatch']['expected'], 0)
            self.assertEqual(result['mismatch']['ignored_bits'], 0)

    def test_every_directory_mapping(self):
        original = fixture()
        for slot in range(512):
            value = word(original[1], slot) ^ (4096 if slot == 3 else 2097152)
            result = self.check(f'directory-address/{slot}',
                replace_root(original, 1, changed(original[1], slot, value)), False,
                'copy-parent' if slot == 3 else 'identity-huge-leaf')
            self.assertEqual(result['mismatch']['slot'], slot)

    def test_present_copy_mapping_and_permissions(self):
        original = fixture()
        for slot in (0, 1, 511):
            for bit in (1, 2, 4, 0x80, 0x100, 0x200, NX, 4096):
                value = word(original[2], slot) ^ bit
                self.check(f'copy-flags-or-frame/{slot}/{bit}',
                    replace_root(original, 2, changed(original[2], slot, value)), False,
                    'supervisor-leaf' if slot == 511 else 'copy-leaf')
        # The two copy leaves must describe different consecutive pages.
        self.check('copy-duplicate-frame', replace_root(original, 2,
            changed(original[2], 1, word(original[2], 0))), False, 'copy-leaf')
        self.check('copy-reversed-first', replace_root(original, 2,
            changed(original[2], 0, word(original[2], 1))), False, 'copy-leaf')

    def test_directory_permissions_and_nonleaf_dirty(self):
        original = fixture()
        for bit in (1, 2, 4, 0x40, 0x80, 0x100, 0x200, NX):
            value = word(original[1], 3) ^ bit
            result = self.check(f'parent-permission/{bit}',
                replace_root(original, 1, changed(original[1], 3, value)), False, 'copy-parent')
            self.assertEqual(result['mismatch']['ignored_bits'], 0x20)
        for slot in (0, 1, 2, 4, 511):
            for bit in (1, 2, 4, 0x80, 0x100, 0x200, NX):
                value = word(original[1], slot) ^ bit
                self.check(f'huge-permission/{slot}/{bit}',
                    replace_root(original, 1, changed(original[1], slot, value)),
                    False, 'identity-huge-leaf')

    def test_every_empty_copy_entry_rejects_accessed_or_dirty(self):
        original = fixture()
        empty = [slot for slot in range(512) if slot not in (0, 1, 511)]
        self.assertEqual(len(empty), 509)
        for slot in empty:
            for bits in (0x20, 0x40, 0x60):
                result = self.check(f'empty-hardware-bits/{slot}/{bits}',
                    replace_root(original, 2, changed(original[2], slot, bits)), False,
                    'retired-loader-alias' if 16 <= slot <= 20 else 'empty-copy-entry')
                self.assertEqual(result['mismatch']['ignored_bits'], 0)
        for slot in (2, 15, 21, 510):
            for value in (1, 0x80, 0x100, NX):
                self.check(f'empty-other-bit/{slot}/{value}',
                    replace_root(original, 2, changed(original[2], slot, value)), False, 'empty-copy-entry')

    def test_header_scalar_shape_and_range_rejections(self):
        original = fixture()
        edits = (
            (0, 0, 'header-phase'), (0, (1 << 32) | 3, 'header-phase'),
            (1, 0, 'header-protected-range'), (1, 0x100001, 'header-protected-range'),
            (2, 0x100000, 'header-protected-range'), (2, 0x358001, 'header-protected-range'),
            (2, 0x5e0000, 'header-protected-range'), (2, MAX, 'header-protected-range'),
            (3, 0, 'root-extent'), (3, 0x200001, 'root-extent'),
            (3, 0x357000, 'root-extent'), (3, MAX - 4095, 'root-extent'),
            (4, 1, 'header-reserved'), (5, 1 << 63, 'header-reserved'),
            (6, MAX, 'header-reserved'), (7, 0, 'copy-extent'),
            (7, 0x240001, 'copy-extent'), (7, 0x357000, 'copy-extent'),
            (7, MAX - 4095, 'copy-extent'), (7, 0x200000, 'root-copy-overlap'),
            (7, 0x205000, 'root-copy-overlap'), (7, 0x1ff000, 'root-copy-overlap'),
        )
        for slot, value, reason in edits:
            self.check(f'header/{slot}/{value}',
                replace_root(original, 0, changed(original[0], slot, value)), False, reason)
        for root, size in enumerate((64, 4096, 4096)):
            for length in (0, size - 1, size + 1):
                raw = (original[root] + b'\xa5')[:length]
                self.check(f'shape/{root}/{length}', replace_root(original, root, raw), False, 'root-length')

    def test_immutable_snapshots_only(self):
        original = fixture()
        for root in range(3):
            for kind, invalid in (('numeric-address', 0x200000),
                                  ('mutable-bytes', bytearray(original[root])),
                                  ('memory-view', memoryview(original[root]))):
                roots = replace_root(original, root, invalid)
                with self.assertRaises(TypeError):
                    model.reference(*roots)
                OBSERVATIONS.append(dict(id=f'type/{root}/{kind}', type_refusal=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    source = model.source_binding()
    OBSERVATIONS.clear()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CopyGeometryValueModelTest)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    ids = [row['id'] for row in OBSERVATIONS]
    if len(ids) != len(set(ids)):
        raise AssertionError('duplicate pure-data case id')
    accepted = sum(row.get('accepted') is True for row in OBSERVATIONS)
    rejected = sum(row.get('accepted') is False for row in OBSERVATIONS)
    rejected_types = sum(row.get('type_refusal') is True for row in OBSERVATIONS)
    report = dict(schema='heptakernel.prepared-brk-copy-geometry-value-model.v1',
        status='VALUE_MODEL_PASS' if result.wasSuccessful() else 'FAIL', source_binding=source,
        model_revision=2, correction=dict(copy_pt_slot=511, required_frame=0x7ff000,
            rejected_previous_frame=0x800000,
            pinned_producer_literal=source['producer_supervisor_entry_literal'],
            previous_revision_not_accepted=True),
        methods=result.testsRun, accepted_value_cases=accepted, rejected_value_cases=rejected,
        rejected_nonbyte_inputs=rejected_types, cases=OBSERVATIONS,
        model_sources={path.name: dict(path=str(path), bytes=len(path.read_bytes()),
            sha256=hashlib.sha256(path.read_bytes()).hexdigest()) for path in
            (Path(model.__file__).resolve(), Path(__file__).resolve())},
        subject_native_calls=0, compiler_executions=0, guest_executions=0, bare_address_reads=0,
        page_table_mutations=0, source_instruction_evaluations=0, full_publisher_admission_proved=False,
        protected_header_authentication_proved=False, retirement_execution_proved=False,
        full_linux_acceptance='HOLD')
    if args.output:
        if args.output.exists(): raise FileExistsError(args.output)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'methods', 'accepted_value_cases',
        'rejected_value_cases', 'rejected_nonbyte_inputs', 'subject_native_calls', 'guest_executions')}))
    if not result.wasSuccessful(): raise SystemExit(1)


if __name__ == '__main__':
    main()
