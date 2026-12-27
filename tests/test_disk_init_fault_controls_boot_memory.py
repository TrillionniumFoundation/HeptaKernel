#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic boot-memory reader controls; no native owner executes here."""
import copy
import json
from pathlib import Path
import struct
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_boot_memory_trace as trace
import test_disk_boot_memory as original
REFUSED = (ValueError, AssertionError)


def fixture(refusal=False):
    low, extra, work = original.convert(*original.legacy_fixture(kernel_end=0x5df000))
    if refusal:
        work = bytes(8) + work[8:]
    status, receipt, canonical = original.reference(low, extra, work)
    changed = bytearray(work)
    if status == 0:
        changed[32:160] = receipt
        changed[3800:3800 + len(canonical)] = canonical
        changed[6896:6896 + len(canonical)] = canonical
        struct.pack_into('<Q', changed, 11176, 2)
    roots = []
    for index, (before, after) in enumerate(zip((low, extra, work), (low, extra, bytes(changed)))):
        address = 0x10000000 + 0x1000000 * index
        prefix, suffix = bytes([0x50 + index]) * 32, bytes([0x90 + index]) * 32
        roots.append(dict(allocation_address=address, payload_address=address + 32,
            payload_bytes=len(before), allocation_bytes=len(before) + 64,
            before_hex=(prefix + before + suffix).hex(), after_hex=(prefix + after + suffix).hex()))
    return dict(label='synthetic', expected=status, actual=status,
        abi_arguments=[value for root in roots for value in (root['payload_address'], root['payload_bytes'])],
        request_prefix_hex=changed[:32].hex(), receipt_hex=changed[32:160].hex(), roots=roots,
        canonical_bytes=0 if canonical is None else len(canonical)), (low, extra, work)


def check(row, before, trailing=()):
    saved = trace.SavedCalls([row, *trailing])
    oracle, _, _ = trace.copied(original, saved, trace.RecordedNonce('01' * 16))
    result, _ = oracle.invoke(saved.function, 'synthetic', *before)
    saved.write(json.dumps(result, sort_keys=True) + '\n'); saved.finish()
    return saved


def change(row, root, offset, field='after_hex'):
    raw = bytearray.fromhex(row['roots'][root][field]); raw[offset] ^= 1
    row['roots'][root][field] = raw.hex()


class Controls(unittest.TestCase):
    def test_source_and_complete_catalog(self):
        raw = Path(original.__file__).read_bytes(); _, contract = trace.sources(raw)
        self.assertTrue(contract['complete_ordered_catalog_and_receipt_reuse_ast_preserved'])
        with self.assertRaises(ValueError): trace.sources(raw + b'\n')
        nonce = trace.RecordedNonce('ab' * 16)
        oracle, _, _ = trace.copied(original, trace.SavedCalls([]), nonce)
        cases = oracle.cases()
        accepted = sum(oracle.reference(*values)[0] == 0 for _, *values in cases)
        self.assertEqual((len(cases), accepted, len(cases) + accepted, nonce.calls), (82, 23, 105, 1))

    def test_success_and_refusal(self):
        for refused in (False, True):
            row, before = fixture(refused); saved = check(row, before)
            self.assertEqual((saved.consumed, saved.emitted, saved.guard_bytes), (1, 1, 192))
            self.assertEqual(saved.payload_bytes, sum(map(len, before)))

    def test_all_six_raw_guards(self):
        original_row, before = fixture()
        for root in range(3):
            for offset in (0, -1):
                row = copy.deepcopy(original_row); change(row, root, offset)
                with self.assertRaises(REFUSED): check(row, before)

    def test_readonly_receipt_canonical_and_untouched_payload(self):
        original_row, before = fixture()
        for root, offset in ((0, 32 + 0x9000), (2, 32), (2, 64), (2, 32 + 3800),
                             (2, 32 + 6896), (2, 32 + 16000)):
            row = copy.deepcopy(original_row); change(row, root, offset)
            with self.assertRaises(REFUSED): check(row, before)

    def test_original_success_and_partial_refusal_scratch_scope(self):
        row, before = fixture(); change(row, 2, 32 + 160)
        self.assertGreater(check(row, before).scopes['work_scratch_bytes_without_original_value_oracle'], 0)
        row, before = fixture(True); change(row, 2, 32 + 512)
        scope = check(row, before).scopes
        self.assertEqual(scope['work_bytes_with_original_semantic_or_preservation_check'], 160)
        self.assertEqual(scope['work_scratch_bytes_without_original_value_oracle'], 16384 - 160)

    def test_exact_addresses_extents_and_native_arguments(self):
        original_row, before = fixture()
        for key, value in (('payload_address', 0x10000000), ('allocation_address', False),
                           ('payload_bytes', 0), ('allocation_bytes', 0), ('unobserved', 0)):
            row = copy.deepcopy(original_row); row['roots'][0][key] = value
            with self.assertRaises(REFUSED): check(row, before)
        row = copy.deepcopy(original_row); row['abi_arguments'][0] += 1
        with self.assertRaises(REFUSED): check(row, before)
        row = copy.deepcopy(original_row)
        row['roots'][1]['allocation_address'] = row['roots'][0]['allocation_address']
        row['roots'][1]['payload_address'] = row['roots'][0]['payload_address']
        row['abi_arguments'][2] = row['abi_arguments'][0]
        with self.assertRaises(REFUSED): check(row, before)

    def test_complete_case_metadata_types_and_preimages(self):
        original_row, before = fixture()
        for key, value in (('actual', False), ('actual', 0.0), ('expected', False),
                           ('canonical_bytes', False), ('label', 'different'), ('unobserved', 0)):
            row = copy.deepcopy(original_row); row[key] = value
            with self.assertRaises(REFUSED): check(row, before)
        row = copy.deepcopy(original_row); change(row, 0, 32 + 0x9000, 'before_hex')
        with self.assertRaises(REFUSED): check(row, before)

    def test_metadata_span_is_bounded_before_original_scratch_allocation(self):
        row, before = fixture(); raw = bytearray.fromhex(row['roots'][2]['after_hex'])
        struct.pack_into('<Q', raw, 32 + 11176, (1 << 64) - 1)
        row['roots'][2]['after_hex'] = raw.hex()
        with self.assertRaises(ValueError): check(row, before)

    def test_extra_missing_and_truncated_observations(self):
        row, before = fixture()
        with self.assertRaises(ValueError): check(row, before, [row])
        with self.assertRaises(ValueError): trace.SavedCalls([]).peek()
        with self.assertRaises(ValueError): list(trace.records([b'{"actual":0}']))
        with self.assertRaises(ValueError): list(trace.records([b'{"actual":0,"actual":0}\n']))

    def test_nonce_grammar_and_single_original_use(self):
        nonce = trace.RecordedNonce('ab' * 16); self.assertEqual(nonce.token_hex(16), 'ab' * 16)
        with self.assertRaises(ValueError): nonce.token_hex(16)
        for value in ('a' * 31, 'AB' * 16, 'gh' * 16):
            with self.assertRaises(ValueError): trace.RecordedNonce(value)

    def test_original_module_globals_are_unchanged(self):
        before = {name: id(value) for name, value in vars(original).items()}
        check(*fixture())
        self.assertEqual(before, {name: id(value) for name, value in vars(original).items()})


if __name__ == '__main__':
    unittest.main()
