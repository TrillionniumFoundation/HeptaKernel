#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic saved-observation controls; no native owner is executed here."""
import copy
import json
from pathlib import Path
import random
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_user_boot_trace as trace
import disk_init_fault_controls_user_boot_support as support
import test_disk_init_user_paging as paging
import test_disk_init_user_context as context

REFUSAL = (ValueError, AssertionError)


def saved(kind, label, before, after, status, lengths=None):
    ranges = sorted([[base, base + len(raw) + 64] for base, raw in zip((0x30000, 0x10000, 0x20000), before)])
    keys = ('root_lengths', 'inputs_sha256', 'outputs_sha256') if kind == 'paging' else ('lengths', 'input_sha256', 'output_sha256')
    return dict(label=label, status=status, **{keys[0]: list(map(len, before)) if lengths is None else lengths,
        keys[1]: [trace.sha(value) for value in before], keys[2]: [trace.sha(value) for value in after]},
        before_hex=[value.hex() for value in before], after_hex=[value.hex() for value in after], allocation_ranges=ranges)


def fixture(kind, *, refusal=False, shape=False):
    if kind == 'paging':
        layout = [0x200000, 0x208000, *[paging.POOL_START + 8192 * i for i in range(6)]]
        request, tables, receipt = paging.request_for(layout), paging.bootstrap(layout[0]), bytes(32)
        if refusal:
            changed = bytearray(tables); changed[8] = 1; tables = bytes(changed)
        before = (request, tables, receipt)
        status = 1 if shape else 3 if refusal else 0
        lengths = [0, 24576, 32] if shape else list(map(len, before))
        after = before if status else (request, *paging.published(request, tables))
    else:
        before = (context.request() + bytes(8) if shape else context.request(), context.startup(), bytes(192))
        if refusal:
            before = (context.altered_word(before[0], 0, 1), before[1], before[2])
        status, *after = context.expected(*before)
        lengths = list(map(len, before))
    return saved(kind, 'synthetic', before, after, status, lengths), before, status, lengths


def check(kind, row, before, status, lengths, *, trailing=()):
    observer = paging if kind == 'paging' else context
    session = trace.SavedCalls(kind, [row, *trailing])
    copied, _, _ = trace.copied(kind, observer, session)
    report = trace.empty_report()
    call = copied.original_call(session.function, session, report)
    if kind == 'paging':
        call('synthetic', *before, status=status, lengths=lengths)
    else:
        call('synthetic', *before)
    session.finish()
    return report, session


def catalog(kind):
    observer = paging if kind == 'paging' else context
    copied, _, _ = trace.copied(kind, observer, trace.SavedCalls(kind, []))
    results = []
    if kind == 'paging':
        def call(label, request, tables, receipt=bytes(32), status=0, lengths=None):
            results.append((label, status))
            return (request, *paging.published(request, tables)) if status == 0 else (request, tables, receipt)
    else:
        def call(label, policy=None, records=None, context_value=None):
            policy = context.request() if policy is None else policy
            records = context.startup() if records is None else records
            context_value = bytes(192) if context_value is None else context_value
            wanted = context.expected(policy, records, context_value)
            results.append((label, wanted[0]))
            return wanted
        original_call = call
        def call(label, policy=None, records=None, context=None):
            return original_call(label, policy, records, context)
    copied.original_catalog(call, random.Random(trace.SEEDS[kind]))
    return results


class UserBootControls(unittest.TestCase):
    def test_exact_original_function_loop_and_catalog_derivations(self):
        for kind, observer in (('paging', paging), ('context', context)):
            source = Path(observer.__file__).read_bytes(); generated, contract = trace.sources(kind, source)
            self.assertTrue(contract['complete_trace_loop_ast_preserved'])
            self.assertTrue(contract['complete_case_observer_ast_preserved'])
            self.assertTrue(contract['complete_ordered_catalog_ast_preserved'])
            self.assertFalse(contract['native_functions_executed'])
            with self.assertRaises(ValueError):
                trace.sources(kind, source + b'\n')

    def test_all_original_table_slot_duplicate_pair_and_context_catalogs(self):
        pages, contexts = catalog('paging'), catalog('context')
        self.assertEqual(sum(status == 0 for _, status in pages), 108)
        self.assertEqual({label for label, _ in pages if label.startswith('table-slot-')},
                         {'table-slot-' + str(index) for index in range(3072)})
        self.assertEqual(len([label for label, _ in pages if label.startswith('duplicate-physical-pages-')]), 15)
        self.assertGreater(len(pages), 3500)
        self.assertEqual(len(contexts), 1257)
        self.assertEqual(len([label for label, _ in contexts if label.startswith('nonempty-context-byte-')]), 192)

    def test_acceptance_refusal_and_declared_shape_observations(self):
        for kind in ('paging', 'context'):
            for options in ({}, {'refusal': True}, {'shape': True}):
                row, before, status, lengths = fixture(kind, **options)
                report, saved_calls = check(kind, row, before, status, lengths)
                self.assertEqual(report['native_calls'], 1)
                self.assertEqual(saved_calls.payload_bytes, sum(map(len, before)))

    def test_full_postimage_mutation_with_new_hashes_is_refused(self):
        for kind in ('paging', 'context'):
            original, before, status, lengths = fixture(kind)
            for root in range(3):
                row = copy.deepcopy(original)
                value = bytearray.fromhex(row['after_hex'][root]); value[-1] ^= 1
                row['after_hex'][root] = value.hex()
                row['outputs_sha256' if kind == 'paging' else 'output_sha256'][root] = trace.sha(value)
                with self.assertRaises(REFUSAL):
                    check(kind, row, before, status, lengths)

    def test_all_seventeen_publication_words_and_untouched_slots(self):
        original, before, status, lengths = fixture('paging')
        for index in (*paging.PUBLISHED, 1, 256, 1024, 3071):
            row = copy.deepcopy(original); value = bytearray.fromhex(row['after_hex'][1]); value[index * 8] ^= 0x20
            row['after_hex'][1] = value.hex(); row['outputs_sha256'][1] = trace.sha(value)
            with self.assertRaises(REFUSAL):
                check('paging', row, before, status, lengths)

    def test_refusal_preserves_every_root(self):
        for kind in ('paging', 'context'):
            original, before, status, lengths = fixture(kind, refusal=True)
            for root in range(3):
                row = copy.deepcopy(original); value = bytearray.fromhex(row['after_hex'][root]); value[0] ^= 1
                row['after_hex'][root] = value.hex()
                row['outputs_sha256' if kind == 'paging' else 'output_sha256'][root] = trace.sha(value)
                with self.assertRaises(REFUSAL):
                    check(kind, row, before, status, lengths)

    def test_preimages_labels_extra_fields_and_numeric_types_are_bound(self):
        for kind in ('paging', 'context'):
            original, before, status, lengths = fixture(kind)
            for key, value in (('status', False), ('status', 0.0), ('label', 'other'), ('unobserved', 0)):
                row = copy.deepcopy(original); row[key] = value
                with self.assertRaises(REFUSAL):
                    check(kind, row, before, status, lengths)
            row = copy.deepcopy(original); row['before_hex'][0] = 'ff' + row['before_hex'][0][2:]
            with self.assertRaises(REFUSAL):
                check(kind, row, before, status, lengths)

    def test_guarded_allocation_geometry_without_guard_data_claim(self):
        for kind in ('paging', 'context'):
            original, before, status, lengths = fixture(kind)
            for mode in ('overlap', 'short', 'boolean', 'order', 'missing'):
                row = copy.deepcopy(original)
                if mode == 'overlap':
                    row['allocation_ranges'][1] = row['allocation_ranges'][0]
                elif mode == 'short':
                    row['allocation_ranges'][0][1] -= 1
                elif mode == 'boolean':
                    row['allocation_ranges'][0][0] = True
                elif mode == 'order':
                    row['allocation_ranges'].reverse()
                else:
                    row['allocation_ranges'].pop()
                with self.assertRaises(REFUSAL):
                    check(kind, row, before, status, lengths)
        self.assertFalse(isinstance(trace.Extent(64), (bytes, bytearray)))

    def test_equal_extent_root_roles_do_not_require_unsaved_address_order(self):
        row, before, status, lengths = fixture('context', shape=True)
        self.assertEqual(len(before[0]), len(before[1]))
        self.assertEqual(check('context', row, before, status, lengths)[0]['refusal_calls'], 1)

    def test_extra_missing_and_truncated_records_are_refused(self):
        for kind in ('paging', 'context'):
            row, before, status, lengths = fixture(kind)
            with self.assertRaises(ValueError):
                check(kind, row, before, status, lengths, trailing=[row])
            with self.assertRaises(ValueError):
                trace.SavedCalls(kind, []).peek()
        with self.assertRaises(ValueError):
            list(trace.records([b'{"status":0}']))

    def test_original_module_globals_unchanged(self):
        for kind, observer in (('paging', paging), ('context', context)):
            before = {name: id(value) for name, value in vars(observer).items()}
            check(kind, *fixture(kind))
            self.assertEqual(before, {name: id(value) for name, value in vars(observer).items()})

    def test_protected_child_catalog_is_only_parent_predictions_and_exit_statuses(self):
        protection, _ = trace.context_catalogs(context)
        report = dict(protected_native_calls=7, protected_cases=[])
        for label, policy, records, value in protection:
            wanted = context.expected(policy, records, value)
            report['protected_cases'].append(dict(label=label, status=wanted[0], exit_status=0,
                before_hex=[data.hex() for data in (policy, records, value)],
                after_hex=[data.hex() for data in wanted[1:]], exact_root_end_guard_pages=True))
        replay = trace.protected_readback(context, report)
        self.assertFalse(replay['raw_child_postimages_saved'])
        self.assertFalse(replay['guard_page_mechanism_rerun'])
        report['protected_cases'][0]['exit_status'] = 9
        with self.assertRaises(ValueError):
            trace.protected_readback(context, report)

    def test_six_independent_control_effect_hashes_differ_from_original_oracle(self):
        _, controls = trace.context_catalogs(context)
        source = context.support.SOURCE.read_bytes()
        self.assertEqual(len(controls), 6)
        for name, old, new, policy, records in controls:
            self.assertEqual(source.count(old), 1)
            expected = context.expected(policy, records, bytes(192))
            actual = trace.context_mutation_result(context, name, policy, records)
            self.assertNotEqual(actual, (expected[0], expected[3]))
            self.assertEqual(actual[0], 0)
            self.assertEqual(len(actual[1]), 192)

    def test_exact_original_recipes_and_typed_json(self):
        for row in support.CONSUMERS:
            self.assertEqual(support.recipe(ROOT, row)['prerequisites'], ['disk-init-runtime'])
        self.assertFalse(trace.same(0, False))
        self.assertFalse(trace.same(1, 1.0))


if __name__ == '__main__':
    unittest.main()
