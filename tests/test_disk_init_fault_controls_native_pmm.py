#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic controls for PMM saved observations; these execute no native code."""
import ast
import copy
import gzip
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_native_pmm_trace as trace
import disk_init_fault_controls_native_pmm_support as support
import test_disk_init_pmm as pmm
import test_disk_init_user_memory_claim as claim

REFUSAL = (ValueError, AssertionError)


class ModelFixture:
    """Generate synthetic transport fixtures with pure models and byte buffers."""
    def __init__(self, observer):
        self.observer = observer
        self.live = {}
        self.next_address = 0x10000
        self.rows = []
        self.pool = None

    def buffer(self, raw, marker):
        result = trace.SavedBuffer(raw, self.next_address)
        self.live[result.address] = result
        self.next_address += 0x10000
        return result

    def write(self, line):
        self.rows.append(json.loads(line))

    def initialize(self, *arguments):
        buffers = [self.live[address] for address in arguments[::2]]
        before = [item.read() for item in buffers]
        model = getattr(self.observer, 'pmm_reference', self.observer.reference)
        expected = model.model(*before)
        self.pool = expected
        after = [before[0], expected['work'] if expected['work'] is not None else before[1], expected['metadata']]
        for item, raw in zip(buffers, after, strict=True):
            item.data = raw
        return expected['status']

    def allocate(self, *arguments):
        buffers = [self.live[address] for address in arguments[::2]]
        request, reply, state = buffers
        length = arguments[5]
        status, after, current = self.observer.allocator_model.model(request.read(), reply.length, state.read()[:length])
        reply.data = after
        state.data = current + state.read()[length:]
        return status

    def claim(self, *arguments):
        pool, metadata, work = [self.live[address] for address in arguments[::2]]
        expected = self.observer.reference.reference(self.pool, initial_work=work.read(), initial_metadata=metadata.read())
        metadata.data, work.data = expected['metadata'], expected['work']
        return expected['status']


def synthetic(kind, *, lifecycle=True, boot=None):
    observer = pmm if kind == 'pmm' else claim
    fixture = ModelFixture(observer)
    copied, _, _ = trace.copied_observer(kind, observer, fixture)
    model = pmm.reference
    boot = model.boot_fixture() if boot is None else boot
    if kind == 'pmm':
        roots, expected, result = copied.invoke(fixture.initialize, 'synthetic', boot, bytes(12288), bytes(4096), fixture)
    else:
        pool, metadata, expected_pool, pool_row = copied.admit_pool(fixture.initialize, 'synthetic', boot, 0, fixture)
        expected = claim.reference.reference(expected_pool)
        roots, result = copied.claim(fixture.claim, 'synthetic', pool, metadata, bytes(12288), expected, fixture)
    if lifecycle:
        copied.lifetime(fixture.allocate, 'synthetic', roots, expected, fixture)
    return fixture.rows, boot


def replay(kind, rows, boot, *, lifecycle=True):
    observer = pmm if kind == 'pmm' else claim
    saved = trace.RetainedTrace(rows)
    copied, _, _ = trace.copied_observer(kind, observer, saved)
    if kind == 'pmm':
        roots, expected, result = copied.invoke(saved.function('coordinator'), 'synthetic', boot, bytes(12288), bytes(4096), saved)
    else:
        pool, metadata, expected_pool, pool_row = copied.admit_pool(saved.function('pool'), 'synthetic', boot, 0, saved)
        expected = claim.reference.reference(expected_pool)
        roots, result = copied.claim(saved.function('claim'), 'synthetic', pool, metadata, bytes(12288), expected, saved)
    if lifecycle:
        copied.lifetime(saved.function('lifetime'), 'synthetic', roots, expected, saved)
    saved.finish()
    return saved, result


class NativePMMSavedControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = {kind: synthetic(kind) for kind in ('pmm', 'claim')}

    def test_exact_original_sources_loops_totals_and_functions(self):
        for kind, observer in (('pmm', pmm), ('claim', claim)):
            original = Path(observer.__file__).read_bytes()
            source, contract = trace.observer_sources(kind, original)
            ast.parse(source)
            self.assertTrue(contract['complete_original_loop_ast_preserved'])
            self.assertTrue(contract['complete_original_totals_ast_preserved'])
            self.assertFalse(contract['original_module_globals_changed'])
            self.assertFalse(contract['native_functions_executed'])
            self.assertIn('lifetime', contract['unchanged_functions'])
            with self.assertRaises(ValueError):
                trace.observer_sources(kind, original + b'\n')

    def test_original_module_globals_are_unchanged(self):
        for kind, observer in (('pmm', pmm), ('claim', claim)):
            before = {key: id(value) for key, value in vars(observer).items()}
            rows, boot = self.fixtures[kind]
            replay(kind, rows, boot)
            self.assertEqual(before, {key: id(value) for key, value in vars(observer).items()})

    def test_full_fixture_roots_and_allocation_release_reuse(self):
        for kind, (rows, boot) in self.fixtures.items():
            saved, result = replay(kind, rows, boot)
            self.assertEqual(saved.consumed, len(rows))
            self.assertEqual(result['status'], 0)
            self.assertGreater(saved.counts['lifetime'], 10)

    def test_every_saved_complete_root_corruption_is_refused(self):
        for kind, (original, boot) in self.fixtures.items():
            for ordinal, record in enumerate(original):
                if 'after' not in record:
                    continue
                for root in range(3):
                    rows = copy.deepcopy(original)
                    raw = bytearray.fromhex(rows[ordinal]['after'][root]); raw[-1] ^= 1
                    rows[ordinal]['after'][root] = raw.hex()
                    with self.assertRaises(REFUSAL):
                        replay(kind, rows, boot)

    def test_lifetime_request_reply_full_metadata_and_state_identity(self):
        for kind, (original, boot) in self.fixtures.items():
            ordinal = next(i for i, row in enumerate(original) if row['kind'] == 'lifetime')
            for key in ('request', 'reply', 'metadata_before', 'metadata_after'):
                rows = copy.deepcopy(original)
                raw = bytearray.fromhex(rows[ordinal][key]); raw[-1] ^= 1
                rows[ordinal][key] = raw.hex()
                with self.assertRaises(REFUSAL):
                    replay(kind, rows, boot)
            rows = copy.deepcopy(original); rows[ordinal]['exact_state_bytes'] += 1
            with self.assertRaises(REFUSAL):
                replay(kind, rows, boot)
            if kind == 'pmm':
                rows = copy.deepcopy(original); rows[ordinal]['state_address'] += 0x10000
                with self.assertRaises(REFUSAL):
                    replay(kind, rows, boot)

    def test_claim_retained_pool_work_and_held_page_inventory(self):
        original, boot = self.fixtures['claim']
        ordinal = next(i for i, row in enumerate(original) if row['kind'] == 'lifetime')
        for key in ('pool', 'claim_work'):
            rows = copy.deepcopy(original)
            raw = bytearray.fromhex(rows[ordinal][key]); raw[-1] ^= 1
            rows[ordinal][key] = raw.hex()
            with self.assertRaises(REFUSAL):
                replay('claim', rows, boot)
        rows = copy.deepcopy(original); rows[ordinal]['claimed_pages'][-1] += 4096
        with self.assertRaises(REFUSAL):
            replay('claim', rows, boot)

    def test_reordered_duplicate_missing_and_truncated_records(self):
        for kind, (rows, boot) in self.fixtures.items():
            for changed in (rows[:-1], rows + rows[-1:], rows[1:] + rows[:1], rows[:2] + rows[1:]):
                with self.assertRaises(REFUSAL):
                    replay(kind, changed, boot)
        with self.assertRaises(ValueError):
            list(trace.records([b'{"kind":"coordinator"}']))

    def test_labels_expected_status_and_numeric_types_are_bound(self):
        for kind, (original, boot) in self.fixtures.items():
            for key, value in (('label', 'other'), ('status', False), ('status', -1),
                               ('expected_status', False), ('expected_status', 1.0)):
                rows = copy.deepcopy(original); rows[0][key] = value
                with self.assertRaises(REFUSAL):
                    replay(kind, rows, boot)
            for changed in (True, -1, (1 << 64) - 32, original[0]['addresses'][1]):
                rows = copy.deepcopy(original); rows[0]['addresses'][0] = changed
                with self.assertRaises(REFUSAL):
                    replay(kind, rows, boot)

    def test_root_preimages_lengths_and_guarded_allocation_geometry(self):
        original, boot = self.fixtures['pmm']
        for mode in ('before', 'short-after', 'extra-root', 'guard-overlap'):
            rows = copy.deepcopy(original)
            if mode == 'before':
                rows[0]['before'][0] = 'ff' + rows[0]['before'][0][2:]
            elif mode == 'short-after':
                rows[0]['after'][2] = rows[0]['after'][2][2:]
            elif mode == 'extra-root':
                rows[0]['after'].append('')
            else:
                rows[0]['addresses'][1] = rows[0]['addresses'][0] + len(boot) + 32
            with self.assertRaises(REFUSAL):
                replay('pmm', rows, boot)

    def test_original_partial_refusal_scratch_scope_is_preserved(self):
        match = next((row for row in pmm.cases() if pmm.reference.model(*row[1:])['work'] is None), None)
        self.assertIsNotNone(match)
        label, boot, work, metadata = match
        expected = pmm.reference.model(boot, work, metadata)
        row = dict(kind='coordinator', label=label, status=expected['status'], expected_status=expected['status'],
            addresses=[0x10000, 0x20000, 0x30000], before=[raw.hex() for raw in (boot, work, metadata)],
            after=[raw.hex() for raw in (boot, work, expected['metadata'])])
        def check(record):
            saved = trace.RetainedTrace([record]); copied, _, _ = trace.copied_observer('pmm', pmm, saved)
            result = copied.invoke(saved.function('coordinator'), label, boot, work, metadata, saved)[2]
            saved.finish(); return result
        self.assertFalse(check(row)['complete_work_compared'])
        permitted = copy.deepcopy(row); raw = bytearray.fromhex(permitted['after'][1]); raw[128] ^= 1
        permitted['after'][1] = raw.hex()
        self.assertFalse(check(permitted)['complete_work_compared'])
        forbidden = copy.deepcopy(row); raw = bytearray.fromhex(forbidden['after'][1]); raw[4304] ^= 1
        forbidden['after'][1] = raw.hex()
        with self.assertRaises(REFUSAL):
            check(forbidden)

    def test_claim_capacity_refusal_retains_complete_roots(self):
        boot = pmm.reference.boot_fixture([(pmm.LOW, pmm.PAGE, 1, 1)])
        rows, _ = synthetic('claim', lifecycle=False, boot=boot)
        saved, result = replay('claim', rows, boot, lifecycle=False)
        self.assertEqual(result['signed_status'], -12)
        self.assertEqual(rows[-1]['before'], rows[-1]['after'])
        for index in range(3):
            changed = copy.deepcopy(rows); raw = bytearray.fromhex(changed[-1]['after'][index]); raw[0] ^= 1
            changed[-1]['after'][index] = raw.hex()
            with self.assertRaises(REFUSAL):
                replay('claim', changed, boot, lifecycle=False)

    def test_catalogs_and_original_target_recipes_are_not_subsets(self):
        pmm_cases = list(pmm.cases()); pools = list(claim.pool_cases())
        self.assertEqual(len(pmm_cases), len({row[0] for row in pmm_cases}))
        self.assertEqual(len(pools), len({row[0] for row in pools}))
        self.assertGreater(len(pmm_cases), 100)
        self.assertGreater(len(pools), 64)
        for row in support.CONSUMERS:
            self.assertEqual(support.recipe(ROOT, row)['prerequisites'], ['disk-init-runtime'])

    def test_typed_json_equality_does_not_promote_boolean_or_float_counts(self):
        self.assertFalse(trace.same_json({'calls': 0}, {'calls': False}))
        self.assertFalse(trace.same_json({'calls': 1}, {'calls': 1.0}))
        self.assertTrue(trace.same_json({'left': 1, 'right': 2}, {'right': 2, 'left': 1}))


if __name__ == '__main__':
    unittest.main()
