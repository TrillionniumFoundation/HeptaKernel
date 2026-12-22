#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline contract checks for PIT behavior and complete trace replay.

These tests execute Python models and readers only. Actual HIA execution is the
explicit native_default_task_authority_pit_v2.py command.
"""
from __future__ import annotations
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import default_task_authority_pit_v2_build_support as native
import default_task_authority_pit_v2_cases as cases
import default_task_authority_pit_v2_oracle as oracle
import native_default_task_authority_pit_v2 as host

SEED = bytes(range(32))


class PitContract(unittest.TestCase):
    def setUp(self):
        self.authority = cases.prior.modeled_state(SEED)
        self.frame = cases.raw_for(self.authority, SEED, 'unit-frame')
        self.hardware = cases.hardware(self.authority)

    def predict(self, *, frame=None, hardware=None, authority=None, lengths=None):
        return oracle.predict('pit_capture', (self.frame if frame is None else frame,
            self.hardware if hardware is None else hardware,
            self.authority if authority is None else authority), lengths)

    def test_author_preserves_every_original_function(self):
        result = native.source_binding()
        self.assertTrue(result)
        original = native.original.SOURCE.read_bytes()
        derived = native.SOURCE.read_bytes()
        import re
        functions = lambda source: dict(re.findall(rb'^(fn ([A-Za-z_0-9]+)\([\s\S]*?^end)$', source, re.M))
        old = {name: body for body, name in functions(original).items()}
        new = {name: body for body, name in functions(derived).items()}
        self.assertEqual(len(old), 36)
        self.assertEqual(len(new), 38)
        for name, body in old.items():
            self.assertEqual(body, new[name], name)

    def test_switch_saves_all_gprs_and_only_current_frame(self):
        result, after, info = self.predict()
        self.assertEqual(result, 1)
        self.assertTrue(info['pit_switch'])
        a = after[2]
        self.assertEqual(a[320:480], self.frame)
        self.assertEqual(a[480:640], self.authority[480:640])
        self.assertEqual(a[640:], self.authority[640:])
        self.assertEqual(tuple(oracle.word(a, at) for at in (16, 24, 32, 56, 232, 296)), (2, 1, 3, 1, 2, 1))
        self.assertNotEqual(oracle.word(self.frame, 32), oracle.word(self.frame, 136))
        self.assertNotEqual(oracle.word(self.frame, 96), oracle.word(self.frame, 120))

    def test_irq_return_values_are_slots(self):
        child = cases.prior.modeled_state(SEED, slot=1)
        result, after, _ = self.predict(frame=cases.raw_for(child, SEED, 'child'),
                                       hardware=cases.hardware(child), authority=child)
        self.assertEqual(result, 0)
        self.assertEqual(oracle.word(after[2], 24), 0)

    def test_waiting_parent_does_not_become_runnable(self):
        child = cases.prior.modeled_state(SEED, slot=1, armed=True)
        result, after, info = self.predict(frame=cases.raw_for(child, SEED, 'blocked'),
                                          hardware=cases.hardware(child), authority=child)
        self.assertEqual(result, 1)
        self.assertFalse(info['pit_switch'])
        self.assertEqual(oracle.word(after[2], 232), 3)
        self.assertEqual(after[2][320:480], child[320:480])
        self.assertEqual(after[2][40:56], child[40:56])

    def test_reaped_child_never_runs(self):
        parent = cases.prior.modeled_state(SEED, slot=1, phase='reaped')
        result, after, info = self.predict(frame=cases.raw_for(parent, SEED, 'reaped'),
                                          hardware=cases.hardware(parent), authority=parent)
        self.assertEqual(result, 0)
        self.assertEqual(oracle.word(after[2], 296), 5)
        self.assertEqual(oracle.word(after[2], 32), 1)
        self.assertFalse(info['pit_switch'])

    def test_direct_callback_geometry_is_distinct_from_syscall(self):
        top = oracle.word(self.authority, 1336)
        self.assertEqual(oracle.word(self.hardware, 72), top - 160)
        self.assertEqual(oracle.word(self.hardware, 80), top - 168)
        for h in (cases.prior.hardware(self.authority), oracle.change(self.hardware, 80, top - 224),
                  oracle.change(self.hardware, 80, top - 160)):
            result, after, _ = self.predict(hardware=h)
            self.assertEqual(result, -5 & oracle.MASK)
            self.assertEqual(after, (self.frame, h, self.authority))

    def test_overflow_preserves_every_byte_and_precedes_hardware(self):
        a = oracle.change(self.authority, 16, oracle.MASK)
        before = (bytes(160), bytes(112), a)
        result, after, _ = oracle.predict('pit_capture', before)
        self.assertEqual(result, -75 & oracle.MASK)
        self.assertEqual(after, before)

    def test_each_unsettled_phase_refuses_before_capture(self):
        for phase in ('captured', 'delegated', 'exiting', 'published', 'stopped'):
            a = cases.prior.modeled_state(SEED, slot=1, phase=phase)
            before = (self.frame, self.hardware, a)
            result, after, _ = oracle.predict('pit_capture', before)
            self.assertEqual(result, -5 & oracle.MASK, phase)
            self.assertEqual(after, before, phase)

    def test_shapes_are_checked_before_root_payloads(self):
        for index, size in enumerate(oracle.SIZES['pit_capture']):
            lengths = list(oracle.SIZES['pit_capture'])
            lengths[index] = size - 1
            before = (bytes(160), bytes(112), bytes(1408))
            result, after, _ = oracle.predict('pit_capture', before, lengths)
            self.assertEqual(result, -22 & oracle.MASK)
            self.assertEqual(after, before)

    def test_arbitrary_irq_rcx_r11_and_unaligned_rsp_are_preserved(self):
        for rsp in (oracle.STACK_TOP - 4095, oracle.STACK_TOP - 17, oracle.STACK_TOP - 1):
            f = oracle.change(oracle.change(oracle.change(self.frame, 144, rsp), 96, oracle.MASK), 32, 0)
            result, after, _ = self.predict(frame=f)
            self.assertEqual(result, 1)
            self.assertEqual(after[2][320:480], f)

    def test_kernel_if_df_and_required_bit(self):
        for flags in (0, 0x202, 0x402, 0x602):
            self.assertEqual(self.predict(hardware=cases.hardware(self.authority, flags=flags))[0], -5 & oracle.MASK)
        for flags in (2, 3, 6, (1 << 63) | 2):
            self.assertEqual(self.predict(hardware=cases.hardware(self.authority, flags=flags))[0], 1)

    def test_campaign_keeps_original_suite_and_sixteen_continuous_histories(self):
        rows, design = cases.campaign(SEED)
        self.assertEqual(design['original_regression_calls'], 7827)
        self.assertEqual(design['planned_calls'], 11779)
        self.assertEqual(design['by_entry']['pit_capture'], 3696)
        self.assertEqual(design['planned_root_reuses'], 3080)
        init = [r for r in rows if r['category'] == 'pit-continuous-history' and r['entry'] == 'init']
        self.assertEqual(len(init), 16)
        self.assertTrue(any(r['entry'] == 'pit_capture' and r['reused'] for r in rows))


class ReplayControls(unittest.TestCase):
    """Rebound trace digests force the reader to check byte semantics as well."""
    def trace(self, output, mutate=None):
        a = cases.prior.modeled_state(SEED)
        suite = cases.Suite(SEED)
        raw = cases.raw_for(a, SEED, 'reader-positive')
        roots, _ = suite.add('reader-positive', 'pit_capture', (raw, cases.hardware(a), a),
                            category='reader-fixture', result=1)
        row = suite.rows[0]
        result, after, info = oracle.predict(row['entry'], row['before'], row['lengths'], bridge=0)
        before = dict(stage='before', index=0, name=row['name'], entry=row['entry'],
            lengths=list(row['lengths']), bridge=0, root_ids=list(row['root_ids']), reused=[],
            payload_addresses=[0x10000, 0x20000, 0x30000],
            guarded_hex=[host.Root.guarded(p).hex() for p in row['before']])
        returned = dict(stage='after', index=0, name=row['name'], result=host.encoded(result),
                        guarded_hex=[host.Root.guarded(p).hex() for p in after])
        events = [before, returned]
        if mutate is not None:
            mutate(events)
        journal = output / 'roots.jsonl.gz'
        with gzip.GzipFile(filename=str(journal), mode='wb', mtime=0) as stream:
            for event in events:
                host.line(stream, event)
        effects = {name: int(bool(info.get(name, False))) for name in
            ('pit_capture', 'pit_switch', 'logical_publication', 'logical_consumption',
             'logical_wake', 'parent_continuation_armed')}
        execution = dict(journal=host.identity(journal), actual_calls=1, allocated_roots=3,
            root_reuses=0, by_entry={'pit_capture': 1}, returns={str(result): 1},
            model_effects_checked=effects, complete_payload_bytes=2 * sum(map(len, row['before'])),
            complete_guard_bytes=2 * 3 * 2 * host.GUARD)
        return suite.rows, execution

    def check(self, mutate=None, error=None):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            rows, execution = self.trace(directory, mutate)
            if error is not None:
                with self.assertRaises(error):
                    host.replay(rows, directory, execution)
            else:
                self.assertEqual(host.replay(rows, directory, execution)['status'], 'PASS')

    def test_positive(self):
        self.check()

    def test_wrong_result(self):
        self.check(lambda events: events[1].update(result=host.encoded(0)), AssertionError)

    def test_wrong_saved_frame(self):
        def corrupt(events):
            data = bytearray.fromhex(events[1]['guarded_hex'][2])
            data[host.GUARD + 320] ^= 1
            events[1]['guarded_hex'][2] = data.hex()
        self.check(corrupt, AssertionError)

    def test_guard_write(self):
        def corrupt(events):
            data = bytearray.fromhex(events[1]['guarded_hex'][2])
            data[-1] ^= 1
            events[1]['guarded_hex'][2] = data.hex()
        self.check(corrupt, AssertionError)

    def test_missing_return(self):
        self.check(lambda events: events.pop(), StopIteration)

    def test_overlapping_allocations(self):
        self.check(lambda events: events[0].update(payload_addresses=[0x10000] * 3), AssertionError)

    def test_wrong_declared_extent(self):
        self.check(lambda events: events[0].update(lengths=[159, 112, 1408]), AssertionError)


if __name__ == '__main__':
    unittest.main()
