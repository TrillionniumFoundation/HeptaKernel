#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/oracle routing regressions: no HIA load, syscall, or guest execution.

The production native differential harness separately exercises these alias
numbers against the original and candidate objects. These tests only check
the independently declared routing, frame preservation and pinned reference.
"""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests')]
import disk_init_wait4_nochild_oracle as oracle
import test_disk_init_wait4_nochild_linux_reference as reference

HIGHS = (0, 1 << 32, 1 << 63, 0xffffffff00000000, 0x13579bdf00000000)
ALIASES = (0x4000003d, 0x8000003d, 0xffffff3d, 0xffffffff)


class Wait4Routing(unittest.TestCase):
    def test_complete_pinned_linux_source_matches_the_repository_lock(self):
        bound = reference.source_binding()
        row = bound['tests/linux_reference/wait4_nochild_locked/kernel/exit.c']
        self.assertEqual((row['bytes'], row['sha256']), (51385, reference.DIGEST))

    def test_x32_and_negative_aliases_are_delegated_without_mutation(self):
        for high in HIGHS:
            for number in ALIASES:
                before = oracle.roots(number=high | number, pid=0x80000000, options=4,
                                      status=oracle.MASK64, rusage=oracle.MASK64)
                result, after, info = oracle.prediction(before)
                self.assertIsNone(result)
                self.assertEqual(after, before)
                self.assertTrue(info['delegated'])
                self.assertFalse(info['linux_return_present'])

    def test_delegated_aliases_do_not_enter_wait4_process_or_capture_checks(self):
        for high in HIGHS:
            for number in ALIASES:
                before = oracle.roots(number=high | number, pid=0x80000000, options=4)
                before = (oracle.changed(before[0], 128, 0), before[1],
                          oracle.changed(before[2], 79280, 1))
                result, after, info = oracle.prediction(before)
                self.assertIsNone(result)
                self.assertEqual(after, before)
                self.assertTrue(info['delegated'])

    def test_shape_refusal_precedes_even_negative_alias_delegation(self):
        for number in ALIASES:
            before = oracle.roots(number=0xffffffff00000000 | number)
            for index, extent in enumerate(oracle.SIZES):
                for delta in (-1, 1):
                    lengths = list(oracle.SIZES)
                    lengths[index] = extent + delta
                    result, after, info = oracle.prediction(before, lengths)
                    self.assertEqual((result, after), (1, before))
                    self.assertFalse(info['delegated'] or info['linux_return_present'])

    def test_neighboring_numbers_are_never_intercepted_as_wait4(self):
        for high in HIGHS:
            for number in (60, 62, 0x3d00, 0x13d, 0x3d0000):
                before = oracle.roots(number=high | number)
                result, after, info = oracle.prediction(before)
                self.assertIsNone(result)
                self.assertEqual(after, before)
                self.assertTrue(info['delegated'])

    def test_wait4_preserves_full_entry_number_in_the_saved_capture(self):
        for high in HIGHS:
            before = oracle.roots(number=high | 61, status=oracle.MASK64, rusage=oracle.MASK64)
            result, after, info = oracle.prediction(before)
            self.assertEqual(result, 0)
            self.assertEqual(info['linux_result'], -10)
            self.assertEqual(oracle.u64(after[2], 79136), high | 61)
            self.assertEqual(after[0][112:120], oracle.words(-10))
            self.assertEqual(after[0][:112] + after[0][120:], before[0][:112] + before[0][120:])
            self.assertEqual(after[1], before[1])

    def test_reference_design_separates_x32_feature_from_native_wait4(self):
        rows = reference.cases()
        self.assertEqual(len(rows), 2276)
        aliases = [row for row in rows if row['category'] != 'native-wait4']
        self.assertEqual(len(aliases), 20)
        self.assertTrue(all(row['registers']['rax'] & 0xffffffff != 61 for row in aliases))
        self.assertEqual({row['category'] for row in aliases},
                         {'x32-wait4-feature', 'negative-syscall-number'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
