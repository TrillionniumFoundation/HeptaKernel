#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Model laws for ordinary checked hlist ownership."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_hlist_v1_cases as m

class HlistModelTests(unittest.TestCase):
    def test_add_delete_inverse_and_padding(self):
        original = m.arena(128, lists=((0, (32, 48, 64)),))
        result, inserted = m.reference("add_head", original, 128, (80, 0))
        self.assertEqual(result, 0)
        self.assertEqual(m.sequence(inserted, 128, 0), [80, 32, 48, 64])
        result, removed = m.reference("del_init", inserted, 128, (80, 0))
        self.assertEqual((result, removed), (0, original))
        self.assertEqual(inserted[8:16], original[8:16])
        self.assertEqual(inserted[24:32], original[24:32])

    def test_move_changes_owner_and_is_reversible(self):
        original = m.arena(128, lists=((0, (32, 48, 64)),))
        result, moved = m.reference("move_list", original, 128, (0, 16))
        self.assertEqual(result, 0)
        self.assertEqual(m.sequence(moved, 128, 0), [])
        self.assertEqual(m.sequence(moved, 128, 16), [32, 48, 64])
        self.assertEqual(m.word(moved, 40), 17)
        result, restored = m.reference("move_list", moved, 128, (16, 0))
        self.assertEqual((result, restored), (0, original))

    def test_refusals_and_predicates(self):
        original = m.arena(128, lists=((0, (32, 48, 64)),))
        for op, args in (("del_init", (48, 16)), ("move_list", (0, 64)),
                         ("add_head", (32, 0)), ("move_list", (0, 0))):
            self.assertEqual(m.reference(op, original, 128, args), (m.INVALID, original))
        corrupt = bytearray(original)
        m.put(corrupt, 72, m.MASK)
        bad = bytes(corrupt)
        self.assertEqual(m.reference("del_init", bad, 128, (80, 0)), (m.INVALID, bad))
        self.assertEqual(m.reference("empty", bad, 128, (0,)), (0, bad))

    def test_complete_cases_have_no_write_on_refusal(self):
        seen = set()
        count = 0
        for item in m.cases():
            seen.add(item["op"])
            if item["result"] == m.INVALID or item["op"] in ("empty", "unhashed"):
                self.assertEqual(item["arena"], item["after"], item["group"])
            self.assertEqual(len(item["arena"]), len(item["after"]))
            count += 1
        self.assertEqual(seen, set(m.OPS))
        self.assertGreater(count, 8000)

if __name__ == "__main__":
    unittest.main()
