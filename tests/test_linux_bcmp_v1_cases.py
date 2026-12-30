#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check independent generic bcmp semantics and declared test geometry."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_bcmp_v1_cases as cases


class CaseTests(unittest.TestCase):
    def test_every_unsigned_byte_pair(self):
        for a in range(256):
            for b in range(256):
                self.assertEqual(cases.model(cases.disjoint("pair", bytes([a]), bytes([b]), 1)), (a-b)&cases.MASK)

    def test_complete_span_admission_precedes_early_difference(self):
        row = cases.disjoint("admission", b"a", b"b", 2)
        self.assertEqual(cases.model(row), cases.BAD)
        for count in ((1<<32)+1, 1<<63, cases.MASK):
            row["count"] = count
            self.assertEqual(cases.model(row), cases.BAD)

    def test_zero_count_and_unsigned_order(self):
        self.assertEqual(cases.model(cases.disjoint("zero", b"", b"", 0)), 0)
        self.assertEqual(cases.model(cases.disjoint("unsigned", b"\x80", b"\x7f", 1)), 1)
        self.assertEqual(cases.model(cases.disjoint("negative", b"\0", b"\xff", 1)), (-255)&cases.MASK)

    def test_case_ids_and_real_allocated_views(self):
        seen = set()
        for row in cases.cases():
            self.assertNotIn(row["id"], seen); seen.add(row["id"])
            self.assertTrue(0 <= cases.model(row) <= cases.MASK)
        self.assertGreater(len(seen), 65536)

    def test_aliases_share_one_complete_root(self):
        row = cases.shared("alias", b"ababa", 0, 2, 3)
        self.assertEqual(len(row["roots_hex"]), 1)
        self.assertEqual(cases.model(row), 0)
        row["count"] = 4
        self.assertEqual(cases.model(row), cases.BAD)

    def test_retained_caller_updates_and_recovery(self):
        rows = cases.persistent_cases()
        previous = [bytearray(b"a"*64), bytearray(b"a"*64)]
        for row in rows:
            update = row["caller_update"]
            previous[update["root"]][update["offset"]] = update["value"]
            self.assertEqual([bytes(x).hex() for x in previous], row["roots_hex"])
        self.assertEqual([cases.model(x) for x in rows], [0,158,0,0,(-97)&cases.MASK,0,cases.BAD,(-31)&cases.MASK,0,0])

    def test_incorrect_variants_have_distinct_witnesses(self):
        source = (Path(__file__).resolve().parents[1]/"src/linux_bcmp_v1.hepta").read_text()
        variants = list(cases.variants(source))
        self.assertEqual(len(variants), 4)
        for name, changed, witness in variants:
            self.assertNotEqual(changed, source)
            self.assertNotEqual(cases.model(witness), cases.incorrect_result(name))


if __name__ == "__main__":
    unittest.main()
