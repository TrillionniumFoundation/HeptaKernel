#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_hlist_insert_v1_cases as model
from linux_hlist_insert_v1_cases import base

class RelativeHlistTests(unittest.TestCase):
    def test_sequence_positions(self):
        original = base.arena(128, lists=((0, (32, 48, 64)),))
        for op, expected in (("add_before", [32, 80, 48, 64]), ("add_behind", [32, 48, 80, 64])):
            result, after = model.reference(op, original, 128, (80, 48, 0))
            self.assertEqual(result, 0)
            self.assertEqual(base.sequence(after, 128, 0), expected)
            self.assertEqual(after[8:16], original[8:16])
            self.assertEqual(after[16:32], original[16:32])
            result, restored = base.reference("del_init", after, 128, (80, 0))
            self.assertEqual((result, restored), (0, original))

    def test_refusal_is_transactional(self):
        original = base.arena(128, lists=((0, (32, 48, 64)),))
        malformed = bytearray(original)
        base.put(malformed, 72, base.MASK)
        for op in model.OPS:
            for before, args in ((original, (32, 48, 0)), (original, (80, 48, 16)),
                                 (original, (80, 16, 16)), (bytes(malformed), (80, 32, 0))):
                self.assertEqual(model.reference(op, before, 128, args), (model.INVALID, before))

    def test_complete_case_laws(self):
        count, alignments, operations = 0, set(), set()
        for item in model.cases():
            count += 1
            alignments.add(item["alignment"])
            operations.add(item["op"])
            before, after = bytes.fromhex(item["arena"]), bytes.fromhex(item["after"])
            self.assertEqual(len(before), len(after))
            if item["result"] == model.INVALID:
                self.assertEqual(before, after, item["group"])
            else:
                new, neighbor, head = item["args"]
                old = base.sequence(before, item["length"], head)
                changed = base.sequence(after, item["length"], head)
                self.assertEqual([n for n in changed if n != new], old)
                at = changed.index(new)
                self.assertEqual(changed[at + 1 if item["op"] == "add_before" else at - 1], neighbor)
                self.assertEqual(after[head + 8:head + 16], before[head + 8:head + 16])
        self.assertGreater(count, 3000)
        self.assertEqual(alignments, set(range(8)))
        self.assertEqual(operations, set(model.OPS))

if __name__ == "__main__":
    unittest.main()
