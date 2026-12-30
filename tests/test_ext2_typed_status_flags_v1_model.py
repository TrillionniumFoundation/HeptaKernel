# SPDX-License-Identifier: GPL-2.0-only
"""Independent status-flag laws. These tests execute no HIA machine code."""
from pathlib import Path
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_status_flags_v1_model as m

class StatusFlags(unittest.TestCase):
    def test_shared_ofd_and_separate_descriptor_flags(self):
        for fd in range(8):
            before, alias, independent, index = m.kind_context(1, fd, mode=3)
            requested = m.request(before, fd=fd, command=4, argument=m.APPEND)
            code, after, output = m.oracle(m.DISPATCH, b"", requested, m.OUTPUT_POISON)
            self.assertEqual(code, 0)
            base = m.STATE + 384 + 48 * index
            self.assertEqual(m.word(after, base), m.word(before, base) + 1)
            self.assertEqual(m.word(after, base + 32), m.APPEND)
            self.assertEqual(after[m.STATE:m.STATE + 384], before[m.STATE:m.STATE + 384])
            for selected, expected in ((fd, 33794), (alias, 33794), (independent, 32770)):
                result = m.oracle(m.DISPATCH, b"", m.request(after, fd=selected, command=3), output)
                self.assertEqual(result[0], expected)
            self.assertTrue(m.binding.bound(after))

    def test_immutable_append_cannot_invalidate_owner(self):
        for kind in (2, 3):
            before, _, _, _ = m.kind_context(kind)
            requested = m.request(before, command=4, argument=m.APPEND | m.UNSUPPORTED)
            result = m.oracle(m.DISPATCH, b"", requested, m.OUTPUT_POISON)
            self.assertEqual(result, (-95 & m.MASK, requested, m.OUTPUT_POISON))
            self.assertEqual(m.oracle(m.DISPATCH, b"", m.request(result[1], command=3), result[2])[0], 32768)

    def test_generation_noop_and_unsupported_precedence(self):
        before, _, _, _ = m.kind_context(1, epoch=m.MASK)
        for argument, expected in ((0, 0), (m.APPEND, -75), (m.APPEND | 2048, -95)):
            requested = m.request(before, command=4, argument=argument)
            code, after, _ = m.oracle(m.DISPATCH, b"", requested, m.OUTPUT_POISON)
            self.assertEqual(code, expected & m.MASK)
            self.assertEqual(after[m.ROWS:m.REPLY], requested[m.ROWS:m.REPLY])
            self.assertEqual(m.word(after, m.REPLY), expected & m.MASK)

    def test_complete_case_inventory(self):
        names = set()
        for row in m.isolated_cases():
            self.assertNotIn(row["name"], names)
            names.add(row["name"])
            code, after, output = m.oracle(row["entry"], *row["inputs"])
            self.assertEqual(len(after), len(row["inputs"][1]))
            self.assertEqual(output, row["inputs"][2])
            if row["category"] in ("fd-precedence", "owner-refusal", "shape", "number", "command"):
                self.assertEqual(after, row["inputs"][1])
            self.assertTrue(0 <= code <= m.MASK)
        self.assertGreater(len(names), 400)

    def test_retained_resident_and_ext2_lifetimes(self):
        for block in (1024, 2048, 4096):
            image, context, output, steps = m.lifecycle(block)
            seen = {}
            for name, entry, patch in steps:
                context = m.apply_request(context, patch)
                code, context, output = m.oracle(entry, image, context, output)
                seen[name] = code
            self.assertEqual(seen["resident-get-alias"], 33794)
            self.assertEqual(seen["resident-independent"], 32768)
            self.assertEqual(seen["resident-clear-visible"], 32770)
            self.assertEqual(seen["resident-preserved-after-refusal"], 33794)
            self.assertEqual(seen["open-append-refusal"], -95 & m.MASK)
            self.assertEqual(seen["open-getfl-after-refusal"], 32768)
            self.assertEqual(seen["closed-middle-status"], -9 & m.MASK)
            self.assertTrue(all(m.word(context, m.STATE + 32 * i + 8) == 0 for i in range(8)))
            self.assertEqual(context[m.ROWS:m.STATE], bytes(m.STATE - m.ROWS))

if __name__ == "__main__":
    unittest.main()

