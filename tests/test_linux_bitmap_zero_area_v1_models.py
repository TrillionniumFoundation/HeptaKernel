#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Model laws and the existing contiguous-PMM caller mapping."""
from __future__ import annotations
import hashlib
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_bitmap_zero_area_v1_cases as m
import test_pmm_contiguous as legacy
import author_linux_bitmap_zero_area_v1 as author

class ZeroAreaLaws(unittest.TestCase):
    def test_independent_predicates_match_pinned_loop(self):
        for width in (32, 64):
            for size in range(7):
                for value in range(1 << size):
                    bits = tuple(bool(value & (1 << i)) for i in range(size))
                    for start in range(size + 2):
                        for nr in range(5):
                            for mask, offset in ((0, 0), (1, 0), (3, 1), (7, 3)):
                                self.assertEqual(m.select_logical(size, start, nr, mask, offset, bits),
                                                 m.upstream_result(bits, start, nr, mask, offset, width))

    def test_zero_length_and_no_load_boundary(self):
        for width in (32, 64):
            full = m.packed([True] * 7)
            self.assertEqual(m.model(width, full, m.request(7, 0, 0, 0, 0), b"\xa5" * 8)[3],
                             struct.pack("<Q", 7))
            # Empty ranges may align onto an occupied bit after locating a clear bit.
            data = m.packed([False, True, True, True, True])
            self.assertEqual(m.model(width, data, m.request(5, 0, 0, 3, 1), b"\xa5" * 8)[3],
                             struct.pack("<Q", 3))
            early = m.request(65536, 65536, m.U64, m.U64, m.U64)
            self.assertEqual(m.model(width, b"", early, b"\xa5" * 8)[3], struct.pack("<Q", 65536))
            maximum = (1 << width) - 1
            rejected = m.request(17, 0, 1, 3, maximum)
            self.assertEqual(m.model(width, b"\0" * 3, rejected, b"\xa5" * 8),
                             (m.INVALID, b"\0" * 3, rejected, b"\xa5" * 8))

    def test_existing_pmm_claim_selection(self):
        for pages in range(1, 8):
            for value in range(1 << pages):
                bits = [bool(value & (1 << i)) for i in range(pages)]
                for prefix in range(pages + 1):
                    if not all(bits[:prefix]):
                        continue
                    for base in (0, 0x601000):
                        state = legacy.state_for(bits, prefix, base)
                        for count in (1, 2, pages, pages + 1):
                            for alignment in (1, 2, 4, 8):
                                req = legacy.request(0, count, alignment)
                                status, reply, _ = legacy.oracle(req, b"\xa5" * 24, state)
                                query = m.request(pages, prefix, count, alignment - 1, base >> 12)
                                code, _, _, output = m.model(64, m.packed(bits), query, b"\xa5" * 8)
                                self.assertEqual(code, 0)
                                position, = struct.unpack("<Q", output)
                                if status == 6:
                                    self.assertEqual(position, pages)
                                else:
                                    self.assertEqual(status, 0)
                                    self.assertLess(position, pages)
                                    self.assertEqual(struct.unpack("<3Q", reply),
                                                     (0, base + position * legacy.PAGE, count))

    def test_frozen_owner_and_shared_generation(self):
        for name, digest in (("src/pmm_contiguous.hepta", author.PMM_SOURCE_SHA256),
                             ("tests/test_pmm_contiguous.py", author.PMM_TEST_SHA256)):
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)
        for name, expected in author.outputs().items():
            self.assertEqual((ROOT / name).read_text(), expected)
        before = (ROOT / "src/pmm_contiguous.hepta").read_text()
        after = (ROOT / "src/pmm_contiguous_linux_bitmap_v2.hepta").read_text()
        # All validation and publication helpers after the claim search stay exact.
        self.assertEqual(before[before.index("block claim_commit("):],
                         after[after.index("block claim_commit("):])
        prefix = before[before.index("fn pmm_contiguous("):before.index("block claim_begin(")]
        self.assertIn(prefix, after)

if __name__ == "__main__":
    unittest.main()
