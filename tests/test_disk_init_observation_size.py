#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the disk replay byte budget independently of JSON inventory checks."""
import lzma
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replay_disk_init_integrated import decode_observations


class ObservationSize(unittest.TestCase):
    def test_limits(self):
        for count, size in ((12, 16 << 20), (88, 16 << 20),
                            (89, (16 << 20) + (128 << 10)), (300, 32 << 20)):
            with self.subTest(count=count):
                data = b"x" * size
                self.assertEqual(decode_observations(lzma.compress(data, preset=0), range(count)), data)
                with self.assertRaisesRegex(ValueError, "byte budget"):
                    decode_observations(lzma.compress(data + b"x", preset=0), range(count))

    def test_expanded_workload(self):
        data = b" " * ((16 << 20) + 1)
        raw = lzma.compress(data, preset=0)
        self.assertEqual(decode_observations(raw, range(89)), data)
        with self.assertRaisesRegex(ValueError, "byte budget"):
            decode_observations(raw, range(88))

    def test_one_complete_stream(self):
        raw = lzma.compress(b"{}")
        for bad in (raw[:-1], raw + b"!", raw + raw):
            with self.assertRaisesRegex(ValueError, "archive shape"):
                decode_observations(bad, range(100))


if __name__ == "__main__":
    unittest.main()
