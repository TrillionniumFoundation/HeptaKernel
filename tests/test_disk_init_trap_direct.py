#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise every direct trap slot and reject invalid inputs before writes."""
import argparse
import ctypes as C
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import disk_init_trap_direct as owner


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-compiler", type=Path, required=True)
    args = parser.parse_args()
    base, target = 0x100000, 0x300000
    length = owner.EXTENT

    class Controls(unittest.TestCase):
        def test_valid(self):
            for first, last in ((base, base + owner.CODE), (base + 37, 0x3fffff),
                                (0x3fffff - owner.CODE, 0x3fffff), (base, target)):
                with self.subTest(addresses=(first, last)):
                    data = owner.render(fn, first, last)
                    self.assertEqual(len(owner.labels(data).splitlines()), 256)
            self.assertEqual(owner.verify(data, base, target),
                             "8208f191064f6993f9a8d895be0051f2aecb2adf85671f90eeafca91c02d6729")

        def test_invalid(self):
            bad = [(0, target), (base - 1, target), (base, 0), (target, base), (base, base),
                   (base, base + owner.CODE - 1), (base, 0x400000), (base, 2**64 - 1), (2**64 - 1, target)]
            shapes = [(first, last, 16, length) for first, last in bad]
            shapes.extend((base, target, size, length) for size in (0, 1, 8, 15, 17))
            shapes.extend((base, target, 16, size) for size in (0, 1, owner.CODE, length - 1, length + 1))
            for first, last, read, write in shapes:
                with self.subTest(first=first, last=last, read=read, write=write):
                    links = owner.LINKS.pack(first, last) + b"\xaa"
                    source = C.create_string_buffer(links, len(links))
                    prior = b"\x55" * (length + 1)
                    image = C.create_string_buffer(prior, len(prior))
                    self.assertEqual(fn(source, read, image, write), 2**64 - 22)
                    self.assertEqual(image.raw, prior)
                    self.assertEqual(source.raw, links)

        def test_changed(self):
            data = bytearray(owner.render(fn, base, target))
            for i in range(length):
                with self.subTest(offset=i), self.assertRaises(ValueError):
                    data[i] ^= 1
                    try:
                        owner.verify(data, base, target)
                    finally:
                        data[i] ^= 1
            for first, last in ((base, target + 1), (base + 1, target), (base, base + owner.CODE - 1)):
                with self.subTest(roots=(first, last)), self.assertRaises(ValueError):
                    owner.verify(data, first, last)

    with tempfile.TemporaryDirectory() as path:
        fn = owner.compile_owner(Path(path), args.bootstrap_compiler)
        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
        if not result.wasSuccessful():
            raise SystemExit(1)


if __name__ == "__main__":
    main()
