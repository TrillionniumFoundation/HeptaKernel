#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate the boot record and argument order for direct syscall capture."""
import argparse
import ctypes as C
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import disk_init_native_callback as native
import disk_init_boot_arguments as arguments
import disk_init_boot_records as records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-compiler", type=Path, required=True)
    args = parser.parse_args()
    callback = 0x300000
    links = [0x100000, 5054464, 4194304, 4345856, 4349952, 4444160, 4460544,
             4722688, 4984832, callback, 4460544, 4722688, 4984832,
             0x240000, 4986112, 0x340000, 0x230000]
    links += [0x100100 + i * 12 for i in range(256)]
    slots = [0x350000, 5054464, 4194304, 4378624, 4984832, 6225920,
             8388608, 4194304, 6356992, callback, 0x200000]

    class Controls(unittest.TestCase):
        def probe(self, kind, roots, valid):
            fn, size = owners[kind]
            raw = struct.pack(f"<{len(roots)}Q", *roots)
            source = C.create_string_buffer(raw, len(raw))
            prior = bytes([0xaa]) * size
            image = C.create_string_buffer(prior, size)
            self.assertEqual(fn(source, len(raw), image, size), size if valid else 2**64 - 22)
            self.assertEqual(source.raw, raw)
            if not valid:
                self.assertEqual(image.raw, prior)
            return image.raw

        def test_pointers(self):
            for target in (0x240001, callback, 0x34ffff):
                record = self.probe(native.RECORDS, links[:9] + [target] + links[10:], True)
                table = self.probe(native.ARGUMENTS, slots[:9] + [target, slots[10]], True)
                self.assertEqual(struct.unpack_from("<Q", record, 2264), (target,))
                self.assertEqual(struct.unpack_from("<2Q", table, 136), (target, slots[10]))
                self.assertEqual(struct.unpack_from("<Q", record, 184 + 8 * 32), (links[16],))

        def test_vector_order(self):
            for i in range(256):
                changed = links.copy()
                changed[17 + i] = links[16 + i] if i else 0x100000
                with self.subTest(vector=i):
                    self.probe(native.RECORDS, changed, False)
            for i, value in ((9, links[13]), (9, 0x100080), (9, 0x400000), (13, links[16]),
                             (16, links[-1]), (16, links[13]), (13, callback)):
                changed = links.copy()
                changed[i] = value
                with self.subTest(link=i, value=value):
                    self.probe(native.RECORDS, changed, False)

        def test_argument_order(self):
            for i, value in ((9, slots[10]), (9, 0x100080), (9, slots[0]), (10, callback),
                             (10, 0xfffff), (10, slots[0]), (0, callback)):
                changed = slots.copy()
                changed[i] = value
                with self.subTest(slot=i, value=value):
                    self.probe(native.ARGUMENTS, changed, False)

    with tempfile.TemporaryDirectory() as path:
        owners = {}
        for kind, size in ((native.RECORDS, records.EXTENT), (native.ARGUMENTS, arguments.EXTENT)):
            owners[kind] = native.compile_owner(Path(path), args.bootstrap_compiler, kind), size
            native.verify(Path(path), kind)
        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
        if not result.wasSuccessful():
            raise SystemExit(1)


if __name__ == "__main__":
    main()
