#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise physical disk capture framing and journal relocation."""
import argparse
import base64
from pathlib import Path
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay_disk_init_integrated as saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boots", type=Path, required=True)
    root = parser.parse_args().boots.resolve(strict=True)

    class CaptureTests(unittest.TestCase):
        def test_snapshot_bytes(self):
            cases = (*saved.boot.EXPECTED, saved.boot.RESUME, saved.boot.MISSING,
                     saved.boot.MISSING_VFS, saved.boot.SHORT)
            paths = {root / f"{board}-{case}" / "snapshot.bin": case
                     for board in saved.BOARDS for case in cases}
            self.assertEqual(set(paths), set(root.glob("*/snapshot.bin")))
            self.assertEqual(len(paths), 16)
            for path, case in paths.items():
                raw = path.read_bytes()
                disk = (path.parent / "ext2.img").read_bytes()
                image = saved.decode_snapshot(saved.encode_snapshot(raw))
                self.assertEqual(image, raw)
                saved.boot.check_sector_bytes(case, disk, image)
                for i in (0, 511, 512, len(image) - 1):
                    changed = bytearray(image)
                    changed[i] ^= 1
                    with self.assertRaises(ValueError):
                        saved.boot.check_sector_bytes(case, disk, changed)

        def test_frame(self):
            raw = bytes(4194304)
            stream = zlib.compress(raw)
            for bad in (stream[:-1], stream + stream, stream + b"x",
                        zlib.compress(raw[:-1]), zlib.compress(raw + b"x")):
                with self.assertRaises((ValueError, zlib.error)):
                    saved.decode_snapshot(base64.b64encode(bad).decode("ascii"))

        def test_journals(self):
            logs = list(root.glob("*/qmp*.jsonl"))
            self.assertEqual(len(logs), 40)
            for path in logs:
                text = path.read_bytes().decode()
                key = "boot/" + path.relative_to(root).as_posix()
                packed = saved.snapshot_path(text, key, root, "@BOOT@")
                self.assertNotIn(str(root), packed)
                self.assertEqual(saved.snapshot_path(packed, key, "@BOOT@", root), text)
                if "pmemsave" in text:
                    for bad in (text.replace("pmemsave", "memsave"), text + text,
                                text.replace("snapshot.bin", "other.bin")):
                        with self.assertRaises(ValueError):
                            saved.snapshot_path(bad, key, root, "@BOOT@")

    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(CaptureTests))
    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    main()
