#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise lossless tar reconstruction and immutable-reference rejection."""
import importlib.util
import io
import json
import lzma
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("headers_capsule", ROOT / "tools/linux_headers_capsule.py")
CAP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CAP)


def tar_bytes(files, unusual=False):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.PAX_FORMAT) as archive:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o640
            info.mtime = 1234567890.125
            info.pax_headers = {"comment": "exact extended-header bytes"}
            archive.addfile(info, io.BytesIO(data))
        if unusual:
            for name, kind, link in [("directory", tarfile.DIRTYPE, ""),
                                      ("symbolic-link", tarfile.SYMTYPE, "../untouched"),
                                      ("hard-link", tarfile.LNKTYPE, files[0][0])]:
                info = tarfile.TarInfo(name)
                info.type, info.linkname = kind, link
                archive.addfile(info)
    return output.getvalue()


class HeadersCapsuleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="headers-capsule-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = self.root / "base.tar.xz"
        self.base.write_bytes(lzma.compress(tar_bytes([("shared", b"shared source bytes\n")]), preset=6))
        self.bases = {"fixed": self.base}
        self.original = self.root / "original.tar.xz"
        self.original.write_bytes(lzma.compress(tar_bytes([
            ("long/" + "component" * 25 + "/header.h", b"shared source bytes\n"),
            ("repeated.h", b"shared source bytes\n"),
            ("binary-output", bytes(range(256)) * 3),
            ("empty", b""),
        ], unusual=True), preset=9))
        self.capsule = self.root / "capsule.tar.xz"
        CAP.pack(self.original, self.capsule, self.bases)

    def rewrite(self, mutation):
        files = dict(CAP.regular_members(self.capsule.read_bytes()))
        manifest = json.loads(files.pop("manifest.json"))
        mutation(manifest, files)
        with tarfile.open(self.capsule, "w:xz", preset=9) as archive:
            CAP.add_tar_file(archive, "manifest.json", CAP.encoded(manifest))
            for name, data in files.items():
                CAP.add_tar_file(archive, name, data)

    def test_exact_compressed_bytes_with_pax_binary_empty_and_links(self):
        result, restored = CAP.verify(self.capsule, self.bases)
        self.assertEqual(restored, self.original.read_bytes())
        self.assertEqual(result["original_members"], 7)
        self.assertTrue(result["all_original_bytes_recoverable"])
        manifest = json.loads(dict(CAP.regular_members(self.capsule.read_bytes()))["manifest.json"])
        shared = [row for row in manifest["sources"] if row.get("baseline") == "fixed"]
        self.assertEqual(len(shared), 1)

    def test_second_capsule_can_refer_to_first_capsule_exact_members(self):
        second = self.root / "second.tar.xz"
        bases = {**self.bases, "earlier": self.capsule}
        result = CAP.pack(self.original, second, bases)
        self.assertEqual(result["new_object_count"], 0)
        self.assertIn("earlier", result["required_baselines"])
        self.assertEqual(CAP.verify(second, bases)[1], self.original.read_bytes())

    def test_missing_or_modified_baseline_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing immutable baseline"):
            CAP.verify(self.capsule, {})
        self.base.write_bytes(lzma.compress(tar_bytes([("shared", b"poison")]), preset=6))
        with self.assertRaisesRegex(ValueError, "baseline archive identity mismatch"):
            CAP.verify(self.capsule, self.bases)

    def test_changed_new_object_rejected(self):
        self.rewrite(lambda manifest, files: files.__setitem__(next(iter(files)), b"poison"))
        with self.assertRaisesRegex(ValueError, "content identity mismatch"):
            CAP.verify(self.capsule, self.bases)

    def test_duplicate_archive_names_rejected(self):
        duplicate = lzma.compress(tar_bytes([("same", b"a"), ("same", b"b")]), preset=9)
        self.original.write_bytes(duplicate)
        with self.assertRaisesRegex(ValueError, "duplicate original tar member"):
            CAP.pack(self.original, self.capsule, self.bases)

    def test_truncated_tar_and_noncontract_compression_rejected(self):
        truncated = tar_bytes([("large", b"x" * 4096)])[:512]
        self.original.write_bytes(lzma.compress(truncated, preset=9))
        with self.assertRaises((ValueError, tarfile.TarError)):
            CAP.pack(self.original, self.capsule, self.bases)
        self.original.write_bytes(lzma.compress(tar_bytes([("a", b"x")]), preset=6))
        with self.assertRaisesRegex(ValueError, "not reproducible preset-9"):
            CAP.pack(self.original, self.capsule, self.bases)

    def test_extra_unindexed_object_rejected(self):
        self.rewrite(lambda manifest, files: files.__setitem__("objects/extra", b"unaccounted"))
        with self.assertRaisesRegex(ValueError, "unindexed extra"):
            CAP.verify(self.capsule, self.bases)

    def test_negative_boolean_or_out_of_range_segment_rejected(self):
        original_capsule = self.capsule.read_bytes()
        for index in (-1, True, 10**6):
            with self.subTest(index=index):
                self.capsule.write_bytes(original_capsule)
                self.rewrite(lambda manifest, files: manifest["segments"].append(index))
                with self.assertRaisesRegex(ValueError, "invalid capsule segment index"):
                    CAP.verify(self.capsule, self.bases)

    def test_member_inventory_and_original_digest_not_advisory(self):
        original_capsule = self.capsule.read_bytes()
        self.rewrite(lambda manifest, files: manifest["original_members"][0].__setitem__("mode", 0))
        with self.assertRaisesRegex(ValueError, "member inventory mismatch"):
            CAP.verify(self.capsule, self.bases)
        self.capsule.write_bytes(original_capsule)
        self.rewrite(lambda manifest, files: manifest["original_archive"].__setitem__("sha256", "0" * 64))
        with self.assertRaisesRegex(ValueError, "compressed archive identity mismatch"):
            CAP.verify(self.capsule, self.bases)

    def test_support_bytes_preserved_and_indices_validated(self):
        support = self.root / "run.log"
        support.write_bytes(b"original invocation and output\n")
        CAP.pack(self.original, self.capsule, self.bases, [support])
        result, restored = CAP.verify(self.capsule, self.bases)
        self.assertEqual(restored, self.original.read_bytes())
        self.rewrite(lambda manifest, files: manifest["support_files"][0].__setitem__("source", -1))
        with self.assertRaisesRegex(ValueError, "invalid support source index"):
            CAP.verify(self.capsule, self.bases)
        with self.assertRaisesRegex(ValueError, "duplicate support filename"):
            CAP.pack(self.original, self.capsule, self.bases, [support, support])


if __name__ == "__main__":
    unittest.main(verbosity=2)
