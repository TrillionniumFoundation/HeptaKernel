#!/usr/bin/env python3
"""Offline loader-metadata refusal controls using a retained ordinary object."""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from hia_link_scalar_support import elf
import hia_ordinary_elf as ordinary


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        capsule = ROOT / "validation/linux-time64-native-20261223/raw-evidence.tar.xz"
        assert hashlib.sha256(capsule.read_bytes()).hexdigest() == "07a283685a2371428cbb53484683bce702e0f8e319d1db0d90a733bd6acbff5d"
        with tarfile.open(capsule, "r:xz") as archive:
            members = [member for member in archive if member.name ==
                "time64-values-build-r1/admission/linked/native_linux_ns_to_timespec64_v1.so"]
            assert len(members) == 1 and members[0].isfile() and members[0].size < 1048576
            cls.raw = archive.extractfile(members[0]).read()
        cls.parsed = elf(cls.raw)
        cls.exports = [name for name, row in cls.parsed["symbols"].items() if row["info"] == 18]
        cls.dynamic = cls.parsed["sections"][".dynamic"]

    def refusal(self, raw):
        with self.assertRaises(AssertionError):
            ordinary.validate(bytes(raw), elf(bytes(raw)), self.exports)

    def test_original_ordinary_library(self):
        result = ordinary.validate(self.raw, self.parsed, self.exports)
        self.assertTrue(result["loader_metadata_checked"])
        self.assertEqual(set(result["dynamic_symbol_names"]), set(self.exports))

    def test_single_export_library_with_unused_hash_bucket(self):
        path = ROOT / "validation/linux-timeval64-native-20261223/single-export-library.so"
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "29ac031dc500ff0a4180fcfb3021825d8cb55153e5b77b85ccad34b0933a3cb1")
        parsed = elf(raw)
        exports = ["native_linux_ns_to_kernel_old_timeval_v1"]
        buckets = struct.unpack_from("<I", parsed["sections"][".gnu.hash"]["data"])[0]
        self.assertGreater(buckets, len(exports))
        self.assertEqual(ordinary.validate(raw, parsed, exports)["dynamic_symbol_names"], exports)

    def test_dynamic_ifunc_rejected(self):
        raw = bytearray(self.raw)
        raw[self.parsed["sections"][".dynsym"]["offset"] + 28] = 26
        self.refusal(raw)

    def test_hidden_init_in_loader_dynamic_segment_rejected(self):
        raw = bytearray(self.raw)
        struct.pack_into("<qQ", raw, self.dynamic["offset"], 12, self.parsed["sections"][".text"]["address"])
        headers = struct.unpack_from("<Q", raw, 40)[0]
        struct.pack_into("<Q", raw, headers + 64 * self.dynamic["index"] + 32, 0)
        self.refusal(raw)

    def test_dynamic_dependency_rejected(self):
        raw = bytearray(self.raw)
        struct.pack_into("<qQ", raw, self.dynamic["offset"], 1, 1)
        self.refusal(raw)

    def test_dynamic_symbol_value_must_match_static_symbol(self):
        raw = bytearray(self.raw)
        at = self.parsed["sections"][".dynsym"]["offset"] + 32
        struct.pack_into("<Q", raw, at, struct.unpack_from("<Q", raw, at)[0] + 1)
        self.refusal(raw)

    def test_dynamic_symbol_table_pointer_must_match_region(self):
        raw = bytearray(self.raw)
        for at in range(self.dynamic["offset"], self.dynamic["offset"] + self.dynamic["size"], 16):
            if struct.unpack_from("<q", raw, at)[0] == 6:
                struct.pack_into("<Q", raw, at + 8, struct.unpack_from("<Q", raw, at + 8)[0] + 8)
                break
        self.refusal(raw)

    def test_duplicate_dynamic_tags_rejected(self):
        raw = bytearray(self.raw)
        raw[self.dynamic["offset"] + 16:self.dynamic["offset"] + 32] = raw[self.dynamic["offset"]:self.dynamic["offset"] + 16]
        self.refusal(raw)

    def test_dynamic_tag_after_null_rejected(self):
        raw = bytearray(self.raw)
        struct.pack_into("<qQ", raw, self.dynamic["offset"] + self.dynamic["size"] - 16, 12, 4096)
        self.refusal(raw)

    def test_hash_bloom_mutation_rejected(self):
        raw = bytearray(self.raw)
        raw[self.parsed["sections"][".gnu.hash"]["offset"] + 16] ^= 1
        self.refusal(raw)

    def test_hash_chain_out_of_bounds_rejected(self):
        raw = bytearray(self.raw)
        at = self.parsed["sections"][".gnu.hash"]["offset"]
        buckets, first, bloom, shift = struct.unpack_from("<4I", raw, at)
        struct.pack_into("<I", raw, at + 16 + 8 * bloom, 0xffffffff)
        self.refusal(raw)

    def test_extra_executable_mapping_rejected(self):
        raw = bytearray(self.raw)
        at = struct.unpack_from("<Q", raw, 32)[0]
        struct.pack_into("<I", raw, at + 4, 5)
        self.refusal(raw)

    def test_writable_executable_mapping_rejected(self):
        raw = bytearray(self.raw)
        at = struct.unpack_from("<Q", raw, 32)[0]
        struct.pack_into("<I", raw, at + 56 + 4, 7)
        self.refusal(raw)


if __name__ == "__main__":
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
    unittest.main(verbosity=2)
