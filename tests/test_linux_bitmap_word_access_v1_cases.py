#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bit-vector expectations, boundary geometry and retained states."""
from pathlib import Path
import os
import subprocess
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_bitmap_word_access_v1_cases as cases


class CaseTests(unittest.TestCase):
    def test_every_word_offset_and_width_preserves_other_bits(self):
        bitmap = bytes(range(24))
        for start in range(64):
            for width in range(1, 65):
                value = (0xABCDEF1970A5C3D8 >> (start % 8)) & cases.MASK
                row = cases.case("field", "write", bitmap, start, width, value)
                result = cases.model(row)
                after = bytes.fromhex(result["roots_after_hex"][0])
                self.assertEqual(result["status"], 0)
                for bit in range(192):
                    actual = (after[bit//8] >> (bit%8)) & 1
                    expected = ((value >> (bit-start)) & 1 if start <= bit < start+width
                                else (bitmap[bit//8] >> (bit%8)) & 1)
                    self.assertEqual(actual, expected)
                read = cases.model(cases.case("readback", "read", after, start, width))
                self.assertEqual(read["value"], value & ((1 << width)-1))

    def test_full_u64_result_cannot_collide_with_status(self):
        for value in (0, cases.BAD, cases.MASK, 1 << 63):
            result = cases.model(cases.case("u64", "read", value.to_bytes(8, "little"), 0, 64))
            self.assertEqual(result["status"], 0)
            self.assertEqual(result["value"], value)
            self.assertEqual(bytes.fromhex(result["roots_after_hex"][1])[:8], value.to_bytes(8, "little"))

    def test_complete_original_words_precede_any_mutation(self):
        for length, start, width in ((1, 0, 1), (7, 0, 1), (8, 63, 2), (15, 63, 2)):
            for operation in ("read", "write"):
                row = cases.case("word-admission", operation, bytes([0xB3])*16, start, width,
                                 cases.MASK, map_length=length)
                result = cases.model(row)
                self.assertEqual(result["status"], cases.BAD)
                self.assertEqual(result["roots_after_hex"], row["roots_hex"])

    def test_no_access_widths_retain_full_carriers(self):
        for count in (0, 65, (1 << 32)+1, 1 << 63, cases.MASK):
            for operation in ("read", "write"):
                row = cases.case("empty", operation, b"", cases.MASK, count, cases.MASK)
                result = cases.model(row)
                self.assertEqual(result["status"], 0)
                self.assertEqual(result["roots_after_hex"][0], "")
                self.assertEqual(result["value"], 0 if operation == "read" else None)
        self.assertTrue(cases.admitted(cases.MAX_EXTENT, 8, cases.MASK, 64, True))
        self.assertFalse(cases.admitted(1 << 63, 8, 0, 0, True))
        self.assertFalse(cases.admitted(0, 1 << 63, 0, 0, True))

    def test_every_eight_bit_macro_value(self):
        for start in (0, 1, 7, 56, 57, 63, 64):
            for value in range(256):
                write = cases.model(cases.case("set", "set8", b"\x96"*16, start, value=value))
                read = cases.model(cases.case("get", "get8", bytes.fromhex(write["roots_after_hex"][0]), start))
                self.assertEqual(read["value"], value)

    def test_result_tail_and_nonzero_view_offsets(self):
        row = cases.case("views", "read", b"z"+bytes([0xFF])*16+b"q", 63, 2,
                         map_offset=1, map_length=16, result=b"prefix"+b"?"*8+b"suffix",
                         result_offset=6, result_length=8)
        result = cases.model(row)
        self.assertEqual(result["roots_after_hex"][0], row["roots_hex"][0])
        self.assertEqual(bytes.fromhex(result["roots_after_hex"][1]), b"prefix"+(3).to_bytes(8, "little")+b"suffix")

    def test_complete_case_catalog_and_raw_no_access(self):
        seen = set()
        for row in (*cases.cases(), *cases.protected_cases()):
            self.assertNotIn(row["id"], seen); seen.add(row["id"])
            self.assertIn(cases.model(row)["status"], (0, cases.BAD))
        self.assertEqual(len(seen), 18872)
        for row in cases.raw_pointer_cases():
            if row["expected_status"] == 0:
                self.assertFalse(1 <= row["nbits"] <= 64)

    def test_retained_exact_after_to_before_continuity(self):
        rows = cases.persistent_cases()
        previous = [bytes(range(32)), bytes([0xD3])*16]
        refusals = 0
        for row in rows:
            for change in row["caller_updates"]:
                raw = bytearray(previous[change["root"]]); raw[change["offset"]] = change["value"]
                previous[change["root"]] = bytes(raw)
            self.assertEqual([x.hex() for x in previous], row["roots_hex"])
            result = cases.model(row); refusals += result["status"] == cases.BAD
            previous = [bytes.fromhex(x) for x in result["roots_after_hex"]]
        self.assertEqual(refusals, 2)

    def test_compiled_variant_witnesses_discriminate(self):
        source = (Path(__file__).resolve().parents[1]/"src/linux_bitmap_word_access_v1.hepta").read_text()
        variants = list(cases.variants(source)); self.assertEqual(len(variants), 5)
        for name, changed, witness in variants:
            self.assertNotEqual(source, changed)
            self.assertNotEqual(cases.model(witness), cases.incorrect_outcome(name, witness), name)

    def test_catalog_order_is_identical_across_hash_seeds(self):
        root = Path(__file__).resolve().parent
        code = ("import hashlib,json,sys;sys.path.insert(0,sys.argv[1]);"
                "import linux_bitmap_word_access_v1_cases as c;"
                "ids=[r['id'] for r in c.cases()];"
                "print(hashlib.sha256(json.dumps(ids).encode()).hexdigest())")
        digests = []
        for seed in ("1", "2"):
            result = subprocess.run([sys.executable, "-S", "-B", "-c", code, str(root)],
                env=dict(PATH=os.defpath, LANG="C", LC_ALL="C", PYTHONHASHSEED=seed),
                capture_output=True, text=True, check=True)
            self.assertEqual(result.stderr, "")
            digests.append(result.stdout.strip())
        self.assertEqual(len(digests[0]), 64)
        self.assertEqual(digests[0], digests[1])


if __name__ == "__main__":
    unittest.main()
