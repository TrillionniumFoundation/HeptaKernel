#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent per-bit tests for the weight-from catalog and rejection order."""
from pathlib import Path
import os
import subprocess
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_bitmap_weight_from_v1_cases as cases


class WeightFromCases(unittest.TestCase):
    def test_all_unsigned_bytes_at_every_interval(self):
        seen = 0
        for row in cases.cases():
            if not row["id"].startswith("byte-domain/"):
                continue
            byte = bytes.fromhex(row["roots_hex"][0])[0]
            first, last = row["start"], row["end"]
            expected = last if first >= last else sum((byte >> bit) & 1 for bit in range(first, last))
            result = cases.model(row)
            self.assertEqual(result["return_u64"], expected)
            self.assertTrue(result["original_c_admitted"])
            seen += 1
        self.assertEqual(seen, 256*9*9)

    def test_empty_returns_end_before_bit_limit_and_extent(self):
        for end in (0, 1, 32768, 32769, 1 << 31, cases.U32):
            for start in (end, cases.U32):
                row = cases.case("empty", b"", start, end)
                result = cases.model(row)
                self.assertEqual(result["return_u64"], end)
                self.assertEqual(result["stage"], "empty")
                row["roots_hex"] = [(b"x"*4097).hex()]; row["views"][0]["length"] = 4097
                self.assertEqual(cases.model(row)["return_u64"], cases.BAD)

    def test_both_carriers_are_independently_low32(self):
        for high_start in (0, 1 << 32, 1 << 63, cases.MASK ^ cases.U32):
            for high_end in (0, 1 << 32, 1 << 63, cases.MASK ^ cases.U32):
                row = cases.case("wrap", b"\xFF"*8, high_start|3, high_end|8)
                self.assertEqual(cases.model(row)["return_u64"], 5)

    def test_word_extent_and_logical_padding_are_separate(self):
        for end in range(1, 130):
            required = ((end+63)//64)*8
            for first in sorted({0, end//2, end-1}):
                row = cases.case("logical", b"\xFF"*required, first, end)
                self.assertEqual(cases.model(row)["return_u64"], end-first)
                row["views"][0]["length"] = required-1
                self.assertEqual(cases.model(row)["return_u64"], cases.BAD)

    def test_every_case_keeps_all_source_and_external_bytes(self):
        seen = set(); counted = 0
        for row in (*cases.cases(), *cases.protected_cases()):
            self.assertNotIn(row["id"], seen); seen.add(row["id"])
            result = cases.model(row)
            self.assertEqual(result["roots_after_hex"], row["roots_hex"])
            if result["stage"] == "counted":
                view = row["views"][0]; root = bytes.fromhex(row["roots_hex"][0])
                expected = sum((root[view["offset"]+bit//8] >> (bit%8)) & 1
                               for bit in range(row["start"] & cases.U32, row["end"] & cases.U32))
                self.assertEqual(result["return_u64"], expected); counted += 1
            self.assertEqual(result["admitted"], cases.admitted(row["views"][0]["length"], row["start"], row["end"]))
        self.assertGreater(counted, 10000)

    def test_retained_source_changes_only_at_explicit_caller_writes(self):
        state = bytearray(b"\xA5"*40)
        rows = list(cases.persistent_cases())
        self.assertEqual(len(rows), 10)
        for row in rows:
            self.assertEqual(len(row["caller_updates"]), 1)
            for update in row["caller_updates"]:
                state[update["offset"]] = update["value"]
            self.assertEqual(row["roots_hex"], [state.hex()])
            self.assertEqual(cases.model(row)["roots_after_hex"], [state.hex()])

    def test_raw_null_paths_never_require_a_load(self):
        rows = list(cases.raw_pointer_cases())
        self.assertGreater(len(rows), 200)
        for row in rows:
            first, last = row["start"] & cases.U32, row["end"] & cases.U32
            if row["expected_return"] != cases.BAD:
                self.assertLessEqual(row["length"], 4096)
                self.assertGreaterEqual(first, last)
                self.assertEqual(row["expected_return"], last)
            else:
                self.assertFalse(cases.admitted(row["length"], row["start"], row["end"]))

    def test_six_wrong_witnesses_have_distinct_actual_predictions(self):
        source = (Path(__file__).resolve().parents[1]/"src/linux_bitmap_weight_from_v1.hepta").read_text()
        variants = list(cases.variants(source)); self.assertEqual(len(variants), 6)
        for name, changed, row in variants:
            self.assertNotEqual(changed, source)
            self.assertNotEqual(cases.model(row)["return_u64"], cases.incorrect_outcome(name, row)["return_u64"], name)

    def test_stable_catalog_bytes_across_hash_seeds(self):
        code = ("import hashlib,itertools,json,sys;sys.path.insert(0,sys.argv[1]);"
                "import linux_bitmap_weight_from_v1_cases as c;h=hashlib.sha256();"
                "rows=itertools.chain(c.cases(),c.protected_cases(),c.persistent_cases(),c.raw_pointer_cases());"
                "[h.update(json.dumps(r,sort_keys=True).encode()) for r in rows];print(h.hexdigest())")
        outputs = []
        for seed in ("1", "2"):
            result = subprocess.run([sys.executable, "-S", "-B", "-c", code, str(Path(__file__).parent)],
                                    env=dict(PATH=os.defpath, LANG="C", LC_ALL="C", PYTHONHASHSEED=seed),
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stderr, ""); outputs.append(result.stdout)
        self.assertEqual(outputs[0], outputs[1])


if __name__ == "__main__":
    unittest.main()
