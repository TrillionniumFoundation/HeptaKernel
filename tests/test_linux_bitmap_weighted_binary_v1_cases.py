#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent per-bit expectations for weighted full-word bitmap stores."""
from pathlib import Path
import os
import subprocess
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_bitmap_weighted_binary_v1_cases as cases


class WeightedCases(unittest.TestCase):
    def test_full_word_padding_is_written_but_excluded_from_weight(self):
        pair = b"\xFF"*16+bytes(16)
        for operation in cases.EXPORTS:
            for bits in range(129):
                row = cases.case("padding", operation, pair, bits, 16, output=b"\xA5"*24)
                result = cases.model(row)
                required = ((bits+63)//64)*8
                self.assertEqual(result["return_u64"], bits)
                self.assertEqual(bytes.fromhex(result["roots_after_hex"][1]),
                                 b"\xFF"*required+b"\xA5"*(24-required))

    def test_partial_readonly_overlap_uses_actual_same_input_bytes(self):
        pair = bytes((i*37+11) & 255 for i in range(40))
        for operation in cases.EXPORTS:
            for right in (0, 1, 3, 7, 8, 16):
                row = cases.case("alias", operation, pair, 79, right, output=b"\xD3"*24)
                result = cases.model(row)
                expected = bytearray([0xD3]*24)
                weight = 0
                for bit in range(128):
                    left = (pair[bit//8] >> (bit%8)) & 1
                    other = (pair[right+bit//8] >> (bit%8)) & 1
                    chosen = (left | other) if operation == "or" else (left ^ other)
                    if bit % 8 == 0:
                        expected[bit//8] = 0
                    expected[bit//8] |= chosen << (bit%8)
                    if bit < 79:
                        weight += chosen
                self.assertEqual(bytes.fromhex(result["roots_after_hex"][1]), expected)
                self.assertEqual(result["return_u64"], weight)
                self.assertEqual(result["roots_after_hex"][0], pair.hex())
                self.assertEqual(result["original_c_admitted"], right % 8 == 0)

    def test_zero_count_ignores_right_only_after_both_capture_caps(self):
        for operation in cases.EXPORTS:
            for count in (0, 1 << 32):
                row = cases.case("zero", operation, b"", count, cases.MASK, output=b"")
                result = cases.model(row)
                self.assertEqual(result["return_u64"], 0)
                self.assertEqual(result["roots_after_hex"], row["roots_hex"])
                self.assertFalse(result["original_c_admitted"])
                row["roots_hex"][0] = bytes(8193).hex(); row["views"][0]["length"] = 8193
                self.assertEqual(cases.model(row)["return_u64"], cases.BAD)

    def test_low32_count_and_full_u64_right_are_distinct(self):
        row = cases.case("carriers", "or", b"\xFF"*16, (1 << 32)+3, 8)
        self.assertEqual(cases.model(row)["return_u64"], 3)
        row["right"] = (1 << 32)+8
        result = cases.model(row)
        self.assertEqual(result["return_u64"], cases.BAD)
        self.assertEqual(result["roots_after_hex"], row["roots_hex"])

    def test_all_extent_refusals_leave_complete_roots_unchanged(self):
        rows = [cases.case("output", "or", bytes(32), 65, 8, output=bytes(15)),
                cases.case("left", "or", bytes(15), 65, 0),
                cases.case("right", "or", bytes(24), 65, 16),
                cases.case("bits", "or", bytes(16), 32769, 0),
                cases.case("cap", "or", bytes(16), 0, 0, output=bytes(4097))]
        for row in rows:
            result = cases.model(row)
            self.assertEqual(result["return_u64"], cases.BAD)
            self.assertEqual(result["roots_after_hex"], row["roots_hex"])

    def test_complete_catalog_and_exhaustive_byte_pairs(self):
        seen = set(); byte_pairs = {operation: 0 for operation in cases.EXPORTS}
        for row in (*cases.cases(), *cases.protected_cases()):
            self.assertNotIn(row["id"], seen); seen.add(row["id"])
            result = cases.model(row)
            self.assertEqual(result["roots_after_hex"][0], row["roots_hex"][0])
            self.assertEqual(len(result["roots_after_hex"][1]), len(row["roots_hex"][1]))
            if row["id"].startswith("byte-pairs/"):
                _, operation, left, right = row["id"].split("/")
                left, right = int(left), int(right)
                bits = [((left >> i) | (right >> i)) & 1 if operation == "or" else
                        ((left >> i) ^ (right >> i)) & 1 for i in range(8)]
                expected = sum(value << i for i, value in enumerate(bits))
                self.assertEqual(result["return_u64"], sum(bits))
                self.assertEqual(bytes.fromhex(result["roots_after_hex"][1])[:8], bytes([expected])+bytes(7))
                self.assertTrue(result["original_c_admitted"])
                byte_pairs[operation] += 1
        self.assertEqual(byte_pairs, {"or": 65536, "xor": 65536})
        self.assertEqual(len(seen), 134168)

    def test_retained_owners_carry_real_after_states_and_explicit_updates(self):
        state = [bytes(range(40)), bytes([0xD3])*24]
        refusals = 0; updates = 0
        for row in cases.persistent_cases():
            for change in row["caller_updates"]:
                mutable = bytearray(state[change["root"]]); mutable[change["offset"]] = change["value"]
                state[change["root"]] = bytes(mutable); updates += 1
            self.assertEqual([x.hex() for x in state], row["roots_hex"])
            result = cases.model(row)
            refusals += not result["admitted"]
            if not result["original_c_admitted"]:
                self.assertEqual(result["roots_after_hex"], row["roots_hex"])
            state = [bytes.fromhex(x) for x in result["roots_after_hex"]]
        self.assertEqual((refusals, updates), (2, 2))

    def test_every_raw_pointer_path_is_refusal_or_zero_count(self):
        rows = list(cases.raw_pointer_cases()); self.assertEqual(len(rows), 192)
        for row in rows:
            if row["expected_return"] == 0:
                self.assertEqual(row["nbits"] & cases.U32, 0)
            else:
                self.assertFalse(cases.admitted(row["pair_length"], row["output_length"], row["nbits"], row["right"]))

    def test_five_compiled_wrong_witnesses_change_weight_or_memory(self):
        source = (Path(__file__).resolve().parents[1]/"src/linux_bitmap_weighted_binary_v1.hepta").read_text()
        variants = list(cases.variants(source)); self.assertEqual(len(variants), 5)
        for name, changed, witness in variants:
            self.assertNotEqual(changed, source)
            good, wrong = cases.model(witness), cases.incorrect_outcome(name, witness)
            self.assertNotEqual((good["return_u64"], good["roots_after_hex"]),
                                (wrong["return_u64"], wrong["roots_after_hex"]), name)

    def test_case_order_and_bytes_are_stable_across_hash_seeds(self):
        code = ("import hashlib,itertools,json,sys;sys.path.insert(0,sys.argv[1]);"
                "import linux_bitmap_weighted_binary_v1_cases as c;h=hashlib.sha256();"
                "rows=itertools.chain(c.cases(),c.protected_cases(),c.persistent_cases(),c.raw_pointer_cases());"
                "[h.update(json.dumps(r,sort_keys=True).encode()) for r in rows];print(h.hexdigest())")
        digests = []
        for seed in ("1", "2"):
            result = subprocess.run([sys.executable, "-S", "-B", "-c", code, str(Path(__file__).parent)],
                                    env=dict(PATH=os.defpath, LANG="C", LC_ALL="C", PYTHONHASHSEED=seed),
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stderr, ""); digests.append(result.stdout.strip())
        self.assertEqual(digests[0], digests[1])


if __name__ == "__main__":
    unittest.main()
