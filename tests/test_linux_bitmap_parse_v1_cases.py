#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check literal Linux parser edge cases and complete owned-state expectations."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_bitmap_parse_v1_cases as cases


class ParserCases(unittest.TestCase):
    def run_case(self, text, bits, status, prefix, *, fill=0xA5):
        row = cases.case("literal", text, bits, bitmap=bytes([fill])*16)
        result = cases.model(row)
        self.assertEqual(result["status"], status)
        self.assertEqual(result["roots_after_hex"][0], row["roots_hex"][0])
        self.assertEqual(bytes.fromhex(result["roots_after_hex"][1]),
                         prefix+bytes([fill])*(16-len(prefix)))
        return result

    def test_little_endian_chunks_and_short_input_clear(self):
        self.run_case(b"2,1", 64, 0, bytes.fromhex("0100000002000000"))
        self.run_case(b"1", 64, 0, bytes.fromhex("0100000000000000"))
        self.run_case(b"1,,5", 64, 0, bytes.fromhex("0500000001000000"))

    def test_parse_errors_preserve_already_written_lower_chunks(self):
        self.run_case(b"g,1", 64, cases.BAD, bytes.fromhex("01000000"))
        self.run_case(b"1,2,3", 64, cases.OVERFLOW, bytes.fromhex("0300000002000000"))
        self.run_case(b"000000001", 32, cases.OVERFLOW, b"")
        self.run_case(b"f", 1, cases.OVERFLOW, bytes.fromhex("0f000000"))

    def test_ninth_nonhex_is_consumed_but_earlier_invalid_byte_is_not(self):
        self.run_case(b"g12345678", 32, 0, bytes.fromhex("78563412"))
        self.run_case(b"gg12345678", 64, cases.BAD, bytes.fromhex("78563412"))
        self.run_case(b"g1234567", 32, cases.BAD, b"")
        self.run_case(b"012345678", 32, cases.OVERFLOW, b"")

    def test_original_nonbreaking_space_and_first_terminator(self):
        self.run_case(b"1\xA02", 64, 0, bytes.fromhex("0200000001000000"))
        self.run_case(b"1\n2", 64, 0, bytes.fromhex("0100000000000000"))
        self.run_case(b"2\0f", 64, 0, bytes.fromhex("0200000000000000"))
        for byte in (9, 11, 12, 13, 32, 44, 160):
            self.run_case(bytes([byte])+b"1"+bytes([byte]), 32, 0, bytes.fromhex("01000000"))

    def test_empty_input_clears_only_requested_bits(self):
        for bits in (0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 127):
            row = cases.case("clear", b"", bits, bitmap=b"\xFF"*16)
            result = cases.model(row)
            self.assertEqual(result["status"], 0)
            whole = int.from_bytes(bytes.fromhex(result["roots_after_hex"][1]), "little")
            self.assertEqual(whole, ((1 << 128)-1) ^ ((1 << bits)-1))
        self.run_case(b"g", 0, cases.OVERFLOW, b"")

    def test_metadata_and_source_refusals_precede_any_write(self):
        rows = [cases.case("short-map", b"1", 64, map_length=7),
                cases.case("short-source", b"g,1", 64, buflen=4),
                cases.case("negative-int", b"1", 1 << 31),
                cases.case("over-cap", b"1", 1, bitmap=b"\xC1"*4097)]
        for row in rows:
            result = cases.model(row)
            self.assertEqual(result["status"], cases.BAD)
            self.assertFalse(result["original_c_admitted"])
            self.assertEqual(result["roots_after_hex"], row["roots_hex"])

    def test_full_carriers_normalize_before_the_bounded_profile(self):
        row = cases.case("normal", b"1\0", (1 << 32)+1, buflen=(1 << 32)+1)
        result = cases.model(row)
        self.assertEqual(result["status"], 0)
        self.assertEqual(bytes.fromhex(result["roots_after_hex"][1])[:4], bytes.fromhex("01000000"))
        row["buflen"] = cases.MASK
        self.assertEqual(cases.model(row)["status"], 0)
        row["buflen"] = 1 << 32
        self.assertEqual(bytes.fromhex(cases.model(row)["roots_after_hex"][1])[0], 0xA4)

    def test_all_generated_records_have_unique_ids_and_finite_owned_views(self):
        seen = set()
        for row in (*cases.cases(), *cases.protected_cases()):
            self.assertNotIn(row["id"], seen); seen.add(row["id"])
            result = cases.model(row)
            self.assertIn(result["status"], (0, cases.BAD, cases.OVERFLOW))
            self.assertEqual(result["roots_after_hex"][0], row["roots_hex"][0])
            self.assertEqual(len(result["roots_after_hex"][1]), len(row["roots_hex"][1]))
        self.assertGreater(len(seen), 6000)

    def test_retained_states_include_partial_error_results(self):
        state = [bytes(32), bytes([0xB5])*24]
        stages = []
        for row in cases.persistent_cases():
            for update in row["caller_updates"]:
                mutable = bytearray(state[update["root"]]); mutable[update["offset"]] = update["value"]
                state[update["root"]] = bytes(mutable)
            self.assertEqual([x.hex() for x in state], row["roots_hex"])
            result = cases.model(row)
            stages.append(result["stage"])
            state = [bytes.fromhex(x) for x in result["roots_after_hex"]]
        for required in ("invalid-digit", "high-bit-overflow", "metadata-refusal", "source-refusal", "success"):
            self.assertIn(required, stages)

    def test_raw_null_pointer_cases_never_require_memory_access(self):
        seen = set()
        for row in cases.raw_pointer_cases():
            self.assertNotIn(row["id"], seen); seen.add(row["id"])
            admitted = cases.metadata_admitted(row["text_length"], row["map_length"], row["nmaskbits"])
            if row["expected_status"] == 0:
                self.assertTrue(admitted)
                self.assertEqual(row["buflen"] & cases.U32, 0)
                self.assertEqual(row["nmaskbits"] & cases.U32, 0)
            elif admitted:
                self.assertEqual(row["text_length"], 0)
                self.assertNotEqual(row["buflen"] & cases.U32, 0)

    def test_six_wrong_modules_have_observable_safe_witnesses(self):
        source = (Path(__file__).resolve().parents[1]/"src/linux_bitmap_parse_v1.hepta").read_text()
        variants = list(cases.variants(source))
        self.assertEqual(len(variants), 6)
        for name, changed, witness in variants:
            self.assertNotEqual(changed, source)
            good, wrong = cases.model(witness), cases.incorrect_outcome(name, witness)
            self.assertNotEqual((good["status"], good["roots_after_hex"]),
                                (wrong["status"], wrong["roots_after_hex"]), name)

    def test_case_order_is_independent_of_hash_seed(self):
        code = ("import hashlib,json,sys;sys.path.insert(0,sys.argv[1]);"
                "import linux_bitmap_parse_v1_cases as c;"
                "rows=[*c.cases(),*c.protected_cases(),*c.persistent_cases(),*c.raw_pointer_cases()];"
                "print(hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())")
        digests = []
        for seed in ("1", "2"):
            result = subprocess.run([sys.executable, "-S", "-B", "-c", code, str(Path(__file__).parent)],
                                    env=dict(PATH=os.defpath, LANG="C", LC_ALL="C", PYTHONHASHSEED=seed),
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stderr, "")
            digests.append(result.stdout.strip())
        self.assertEqual(digests[0], digests[1])


if __name__ == "__main__":
    unittest.main()
