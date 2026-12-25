#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Future source-only controls for bitmap_weight_andnot; NOT RUN by the author.

The tests import only the isolated reference, finite cases and typed interpreter.
They do not compile, load native code, use a guest, or integrate the runtime.
"""
import json
from pathlib import Path
import unittest

import linux_bitmap_weight_andnot_v1_cases as cases
import linux_bitmap_weight_andnot_v1_reference as reference
import linux_bitmap_weight_andnot_v1_typed_vm as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bitmap_weight_andnot_v1.hepta"
FIXTURE = ROOT / "tests/fixtures/linux_bitmap_weight_andnot_v1"
ABI = ROOT / "compatibility/native-linux-bitmap-weight-andnot-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-bitmap-weight-andnot-v1-linux-source-lock.json"
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
FUEL_OBSERVATIONS = []
PARSER_REFUSALS = []
DOMAIN_REFUSALS = []


def observe(program, label, entry, data, raw_nbits, raw_right_offset, sink):
    """Preserve the complete input allocation and both exact scalar carriers."""
    root = bytearray(data)
    before = bytes(root)
    expected = reference.expected(entry, before, raw_nbits, raw_right_offset)
    result = vm.run(program, entry, root, raw_nbits, raw_right_offset)
    if result["return"] != expected["return"] or bytes(root) != before:
        raise AssertionError("complete-root result " + label)
    if result["stores"] or result["active_frames_max"] != 1:
        raise AssertionError("readonly single-frame execution")
    if expected["required_bytes"] in (None, 0) and result["loads"]:
        raise AssertionError("zero/refusal performed a byte load")
    sink.append({"label": label, "entry": entry, "raw_nbits": raw_nbits,
                 "raw_right_offset": raw_right_offset, "before": before.hex(),
                 "after": bytes(root).hex(), "return": result["return"],
                 "required_bytes": expected["required_bytes"],
                 "instructions": result["instructions"], "blocks": result["blocks"],
                 "loads": result["loads"], "stores": result["stores"]})
    return result


class WeightAndNotControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.program = vm.parse(cls.source)
        cls.abi = json.loads(ABI.read_text(encoding="utf-8"))

    def test_01_exact_public_contract(self):
        self.assertEqual(tuple(self.program), vm.EXPORTS)
        self.assertEqual(self.abi["export_count"], 2)
        self.assertEqual(self.abi["expected_metadata_bytes"], 672)
        for row in self.abi["exports"]:
            self.assertEqual(row["parameter_codes"], [6, 1, 1])
            self.assertEqual(row["scalar_register_words"], 4)
            self.assertEqual(row["effect_mask"], 10)
            self.assertIsNone(row["output_argument_index"])
        self.assertNotIn("buffer.store(", self.source)
        self.assertNotIn(" = call(", self.source)

    def test_02_complete_finite_case_generator(self):
        count = 0
        for ordinal, item in enumerate(cases.selected_cases()):
            label = str(ordinal).zfill(6) + "/" + item["label"]
            observe(self.program, label, item["entry"], *item["arguments"], OBSERVATIONS)
            count += 1
        self.assertEqual(count, 2042)

    def test_03_exact_literal_and_boundary_corpus(self):
        corpus = json.loads((FIXTURE / "semantic-corpus.json").read_text(encoding="utf-8"))
        self.assertEqual(corpus["case_count"], 220)
        self.assertEqual(corpus["manual_literal_count"], 44)
        self.assertEqual(len(corpus["rows"]), 220)
        for row in corpus["rows"]:
            result = observe(self.program, row["id"], row["entry"],
                             bytes.fromhex(row["data_hex"]), int(row["raw_nbits"]),
                             int(row["raw_right_offset"]), GOLDEN_OBSERVATIONS)
            self.assertEqual(result["return"], int(row["expected_return"]))

    def test_04_cap_before_zero_and_wide_zero(self):
        for entry in vm.EXPORTS:
            for raw in (0, 1 << 32, 1 << 63, ((1 << 64) - (1 << 32))):
                result = observe(self.program, "wide-zero", entry, b"\xa5" * 8192,
                                 raw, (1 << 64) - 1, REFUSAL_OBSERVATIONS)
                self.assertEqual((result["return"], result["instructions"], result["blocks"]),
                                 (0, 11, 3))
                refused = observe(self.program, "cap-before-zero", entry, b"\xa5" * 8193,
                                  raw, 0, REFUSAL_OBSERVATIONS)
                self.assertEqual((refused["return"], refused["instructions"]),
                                 (reference.EINVAL, 6))

    def test_05_full_u64_right_offset(self):
        for entry in vm.EXPORTS:
            for right in (1 << 32, (1 << 32) + 8, 1 << 63, (1 << 64) - 1):
                result = observe(self.program, "full-right", entry, b"\xff" * 8 + b"\0" * 8,
                                 1, right, REFUSAL_OBSERVATIONS)
                self.assertEqual(result["return"], reference.EINVAL)

    def test_06_raw_count_low32_preserved(self):
        for entry in vm.EXPORTS:
            for high in (0, 1 << 32, 1 << 63, ((1 << 64) - (1 << 32))):
                result = observe(self.program, "low32-count", entry, b"\xff" * 8 + b"\0" * 8,
                                 high | 33, 8, REFUSAL_OBSERVATIONS)
                self.assertEqual(result["return"], 33)

    def test_07_complete_profile_word_extents(self):
        for entry, width in reference.ENTRIES.items():
            unit = width // 8
            left = observe(self.program, "one-short-left", entry, b"\xff" * (unit - 1),
                           1, 0, REFUSAL_OBSERVATIONS)
            right = observe(self.program, "one-short-right", entry, b"\xff" * unit + b"\0" * (unit - 1),
                            1, unit, REFUSAL_OBSERVATIONS)
            self.assertEqual(left["return"], reference.EINVAL)
            self.assertEqual(right["return"], reference.EINVAL)
        p32 = observe(self.program, "profile32-four-bytes", vm.EXPORTS[0],
                      b"\xff" * 4, 1, 0, REFUSAL_OBSERVATIONS)
        p64 = observe(self.program, "profile64-needs-eight", vm.EXPORTS[1],
                      b"\xff" * 4, 1, 0, REFUSAL_OBSERVATIONS)
        self.assertEqual(p32["return"], 0)
        self.assertEqual(p64["return"], reference.EINVAL)

    def test_08_exact_alias_all_values(self):
        for entry in vm.EXPORTS:
            for octet in (0, 1, 85, 128, 170, 255):
                result = observe(self.program, "exact-alias", entry, bytes([octet]) * 16,
                                 65, 0, REFUSAL_OBSERVATIONS)
                self.assertEqual(result["return"], 0)

    def test_09_partial_overlap_and_unaligned_views(self):
        for entry in vm.EXPORTS:
            data = bytes((i * 37 + 150) & 255 for i in range(48))
            for right in (1, 3, 4, 7, 8, 15):
                for count in (1, 31, 32, 33, 63, 64, 65):
                    observe(self.program, "partial-overlap", entry, data, count, right,
                            REFUSAL_OBSERVATIONS)

    def test_10_tail_poison_does_not_count(self):
        for entry in vm.EXPORTS:
            for count in (1, 7, 9, 31, 33, 63, 65, 127):
                data = b"\xff" * 16 + b"\0" * 16
                result = observe(self.program, "tail-mask", entry, data, count, 16,
                                 REFUSAL_OBSERVATIONS)
                self.assertEqual(result["return"], count)

    def test_11_maximum_cost_and_complete_allocation(self):
        for entry in vm.EXPORTS:
            result = observe(self.program, "maximum-disjoint", entry,
                             b"\xff" * 4096 + b"\0" * 4096, 32768, 4096,
                             REFUSAL_OBSERVATIONS)
            self.assertEqual(result["return"], 32768)
            self.assertEqual(result["instructions"], 64563)
            self.assertEqual(result["blocks"], 6153)
            self.assertEqual(len(result["loads"]), 8192)
            self.assertEqual(result["stores"], [])

    def test_12_instruction_fuel_exact_boundary(self):
        for entry in vm.EXPORTS:
            data = bytearray(b"\xff" * 8 + b"\0" * 8)
            before = bytes(data)
            expected = 51 + 63 * 2
            exact = vm.run(self.program, entry, data, 33, 8, fuel=expected)
            self.assertEqual(exact["instructions"], expected)
            with self.assertRaisesRegex(ValueError, "transitive instruction fuel"):
                vm.run(self.program, entry, data, 33, 8, fuel=expected - 1)
            self.assertEqual(bytes(data), before)
            FUEL_OBSERVATIONS.append({"entry": entry, "limit": "instructions",
                                      "exact": expected, "one_short": expected - 1,
                                      "before": before.hex(), "after": bytes(data).hex()})

    def test_13_block_fuel_exact_boundary(self):
        for entry in vm.EXPORTS:
            data = bytearray(b"\xff" * 8 + b"\0" * 8)
            before = bytes(data)
            saved = vm.BLOCK_FUEL[entry]
            try:
                vm.BLOCK_FUEL[entry] = 9 + 6 * 2
                exact = vm.run(self.program, entry, data, 33, 8)
                self.assertEqual(exact["blocks"], 21)
                vm.BLOCK_FUEL[entry] = 20
                with self.assertRaisesRegex(ValueError, "transitive block fuel"):
                    vm.run(self.program, entry, data, 33, 8)
            finally:
                vm.BLOCK_FUEL[entry] = saved
            self.assertEqual(bytes(data), before)
            FUEL_OBSERVATIONS.append({"entry": entry, "limit": "blocks",
                                      "exact": 21, "one_short": 20,
                                      "before": before.hex(), "after": bytes(data).hex()})

    def test_14_checked_shift_failure_preserves_root(self):
        for entry, width in reference.ENTRIES.items():
            begin = self.source.index("fn " + entry + "(")
            end = self.source.index("\nend", begin) + len("\nend")
            original = self.source[begin:end]
            old = 'ex_log_word:u64 = const() {"value":' + str(5 if width == 32 else 6) + '}'
            self.assertEqual(original.count(old), 1)
            changed = original.replace(old, 'ex_log_word:u64 = const() {"value":64}')
            mutant = self.source[:begin] + changed + self.source[end:]
            program = vm.parse(mutant)
            data = bytearray(b"\xff" * 8 + b"\0" * 8)
            before = bytes(data)
            with self.assertRaisesRegex(ValueError, "checked shift range"):
                vm.run(program, entry, data, 1, 8)
            self.assertEqual(bytes(data), before)
            FUEL_OBSERVATIONS.append({"entry": entry, "limit": "checked-shift",
                                      "before": before.hex(), "after": bytes(data).hex()})

    def test_15_all_byte_combinations_mathematical_identity(self):
        for left in range(256):
            for right in range(256):
                direct = sum(((left >> bit) & 1) and not ((right >> bit) & 1)
                             for bit in range(8))
                self.assertEqual(direct, (left & (255 - right)).bit_count())
                self.assertEqual((left & ((~right) & 255)), (left & ~right))

    def test_16_semantic_operation_counterexamples(self):
        witnesses = ((255, 255), (255, 0), (170, 85), (128, 0))
        caught = set()
        for left, right in witnesses:
            expected = (left & ~right).bit_count()
            mutants = {"AND": (left & right).bit_count(),
                       "OR": (left | right).bit_count(),
                       "NOT-left": ((255 - left) & right).bit_count(),
                       "boolean": int((left & ~right) != 0)}
            caught.update(name for name, value in mutants.items() if value != expected)
        self.assertEqual(caught, {"AND", "OR", "NOT-left", "boolean"})

    def test_17_parser_refuses_invalid_typed_operations(self):
        edits = (
            ("l0_inverse:u8 = bit.not(l0_right8)", "l0_inverse:u64 = bit.not(l0_right8)"),
            ("l0_inverse:u8 = bit.not(l0_right8)", "l0_inverse:u8 = bit.not(l0_right8,l0_left)"),
            ("l0_inverse:u8 = bit.not(l0_right8)", "l0_inverse:u8 = bit.not(l0_right8) " + '{"value":0}'),
            ("l0_both:u8 = bit.and(l0_left,l0_inverse)", "l0_both:bool = bit.and(l0_left,l0_inverse)"),
            ("effects(read,trap)", "effects(write,trap)"),
            ("l0_left:u8 = buffer.load(l0_data,l0_at)", "l0_left:u8 = buffer.load(l0_data,l0_word)"),
            ('st_cap:usize = const() {"value":8192}', 'st_cap:usize = const() {"value":true}'),
            ("block return_zero()", "block return_zero(unexpected:u64)"),
        )
        for index, (old, new) in enumerate(edits):
            self.assertIn(old, self.source)
            mutant = self.source.replace(old, new, 1)
            with self.assertRaises(ValueError):
                vm.parse(mutant)
            PARSER_REFUSALS.append({"ordinal": index, "old": old, "new": new})
        with self.assertRaises(ValueError):
            vm.parse(self.source.rstrip("\n"))
        PARSER_REFUSALS.append({"ordinal": len(edits), "kind": "missing-terminal-LF"})

    def test_18_strict_scalar_and_byte_domains(self):
        entry = vm.EXPORTS[0]
        for value in (True, False, None, 1.0, -1, 1 << 64, "1", [], {}):
            for slot in (1, 2):
                args = [bytearray(16), 1, 8]
                args[slot] = value
                before = bytes(args[0])
                with self.assertRaises(ValueError):
                    reference.expected(entry, *args)
                with self.assertRaises(ValueError):
                    vm.run(self.program, entry, *args)
                self.assertEqual(bytes(args[0]), before)
                DOMAIN_REFUSALS.append({"entry": entry, "slot": slot,
                                        "kind": type(value).__name__, "repr": repr(value)})
        for value in ([], "00", 1, None):
            with self.assertRaises(ValueError):
                reference.expected(entry, value, 0, 0)
            with self.assertRaises(ValueError):
                vm.run(self.program, entry, value, 0, 0)
            DOMAIN_REFUSALS.append({"entry": entry, "slot": 0,
                                    "kind": type(value).__name__, "repr": repr(value)})

    def test_19_exact_positive_cost_partition(self):
        for entry in vm.EXPORTS:
            for count in (1, 31, 32, 33, 63, 64, 65, 129, 257, 32767):
                required = ((count + 63) // 64) * 8
                data = b"\xff" * required + b"\0" * required
                result = observe(self.program, "cost-partition", entry, data, count, required,
                                 REFUSAL_OBSERVATIONS)
                k = (count + 31) // 32
                self.assertEqual(result["instructions"], 51 + 63 * k)
                self.assertEqual(result["blocks"], 9 + 6 * k)
                self.assertEqual(len(result["loads"]), 8 * k)

    def test_20_frozen_linux_and_complete_inverse(self):
        lock = json.loads(LOCK.read_text(encoding="utf-8"))
        self.assertEqual(lock["selected_functions"], ["bitmap_weight_andnot", "__bitmap_weight_andnot"])
        self.assertEqual(len(lock["files"]), 36)
        for row in lock["files"]:
            data = (ROOT / row["local_path"]).read_bytes()
            self.assertEqual(len(data), row["bytes"])
            import hashlib
            self.assertEqual(hashlib.sha256(data).hexdigest(), row["sha256"])
            self.assertEqual(hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest(),
                             row["git_blob"])
        proof = json.loads((FIXTURE / "hia-whole-inverse.json").read_text(encoding="utf-8"))
        current = self.source
        for edit in reversed(proof["edits"]):
            at = edit["position"]
            self.assertEqual(current[at:at + len(edit["new"])], edit["new"])
            current = current[:at] + edit["old"] + current[at + len(edit["new"]):]
        parent = (FIXTURE / "parent-predicates.hepta.txt").read_text(encoding="utf-8")
        self.assertEqual(current, parent)
        for edit in proof["edits"]:
            at = edit["position"]
            self.assertEqual(current[at:at + len(edit["old"])], edit["old"])
            current = current[:at] + edit["new"] + current[at + len(edit["old"]):]
        self.assertEqual(current, self.source)
        self.assertEqual(vm.COUNTERS["stores"], 0)
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)


if __name__ == "__main__":
    unittest.main()
