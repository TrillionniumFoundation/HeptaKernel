"""Pure model and parsed-HIA controls for the independent ktime delta leaf."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_ktime_delta_v1_reference as reference
import linux_ktime_delta_v1_cases as corpus
import linux_ktime_delta_v1_interpreter as interpreted

CORPUS_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
INTERPRETER_STATS = {}


class DeltaModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / "src/linux_ktime_delta_v1.hepta").read_bytes()
        cls.rows = corpus.cases()

    def test_explicit_signed_boundary_results(self):
        half, mask, modulus = reference.HALF, reference.MASK, reference.MODULUS
        vectors = (
            (0, 0, 0, 0), (half, half, 0, 0),
            (999, 0, 0, 0), (0, 999, 0, 0),
            (1000, 0, 1, 0), (0, 1000, -1, 0),
            (1000000, 0, 1000, 1), (0, 1000000, -1000, -1),
            (half - 1, mask, -9223372036854775, -9223372036854),
            (half, 1, 9223372036854775, 9223372036854),
            (half, half - 1, 0, 0), (half - 1, half, 0, 0),
            (half, 0, -9223372036854775, -9223372036854),
            (0, half, -9223372036854775, -9223372036854),
            (1000, 999, 0, 0), (999, 1000, 0, 0),
            (half - 1, 0, 9223372036854775, 9223372036854),
            (mask, 0, 0, 0),
        )
        machine = interpreted.Interpreter(self.raw)
        for later, earlier, microseconds, milliseconds in vectors:
            for entry, signed_expected in zip(reference.EXPORTS, (microseconds, milliseconds)):
                with self.subTest(later=later, earlier=earlier, entry=entry):
                    self.assertEqual(reference.expected(entry, later, earlier), signed_expected % modulus)
                    self.assertEqual(machine.run(entry, later, earlier), signed_expected % modulus)

    def test_corpus_against_actual_hia_text(self):
        machine = interpreted.Interpreter(self.raw)
        CORPUS_OBSERVATIONS.clear()
        for row in self.rows:
            actual = machine.run(row["entry"], *row["arguments"])
            CORPUS_OBSERVATIONS.append({**row, "actual_interpreted": actual})
            self.assertEqual(actual, row["expected"], row["id"])
        INTERPRETER_STATS.clear()
        INTERPRETER_STATS.update(machine.stats)
        self.assertEqual(machine.stats["interpreted_public_calls"], 3314)
        self.assertEqual(machine.stats["minimum_shift"], 0)
        self.assertEqual(machine.stats["maximum_shift"], 63)
        self.assertEqual(machine.stats["checked_shifts"], 3314 * 64)
        self.assertLess(machine.stats["maximum_call_steps"], 10000)

    def test_corpus_is_deterministic_and_exactly_named(self):
        self.assertEqual(self.rows, corpus.cases())
        self.assertEqual(len(self.rows), 3314)
        self.assertEqual(len({row["id"] for row in self.rows}), 3314)
        self.assertEqual(corpus.summary()["categories"], {
            "explicit-boundary": 40, "signed-anchor-product": 1458,
            "all-bit-positions": 512, "translated-division-cut": 792,
            "deterministic-full-word-pairs": 512})
        self.assertEqual({row["entry"] for row in self.rows}, set(reference.EXPORTS))
        for row in self.rows:
            self.assertTrue(all(type(v) is int and 0 <= v <= reference.MASK
                                for v in [*row["arguments"], row["expected"]]))
        # Serialize full integers; no floating point intermediates.
        self.assertEqual(json.loads(json.dumps(self.rows)), self.rows)

    def test_signed_interval_fold_and_both_overflow_directions(self):
        directions = set()
        for row in self.rows:
            later, earlier = row["arguments"]
            details = reference.facts(row["entry"], later, earlier)
            directions.add(details["wrap_direction"])
            raw_difference = (later - earlier) % reference.MODULUS
            self.assertEqual(details["wrapped_difference"], reference.signed(raw_difference))
            self.assertLessEqual(reference.S64_MIN, details["wrapped_difference"])
            self.assertLessEqual(details["wrapped_difference"], reference.S64_MAX)
        self.assertEqual(directions, {"none", "subtract_modulus", "add_modulus"})

    def test_quotient_remainder_toward_zero_and_range(self):
        for row in self.rows:
            detail = reference.facts(row["entry"], *row["arguments"])
            target, divisor = detail["wrapped_difference"], detail["divisor"]
            quotient, remainder = detail["signed_quotient"], detail["remainder"]
            self.assertEqual(quotient * divisor + remainder, target)
            self.assertLess(abs(remainder), divisor)
            self.assertTrue(remainder == 0 or (remainder < 0) == (target < 0))
            self.assertLessEqual(abs(quotient), reference.HALF // divisor)
            self.assertEqual(quotient % reference.MODULUS, row["expected"])
        self.assertEqual(reference.truncate(-999, 1000), 0)
        self.assertEqual(reference.truncate(-1001, 1000), -1)
        self.assertNotEqual(reference.truncate(-1001, 1000), -1001 // 1000)

    def test_simultaneous_modular_translation(self):
        translations = (0, 1, 999, 1000000, reference.HALF, reference.MASK)
        for later, earlier in corpus.deterministic_pairs(64):
            for offset in translations:
                for entry in reference.EXPORTS:
                    shifted = ((later + offset) % reference.MODULUS,
                               (earlier + offset) % reference.MODULUS)
                    self.assertEqual(reference.expected(entry, *shifted),
                                     reference.expected(entry, later, earlier))

    def test_antisymmetry_has_explicit_antipodal_exception(self):
        pairs = corpus.deterministic_pairs(256) + [
            (reference.HALF, 0), (0, reference.HALF), (0, 0)]
        for later, earlier in pairs:
            delta_raw = (later - earlier) % reference.MODULUS
            for entry in reference.EXPORTS:
                left = reference.signed(reference.expected(entry, later, earlier))
                right = reference.signed(reference.expected(entry, earlier, later))
                if delta_raw == reference.HALF:
                    self.assertEqual(left, right)
                    self.assertLess(left, 0)
                    self.assertNotEqual(left, -right)
                else:
                    self.assertEqual(left, -right)

    def test_nested_unit_conversion_matches_each_divisor(self):
        us, ms = reference.EXPORTS
        for later, earlier in corpus.deterministic_pairs(256):
            microseconds = reference.signed(reference.expected(us, later, earlier))
            milliseconds = reference.signed(reference.expected(ms, later, earlier))
            self.assertEqual(reference.truncate(microseconds, 1000), milliseconds)

    def test_subtraction_precedes_conversion(self):
        entry = reference.EXPORTS[0]
        converted_first = reference.truncate(1000, 1000) - reference.truncate(999, 1000)
        self.assertEqual(converted_first, 1)
        self.assertEqual(reference.expected(entry, 1000, 999), 0)
        self.assertEqual(reference.expected(entry, reference.HALF - 1, reference.MASK),
                         (-9223372036854775) % reference.MODULUS)

    def test_raw_arguments_are_full_u64_and_negative_results_are_data(self):
        machine = interpreted.Interpreter(self.raw)
        entry = reference.EXPORTS[0]
        for invalid in (-1, reference.MODULUS, True, False, 1.0, "1", None):
            for later, earlier in ((invalid, 0), (0, invalid)):
                with self.assertRaises(ValueError):
                    reference.expected(entry, later, earlier)
                with self.assertRaises(ValueError):
                    machine.run(entry, later, earlier)
        for wrong in ("unknown", "ktime_us_delta"):
            with self.assertRaises(ValueError):
                machine.run(wrong, 0, 0)
            with self.assertRaises(ValueError):
                reference.expected(wrong, 0, 0)
        raw_negative_one = machine.run(entry, 0, 1000)
        self.assertEqual(raw_negative_one, reference.MASK)
        self.assertEqual(reference.signed(raw_negative_one), -1)

    def test_actual_hia_semantic_mutants_are_detected(self):
        entry = reference.EXPORTS[0]
        base = self.raw
        prefix = (
            b"fn native_linux_ktime_us_delta_v1(later:u64,earlier:u64) -> (u64) effects(trap) entry(start)\n"
            b"block start(later:u64,earlier:u64)\n"
            b"  delta:u64 = int.sub.wrap(later,earlier)\n"
            b"  result:u64 = call(delta) {\"function\":\"lktime_delta_to_us_v1\"}\n"
            b"  ret(result)\nend\n")
        converted_first = (
            b"fn native_linux_ktime_us_delta_v1(later:u64,earlier:u64) -> (u64) effects(trap) entry(start)\n"
            b"block start(later:u64,earlier:u64)\n"
            b"  converted_later:u64 = call(later) {\"function\":\"lktime_delta_to_us_v1\"}\n"
            b"  converted_earlier:u64 = call(earlier) {\"function\":\"lktime_delta_to_us_v1\"}\n"
            b"  result:u64 = int.sub.wrap(converted_later,converted_earlier)\n"
            b"  ret(result)\nend\n")
        self.assertEqual(base.count(prefix), 1)
        mutants = (
            ("reverse-subtraction", base.replace(b"int.sub.wrap(later,earlier)", b"int.sub.wrap(earlier,later)", 1), 2000, 0),
            ("add-instead-of-subtract", base.replace(b"int.sub.wrap(later,earlier)", b"int.add.wrap(later,earlier)", 1), 2000, 1000),
            ("omit-earlier", base.replace(b"call(delta)", b"call(later)", 1), 1000, 999),
            ("convert-before-subtract", base.replace(prefix, converted_first, 1), 1000, 999),
            ("wrong-output-unit", base.replace(b'{"function":"lktime_delta_to_us_v1"}', b'{"function":"lktime_delta_to_ms_v1"}', 1), 1000000, 0),
            ("signed-min-treated-positive", base.replace(b"compare.ge(value,sign_bit)", b"compare.gt(value,sign_bit)", 1), reference.HALF, 0),
            ("omit-top-bit", base.replace(b'const() {"value":64}', b'const() {"value":63}', 1), reference.HALF, 0),
            ("wrong-divisor", base.replace(b'const() {"value":1000}', b'const() {"value":1001}'), 1000, 0),
            ("shift-range-fault", base.replace(b"int.sub.wrap(bit_index,one)", b"int.add.wrap(bit_index,one)", 1), 1000, 0),
        )
        MUTANT_OBSERVATIONS.clear()
        for name, raw, later, earlier in mutants:
            self.assertNotEqual(raw, base, name)
            expected = reference.expected(entry, later, earlier)
            observation = {"name": name, "entry": entry, "arguments": [later, earlier],
                           "expected": expected, "kind": "parsed-HIA source mutant"}
            try:
                value = interpreted.Interpreter(raw).run(entry, later, earlier)
            except ValueError as exc:
                observation.update({"rejected": True, "error": str(exc)})
                self.assertEqual(name, "shift-range-fault")
            else:
                observation.update({"rejected": False, "actual_interpreted": value})
                self.assertNotEqual(value, expected, name)
            MUTANT_OBSERVATIONS.append(observation)
        self.assertEqual(len(MUTANT_OBSERVATIONS), 9)

    def test_parser_rejects_malformed_or_unsupported_text(self):
        mutants = (
            self.raw.replace(b"\nfn ", b"\n\nfn ", 1),
            self.raw.replace(b"int.sub.wrap(later,earlier)", b"int.xor(later,earlier)", 1),
            self.raw.replace(b'{"function":"lktime_delta_to_us_v1"}', b'{"function":"external_missing"}', 1),
            self.raw.replace(b"call(delta)", b"call(delta,earlier)", 1),
            self.raw.replace(b"  result:u64 = call(delta)", b"  delta:u64 = call(delta)", 1),
            self.raw.replace(b'{"function":"lktime_delta_div_1000_v1"}', b'{"function":"lktime_delta_to_us_v1"}', 1),
            self.raw.replace(b"  result:u64 = call(delta)", b"  result:bool = call(delta)", 1),
        )
        for index, candidate in enumerate(mutants):
            with self.subTest(index=index), self.assertRaises(ValueError):
                interpreted.parse(candidate)

    def test_interpreter_has_bounded_nonterminating_text_control(self):
        raw = (
            b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
            b"exports(repeated)\n"
            b"fn repeated(later:u64,earlier:u64) -> (u64) effects(trap) entry(start)\n"
            b"block start(later:u64,earlier:u64)\n"
            b"  jump again(later,earlier)\n"
            b"block again(next_later:u64,next_earlier:u64)\n"
            b"  jump again(next_later,next_earlier)\nend\n")
        machine = interpreted.Interpreter(raw)
        with self.assertRaisesRegex(ValueError, "bounded interpreter step limit"):
            machine.run("repeated", 0, 0)
        self.assertEqual(machine.stats["instruction_steps"], 10001)
        self.assertEqual(machine.stats["interpreted_public_calls"], 0)

    def test_reference_has_no_float_rounding_or_machine_dependency(self):
        for numerator in (reference.S64_MIN, reference.S64_MIN + 1, -1000001,
                          -1001, -1, 0, 1, 1001, reference.S64_MAX):
            for divisor in (1000, 1000000):
                quotient = reference.truncate(numerator, divisor)
                self.assertIs(type(quotient), int)
                self.assertLessEqual(abs(quotient * divisor), abs(numerator))
                self.assertLess(abs(numerator - quotient * divisor), divisor)
        for numerator, divisor in ((True, 1), (1, True), (1, 0), (1, -1), (1.0, 1000)):
            with self.assertRaises(ValueError):
                reference.truncate(numerator, divisor)


if __name__ == "__main__":
    unittest.main(verbosity=2)
