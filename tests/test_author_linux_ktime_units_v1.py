"""Canonical source, inverse and bounded actual-HIA interpretation controls.

The interpreter runs only text using Python integers. These controls do not
compile or load a subject. Observations are retained by the outer audit driver.
"""
from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
import author_linux_ktime_units_v1 as author
import linux_ktime_units_v1_cases as cases
import linux_ktime_units_v1_reference as reference
from linux_ktime_units_v1_interpreter import Interpreter, parse

SOURCE = (ROOT / author.SOURCE_REL).read_bytes()
INPUTS = author.read_inputs()
OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
CANONICAL_STATS = []


def replace_once(raw: bytes, old: bytes, new: bytes) -> bytes:
    assert raw.count(old) == 1, old
    return raw.replace(old, new)


def record(vm, row, control):
    actual = vm.run(row["export"], row["input_raw"])
    OBSERVATIONS.append({**row, "actual_raw": actual, "control": control,
                         "execution": "bounded_python_interpretation_of_actual_hia_text"})
    return actual


class AuthorControls(unittest.TestCase):
    def test_canonical_author_and_declared_inputs(self):
        report = author.check()
        self.assertEqual(report["functions"], 4)
        self.assertEqual(report["external_imports"], 0)
        self.assertEqual(len(report["whole_parent_helper_inverses"]), 2)
        self.assertEqual(set(report["source_inputs"]), set(author.source_paths()))
        self.assertEqual(report["qualification"]["new_subject_calls"], 0)

    def test_whole_private_helpers_restore_exact_original(self):
        found = author.functions(SOURCE)
        original = author.functions(INPUTS[author.PARENT])[author.PARENT_FUNCTION]
        for divisor in author.DIVISORS:
            restored = author.restore_helper(found[author.helper_name(divisor)], divisor)
            self.assertEqual(restored, original)
        self.assertEqual(SOURCE, author.derive_source(INPUTS))

    def test_complete_scalar_abi(self):
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        module = parse(SOURCE)
        self.assertEqual(module["exports"], author.EXPORTS)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["buffers"], 0)
        for row, divisor in zip(abi["exports"], (1000, 1000000)):
            self.assertEqual((row["parameter_codes"], row["result_code"], row["effect_mask"],
                              row["scalar_register_words"], row["metadata_contract"]),
                             ([1], 1, 8, 1, 1))
            self.assertEqual(row["divisor"], divisor)
        self.assertTrue(abi["s64_min_supported"])
        self.assertFalse(abi["saturation"])

    def test_actual_hia_against_complete_corpus(self):
        vm = Interpreter(SOURCE)
        rows = cases.corpus()
        for row in rows:
            self.assertEqual(record(vm, row, "full-corpus"), row["expected_raw"], row["name"])
        self.assertEqual(vm.stats["checked_shifts"], len(rows) * 64)
        self.assertEqual((vm.stats["minimum_shift"], vm.stats["maximum_shift"]), (0, 63))
        self.assertLess(vm.stats["maximum_call_steps"], 10000)
        CANONICAL_STATS.append({"control": "full-corpus", **vm.stats})

    def test_actual_hia_handwritten_signed_endpoints(self):
        vm = Interpreter(SOURCE)
        for value, us, ms in cases.literal_boundaries():
            for export, expected in zip(author.EXPORTS, (us, ms)):
                row = {"name": "literal-" + str(value) + "-" + export,
                       "export": export, "input_raw": reference.encode(value),
                       "expected_raw": reference.encode(expected)}
                self.assertEqual(record(vm, row, "handwritten-endpoints"), reference.encode(expected))
        CANONICAL_STATS.append({"control": "handwritten-endpoints", **vm.stats})

    def test_semantic_mutants_have_concrete_counterexamples(self):
        public_us = "native_linux_ktime_to_us_v1"
        base = SOURCE
        original_functions = author.functions(base)
        first_wrapper = original_functions[public_us]
        first_helper = original_functions[author.helper_name(1000)]
        mutants = []

        def changed(name, part, replacement, word):
            mutants.append((name, replace_once(base, part, replacement), public_us, word))

        changed("MIN-misclassified-as-positive", first_wrapper,
                first_wrapper.replace(b"compare.ge(value,sign_bit)", b"compare.gt(value,sign_bit)"), 1 << 63)
        changed("unsigned-negative-magnitude", first_wrapper,
                first_wrapper.replace(b"int.sub.wrap(negative_zero,negative_value)",
                                      b"int.sub.wrap(negative_value,negative_zero)"), reference.encode(-1001))
        changed("lost-negative-encoding", first_wrapper,
                first_wrapper.replace(b"int.sub.wrap(negative_zero,quotient)",
                                      b"int.sub.wrap(quotient,negative_zero)"), reference.encode(-1001))
        changed("32-bit-division-loop", first_helper,
                first_helper.replace(b'bit_count:u64 = const() {"value":64}',
                                     b'bit_count:u64 = const() {"value":32}'), 1 << 63)
        changed("microsecond-divisor-is-millisecond", first_helper,
                first_helper.replace(b'{"value":1000}', b'{"value":1000000}'), 1000)
        changed("wrong-private-provider", first_wrapper,
                first_wrapper.replace(b'"lktime_units_div_1000_v1"', b'"lktime_units_div_1000000_v1"'), 1000)
        floor_wrapper = first_wrapper.replace(
            b"  negative_result:u64 = int.sub.wrap(negative_zero,quotient)\n",
            b'  rounding_one:u64 = const() {"value":1}\n'
            b"  floor_quotient:u64 = int.add.wrap(quotient,rounding_one)\n"
            b"  negative_result:u64 = int.sub.wrap(negative_zero,floor_quotient)\n")
        changed("negative-floor-rounding", first_wrapper, floor_wrapper, reference.encode(-999))
        low32_wrapper = first_wrapper.replace(
            b'  positive_result:u64 = call(positive_value) {"function":"lktime_units_div_1000_v1"}\n',
            b'  low32_mask:u64 = const() {"value":4294967295}\n'
            b"  low32_value:u64 = bit.and(positive_value,low32_mask)\n"
            b'  positive_result:u64 = call(low32_value) {"function":"lktime_units_div_1000_v1"}\n')
        changed("high-input-bits-discarded", first_wrapper, low32_wrapper, (1 << 40) + 1000)
        for name, candidate, export, word in mutants:
            with self.assertRaises(AssertionError):
                author.inverse_report(candidate, INPUTS)
            vm = Interpreter(candidate)
            actual = vm.run(export, word)
            expected = reference.expected(export, word)
            self.assertNotEqual(actual, expected, name)
            MUTANT_OBSERVATIONS.append({
                "name": name, "source_sha256": hashlib.sha256(candidate).hexdigest(),
                "input_raw": word, "export": export, "expected_raw": expected,
                "actual_raw": actual, "detected": True, "interpreter": vm.stats,
            })
        self.assertEqual(len(mutants), 8)

    def test_illegal_shift_and_external_call_are_refused(self):
        helper = author.functions(SOURCE)[author.helper_name(1000)]
        candidate = replace_once(SOURCE, helper, helper.replace(
            b'bit_count:u64 = const() {"value":64}', b'bit_count:u64 = const() {"value":65}'))
        with self.assertRaisesRegex(ValueError, "checked shift"):
            Interpreter(candidate).run(author.EXPORTS[0], 1 << 63)
        unknown = SOURCE.replace(b'"lktime_units_div_1000_v1"', b'"missing_external_provider"')
        with self.assertRaisesRegex(ValueError, "external/unknown call"):
            parse(unknown)
        MUTANT_OBSERVATIONS.extend([
            {"name": "shift-count-64", "source_sha256": hashlib.sha256(candidate).hexdigest(),
             "detected": True, "reason": "checked shift rejects 64"},
            {"name": "undeclared-provider", "source_sha256": hashlib.sha256(unknown).hexdigest(),
             "detected": True, "reason": "closed call graph rejects unknown function"},
        ])

    def test_source_parser_rejects_wrong_profile_and_effect(self):
        with self.assertRaisesRegex(ValueError, "wrong profile"):
            parse(SOURCE.replace(b"hepta.hia.program.disjoint.v1", b"hepta.hia.program.unknown.v1", 1))
        with self.assertRaises(ValueError):
            parse(SOURCE.replace(b"effects(trap)", b"effects()", 1))
        with self.assertRaises(ValueError):
            parse(SOURCE + b"imports(invented)\n")

    def test_complete_upstream_files_and_lp64_branch(self):
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(lock["commit"], author.LINUX_COMMIT)
        self.assertEqual(len(lock["files"]), 9)
        self.assertIn("not a recursive C build-input closure", lock["scope"])
        for row in lock["files"]:
            self.assertEqual(author.identity((ROOT / row["path"]).read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
        author.verify_upstream(INPUTS)

    def test_no_extra_newline_between_functions(self):
        self.assertNotIn(b"\n\n", SOURCE)
        original_wire_error = SOURCE.replace(b"\nend\nfn ", b"\nend\n\nfn ", 1)
        self.assertNotEqual(original_wire_error, SOURCE)
        with self.assertRaisesRegex(ValueError, "empty lines"):
            parse(original_wire_error)

    def test_compiler_sources_are_data_not_imports(self):
        self.assertNotIn("generate_hia_selfhost", sys.modules)
        self.assertNotIn("hia_selfhost_signed", sys.modules)
        signed = INPUTS["tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt"].decode()
        generator = INPUTS["tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt"].decode()
        self.assertIn("if t >= 11 and t <= 15:", signed)
        self.assertIn('TYPES = {"u64": 1', generator)
        self.assertNotIn(b"buffer.", SOURCE)
        self.assertNotIn(b"selfhost_exec", SOURCE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
