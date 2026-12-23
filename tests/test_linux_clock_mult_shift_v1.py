#!/usr/bin/env python3
"""Independent arithmetic, actual-HIA, full-root and rejection controls."""
import hashlib
import json
from pathlib import Path
import unittest
import linux_clock_mult_shift_v1_reference as reference
import linux_clock_mult_shift_v1_cases as cases
import linux_clock_mult_shift_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "src/linux_clock_mult_shift_v1.hepta"
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
DIVIDER_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
PARSER_OBSERVATIONS = []
LITERAL_GOLDENS = (
    ((1, 0, 0), (0, 32)),
    ((1, 1, 0), (2147483648, 31)),
    ((2, 1, 1), (2147483648, 32)),
    ((3, 1, 0), (1431655765, 32)),
    ((3, 2, 0), (2863311531, 32)),
    ((2, 3, 0), (3221225472, 31)),
    ((1, 4294967295, 0), (4294967294, 0)),
    ((4294967295, 4294967295, 4294967295), (2, 0)),
    ((4294967295, 0, 4294967295), (0, 32)),
    ((4294967295, 1, 4294967295), (0, 30)),
    ((4294967295, 1, 0), (1, 32)),
    ((4294967295, 4294967295, 0), (2147483648, 31)),
    ((4294967295, 4294967295, 2), (1073741824, 30)),
    ((2, 1, 4294967295), (1073741824, 31)),
    ((3, 1, 4294967295), (715827883, 31)),
    ((2147483648, 1, 4294967295), (1, 31)),
    ((2147483648, 4294967295, 4294967295), (4, 0)),
    ((3, 4294967295, 0), (2863311530, 1)),
    ((1, 2147483648, 0), (0, 0)),
    ((1, 2147483647, 0), (4294967294, 1)),
)


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("unique semantic mutation")
    return source.replace(old, new, 1)


def observed(program, case, alignment=0):
    values = tuple(case["args"][:3])
    original = bytes(case["args"][3])
    prefix = bytes((0x83 + 29 * i) & 255 for i in range(32 + alignment))
    suffix = bytes((0xE1 + 17 * i) & 255 for i in range(32))
    allocation = bytearray(prefix + original + suffix)
    before = bytes(allocation)
    view = memoryview(allocation)[len(prefix):len(prefix) + len(original)]
    result = vm.run(program, case["entry"], *values, view)
    expected_return, expected_args = reference.expected(case)
    expected_allocation = prefix + bytes(expected_args[3]) + suffix
    return {"id": case["id"], "origin": case["origin"], "alignment_offset": alignment,
            "arguments": values, "output_bytes": len(original), "before": before.hex(),
            "after": bytes(allocation).hex(), "expected_after": expected_allocation.hex(),
            "return": result["return"], "expected_return": expected_return,
            "input_output_unchanged": bytes(case["args"][3]) == original,
            "arguments_unchanged": tuple(case["args"][:3]) == values, "execution": result}


class ClockMultShiftControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE_PATH.read_text("ascii")
        cls.program = vm.parse(cls.source)

    def assert_observation(self, observation):
        self.assertEqual(observation["return"], observation["expected_return"])
        self.assertEqual(observation["after"], observation["expected_after"])
        self.assertTrue(observation["input_output_unchanged"])
        self.assertTrue(observation["arguments_unchanged"])
        execution = observation["execution"]
        self.assertLessEqual(execution["instructions"], 35807)
        self.assertLessEqual(execution["blocks"], 6374)
        self.assertLessEqual(execution["active_frames_max"], 2)
        if observation["return"] == reference.EINVAL:
            self.assertEqual(execution["stores"], [])
            self.assertEqual(execution["divisions"], [])
            self.assertEqual(observation["after"], observation["before"])
        else:
            self.assertEqual([item[0] for item in execution["stores"]], list(range(8)))
            for division in execution["divisions"]:
                value, divisor = division["arguments"]
                self.assertEqual(division["rounds"], 64)
                self.assertEqual(division["instructions"], 904 + 3 * division["subtract_steps"])
                self.assertLess(division["max_remainder"], divisor)
                self.assertLess(division["max_candidate"], 1 << 33)
                self.assertEqual(value, division["return"] * divisor + division["final_remainder"])

    def test_01_complete_deterministic_corpus_and_full_roots(self):
        selected = cases.selected_cases()
        self.assertEqual(len(selected), 2178)
        self.assertEqual(len({row["id"] for row in selected}), 2178)
        for index, case in enumerate(selected):
            with self.subTest(case=case["id"]):
                observation = observed(self.program, case, index % 8)
                self.assert_observation(observation)
                CORPUS_OBSERVATIONS.append(observation)

    def test_02_twenty_literal_goldens_at_all_byte_offsets(self):
        self.assertEqual(len(LITERAL_GOLDENS), 20)
        for index, (values, pair) in enumerate(LITERAL_GOLDENS):
            self.assertEqual(reference.pair(*values), pair)
            for alignment in range(8):
                case = cases.row("literal/%02d/%d" % (index, alignment), values, origin="literal")
                observation = observed(self.program, case, alignment)
                self.assert_observation(observation)
                output = bytes.fromhex(observation["after"])[32 + alignment:40 + alignment]
                self.assertEqual(output, pair[0].to_bytes(4, "little") + pair[1].to_bytes(4, "little"))
                GOLDEN_OBSERVATIONS.append(observation)

    def test_03_shape_precedes_normalization_and_zero_source(self):
        for length in (0, 1, 4, 7, 9, 16, 64):
            for values in ((0, 1, 1), (1 << 32, MASK, MASK), (1, 1, 0)):
                case = cases.row("shape-priority/%d/%d" % (length, values[0]), values, length, "shape-priority")
                observation = observed(self.program, case, length % 8)
                self.assert_observation(observation)
                self.assertEqual(observation["execution"]["instructions"], 6)
                self.assertNotIn(vm.ENTRY + ":normalize", observation["execution"]["block_visits"])
                PROPERTY_OBSERVATIONS.append(observation)
        for raw_from in (0, 1 << 32, 1 << 63, U32 << 32):
            observation = observed(self.program, cases.row("zero/%d" % raw_from, (raw_from, MASK, MASK)))
            self.assert_observation(observation)
            self.assertEqual(observation["execution"]["instructions"], 13)
            self.assertNotIn(vm.ENTRY + ":initialize", observation["execution"]["block_visits"])
            PROPERTY_OBSERVATIONS.append(observation)

    def test_04_complete_raw_words_normalize_each_axis(self):
        for values in ((3, 2, 0), (2, 1, U32), (U32, U32, U32), (0, 1, 1)):
            baseline = observed(self.program, cases.row("alias-base", values))
            self.assert_observation(baseline)
            for axis in range(3):
                for high in (1 << 32, 1 << 63, U32 << 32):
                    changed = list(values)
                    changed[axis] |= high
                    observation = observed(self.program, cases.row("alias/%d/%d" % (axis, high), changed))
                    self.assert_observation(observation)
                    self.assertEqual((observation["return"], observation["after"]),
                                     (baseline["return"], baseline["after"]))
                    PROPERTY_OBSERVATIONS.append(observation)

    def test_05_private_divider_boundary_equation_and_every_loop_state(self):
        for divisor in (1, 2, 3, 7, 1000, 1000000, 1 << 31, U32 - 1, U32):
            values = (0, 1, divisor - 1, divisor, divisor + 1, U32, 1 << 32, 1 << 63, MASK)
            for value in values:
                result = vm.run(self.program, vm.DIVIDER, value, divisor, trace_divider=True)
                self.assertEqual(result["return"], value // divisor)
                self.assertEqual(len(result["divisions"]), 1)
                division = result["divisions"][0]
                self.assertEqual(division["rounds"], 64)
                self.assertEqual(division["instructions"], 904 + 3 * division["subtract_steps"])
                self.assertEqual(len(division["loop_states"]), 65)
                for original, denom, index, quotient, remainder in division["loop_states"]:
                    self.assertEqual((original, denom), (value, divisor))
                    self.assertTrue(0 <= index <= 64)
                    self.assertTrue(0 <= remainder < divisor)
                    self.assertEqual(value >> index, quotient * divisor + remainder)
                self.assertLess(division["max_candidate"], 1 << 33)
                DIVIDER_OBSERVATIONS.append(result)

    def test_06_all_accuracy_values_and_transitive_cost_equation(self):
        for accuracy in range(33):
            maxsec = 0 if accuracy == 32 else (1 << (31 - accuracy)) + 1
            case = cases.row("accuracy/%d" % accuracy, (U32, U32, maxsec), origin="all-accuracy")
            observation = observed(self.program, case)
            self.assert_observation(observation)
            execution = observation["execution"]
            self.assertEqual(execution["range_arguments"][-1], (0, accuracy))
            m = len(execution["range_arguments"]) - 1
            t = len(execution["trial_arguments"])
            f = execution["block_visits"].get(vm.ENTRY + ":decrement", 0)
            self.assertEqual(m, 32 - accuracy)
            self.assertEqual(execution["instructions"], 63 + 7*m + 9*t + 5*f +
                             sum(row["instructions"] for row in execution["divisions"]))
            PROPERTY_OBSERVATIONS.append(observation)

    def test_07_each_returned_shift_and_first_acceptable_candidate(self):
        for shift in range(1, 33):
            case = cases.row("selected-shift/%d" % shift, (2, 1 << (32 - shift), 0), origin="all-shifts")
            observation = observed(self.program, case)
            self.assert_observation(observation)
            self.assertEqual(bytes.fromhex(observation["after"])[32:40],
                             (1 << 31).to_bytes(4, "little") + shift.to_bytes(4, "little"))
            trials = observation["execution"]["trial_arguments"]
            self.assertEqual([row[3] for row in trials], list(range(32, shift - 1, -1)))
            divisions = observation["execution"]["divisions"]
            self.assertTrue(all(row["return"] >= 1 << 32 for row in divisions[:-1]))
            self.assertLess(divisions[-1]["return"], 1 << 32)
            PROPERTY_OBSERVATIONS.append(observation)

    def test_08_zero_target_and_zero_range_are_defined(self):
        for source in (1, 3, 1 << 31, U32):
            for maxsec in (0, 1, U32):
                case = cases.row("zero-target/%d/%d" % (source, maxsec), (source, 0, maxsec))
                observation = observed(self.program, case)
                self.assert_observation(observation)
                self.assertEqual(bytes.fromhex(observation["after"])[32:40], b"\0\0\0\0\x20\0\0\0")
                self.assertEqual(len(observation["execution"]["divisions"]), 1)
                PROPERTY_OBSERVATIONS.append(observation)

    def test_09_all_failed_retains_last_quotient_and_three_wrong_algorithms(self):
        for values in ((1, U32, 0), (U32, U32, U32), (1, 1 << 31, 0)):
            observation = observed(self.program, cases.row("fallback/%s" % (values,), values))
            self.assert_observation(observation)
            execution = observation["execution"]
            self.assertEqual([row[3] for row in execution["trial_arguments"]], list(range(32, 0, -1)))
            self.assertEqual(len(execution["divisions"]), 32)
            output = bytes.fromhex(observation["after"])[32:40]
            self.assertEqual(int.from_bytes(output[:4], "little"), execution["divisions"][-1]["return"] & U32)
            self.assertEqual(output[4:], b"\0" * 4)
            PROPERTY_OBSERVATIONS.append(observation)
        wrong = (
            ("recompute-at-zero", (1, U32, 0), (U32, 0)),
            ("narrow-before-fit", (1, 1, 0), (0, 32)),
            ("ignore-range", (U32, U32, U32), (1 << 31, 31)),
        )
        for label, values, bad in wrong:
            good = reference.pair(*values)
            self.assertNotEqual(good, bad)
            PROPERTY_OBSERVATIONS.append({"id": label, "arguments": values, "wrong": bad, "expected": good})

    def test_10_sixteen_actual_text_semantic_mutants(self):
        mutations = (
            ("shape-minimum", "compare.eq(output_length,output_extent)", "compare.ge(output_length,output_extent)", (1, 1, 0), 9),
            ("zero-from", "compare.gt(from,zero)", "compare.ge(from,zero)", (0, 1, 1), 8),
            ("omit-u32", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":18446744073709551615}', ((1 << 32) + 1, 1, 0), 8),
            ("wrong-from", "bit.and(input_from,u32_mask)", "bit.and(input_to,u32_mask)", (3, 2, 0), 8),
            ("range-add", "int.mul.wrap(initial_maxsec,initial_from)", "int.add.wrap(initial_maxsec,initial_from)", (U32, U32, U32), 8),
            ("accuracy-31", 'initial_accuracy:u64 = const() {"value":32}', 'initial_accuracy:u64 = const() {"value":31}', (2, 1, 1), 8),
            ("range-high-31", 'high_shift:u64 = const() {"value":32}', 'high_shift:u64 = const() {"value":31}', (U32, U32, 2), 8),
            ("start-shift-31", 'initial_shift:u64 = const() {"value":32}', 'initial_shift:u64 = const() {"value":31}', (2, 1, 0), 8),
            ("rounding-zero", "rounding:u64 = int.shr.checked(trial_from,one)", "rounding:u64 = bit.and(trial_from,trial_zero)", (3, 2, 0), 8),
            ("subtract-rounding", "int.add.wrap(shifted_to,rounding)", "int.sub.wrap(shifted_to,rounding)", (3, 2, 0), 8),
            ("divider-63", 'bit_count:u64 = const() {"value":64}', 'bit_count:u64 = const() {"value":63}', (1, 1 << 31, 0), 8),
            ("divider-strict", "compare.ge(remainder_candidate,bit_divisor)", "compare.gt(remainder_candidate,bit_divisor)", (3, 2, 0), 8),
            ("divider-or", "bit.and(shifted_value,one)", "bit.or(shifted_value,one)", (2, 1, 0), 8),
            ("fallback-value", "publish(last_quotient,next_shift,previous_output)", "publish(previous_to,next_shift,previous_output)", (U32, U32, U32), 8),
            ("fallback-shift", "publish(last_quotient,next_shift,previous_output)", "publish(last_quotient,previous_shift,previous_output)", (U32, U32, U32), 8),
            ("outside-layout", 'address_7:usize = const() {"value":7}', 'address_7:usize = const() {"value":6}', (1, 1, 0), 8),
        )
        for label, old, new, values, length in mutations:
            changed = replace_once(self.source, old, new)
            program = vm.parse(changed)
            case = cases.row("mutant/" + label, values, length, "actual-HIA-mutant")
            observation = observed(program, case)
            self.assertNotEqual((observation["return"], observation["after"]),
                                (observation["expected_return"], observation["expected_after"]), label)
            MUTANT_OBSERVATIONS.append({"id": label, "old": old, "new": new,
                "mutated_source_sha256": hashlib.sha256(changed.encode()).hexdigest(),
                "observation": observation})
        self.assertEqual(len(MUTANT_OBSERVATIONS), 16)

    def test_11_eighteen_typed_parser_refusals(self):
        changes = (
            ("blank", "\nfn clock_mult_shift_div_u64_u32", "\n\nfn clock_mult_shift_div_u64_u32"),
            ("import", "exports(" + vm.ENTRY + ")\n", "exports(" + vm.ENTRY + ")\nimport unknown(u64) -> (u64) effects()\n"),
            ("extra-export", "exports(" + vm.ENTRY + ")", "exports(" + vm.ENTRY + ",unknown)"),
            ("return-type", "raw_maxsec:u64,output:mutbuf) -> (u64)", "raw_maxsec:u64,output:mutbuf) -> (bool)"),
            ("loop-u8", "loop_index:u64,loop_quotient:u64", "loop_index:u8,loop_quotient:u64"),
            ("root-u64", "range_accuracy:u64,range_output:mutbuf)", "range_accuracy:u64,range_output:u64)"),
            ("effect", "effects(write,trap) entry(start)", "effects(trap) entry(start)"),
            ("boolean-constant", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":true}'),
            ("wide-constant", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-key", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":1,"value":4294967295}'),
            ("duplicate-ssa", '  zero:u64 = const() {"value":0}\n  from_valid:bool', '  from:u64 = const() {"value":0}\n  from_valid:bool'),
            ("unknown-target", "trial_start(range_from,range_to,range_accuracy,range_output)", "missing(range_from,range_to,range_accuracy,range_output)"),
            ("entry-backedge", "jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)", "jump start(value,divisor)"),
            ("unknown-operation", "int.mul.wrap(initial_maxsec,initial_from)", "int.div(initial_maxsec,initial_from)"),
            ("unchecked-shift", "int.shr.checked(range_product,high_shift)", "int.shr(range_product,high_shift)"),
            ("cast-mode", 'int.cast(shifted_0) {"mode":"wrap"}', 'int.cast(shifted_0) {"mode":"checked"}'),
            ("store-unbound", "buffer.store(result_output,address_0,octet_0)", "buffer.store(result_output,address_0,raw_from)"),
            ("recursive-call", "digit:u64 = bit.and(shifted_value,one)", 'digit:u64 = call(bit_value,bit_divisor) {"function":"clock_mult_shift_div_u64_u32"}'),
        )
        for label, old, new in changes:
            changed = replace_once(self.source, old, new)
            with self.assertRaises(ValueError, msg=label) as caught:
                vm.parse(changed)
            PARSER_OBSERVATIONS.append({"id": label, "error": str(caught.exception),
                "mutated_source_sha256": hashlib.sha256(changed.encode()).hexdigest()})
        self.assertEqual(len(PARSER_OBSERVATIONS), 18)

    def test_12_exact_divider_maximum_and_explicit_fuel_refusal(self):
        maximum = vm.run(self.program, vm.DIVIDER, MASK, 1)
        minimum = vm.run(self.program, vm.DIVIDER, 0, U32)
        self.assertEqual((maximum["instructions"], maximum["blocks"]), (1096, 195))
        self.assertEqual((minimum["instructions"], minimum["blocks"]), (904, 195))
        self.assertEqual(maximum["divisions"][0]["subtract_steps"], 64)
        self.assertEqual(minimum["divisions"][0]["subtract_steps"], 0)
        with self.assertRaisesRegex(ValueError, "instruction fuel"):
            vm.run(self.program, vm.DIVIDER, MASK, 1, fuel=1095)
        output = bytearray(range(8))
        before = bytes(output)
        with self.assertRaisesRegex(ValueError, "instruction fuel"):
            vm.run(self.program, vm.ENTRY, 1, 1, 0, output, fuel=1)
        self.assertEqual(bytes(output), before)
        with self.assertRaisesRegex(ValueError, "bounded requested"):
            vm.run(self.program, vm.ENTRY, 1, 1, 0, output, fuel=35808)
        PROPERTY_OBSERVATIONS.append({"id": "divider-cost-extrema", "maximum": maximum,
                                      "minimum": minimum, "fuel_refusals": 3})

    def test_13_model_and_interpreter_reject_untyped_inputs(self):
        for bad in (-1, MASK + 1, True, 1.0, "1", None):
            for axis in range(3):
                values = [1, 1, 0]
                values[axis] = bad
                with self.assertRaises(ValueError):
                    reference.expected(cases.row("bad", values))
                output = bytearray(range(8))
                with self.assertRaises(ValueError):
                    vm.run(self.program, vm.ENTRY, *values, output)
                self.assertEqual(output, bytearray(range(8)))
        for bad_output in (bytes(range(8)), memoryview(bytes(range(8))),
                           memoryview(bytearray(range(16)))[::2]):
            with self.assertRaises(ValueError):
                vm.run(self.program, vm.ENTRY, 1, 1, 0, bad_output)
        for normalized in ((0, 1, 0), (U32 + 1, 1, 0), (1, U32 + 1, 0), (1, 1, -1)):
            with self.assertRaises(ValueError):
                reference.pair(*normalized)
        invalid = cases.row("bad-contract", (1, 1, 0))
        invalid["output_index"] = 2
        with self.assertRaises(ValueError):
            reference.expected(invalid)

    def test_14_corpus_is_fresh_deterministic_and_retains_duplicate_stimuli(self):
        first, second = cases.selected_cases(), cases.selected_cases()
        self.assertEqual(len(first), len(second))
        for left, right in zip(first, second):
            self.assertEqual((left["id"], left["entry"], left["origin"], left["output_index"], tuple(left["args"][:3]), bytes(left["args"][3])),
                             (right["id"], right["entry"], right["origin"], right["output_index"], tuple(right["args"][:3]), bytes(right["args"][3])))
            self.assertIsNot(left["args"][3], right["args"][3])
        unique_stimuli = {(tuple(row["args"][:3]), bytes(row["args"][3])) for row in first}
        self.assertLess(len(unique_stimuli), len(first))
        first[0]["args"][3][0] ^= 255
        self.assertNotEqual(first[0]["args"][3], second[0]["args"][3])


if __name__ == "__main__":
    unittest.main()
