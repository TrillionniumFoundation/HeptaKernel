#!/usr/bin/env python3
"""Pure source, integer-model and typed-HIA controls; no machine execution."""
import ast
import hashlib
import json
from pathlib import Path
import unittest

import author_linux_clockevent_delta2ns_v1 as author
import linux_clockevent_delta2ns_v1_reference as reference
import linux_clockevent_delta2ns_v1_cases as cases
import linux_clockevent_delta2ns_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "src/linux_clockevent_delta2ns_v1.hepta"
PARENT_SOURCE = ROOT / "src/linux_clock_mult_shift_v1.hepta"
PARENT_TEXT = ROOT / "tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt"
GOLDEN_PATH = ROOT / "tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt"
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
DIVIDER_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []


def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError("unique text mutation required")
    return source.replace(before, after, 1)


def row(label, export, values, length=16):
    return {"id": label, "export": export, "values": list(values), "output_length": length}


def literal_goldens():
    tree = ast.parse(GOLDEN_PATH.read_text("ascii"))
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign) or
            len(tree.body[0].targets) != 1 or
            not isinstance(tree.body[0].targets[0], ast.Name) or
            tree.body[0].targets[0].id != "GOLDENS"):
        raise ValueError("literal-only golden data")
    value = ast.literal_eval(tree.body[0].value)
    if type(value) is not tuple or any(type(r) is not tuple or len(r) != 7 for r in value):
        raise ValueError("complete literal golden rows")
    return value


def observed(program, case, alignment=0):
    if type(alignment) is not int or not 0 <= alignment <= 7:
        raise ValueError("explicit byte offset")
    values = tuple(case["values"])
    length = case["output_length"]
    if type(length) is not int or not 0 <= length <= 4096:
        raise ValueError("bounded resident test output")
    case_before = json.dumps(case, sort_keys=True, separators=(",", ":"))
    payload = bytes((0x35 + 43*i) & 255 for i in range(length))
    prefix = bytes((0x83 + 29*i) & 255 for i in range(32 + alignment))
    suffix = bytes((0xE1 + 17*i) & 255 for i in range(32))
    allocation = bytearray(prefix + payload + suffix)
    before = bytes(allocation)
    view = memoryview(allocation)[len(prefix):len(prefix) + length]
    result = vm.run(program, case["export"], *values, view)
    expected_return, expected_output = reference.evaluate(case["export"], values, length)
    expected_payload = payload if expected_output is None else expected_output
    return {"id": case["id"], "export": case["export"], "arguments": values,
            "output_bytes": length, "alignment_offset": alignment,
            "view_offset_bytes": len(prefix), "before": before.hex(),
            "after": bytes(allocation).hex(),
            "expected_after": (prefix + expected_payload + suffix).hex(),
            "return": result["return"], "expected_return": expected_return,
            "case_unchanged": json.dumps(case, sort_keys=True, separators=(",", ":")) == case_before,
            "execution": result}


class ClockeventDelta2nsControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE_PATH.read_text("ascii")
        cls.program = vm.parse(cls.source)

    def assert_observation(self, observation):
        self.assertEqual(observation["return"], observation["expected_return"])
        self.assertEqual(observation["after"], observation["expected_after"])
        self.assertTrue(observation["case_unchanged"])
        execution = observation["execution"]
        self.assertLessEqual(execution["instructions"], 4096)
        self.assertLessEqual(execution["blocks"], 512)
        self.assertLessEqual(execution["active_frames_max"], 3)
        if observation["return"] == reference.EINVAL:
            self.assertEqual(execution["stores"], [])
            self.assertEqual(execution["divisions"], [])
            self.assertEqual(observation["after"], observation["before"])
        else:
            self.assertEqual(observation["return"], 0)
            self.assertEqual([item[0] for item in execution["stores"]], list(range(16)))
            self.assertEqual(len(execution["divisions"]), 1)
            expected_frames = 3 if observation["export"] == reference.MINIMUM else 2
            self.assertEqual(execution["active_frames_max"], expected_frames)
            division = execution["divisions"][0]
            numerator, denominator = division["arguments"]
            self.assertTrue(1 <= denominator <= U32)
            self.assertEqual(division["rounds"], 64)
            self.assertEqual(division["instructions"], 904 + 3*division["subtract_steps"])
            self.assertLess(division["max_remainder"], denominator)
            self.assertLess(division["max_candidate"], 1 << 33)
            self.assertEqual(numerator, division["return"]*denominator + division["final_remainder"])

    def test_01_complete_deterministic_corpus_and_full_roots(self):
        selected = cases.cases()
        # Independently counted groups: grid, threshold, strict, bool, aliases,
        # malformed output shapes and the retained deterministic-word cohort.
        self.assertEqual(len(selected), 4800 + 1143 + 45 + 6 + 180 + 80 + 1024)
        self.assertEqual(len({item["id"] for item in selected}), len(selected))
        for index, case in enumerate(selected):
            with self.subTest(case=case["id"]):
                observation = observed(self.program, case, index % 8)
                self.assert_observation(observation)
                CORPUS_OBSERVATIONS.append(observation)

    def test_02_eighteen_literal_goldens_at_all_byte_offsets(self):
        goldens = literal_goldens()
        self.assertEqual(len(goldens), 18)
        self.assertEqual(len({g[0] for g in goldens}), 18)
        for label, latch, mult, shift, ismax, nanos, corrected in goldens:
            expected = nanos.to_bytes(8, "little") + corrected.to_bytes(8, "little")
            self.assertEqual(reference.evaluate(reference.BOUND, (latch, mult, shift, ismax)), (0, expected))
            for alignment in range(8):
                observation = observed(self.program,
                    row("golden/" + label, reference.BOUND, (latch, mult, shift, ismax)), alignment)
                self.assert_observation(observation)
                begin = observation["view_offset_bytes"]
                self.assertEqual(bytes.fromhex(observation["after"])[begin:begin+16], expected)
                GOLDEN_OBSERVATIONS.append(observation)

    def test_03_shape_precedes_all_normalization_and_arithmetic(self):
        for export in (reference.MINIMUM, reference.BOUND):
            for length in (0, 1, 7, 8, 15, 17, 32, 33):
                for values in ((0, 0, 0), (MASK, 0, 64), (MASK, MASK, MASK)):
                    args = values + ((MASK,) if export == reference.BOUND else ())
                    observation = observed(self.program, row("shape", export, args, length), length % 8)
                    self.assert_observation(observation)
                    self.assertEqual(observation["return"], reference.EINVAL)
                    visits = observation["execution"]["block_visits"]
                    self.assertNotIn(vm.BOUND + ":normalize", visits)
                    self.assertEqual(observation["execution"]["instructions"],
                                     9 if export == reference.MINIMUM else 6)
                    PROPERTY_OBSERVATIONS.append(observation)

    def test_04_invalid_low32_shift_precedes_multiplier_correction(self):
        for shift in (64, 65, 127, U32, (1 << 32) + 64, MASK):
            for mult in (0, 1, MASK):
                for export in (reference.MINIMUM, reference.BOUND):
                    values = (MASK, mult, shift) + ((1 << 32,) if export == reference.BOUND else ())
                    observation = observed(self.program, row("shift", export, values))
                    self.assert_observation(observation)
                    self.assertEqual(observation["return"], reference.EINVAL)
                    self.assertNotIn(vm.BOUND + ":correct_multiplier", observation["execution"]["block_visits"])
                    self.assertEqual(observation["execution"]["instructions"],
                                     15 if export == reference.MINIMUM else 12)
                    PROPERTY_OBSERVATIONS.append(observation)

    def test_05_full_word_normalization_and_truthiness(self):
        for low in ((1001, 0, 0), (7001, 7, 0), (MASK, U32, 63), (MASK, 1, 64)):
            baseline = observed(self.program, row("base", reference.BOUND, low + (1,)))
            self.assert_observation(baseline)
            for axis in (1, 2):
                for high in (1 << 32, 1 << 63, U32 << 32):
                    values = list(low + (1,))
                    values[axis] |= high
                    observation = observed(self.program, row("word-alias", reference.BOUND, values))
                    self.assert_observation(observation)
                    self.assertEqual((observation["return"], observation["after"]),
                                     (baseline["return"], baseline["after"]))
                    PROPERTY_OBSERVATIONS.append(observation)
        for ismax in (0, 1, 2, 1 << 32, 1 << 63, MASK):
            observation = observed(self.program, row("full-bool", reference.BOUND, (7001, 7, 0, ismax)))
            self.assert_observation(observation)
            begin = observation["view_offset_bytes"]
            nanos = int.from_bytes(bytes.fromhex(observation["after"])[begin:begin+8], "little")
            self.assertEqual(nanos, 1001 if ismax == 0 else 1000)
            PROPERTY_OBSERVATIONS.append(observation)
        self.assertEqual(reference.evaluate(reference.MINIMUM, (1 << 32, 1, 0))[1][:8],
                         (1 << 32).to_bytes(8, "little"))
        self.assertNotEqual(reference.evaluate(reference.MINIMUM, (1 << 32, 1, 0)),
                            reference.evaluate(reference.MINIMUM, (0, 1, 0)))

    def test_06_public_wrapper_equals_explicit_minimum_policy(self):
        for latch in (0, 1001, 7001, (1 << 63), MASK):
            for mult, shift in ((0, 0), (7, 0), (9, 3), (U32, 63), (1, 64)):
                for length in (15, 16):
                    left = observed(self.program, row("wrapper", reference.MINIMUM, (latch, mult, shift), length), 3)
                    right = observed(self.program, row("explicit", reference.BOUND, (latch, mult, shift, 0), length), 3)
                    self.assert_observation(left)
                    self.assert_observation(right)
                    self.assertEqual((left["return"], left["after"]), (right["return"], right["after"]))
                    self.assertEqual(left["execution"]["instructions"], right["execution"]["instructions"] + 3)
                    PROPERTY_OBSERVATIONS.extend((left, right))

    def test_07_all_64_shift_overflow_boundaries(self):
        for shift in range(64):
            limit = MASK >> shift
            for latch in sorted({max(0, limit-1), limit, min(MASK, limit+1)}):
                observation = observed(self.program, row("overflow/%d/%d" % (shift, latch),
                    reference.MINIMUM, (latch, 1, shift)), shift % 8)
                self.assert_observation(observation)
                wide = latch * (1 << shift)
                saturated = wide > MASK
                expected = MASK if saturated else max(1000, wide)
                begin = observation["view_offset_bytes"]
                self.assertEqual(int.from_bytes(bytes.fromhex(observation["after"])[begin:begin+8], "little"), expected)
                self.assertEqual(vm.BOUND + ":saturate" in observation["execution"]["block_visits"], saturated)
                PROPERTY_OBSERVATIONS.append(observation)

    def test_08_zero_multiplier_correction_and_minimum_nanoseconds(self):
        for raw_mult in (0, 1 << 32, 1 << 63, U32 << 32):
            for latch, shift in ((0, 0), (999, 0), (1001, 0), (1, 63), (2, 63)):
                observation = observed(self.program, row("zero-correction", reference.BOUND,
                    (latch, raw_mult, shift, MASK)))
                self.assert_observation(observation)
                begin = observation["view_offset_bytes"]
                self.assertEqual(bytes.fromhex(observation["after"])[begin+8:begin+16], (1).to_bytes(8, "little"))
                self.assertIn(vm.BOUND + ":replace_zero", observation["execution"]["block_visits"])
                PROPERTY_OBSERVATIONS.append(observation)
        for latch in (0, 1, 999, 1000, 1001):
            observation = observed(self.program, row("clamp", reference.BOUND, (latch, 1, 0, 0)))
            self.assert_observation(observation)
            self.assertEqual(vm.BOUND + ":clamp" in observation["execution"]["block_visits"], latch <= 1000)
            PROPERTY_OBSERVATIONS.append(observation)

    def test_09_strict_rounding_space_equality_is_not_relaxed(self):
        for mult in (2, 3, 7, 1000, U32):
            for delta in (-1, 0, 1):
                latch = MASK - (mult-1) + delta
                observation = observed(self.program, row("strict/%d/%d" % (mult, delta),
                    reference.BOUND, (latch, mult, 0, 0)))
                self.assert_observation(observation)
                visits = observation["execution"]["block_visits"]
                self.assertEqual(vm.BOUND + ":round_add" in visits, delta < 0)
                PROPERTY_OBSERVATIONS.append(observation)
        exact = reference.evaluate(reference.BOUND, (MASK-2, 3, 0, 0))[1]
        self.assertEqual(int.from_bytes(exact[:8], "little"), 6148914691236517204)
        self.assertNotEqual(int.from_bytes(exact[:8], "little"), MASK // 3)

    def test_10_maximum_rounding_threshold_uses_unsigned_power(self):
        for shift in range(64):
            threshold = 1 << shift
            multipliers = sorted({max(1, min(U32, threshold-1)),
                                  min(U32, threshold), min(U32, threshold+1)})
            latch = 1126 if shift <= 52 else 1
            scaled = latch * threshold
            for mult in multipliers:
                observation = observed(self.program, row("maximum-threshold", reference.BOUND,
                    (latch, mult, shift, 1 << 32)), shift % 8)
                self.assert_observation(observation)
                permitted = MASK-scaled > mult-1 and mult <= threshold
                self.assertEqual(vm.BOUND + ":round_add" in observation["execution"]["block_visits"], permitted)
                PROPERTY_OBSERVATIONS.append(observation)
        minimum = reference.evaluate(reference.BOUND, (1126, 9, 3, 0))[1]
        maximum = reference.evaluate(reference.BOUND, (1126, 9, 3, 1))[1]
        self.assertEqual((int.from_bytes(minimum[:8], "little"), int.from_bytes(maximum[:8], "little")),
                         (1001, 1000))

    def test_11_private_divider_equation_and_every_loop_state(self):
        for divisor in (1, 2, 3, 7, 1000, 1000000, 1 << 31, U32-1, U32):
            for numerator in (0, 1, divisor-1, divisor, divisor+1, U32, 1 << 32, 1 << 63, MASK):
                result = vm.run(self.program, vm.DIVIDER, numerator, divisor, trace_divider=True)
                self.assertEqual(result["return"], numerator // divisor)
                self.assertEqual(len(result["divisions"]), 1)
                division = result["divisions"][0]
                self.assertEqual(division["rounds"], 64)
                self.assertEqual(len(division["loop_states"]), 65)
                for original, denom, index, quotient, remainder in division["loop_states"]:
                    self.assertEqual((original, denom), (numerator, divisor))
                    self.assertTrue(0 <= index <= 64)
                    self.assertTrue(0 <= remainder < divisor)
                    self.assertEqual(numerator >> index, quotient*divisor + remainder)
                self.assertLess(division["max_candidate"], 1 << 33)
                self.assertEqual(division["instructions"], 904 + 3*division["subtract_steps"])
                DIVIDER_OBSERVATIONS.append(result)

    def test_12_complete_authorship_abi_and_divider_inverse(self):
        result = author.verify(ROOT)
        self.assertEqual(result["status"], "PASS_SOURCE_IDENTITY")
        self.assertEqual((result["pins"], result["linux_files"], result["machine_execution"]), (13, 11, 0))
        self.assertEqual(result["source_counts"], {"functions": 3, "blocks": 21, "instructions": 152})
        self.assertEqual(tuple(self.program), (vm.ENTRY, vm.BOUND, vm.DIVIDER))
        self.assertEqual(sum(len(fn["blocks"]) for fn in self.program.values()), 21)
        self.assertEqual(sum(len(block["instructions"]) for fn in self.program.values()
                             for block in fn["blocks"].values()), 152)
        self.assertEqual(len(self.program[vm.BOUND]["blocks"]), 14)
        self.assertEqual(len(self.program[vm.BOUND]["blocks"]["publish"]["instructions"]), 82)
        parent = PARENT_SOURCE.read_text("ascii")
        old_marker = "fn clock_mult_shift_div_u64_u32"
        new_marker = "fn " + vm.DIVIDER
        original = parent[parent.index(old_marker):]
        current = self.source[self.source.index(new_marker):]
        self.assertEqual(current.replace(new_marker, old_marker, 1), original)
        abi = json.loads((ROOT / author.ABI_PATH).read_text("ascii"))
        expected_object = abi["expected_object"]
        records = abi["exports"] + abi["imports"]
        self.assertEqual((expected_object["objects"], expected_object["abi_records"], len(records)), (1, 2, 2))
        self.assertEqual(32 + 320*len(records), 672)
        self.assertEqual(expected_object["metadata_bytes"], 672)
        self.assertEqual([x["name"] for x in abi["exports"]], [vm.ENTRY, vm.BOUND])
        self.assertEqual([x["parameter_codes"] for x in abi["exports"]], [[1, 1, 1, 7], [1, 1, 1, 1, 7]])
        self.assertEqual([x["scalar_register_words"] for x in abi["exports"]], [5, 6])
        self.assertTrue(all(x["result_code"] == 1 and x["effect_mask"] == 12 for x in abi["exports"]))
        self.assertEqual(abi["bounded_text_execution"]["transitive_instructions_max"], 4096)
        self.assertEqual(abi["bounded_text_execution"]["active_frames_max"], 3)

    def test_13_complete_parent_text_forward_inverse_and_unchanged_functions(self):
        parent = PARENT_TEXT.read_text("ascii")
        parent_raw = parent.encode("ascii")
        self.assertEqual(hashlib.sha1(b"blob " + str(len(parent_raw)).encode() + b"\0" + parent_raw).hexdigest(),
                         "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77")
        actual = (ROOT / "tests/linux_clockevent_delta2ns_v1_text.py").read_text("ascii")
        changed, edits = parent, []
        for before, after in TEXT_REPLACEMENTS:
            self.assertEqual(changed.count(before), 1)
            position = changed.index(before)
            edits.append((position, before, after))
            changed = changed[:position] + after + changed[position+len(before):]
        self.assertEqual(actual, changed)
        restored = actual
        for position, before, after in reversed(edits):
            self.assertEqual(restored[position:position+len(after)], after)
            restored = restored[:position] + before + restored[position+len(after):]
        self.assertEqual(restored, parent)
        def functions(text):
            lines = text.splitlines(keepends=True)
            return {node.name: "".join(lines[node.lineno-1:node.end_lineno])
                    for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)}
        old, new = functions(parent), functions(actual)
        self.assertEqual(set(old), set(new))
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(old[name], new[name])

    def test_14_twenty_actual_hia_semantic_mutants(self):
        mutations = (
            ("shape-minimum", "compare.eq(output_length,output_extent)", "compare.ge(output_length,output_extent)", (1001, 1, 0, 0), 17, None),
            ("shift-64", "compare.gt(bit_width,normalized_shift)", "compare.ge(bit_width,normalized_shift)", (1, 1, 64, 0), 16, "checked shift range"),
            ("omit-u32", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":18446744073709551615}', (1001, 1 << 32, 0, 0), 16, None),
            ("wrong-latch", "int.shl.checked(scale_latch,scale_shift)", "int.shl.checked(scale_mult,scale_shift)", (1 << 32, 1, 0, 0), 16, None),
            ("zero-not-corrected", "compare.gt(correct_mult,zero)", "compare.ge(correct_mult,zero)", (1001, 0, 0, 0), 16, None),
            ("zero-becomes-two", 'corrected_one:u64 = const() {"value":1}', 'corrected_one:u64 = const() {"value":2}', (1001, 0, 0, 0), 16, None),
            ("reverse-overflow", "compare.eq(recovered_latch,scale_latch)", "compare.ne(recovered_latch,scale_latch)", (1, 1, 63, 0), 16, None),
            ("saturate-below-max", 'saturated:u64 = const() {"value":18446744073709551615}', 'saturated:u64 = const() {"value":18446744073709551614}', (2, 1, 63, 0), 16, None),
            ("non-strict-space", "compare.gt(remaining,rounding)", "compare.ge(remaining,rounding)", (MASK-2, 3, 0, 0), 16, None),
            ("wrong-rounding", "rounding:u64 = int.sub.wrap(space_mult,one)", "rounding:u64 = int.add.wrap(space_mult,one)", (7000, 7, 0, 0), 16, None),
            ("reverse-policy", "compare.eq(policy_ismax,policy_zero)", "compare.ne(policy_ismax,policy_zero)", (7001, 7, 0, 0), 16, None),
            ("reverse-threshold", "compare.ge(threshold,maximum_mult)", "compare.le(threshold,maximum_mult)", (1126, 9, 3, 1), 16, None),
            ("threshold-two", 'threshold_one:u64 = const() {"value":1}', 'threshold_one:u64 = const() {"value":2}', (1126, 9, 3, 1), 16, None),
            ("subtract-rounding", "int.add.wrap(add_value,add_rounding)", "int.sub.wrap(add_value,add_rounding)", (7001, 7, 0, 0), 16, None),
            ("divider-63", 'bit_count:u64 = const() {"value":64}', 'bit_count:u64 = const() {"value":63}', (1 << 63, 1, 0, 0), 16, None),
            ("divider-strict", "compare.ge(remainder_candidate,bit_divisor)", "compare.gt(remainder_candidate,bit_divisor)", (7007, 7, 0, 1), 16, None),
            ("divider-or", "bit.and(shifted_value,one)", "bit.or(shifted_value,one)", (7001, 7, 0, 0), 16, None),
            ("clamp-999", 'clamped_ns:u64 = const() {"value":1000}', 'clamped_ns:u64 = const() {"value":999}', (0, 1, 0, 0), 16, None),
            ("wrong-mult-field", "int.shr.checked(result_mult,byte_shift_8)", "int.shr.checked(result_ns,byte_shift_8)", (1001, 1, 0, 0), 16, None),
            ("missing-final-byte", 'address_15:usize = const() {"value":15}', 'address_15:usize = const() {"value":14}', (1001, 1, 0, 0), 16, None),
        )
        self.assertEqual(len(mutations), 20)
        for label, before, after, values, length, refused in mutations:
            changed = replace_once(self.source, before, after)
            program = vm.parse(changed)  # Every semantic mutant remains typed.
            case = row("mutant/" + label, reference.BOUND, values, length)
            saved = {"id": label, "before_text": before, "after_text": after,
                     "source_sha256": hashlib.sha256(changed.encode()).hexdigest()}
            if refused is not None:
                self.assertEqual(reference.evaluate(reference.BOUND, values, length)[0], reference.EINVAL)
                with self.assertRaisesRegex(ValueError, refused) as error:
                    observed(program, case)
                saved["typed_execution_refusal"] = str(error.exception)
                saved["expected"] = {"return": reference.EINVAL, "whole_root_unchanged": True}
            else:
                observation = observed(program, case)
                self.assertNotEqual((observation["return"], observation["after"]),
                                    (observation["expected_return"], observation["expected_after"]), label)
                saved["observation"] = observation
            MUTANT_OBSERVATIONS.append(saved)

    def test_15_twenty_typed_parser_refusals(self):
        entry_header = ("fn " + vm.ENTRY +
            "(raw_latch:u64,raw_mult:u64,raw_shift:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)")
        changes = (
            ("blank", "\nfn " + vm.DIVIDER, "\n\nfn " + vm.DIVIDER),
            ("import", "exports(" + vm.ENTRY + "," + vm.BOUND + ")\n", "exports(" + vm.ENTRY + "," + vm.BOUND + ")\nimport unknown(u64) -> (u64) effects()\n"),
            ("extra-export", "exports(" + vm.ENTRY + "," + vm.BOUND + ")", "exports(" + vm.ENTRY + "," + vm.BOUND + ",unknown)"),
            ("return-type", "raw_ismax:u64,output:mutbuf) -> (u64)", "raw_ismax:u64,output:mutbuf) -> (bool)"),
            ("loop-u8", "loop_index:u64,loop_quotient:u64", "loop_index:u8,loop_quotient:u64"),
            ("root-u64", "input_ismax:u64,checked_output:mutbuf)", "input_ismax:u64,checked_output:u64)"),
            ("effect", entry_header, entry_header.replace("effects(write,trap)", "effects(trap)")),
            ("boolean-constant", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":true}'),
            ("wide-constant", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-key", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":1,"value":4294967295}'),
            ("duplicate-ssa", "  normalized_mult:u64 = bit.and(input_mult,u32_mask)", '  u32_mask:u64 = const() {"value":1}' + "\n  normalized_mult:u64 = bit.and(input_mult,u32_mask)"),
            ("unknown-target", "round_space(saturated,saturated_mult,saturated_shift,saturated_ismax,saturated_output)", "missing(saturated,saturated_mult,saturated_shift,saturated_ismax,saturated_output)"),
            ("entry-backedge", "jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)", "jump start(value,divisor)"),
            ("unknown-operation", 'call(divide_value,divide_mult) {"function":"clockevent_div_u64_u32"}', "int.div(divide_value,divide_mult)"),
            ("unchecked-shift", "int.shl.checked(scale_latch,scale_shift)", "int.shl(scale_latch,scale_shift)"),
            ("cast-mode", 'int.cast(shifted_0) {"mode":"wrap"}', 'int.cast(shifted_0) {"mode":"checked"}'),
            ("store-unbound", "buffer.store(result_output,address_0,octet_0)", "buffer.store(result_output,address_0,raw_latch)"),
            ("recursive-call", "digit:u64 = bit.and(shifted_value,one)", 'digit:u64 = call(bit_value,bit_divisor) {"function":"clockevent_div_u64_u32"}'),
            ("callee-arity", 'call(raw_latch,raw_mult,raw_shift,minimum_policy,output) {"function":"native_linux_cev_delta2ns_v1"}',
             'call(raw_latch,raw_mult,raw_shift,minimum_policy,output) {"function":"clockevent_div_u64_u32"}'),
            ("unreachable", "block done(done_quotient:u64)\n  ret(done_quotient)\n",
             "block done(done_quotient:u64)\n  ret(done_quotient)\nblock unreachable(extra:u64)\n  ret(extra)\n"),
        )
        self.assertEqual(len(changes), 20)
        for label, before, after in changes:
            changed = replace_once(self.source, before, after)
            with self.assertRaises(ValueError, msg=label) as error:
                vm.parse(changed)
            PARSER_OBSERVATIONS.append({"id": label, "error": str(error.exception),
                "source_sha256": hashlib.sha256(changed.encode()).hexdigest()})

    def test_16_model_and_interpreter_reject_untyped_inputs(self):
        for export, values in ((reference.MINIMUM, (1001, 1, 0)), (reference.BOUND, (1001, 1, 0, 0))):
            for invalid in (-1, MASK+1, True, 1.5, "1", None):
                for axis in range(len(values)):
                    changed = list(values)
                    changed[axis] = invalid
                    with self.assertRaises(ValueError):
                        reference.evaluate(export, changed)
                    output = bytearray(range(16))
                    with self.assertRaises(ValueError):
                        vm.run(self.program, export, *changed, output)
                    self.assertEqual(output, bytearray(range(16)))
            for invalid_view in (bytes(range(16)), memoryview(bytes(range(16))),
                                 memoryview(bytearray(range(32)))[::2]):
                with self.assertRaises(ValueError):
                    vm.run(self.program, export, *values, invalid_view)
            with self.assertRaises(ValueError):
                reference.evaluate(export, values[:-1])
            with self.assertRaises(ValueError):
                vm.run(self.program, export, *values[:-1], bytearray(range(16)))
        with self.assertRaises(ValueError):
            reference.evaluate("unknown", (1, 1, 0))
        with self.assertRaises(ValueError):
            vm.run(self.program, "unknown", 1, 1, 0, bytearray(range(16)))

    def test_17_corpus_is_fresh_deterministic_and_retains_stimuli(self):
        first, second = cases.cases(), cases.cases()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 7278)
        self.assertEqual(len({c["id"] for c in first}), len(first))
        unique = {(c["export"], tuple(c["values"]), c["output_length"]) for c in first}
        self.assertLess(len(unique), len(first))
        for left, right in zip(first, second):
            self.assertIsNot(left, right)
            self.assertIsNot(left["values"], right["values"])
        first[0]["values"][0] ^= MASK
        self.assertNotEqual(first[0], second[0])

    def test_18_exact_divider_extrema_and_bounded_execution_refusals(self):
        maximum = vm.run(self.program, vm.DIVIDER, MASK, 1)
        minimum = vm.run(self.program, vm.DIVIDER, 0, U32)
        self.assertEqual((maximum["instructions"], maximum["blocks"]), (1096, 195))
        self.assertEqual((minimum["instructions"], minimum["blocks"]), (904, 195))
        self.assertEqual(maximum["divisions"][0]["subtract_steps"], 64)
        self.assertEqual(minimum["divisions"][0]["subtract_steps"], 0)
        with self.assertRaisesRegex(ValueError, "instruction fuel"):
            vm.run(self.program, vm.DIVIDER, MASK, 1, fuel=1095)
        for export, values in ((reference.MINIMUM, (1, 1, 0)), (reference.BOUND, (1, 1, 0, 0))):
            output = bytearray(range(16))
            before = bytes(output)
            with self.assertRaisesRegex(ValueError, "instruction fuel"):
                vm.run(self.program, export, *values, output, fuel=1)
            self.assertEqual(bytes(output), before)
            with self.assertRaisesRegex(ValueError, "bounded requested"):
                vm.run(self.program, export, *values, output, fuel=4097)
        PROPERTY_OBSERVATIONS.append({"id": "divider-cost-extrema", "maximum": maximum,
                                     "minimum": minimum, "fuel_refusals": 5})

    def test_19_independent_wrong_algorithm_counterexamples(self):
        examples = (
            ("drop-minimum", (0, 1, 0, 0), 0),
            ("narrow-latch", (1 << 32, 1, 0, 0), 1000),
            ("always-round-maximum", (1126, 9, 3, 1), 1001),
            ("non-strict-space", (MASK-2, 3, 0, 0), 6148914691236517205),
            ("truncate-ismax", (7001, 7, 0, 1 << 32), 1001),
        )
        for label, values, wrong_ns in examples:
            status, output = reference.evaluate(reference.BOUND, values)
            self.assertEqual(status, 0)
            expected_ns = int.from_bytes(output[:8], "little")
            self.assertNotEqual(expected_ns, wrong_ns, label)
            PROPERTY_OBSERVATIONS.append({"id": label, "arguments": values,
                                          "wrong_nanoseconds": wrong_ns,
                                          "expected_nanoseconds": expected_ns})

TEXT_REPLACEMENTS = [
  [
    "\"\"\"Bounded typed interpreter of the actual two-function HIA text; no machine code.\"\"\"",
    "\"\"\"Bounded typed interpreter of the actual three-function clockevent HIA; no machine code.\"\"\""
  ],
  [
    "ENTRY = \"native_linux_clock_mult_shift_v1\"\nDIVIDER = \"clock_mult_shift_div_u64_u32\"",
    "ENTRY = \"native_linux_clockevent_delta2ns_v1\"\nBOUND = \"native_linux_cev_delta2ns_v1\"\nDIVIDER = \"clockevent_div_u64_u32\""
  ],
  [
    "    ENTRY: ((\"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),\n    DIVIDER:",
    "    ENTRY: ((\"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),\n    BOUND: ((\"u64\", \"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),\n    DIVIDER:"
  ],
  [
    "INSTRUCTION_FUEL = {ENTRY: 35807, DIVIDER: 1096}\nBLOCK_FUEL = {ENTRY: 6374, DIVIDER: 195}",
    "INSTRUCTION_FUEL = {ENTRY: 4096, BOUND: 4096, DIVIDER: 1096}\nBLOCK_FUEL = {ENTRY: 512, BOUND: 512, DIVIDER: 195}"
  ],
  [
    "\"exports(\" + ENTRY + \")\"), \"exact public profile\")",
    "\"exports(\" + ENTRY + \",\" + BOUND + \")\"), \"exact public profile\")"
  ],
  [
    "tuple(functions) == (ENTRY, DIVIDER)",
    "tuple(functions) == (ENTRY, BOUND, DIVIDER)"
  ],
  [
    "len(blocks) <= 10",
    "len(blocks) <= 14"
  ],
  [
    "len(block[\"lines\"]) <= 48",
    "len(block[\"lines\"]) <= 82"
  ],
  [
    "calls == {ENTRY: {DIVIDER}, DIVIDER: set()}, \"one acyclic complete local call graph\"",
    "calls == {ENTRY: {BOUND}, BOUND: {DIVIDER}, DIVIDER: set()}, \"exact three-function acyclic local call graph\""
  ],
  [
    "depth <= 1 and name in program, \"two-frame local call bound\"",
    "depth <= 2 and name in program, \"three-frame local call bound\""
  ]
]


if __name__ == "__main__":
    unittest.main()
