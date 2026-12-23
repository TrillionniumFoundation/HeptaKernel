#!/usr/bin/env python3
"""Pure source, integer-model and typed-HIA controls; no machine execution."""
import ast
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import author_linux_nsecs_to_jiffies_hz_v1 as author
import linux_nsecs_to_jiffies_hz_v1_reference as reference
import linux_nsecs_to_jiffies_hz_v1_cases as cases
import linux_nsecs_to_jiffies_hz_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "src/linux_nsecs_to_jiffies_hz_v1.hepta"
PARENT_SOURCE = ROOT / "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/linux_clock_mult_shift_v1.hepta.txt"
PARENT_TEXT = ROOT / "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/clockevent_text.parent.py.txt"
GOLDEN_PATH = ROOT / "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/literal_goldens.py.txt"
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


def row(label, export, values, length=8):
    return {"id": label, "export": export, "values": list(values), "output_length": length}


def literal_goldens():
    tree = ast.parse(GOLDEN_PATH.read_text("ascii"))
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign) or
            len(tree.body[0].targets) != 1 or
            not isinstance(tree.body[0].targets[0], ast.Name) or
            tree.body[0].targets[0].id != "GOLDENS"):
        raise ValueError("literal-only golden data")
    value = ast.literal_eval(tree.body[0].value)
    if type(value) is not tuple or any(type(r) is not tuple or len(r) != 6 for r in value):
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
    expected_return, expected_output = reference.expected_bytes(*values, length)
    expected_payload = payload if expected_output is None else expected_output
    return {"id": case["id"], "export": case["export"], "arguments": values,
            "output_bytes": length, "alignment_offset": alignment,
            "view_offset_bytes": len(prefix), "before": before.hex(),
            "after": bytes(allocation).hex(),
            "expected_after": (prefix + expected_payload + suffix).hex(),
            "return": result["return"], "expected_return": expected_return,
            "case_unchanged": json.dumps(case, sort_keys=True, separators=(",", ":")) == case_before,
            "execution": result}


def word(observation):
    begin = observation["view_offset_bytes"]
    return int.from_bytes(bytes.fromhex(observation["after"])[begin:begin+8], "little")


class NsecsToJiffiesHzControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE_PATH.read_text("ascii")
        cls.program = vm.parse(cls.source)

    def assert_observation(self, observation):
        self.assertEqual(observation["return"], observation["expected_return"])
        self.assertEqual(observation["after"], observation["expected_after"])
        self.assertTrue(observation["case_unchanged"])
        execution = observation["execution"]
        self.assertLessEqual(execution["instructions"], 8192)
        self.assertLessEqual(execution["blocks"], 1024)
        self.assertLessEqual(execution["active_frames_max"], 3)
        if observation["return"] == reference.EINVAL:
            self.assertEqual(execution["stores"], [])
            self.assertEqual(execution["divisions"], [])
            self.assertEqual(observation["after"], observation["before"])
        else:
            self.assertEqual(observation["return"], 0)
            self.assertEqual([item[0] for item in execution["stores"]], list(range(8)))
            hz = observation["arguments"][1] & U32
            count = 2 if 1000000000 % hz == 0 or hz % 512 == 0 else 3
            self.assertEqual(len(execution["divisions"]), count)
            expected_frames = 3 if observation["export"] == reference.ALIAS else 2
            self.assertEqual(execution["active_frames_max"], expected_frames)
            for division in execution["divisions"]:
                numerator, denominator = division["arguments"]
                self.assertTrue(1 <= denominator <= U32)
                self.assertEqual(division["rounds"], 64)
                self.assertEqual(division["instructions"], 904 + 3*division["subtract_steps"])
                self.assertLess(division["max_remainder"], denominator)
                self.assertLess(division["max_candidate"], 1 << 33)
                self.assertEqual(numerator, division["return"]*denominator + division["final_remainder"])

    def test_01_complete_corpus_and_all_admitted_profiles(self):
        selected = cases.cases()
        self.assertEqual(len(selected), 1216 + 12276 + 168 + 40 + 24 + 20 + 60 + 1024)
        self.assertEqual(len({c.name for c in selected}), 14828)
        self.assertEqual([c.raw_hz for c in selected if c.name.startswith("all-profiles/")], list(range(12, 12288)))
        for index, case in enumerate(selected):
            with self.subTest(case=case.name):
                observation = observed(self.program, row(case.name, case.function,
                    (case.raw_ns, case.raw_hz), case.output_length), index % 8)
                self.assert_observation(observation)
                CORPUS_OBSERVATIONS.append(observation)

    def test_02_twenty_five_literals_both_exports_all_offsets(self):
        goldens = literal_goldens()
        self.assertEqual(len(goldens), 25)
        self.assertEqual(len({g[0] for g in goldens}), 25)
        for label, ns, hz, length, status, ticks in goldens:
            self.assertEqual(reference.reference(ns, hz, length), (status, ticks))
            for export in reference.EXPORTS:
                for offset in range(8):
                    observation = observed(self.program, row("literal/"+label, export, (ns, hz), length), offset)
                    self.assert_observation(observation)
                    self.assertEqual(observation["return"], status)
                    if ticks is not None:
                        self.assertEqual(word(observation), ticks)
                    GOLDEN_OBSERVATIONS.append(observation)

    def test_03_shape_precedes_profile_normalization(self):
        for export in reference.EXPORTS:
            for length in (0, 1, 2, 7, 9, 15, 16, 17, 31, 64):
                for hz in (0, 1000, MASK):
                    observation = observed(self.program, row("shape", export, (MASK, hz), length), length % 8)
                    self.assert_observation(observation)
                    self.assertEqual(observation["return"], reference.EINVAL)
                    self.assertNotIn(vm.PRIMARY+":normalize", observation["execution"]["block_visits"])
                    self.assertEqual(observation["execution"]["instructions"], 8 if export == vm.ALIAS else 6)
                    PROPERTY_OBSERVATIONS.append(observation)

    def test_04_profile_refusal_precedes_every_division(self):
        for raw in (0, 1, 11, 12288, 65535, U32, 1 << 32, (1 << 32)+11, (1 << 32)+12288, MASK):
            for export in reference.EXPORTS:
                observation = observed(self.program, row("profile-refusal", export, (MASK, raw)), 1)
                self.assert_observation(observation)
                self.assertEqual(observation["return"], reference.EINVAL)
                visits = observation["execution"]["block_visits"]
                self.assertNotIn(vm.PRIMARY+":divisibility", visits)
                self.assertEqual(vm.PRIMARY+":upper_bound" in visits, (raw & U32) >= 12)
                PROPERTY_OBSERVATIONS.append(observation)
        for hz in (12, 12287):
            observation = observed(self.program, row("profile-edge", vm.PRIMARY, (1000000000, hz)))
            self.assert_observation(observation)
            self.assertEqual(observation["return"], 0)
            PROPERTY_OBSERVATIONS.append(observation)

    def test_05_profile_high_bits_and_full_word_nanoseconds(self):
        for export in reference.EXPORTS:
            for hz in (12, 17, 300, 512, 1000, 1024, 2560, 12287):
                baseline = observed(self.program, row("base", export, (MASK, hz)), 5)
                self.assert_observation(baseline)
                for high in (1, 1 << 31, U32):
                    observation = observed(self.program, row("high-word", export, (MASK, (high << 32) | hz)), 5)
                    self.assert_observation(observation)
                    self.assertEqual((observation["return"], observation["after"]), (baseline["return"], baseline["after"]))
                    PROPERTY_OBSERVATIONS.append(observation)
        full = observed(self.program, row("full-ns", vm.PRIMARY, (1 << 32, 1000)))
        zero = observed(self.program, row("narrow-ns", vm.PRIMARY, (0, 1000)))
        self.assert_observation(full)
        self.assert_observation(zero)
        self.assertEqual((word(full), word(zero)), (4294, 0))
        PROPERTY_OBSERVATIONS.extend((full, zero))

    def test_06_exact_branch_priority_for_512_and_2560(self):
        for hz, literal in ((512, 9444732965739), (2560, 47223664828696)):
            for export in reference.EXPORTS:
                observation = observed(self.program, row("divisible-first", export, (MASK, hz)), 2)
                self.assert_observation(observation)
                self.assertEqual(word(observation), literal)
                visits = observation["execution"]["block_visits"]
                self.assertIn(vm.PRIMARY+":exact_division", visits)
                self.assertNotIn(vm.PRIMARY+":scaled_branch", visits)
                self.assertNotEqual(literal, ((MASK*hz) & MASK)//512//1953125)
                PROPERTY_OBSERVATIONS.append(observation)

    def test_07_multiplication_wrap_precedes_divide_512(self):
        profiles = [hz for hz in range(512, 12288, 512) if 1000000000 % hz]
        self.assertEqual(len(profiles), 21)
        for hz in profiles:
            edge = MASK//hz
            for delta in (-1, 0, 1, 2):
                ns = edge+delta
                observation = observed(self.program, row("multiply-first", vm.PRIMARY, (ns, hz)), delta % 8)
                self.assert_observation(observation)
                self.assertEqual(word(observation), ((ns*hz) % (1 << 64))//1000000000)
                self.assertIn(vm.PRIMARY+":divide_512", observation["execution"]["block_visits"])
                PROPERTY_OBSERVATIONS.append(observation)
        at = observed(self.program, row("explicit-power-wrap", vm.PRIMARY, (1 << 54, 1024)))
        self.assert_observation(at)
        self.assertEqual(word(at), 0)
        self.assertNotEqual(word(at), ((1 << 54)*(1024//512))//1953125)
        PROPERTY_OBSERVATIONS.append(at)

    def test_08_generic_wrap_retains_original_discontinuity(self):
        edge = MASK//9
        for hz in (13, 17, 60, 300, 12287):
            values = []
            for ns in (edge, edge+1):
                observation = observed(self.program, row("nine-wrap", vm.PRIMARY, (ns, hz)), 6)
                self.assert_observation(observation)
                values.append(word(observation))
                self.assertIn(vm.PRIMARY+":generic_divisor", observation["execution"]["block_visits"])
                PROPERTY_OBSERVATIONS.append(observation)
            self.assertGreater(values[0], values[1])
            self.assertEqual(values[1], 0)

    def test_09_rounded_denominator_differs_from_exact_rate(self):
        observation = observed(self.program, row("rounded-denominator", vm.PRIMARY, (1000000000, 17)), 7)
        self.assert_observation(observation)
        self.assertEqual(word(observation), 16)
        self.assertNotEqual(word(observation), 1000000000*17//1000000000)
        division = observation["execution"]["divisions"][1]
        self.assertEqual(division["arguments"], (9000000008, 17))
        self.assertEqual(division["return"], 529411765)
        PROPERTY_OBSERVATIONS.append(observation)

    def test_10_lp64_alias_has_identical_bytes_and_extra_frame(self):
        for ns in (0, 1000000000, 1 << 54, MASK):
            for hz in (11, 17, 512, 1000, 1024, 2560, 12288):
                for length in (7, 8):
                    left = observed(self.program, row("primary", vm.PRIMARY, (ns, hz), length), 3)
                    right = observed(self.program, row("alias", vm.ALIAS, (ns, hz), length), 3)
                    self.assert_observation(left)
                    self.assert_observation(right)
                    self.assertEqual((left["return"], left["after"]), (right["return"], right["after"]))
                    self.assertEqual(right["execution"]["instructions"], left["execution"]["instructions"]+2)
                    PROPERTY_OBSERVATIONS.extend((left, right))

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
        self.assertEqual(result["status"], "SOURCE_IDENTITIES_VERIFIED")
        self.assertEqual((result["pins"], result["source_tests"], result["native_calls"]), (17, 0, 0))
        self.assertEqual(tuple(self.program), (vm.ALIAS, vm.PRIMARY, vm.DIVIDER))
        self.assertEqual(sum(len(fn["blocks"]) for fn in self.program.values()), 17)
        self.assertEqual(sum(len(block["instructions"]) for fn in self.program.values()
                             for block in fn["blocks"].values()), 108)
        self.assertEqual(len(self.program[vm.PRIMARY]["blocks"]), 10)
        self.assertEqual(len(self.program[vm.PRIMARY]["blocks"]["publish"]["instructions"]), 42)
        parent = PARENT_SOURCE.read_text("ascii")
        old_marker, new_marker = "fn clock_mult_shift_div_u64_u32", "fn "+vm.DIVIDER
        original = parent[parent.index(old_marker):]
        current = self.source[self.source.index(new_marker):]
        self.assertEqual(current.replace(new_marker, old_marker, 1), original)
        abi = json.loads((ROOT/author.ABI_PATH).read_text("ascii"))
        records = abi["exports"]+abi["imports"]
        self.assertEqual((abi["expected_object"]["objects"], len(records)), (1, 2))
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 32+320*2)
        self.assertEqual([r["name"] for r in abi["exports"]], [vm.PRIMARY, vm.ALIAS])
        self.assertEqual([r["parameter_codes"] for r in abi["exports"]], [[1, 1, 7], [1, 1, 7]])
        self.assertEqual([r["scalar_register_words"] for r in abi["exports"]], [4, 4])
        self.assertTrue(all(r["result_code"] == 1 and r["effect_mask"] == 12 for r in abi["exports"]))
        self.assertEqual(abi["bounded_text_execution"]["maximum_sequential_divider_calls"], 3)
        self.assertEqual(abi["bounded_text_execution"]["transitive_instructions_max"], 8192)
        self.assertEqual(abi["bounded_text_execution"]["active_frames_max"], 3)

    def test_13_complete_interpreter_forward_and_reverse_inverse(self):
        parent = PARENT_TEXT.read_text("ascii")
        raw = parent.encode("ascii")
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
                         "559c4bb60878e55dd732a9ba01b40d36cddffb41")
        actual = (ROOT/"tests/linux_nsecs_to_jiffies_hz_v1_text.py").read_text("ascii")
        changed = parent
        for edit in TEXT_REPLACEMENTS:
            self.assertEqual(changed.count(edit["old"]), edit["count"], edit["label"])
            changed = changed.replace(edit["old"], edit["new"])
        self.assertEqual(actual, changed)
        restored = actual
        for edit in reversed(TEXT_REPLACEMENTS):
            self.assertEqual(restored.count(edit["new"]), edit["count"], edit["label"])
            restored = restored.replace(edit["new"], edit["old"])
        self.assertEqual(restored, parent)
        def functions(text):
            lines = text.splitlines(keepends=True)
            return {n.name: "".join(lines[n.lineno-1:n.end_lineno])
                    for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)}
        old, new = functions(parent), functions(actual)
        self.assertEqual(set(old), set(new))
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(old[name], new[name])

    def test_14_twenty_four_actual_hia_semantic_mutants(self):
        mutations = (
            ("shape-at-least", "compare.eq(output_length,required_length)", "compare.ge(output_length,required_length)", 1000000000, 1000, 9),
            ("strict-lower", "compare.ge(normalized_hz,lower_hz)", "compare.gt(normalized_hz,lower_hz)", 1000000000, 12, 8),
            ("inclusive-upper", "compare.gt(profile_limit,lower_profile)", "compare.ge(profile_limit,lower_profile)", 1000000000, 12288, 8),
            ("omit-u32", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":18446744073709551615}', 1000000000, (1 << 32)+1000, 8),
            ("exclude-last-profile", 'profile_limit:u64 = const() {"value":12288}', 'profile_limit:u64 = const() {"value":12287}', 1000000000, 12287, 8),
            ("wrong-second", 'ns_per_second:u64 = const() {"value":1000000000}', 'ns_per_second:u64 = const() {"value":999999999}', MASK, 512, 8),
            ("wrong-divisibility-product", "int.mul.wrap(profile_quotient,profile_hz)", "int.add.wrap(profile_quotient,profile_hz)", MASK, 1000, 8),
            ("reverse-divisibility", "compare.eq(profile_product,ns_per_second)", "compare.ne(profile_product,ns_per_second)", MASK, 1000, 8),
            ("inverse-exact-division", "call(exact_ns,exact_divisor)", "call(exact_divisor,exact_ns)", 2000000, 1000, 8),
            ("wrong-power-mask", 'low_nine_mask:u64 = const() {"value":511}', 'low_nine_mask:u64 = const() {"value":255}', MASK, 768, 8),
            ("reverse-power-branch", "compare.eq(low_nine_bits,branch_zero)", "compare.ne(low_nine_bits,branch_zero)", MASK, 1024, 8),
            ("power-add", "int.mul.wrap(power_ns,power_hz)", "int.add.wrap(power_ns,power_hz)", 1953125, 1024, 8),
            ("divide-256", 'nine_bits:u64 = const() {"value":9}', 'nine_bits:u64 = const() {"value":8}', 1953125, 1024, 8),
            ("wrong-power-divisor", 'scaled_divisor:u64 = const() {"value":1953125}', 'scaled_divisor:u64 = const() {"value":1953124}', 1953124, 1024, 8),
            ("eight-billion", 'nine_ns_per_second:u64 = const() {"value":9000000000}', 'nine_ns_per_second:u64 = const() {"value":8000000000}', 1000000000, 17, 8),
            ("full-profile-rounding", 'half_shift:u64 = const() {"value":1}', 'half_shift:u64 = const() {"value":0}', 692307692, 13, 8),
            ("subtract-rounding", "int.add.wrap(nine_ns_per_second,half_hz)", "int.sub.wrap(nine_ns_per_second,half_hz)", 529411764, 17, 8),
            ("multiply-eight", 'nine_multiplier:u64 = const() {"value":9}', 'nine_multiplier:u64 = const() {"value":8}', 1000000000, 300, 8),
            ("generic-add", "int.mul.wrap(generic_ns,nine_multiplier)", "int.add.wrap(generic_ns,nine_multiplier)", 1000000000, 17, 8),
            ("divider-63", 'bit_count:u64 = const() {"value":64}', 'bit_count:u64 = const() {"value":63}', MASK, 1000, 8),
            ("divider-strict", "compare.ge(remainder_candidate,bit_divisor)", "compare.gt(remainder_candidate,bit_divisor)", 1000000, 1000, 8),
            ("divider-or", "bit.and(shifted_value,one)", "bit.or(shifted_value,one)", 0, 1000, 8),
            ("wrong-status", 'success:u64 = const() {"value":0}', 'success:u64 = const() {"value":1}', 1000000000, 1000, 8),
            ("missing-final-byte", 'address_7:usize = const() {"value":7}', 'address_7:usize = const() {"value":6}', 1000000000, 1000, 8),
        )
        self.assertEqual(len(mutations), 24)
        for label, before, after, ns, hz, length in mutations:
            changed = replace_once(self.source, before, after)
            program = vm.parse(changed)
            observation = observed(program, row("mutant/"+label, vm.PRIMARY, (ns, hz), length))
            self.assertNotEqual((observation["return"], observation["after"]),
                                (observation["expected_return"], observation["expected_after"]), label)
            MUTANT_OBSERVATIONS.append({"id": label, "before_text": before, "after_text": after,
                "source_sha256": hashlib.sha256(changed.encode()).hexdigest(), "observation": observation})

    def test_15_twenty_typed_parser_refusals(self):
        alias_header = "fn "+vm.ALIAS+"(raw_ns:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)"
        changes = (
            ("blank", "\nfn "+vm.DIVIDER, "\n\nfn "+vm.DIVIDER),
            ("import", "exports("+vm.PRIMARY+","+vm.ALIAS+")\n", "exports("+vm.PRIMARY+","+vm.ALIAS+")\nimport unknown(u64) -> (u64) effects()\n"),
            ("extra-export", "exports("+vm.PRIMARY+","+vm.ALIAS+")", "exports("+vm.PRIMARY+","+vm.ALIAS+",unknown)"),
            ("return-type", alias_header, alias_header.replace("-> (u64)", "-> (bool)")),
            ("loop-u8", "loop_index:u64,loop_quotient:u64", "loop_index:u8,loop_quotient:u64"),
            ("root-u64", "input_hz:u64,checked_output:mutbuf)", "input_hz:u64,checked_output:u64)"),
            ("effect", alias_header, alias_header.replace("effects(write,trap)", "effects(trap)")),
            ("boolean-constant", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":true}'),
            ("wide-constant", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-key", 'u32_mask:u64 = const() {"value":4294967295}', 'u32_mask:u64 = const() {"value":1,"value":4294967295}'),
            ("duplicate-ssa", "  normalized_hz:u64 = bit.and(input_hz,u32_mask)", '  u32_mask:u64 = const() {"value":1}'+"\n  normalized_hz:u64 = bit.and(input_hz,u32_mask)"),
            ("unknown-target", "jump publish(exact_ticks,exact_output)", "jump missing(exact_ticks,exact_output)"),
            ("entry-backedge", "jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)", "jump start(value,divisor)"),
            ("unknown-operation", 'call(exact_ns,exact_divisor) {"function":"nsecs_jiffies_div_u64_u32"}', "int.div(exact_ns,exact_divisor)"),
            ("unchecked-shift", "int.shr.checked(wrapped_product,nine_bits)", "int.shr(wrapped_product,nine_bits)"),
            ("cast-mode", 'int.cast(shifted_0) {"mode":"wrap"}', 'int.cast(shifted_0) {"mode":"checked"}'),
            ("store-unbound", "buffer.store(result_output,address_0,octet_0)", "buffer.store(result_output,address_0,raw_ns)"),
            ("recursive-call", "digit:u64 = bit.and(shifted_value,one)", 'digit:u64 = call(bit_value,bit_divisor) {"function":"nsecs_jiffies_div_u64_u32"}'),
            ("callee-arity", 'call(raw_ns,raw_hz,output) {"function":"native_linux_nsecs_to_jiffies64_hz_v1"}',
             'call(raw_ns,raw_hz,output) {"function":"nsecs_jiffies_div_u64_u32"}'),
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

    def test_16_raw_types_and_mutable_byte_view_contract(self):
        for export in reference.EXPORTS:
            for invalid in (-1, MASK+1, True, 1.5, "1", None):
                for axis in range(2):
                    values = [1000000000, 1000]
                    values[axis] = invalid
                    with self.assertRaises((TypeError, ValueError)):
                        reference.reference(*values)
                    output = bytearray(range(8))
                    with self.assertRaises(ValueError):
                        vm.run(self.program, export, *values, output)
                    self.assertEqual(output, bytearray(range(8)))
            for invalid_view in (bytes(range(8)), memoryview(bytes(range(8))),
                                 memoryview(bytearray(range(16)))[::2]):
                with self.assertRaises(ValueError):
                    vm.run(self.program, export, 1000000000, 1000, invalid_view)
            with self.assertRaises(ValueError):
                vm.run(self.program, export, 1000000000, bytearray(range(8)))
        with self.assertRaises(ValueError):
            vm.run(self.program, "unknown", 1000000000, 1000, bytearray(range(8)))

    def test_17_corpus_is_fresh_immutable_and_preserves_named_stimuli(self):
        first, second = cases.cases(), cases.cases()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 14828)
        self.assertEqual(len({c.name for c in first}), len(first))
        unique = {(c.function, c.raw_ns, c.raw_hz, c.output_length) for c in first}
        self.assertLess(len(unique), len(first))
        for left, right in zip(first, second):
            self.assertIsNot(left, right)
        with self.assertRaises(AttributeError):
            first[0].raw_ns = 1
        self.assertEqual(first, second)

    def test_18_divider_extrema_and_bounded_execution_refusals(self):
        maximum = vm.run(self.program, vm.DIVIDER, MASK, 1)
        minimum = vm.run(self.program, vm.DIVIDER, 0, U32)
        self.assertEqual((maximum["instructions"], maximum["blocks"]), (1096, 195))
        self.assertEqual((minimum["instructions"], minimum["blocks"]), (904, 195))
        self.assertEqual(maximum["divisions"][0]["subtract_steps"], 64)
        self.assertEqual(minimum["divisions"][0]["subtract_steps"], 0)
        with self.assertRaisesRegex(ValueError, "instruction fuel"):
            vm.run(self.program, vm.DIVIDER, MASK, 1, fuel=1095)
        for export in reference.EXPORTS:
            output = bytearray(range(8))
            before = bytes(output)
            with self.assertRaisesRegex(ValueError, "instruction fuel"):
                vm.run(self.program, export, 1000000000, 17, output, fuel=1)
            self.assertEqual(bytes(output), before)
            with self.assertRaisesRegex(ValueError, "bounded requested"):
                vm.run(self.program, export, 1000000000, 17, output, fuel=8193)
        PROPERTY_OBSERVATIONS.append({"id": "divider-cost-extrema", "maximum": maximum,
                                     "minimum": minimum, "fuel_refusals": 5})

    def test_19_independent_wrong_algorithm_witnesses(self):
        examples = (
            ("reassociate-before-wrap", 1 << 54, 1024, ((1 << 54)*(1024//512))//1953125),
            ("exact-rate-instead-of-rounded", 1000000000, 17, 17),
            ("omit-generic-wrap", MASK, 300, (MASK*9)//30000000),
            ("narrow-nanoseconds", 1 << 32, 1000, 0),
            ("power-before-divisible", MASK, 512, ((MASK*512)&MASK)//512//1953125),
            ("drop-u32-normalization", 1000000000, (1 << 32)+1000, None),
        )
        for label, ns, hz, wrong in examples:
            status, expected = reference.reference(ns, hz)
            self.assertEqual(status, 0)
            self.assertNotEqual(expected, wrong, label)
            PROPERTY_OBSERVATIONS.append({"id": label, "arguments": [ns, hz],
                                          "wrong_ticks": wrong, "expected_ticks": expected})

    def test_20_author_rejects_changed_source_pins_mode_and_metadata(self):
        relatives = [p["path"] for p in author.PINS]+[author.SOURCE_PATH, author.ABI_PATH, author.LOCK_PATH]
        self.assertEqual(len(relatives), len(set(relatives)))
        originals = {relative: (ROOT/relative).read_bytes() for relative in relatives}
        changes = (
            ("source-byte", author.SOURCE_PATH, "append"),
            ("source-mode", author.SOURCE_PATH, "mode"),
            ("linux-pin", "tests/linux_reference/time64_locked/kernel/time/time.c", "append"),
            ("divider-parent", author.PARENT_PATH, "append"),
            ("metadata-704", author.ABI_PATH, "metadata"),
            ("source-lock", author.LOCK_PATH, "append"),
        )
        for label, target, mutation in changes:
            directory = tempfile.mkdtemp(prefix="nsecs-jiffies-source-control-")
            root = Path(directory)
            for relative, raw in originals.items():
                path = root/relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                path.chmod(0o644)
            path = root/target
            if mutation == "mode":
                path.chmod(0o600)
            elif mutation == "metadata":
                raw = path.read_bytes()
                self.assertEqual(raw.count(b'"metadata_bytes": 672'), 1)
                path.write_bytes(raw.replace(b'"metadata_bytes": 672', b'"metadata_bytes": 704'))
            else:
                path.write_bytes(path.read_bytes()+b"\n")
            with self.assertRaises(ValueError, msg=label) as error:
                author.verify(root)
            PROPERTY_OBSERVATIONS.append({"id": label, "target": str(target),
                                          "source_identity_refusal": str(error.exception)})

    def test_21_every_profile_has_nonzero_u32_divisors(self):
        partitions = {"exact": [], "power": [], "generic": []}
        maximum, minimum = 0, U32
        for hz in range(12, 12288):
            if 1000000000 % hz == 0:
                kind, divisor = "exact", 1000000000//hz
            elif hz % 512 == 0:
                kind, divisor = "power", 1953125
            else:
                kind, divisor = "generic", (9000000000+hz//2)//hz
            self.assertTrue(1 <= hz <= U32)
            self.assertTrue(1 <= divisor <= U32)
            partitions[kind].append(hz)
            maximum, minimum = max(maximum, divisor), min(minimum, divisor)
        self.assertEqual(sum(map(len, partitions.values())), 12276)
        self.assertEqual(len(partitions["power"]), 21)
        self.assertIn(512, partitions["exact"])
        self.assertIn(2560, partitions["exact"])
        self.assertLessEqual(maximum, 750000000)
        PROPERTY_OBSERVATIONS.append({"id": "all-profile-divisor-domain",
            "partitions": partitions, "minimum_final_divisor": minimum,
            "maximum_final_divisor": maximum, "admitted_profiles": 12276})

TEXT_REPLACEMENTS = [
  {
    "label": "module description",
    "old": "actual three-function clockevent HIA",
    "new": "actual three-function supplied-HZ nanoseconds-to-jiffies HIA",
    "count": 1
  },
  {
    "label": "public alias role",
    "old": "ENTRY",
    "new": "ALIAS",
    "count": 9
  },
  {
    "label": "primary arithmetic role",
    "old": "BOUND",
    "new": "PRIMARY",
    "count": 8
  },
  {
    "label": "alias symbol",
    "old": "\"native_linux_clockevent_delta2ns_v1\"",
    "new": "\"native_linux_nsecs_to_jiffies_hz_v1\"",
    "count": 1
  },
  {
    "label": "primary symbol",
    "old": "\"native_linux_cev_delta2ns_v1\"",
    "new": "\"native_linux_nsecs_to_jiffies64_hz_v1\"",
    "count": 1
  },
  {
    "label": "private divider symbol",
    "old": "\"clockevent_div_u64_u32\"",
    "new": "\"nsecs_jiffies_div_u64_u32\"",
    "count": 1
  },
  {
    "label": "alias signature",
    "old": "    ALIAS: ((\"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),",
    "new": "    ALIAS: ((\"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),",
    "count": 1
  },
  {
    "label": "primary signature",
    "old": "    PRIMARY: ((\"u64\", \"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),",
    "new": "    PRIMARY: ((\"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),",
    "count": 1
  },
  {
    "label": "three sequential divider instruction bound",
    "old": "INSTRUCTION_FUEL = {ALIAS: 4096, PRIMARY: 4096, DIVIDER: 1096}",
    "new": "INSTRUCTION_FUEL = {ALIAS: 8192, PRIMARY: 8192, DIVIDER: 1096}",
    "count": 1
  },
  {
    "label": "three sequential divider block bound",
    "old": "BLOCK_FUEL = {ALIAS: 512, PRIMARY: 512, DIVIDER: 195}",
    "new": "BLOCK_FUEL = {ALIAS: 1024, PRIMARY: 1024, DIVIDER: 195}",
    "count": 1
  },
  {
    "label": "declared primary then alias export order",
    "old": "\"exports(\" + ALIAS + \",\" + PRIMARY + \")\"",
    "new": "\"exports(\" + PRIMARY + \",\" + ALIAS + \")\"",
    "count": 1
  }
]

if __name__ == "__main__":
    unittest.main()
