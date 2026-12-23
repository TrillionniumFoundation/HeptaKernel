#!/usr/bin/env python3
"""Pure source, integer-model and typed-text controls; no native execution."""
import ast
from collections import Counter
from copy import deepcopy
import hashlib
import json
import re
from math import gcd
from pathlib import Path
import unittest

import author_linux_jiffies_to_units_hz_v1 as author
import linux_jiffies_to_units_hz_v1_reference as reference
import linux_jiffies_to_units_hz_v1_cases as cases
import linux_jiffies_to_units_hz_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "src/linux_jiffies_to_units_hz_v1.hepta"
ABI_PATH = ROOT / "compatibility/native-linux-jiffies-to-units-hz-v1-abi.json"
LOCK_PATH = ROOT / "compatibility/native-linux-jiffies-to-units-hz-v1-linux-source-lock.json"
FIXTURES = ROOT / "tests/fixtures/linux_jiffies_to_units_hz_v1"
PARENT_SOURCE = FIXTURES / "linux_jiffies64_to_units_hz_v1.hepta.txt"
PARENT_TEXT = FIXTURES / "linux_jiffies64_to_units_hz_v1_text.py.txt"
GOLDEN_PATH = FIXTURES / "literal_goldens.py.txt"
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
LOCAL_UNITS = {reference.MSECS: 1000, reference.USECS: 1000000,
         reference.NSECS: 1000000}
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
GCD_OBSERVATIONS = []
DIVIDER_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []


def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError("unique source mutation required")
    return source.replace(before, after, 1)


def row(label, function, ticks, hz, length=8):
    return {"id": label, "export": function, "values": [ticks, hz],
            "output_length": length}


def literal_goldens():
    tree = ast.parse(GOLDEN_PATH.read_text("ascii"))
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign) or
            len(tree.body[0].targets) != 1 or
            not isinstance(tree.body[0].targets[0], ast.Name) or
            tree.body[0].targets[0].id != "GOLDENS"):
        raise ValueError("literal-only golden data")
    result = ast.literal_eval(tree.body[0].value)
    if type(result) is not tuple or any(
            type(item) is not tuple or len(item) != 7 for item in result):
        raise ValueError("complete literal golden rows")
    return result


def observed(program, case, alignment=0, *, trace_gcd=False,
             trace_divider=False):
    if type(alignment) is not int or not 0 <= alignment <= 7:
        raise ValueError("explicit byte offset")
    length = case["output_length"]
    if type(length) is not int or not 0 <= length <= 4096:
        raise ValueError("bounded resident output")
    before_case = json.dumps(case, sort_keys=True, separators=(",", ":"))
    payload = bytes((0x35 + 43 * index) & 255 for index in range(length))
    prefix = bytes((0x83 + 29 * index) & 255 for index in range(32 + alignment))
    suffix = bytes((0xE1 + 17 * index) & 255 for index in range(32))
    allocation = bytearray(prefix + payload + suffix)
    before = bytes(allocation)
    view = memoryview(allocation)[len(prefix):len(prefix) + length]
    execution = vm.run(program, case["export"], *case["values"], view,
                       trace_gcd=trace_gcd, trace_divider=trace_divider)
    expected_return, expected_output = reference.expected_bytes(
        case["export"], *case["values"], length)
    expected_payload = payload if expected_output is None else expected_output
    return {"id": case["id"], "export": case["export"],
            "arguments": tuple(case["values"]), "output_bytes": length,
            "alignment_offset": alignment, "view_offset_bytes": len(prefix),
            "before": before.hex(), "after": bytes(allocation).hex(),
            "expected_after": (prefix + expected_payload + suffix).hex(),
            "return": execution["return"], "expected_return": expected_return,
            "case_unchanged": before_case == json.dumps(
                case, sort_keys=True, separators=(",", ":")),
            "execution": execution}


def word(observation):
    begin = observation["view_offset_bytes"]
    return int.from_bytes(bytes.fromhex(observation["after"])[begin:begin + 8],
                          "little")


TEXT_EDITS = json.loads("[{\"label\":\"exact component description\",\"position\":23,\"count\":1,\"old\":\"\\\"\\\"\\\"Bounded typed interpreter of actual supplied-HZ jiffies64 unit-conversion HIA; no machine code.\\\"\\\"\\\"\",\"new\":\"\\\"\\\"\\\"Bounded typed interpreter of actual LP64 jiffies-to-units HIA; no machine code.\\\"\\\"\\\"\"},{\"label\":\"exact three exports and private namespace\",\"position\":173,\"count\":1,\"old\":\"NSECS = \\\"native_linux_jiffies64_to_nsecs_hz_v1\\\"\\nMSECS = \\\"native_linux_jiffies64_to_msecs_hz_v1\\\"\\nCONVERT = \\\"jiffies64_units_convert\\\"\\nGCD = \\\"jiffies64_units_gcd\\\"\\nDIVIDER = \\\"jiffies64_units_div_u64_u32\\\"\",\"new\":\"MSECS = \\\"native_linux_jiffies_to_msecs_hz_v1\\\"\\nUSECS = \\\"native_linux_jiffies_to_usecs_hz_v1\\\"\\nNSECS = \\\"native_linux_jiffies_to_nsecs_hz_v1\\\"\\nCONVERT = \\\"jiffies_word_units_convert\\\"\\nGCD = \\\"jiffies_word_units_gcd\\\"\\nDIVIDER = \\\"jiffies_word_units_div_u64_u32\\\"\"},{\"label\":\"exact mode carrier and third public signature\",\"position\":532,\"count\":1,\"old\":\"    NSECS: ((\\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\\n    MSECS: ((\\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\\n    CONVERT: ((\\\"u64\\\", \\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\",\"new\":\"    MSECS: ((\\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\\n    USECS: ((\\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\\n    NSECS: ((\\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\\n    CONVERT: ((\\\"u64\\\", \\\"u64\\\", \\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\"},{\"label\":\"preserve old bounds while adding third entry\",\"position\":862,\"count\":1,\"old\":\"INSTRUCTION_FUEL = {NSECS: 8192, MSECS: 8192, CONVERT: 8192, GCD: 4096, DIVIDER: 1096}\\nBLOCK_FUEL = {NSECS: 1024, MSECS: 1024, CONVERT: 1024, GCD: 512, DIVIDER: 195}\",\"new\":\"INSTRUCTION_FUEL = {MSECS: 8192, USECS: 8192, NSECS: 8192, CONVERT: 8192, GCD: 4096, DIVIDER: 1096}\\nBLOCK_FUEL = {MSECS: 1024, USECS: 1024, NSECS: 1024, CONVERT: 1024, GCD: 512, DIVIDER: 195}\"},{\"label\":\"exact export order\",\"position\":2443,\"count\":1,\"old\":\"\\\"exports(\\\" + NSECS + \\\",\\\" + MSECS + \\\")\\\"\",\"new\":\"\\\"exports(\\\" + MSECS + \\\",\\\" + USECS + \\\",\\\" + NSECS + \\\")\\\"\"},{\"label\":\"complete six-function order\",\"position\":4097,\"count\":1,\"old\":\"tuple(functions) == (NSECS, MSECS, CONVERT, GCD, DIVIDER)\",\"new\":\"tuple(functions) == (MSECS, USECS, NSECS, CONVERT, GCD, DIVIDER)\"},{\"label\":\"complete acyclic call graph\",\"position\":10501,\"count\":1,\"old\":\"require(calls == {NSECS: {CONVERT}, MSECS: {CONVERT}, CONVERT: {GCD, DIVIDER},\\n                      GCD: set(), DIVIDER: set()}, \\\"exact five-function acyclic local call graph\\\")\",\"new\":\"require(calls == {MSECS: {CONVERT}, USECS: {CONVERT}, NSECS: {CONVERT},\\n                      CONVERT: {GCD, DIVIDER}, GCD: set(), DIVIDER: set()},\\n            \\\"exact six-function acyclic local call graph\\\")\"}]")
TEXT_EDITS += json.loads("[{\"label\":\"function-local definition set\",\"position\":4239,\"count\":1,\"old\":\"    for function in functions.values():\\n        blocks = function[\\\"blocks\\\"]\\n\",\"new\":\"    for function in functions.values():\\n        definitions = set()\\n        blocks = function[\\\"blocks\\\"]\\n\"},{\"label\":\"block parameters share the function namespace\",\"position\":4551,\"count\":1,\"old\":\"            scope = dict(block[\\\"parameters\\\"])\\n\",\"new\":\"            scope = dict(block[\\\"parameters\\\"])\\n            require(definitions.isdisjoint(scope), \\\"function-wide SSA block parameters\\\")\\n            definitions.update(scope)\\n\"},{\"label\":\"instruction results share the function namespace\",\"position\":8339,\"count\":1,\"old\":\"                    scope[name] = typ\\n\",\"new\":\"                    require(name not in definitions, \\\"function-wide SSA instruction result\\\")\\n                    definitions.add(name)\\n                    scope[name] = typ\\n\"}]")
HIA_EDITS = json.loads("[{\"label\":\"three exact ordinary unsigned-long entry points\",\"position\":0,\"count\":1,\"old\":\"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\\nexports(native_linux_jiffies64_to_nsecs_hz_v1,native_linux_jiffies64_to_msecs_hz_v1)\\nfn native_linux_jiffies64_to_nsecs_hz_v1(raw_ticks:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\\nblock start(raw_ticks:u64,raw_hz:u64,output:mutbuf)\\n  unit:u64 = const() {\\\"value\\\":1000000000}\\n  status:u64 = call(raw_ticks,raw_hz,unit,output) {\\\"function\\\":\\\"jiffies64_units_convert\\\"}\\n  ret(status)\\nend\\nfn native_linux_jiffies64_to_msecs_hz_v1(raw_ticks:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\\nblock start(raw_ticks:u64,raw_hz:u64,output:mutbuf)\\n  unit:u64 = const() {\\\"value\\\":1000}\\n  status:u64 = call(raw_ticks,raw_hz,unit,output) {\\\"function\\\":\\\"jiffies64_units_convert\\\"}\\n  ret(status)\\nend\\n\",\"new\":\"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\\nexports(native_linux_jiffies_to_msecs_hz_v1,native_linux_jiffies_to_usecs_hz_v1,native_linux_jiffies_to_nsecs_hz_v1)\\nfn native_linux_jiffies_to_msecs_hz_v1(raw_ticks:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\\nblock start(raw_ticks:u64,raw_hz:u64,output:mutbuf)\\n  unit:u64 = const() {\\\"value\\\":1000}\\n  mode:u64 = const() {\\\"value\\\":1}\\n  status:u64 = call(raw_ticks,raw_hz,unit,mode,output) {\\\"function\\\":\\\"jiffies64_units_convert\\\"}\\n  ret(status)\\nend\\nfn native_linux_jiffies_to_usecs_hz_v1(raw_ticks:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\\nblock start(raw_ticks:u64,raw_hz:u64,output:mutbuf)\\n  unit:u64 = const() {\\\"value\\\":1000000}\\n  mode:u64 = const() {\\\"value\\\":0}\\n  status:u64 = call(raw_ticks,raw_hz,unit,mode,output) {\\\"function\\\":\\\"jiffies64_units_convert\\\"}\\n  ret(status)\\nend\\nfn native_linux_jiffies_to_nsecs_hz_v1(raw_ticks:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\\nblock start(raw_ticks:u64,raw_hz:u64,output:mutbuf)\\n  unit:u64 = const() {\\\"value\\\":1000000}\\n  mode:u64 = const() {\\\"value\\\":2}\\n  status:u64 = call(raw_ticks,raw_hz,unit,mode,output) {\\\"function\\\":\\\"jiffies64_units_convert\\\"}\\n  ret(status)\\nend\\n\"},{\"label\":\"private helper namespace\",\"position\":481,\"count\":10,\"old\":\"jiffies64_units_\",\"new\":\"jiffies_word_units_\"},{\"label\":\"private mode carrier in function and entry block\",\"position\":1278,\"count\":2,\"old\":\"raw_ticks:u64,raw_hz:u64,unit:u64,output:mutbuf\",\"new\":\"raw_ticks:u64,raw_hz:u64,unit:u64,mode:u64,output:mutbuf\"},{\"label\":\"shape-first edge retains mode\",\"position\":1621,\"count\":1,\"old\":\"normalize(raw_ticks,raw_hz,unit,output)\",\"new\":\"normalize(raw_ticks,raw_hz,unit,mode,output)\"},{\"label\":\"normalization block mode carrier\",\"position\":1708,\"count\":1,\"old\":\"input_hz:u64,input_unit:u64,checked_output:mutbuf\",\"new\":\"input_hz:u64,input_unit:u64,input_mode:u64,checked_output:mutbuf\"},{\"label\":\"lower bound edge retains mode\",\"position\":1984,\"count\":1,\"old\":\"upper_bound(input_ticks,normalized_hz,input_unit,checked_output)\",\"new\":\"upper_bound(input_ticks,normalized_hz,input_unit,input_mode,checked_output)\"},{\"label\":\"upper bound block mode carrier\",\"position\":2104,\"count\":1,\"old\":\"lower_profile:u64,lower_unit:u64,lower_output:mutbuf\",\"new\":\"lower_profile:u64,lower_unit:u64,lower_mode:u64,lower_output:mutbuf\"},{\"label\":\"upper bound edge retains mode\",\"position\":2301,\"count\":1,\"old\":\"rational(lower_ticks,lower_profile,lower_unit,lower_output)\",\"new\":\"rational(lower_ticks,lower_profile,lower_unit,lower_mode,lower_output)\"},{\"label\":\"rational block mode carrier\",\"position\":2415,\"count\":1,\"old\":\"profile_hz:u64,profile_unit:u64,profile_output:mutbuf\",\"new\":\"profile_hz:u64,profile_unit:u64,profile_mode:u64,profile_output:mutbuf\"},{\"label\":\"exact ceil bias then u32 narrowing and microseconds-derived nanoseconds\",\"position\":2774,\"count\":1,\"old\":\"  wrapped_product:u64 = int.mul.wrap(profile_ticks,numerator)\\n  result_value:u64 = call(wrapped_product,denominator) {\\\"function\\\":\\\"jiffies_word_units_div_u64_u32\\\"}\\n  jump publish(result_value,profile_output)\\n\",\"new\":\"  wrapped_product:u64 = int.mul.wrap(profile_ticks,numerator)\\n  profile_one:u64 = const() {\\\"value\\\":1}\\n  denominator_bias:u64 = int.sub.wrap(denominator,profile_one)\\n  round_up:u64 = bit.and(profile_mode,profile_one)\\n  round_bias:u64 = int.mul.wrap(round_up,denominator_bias)\\n  rounded_product:u64 = int.add.wrap(wrapped_product,round_bias)\\n  quotient:u64 = call(rounded_product,denominator) {\\\"function\\\":\\\"jiffies_word_units_div_u64_u32\\\"}\\n  result_mask:u64 = const() {\\\"value\\\":4294967295}\\n  narrowed_value:u64 = bit.and(quotient,result_mask)\\n  nsecs_flag:u64 = int.shr.checked(profile_mode,profile_one)\\n  scale_extra:u64 = const() {\\\"value\\\":999}\\n  scale_bias:u64 = int.mul.wrap(nsecs_flag,scale_extra)\\n  output_scale:u64 = int.add.wrap(profile_one,scale_bias)\\n  result_value:u64 = int.mul.wrap(narrowed_value,output_scale)\\n  jump publish(result_value,profile_output)\\n\"}]")
HIA_EDITS += json.loads("[{\"label\":\"unique rational result identity\",\"position\":3530,\"old\":\"  result_value:u64 = int.mul.wrap(narrowed_value,output_scale)\\n  jump publish(result_value,profile_output)\\n\",\"new\":\"  rational_result:u64 = int.mul.wrap(narrowed_value,output_scale)\\n  jump publish(rational_result,profile_output)\\n\",\"count\":1}]")

class JiffiesToUnitsHzControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE_PATH.read_text("ascii")
        cls.program = vm.parse(cls.source)

    def assert_observation(self, item):
        self.assertIs(type(item["alignment_offset"]), int)
        self.assertTrue(0 <= item["alignment_offset"] <= 7)
        self.assertIs(type(item["output_bytes"]), int)
        self.assertTrue(0 <= item["output_bytes"] <= 4096)
        self.assertIs(type(item["arguments"]), tuple)
        self.assertEqual(len(item["arguments"]), 2)
        for raw in item["arguments"]:
            self.assertIs(type(raw), int)
            self.assertTrue(0 <= raw <= MASK)
        self.assertEqual(item["view_offset_bytes"], 32 + item["alignment_offset"])
        begin, length = item["view_offset_bytes"], item["output_bytes"]
        before = bytes.fromhex(item["before"])
        self.assertEqual(len(before), begin + length + 32)
        self.assertEqual(len(bytes.fromhex(item["after"])), len(before))
        self.assertEqual(len(bytes.fromhex(item["expected_after"])), len(before))
        status, output = reference.expected_bytes(
            item["export"], *item["arguments"], length)
        expected = before if output is None else (
            before[:begin] + output + before[begin + length:])
        self.assertEqual(item["expected_return"], status)
        self.assertEqual(item["expected_after"], expected.hex())
        self.assertIs(type(item["return"]), int)
        self.assertTrue(0 <= item["return"] <= MASK)
        self.assertEqual(item["return"], item["expected_return"])
        self.assertEqual(item["after"], item["expected_after"])
        self.assertIs(item["case_unchanged"], True)
        execution = item["execution"]
        self.assertEqual(execution["return"], item["return"])
        self.assertLessEqual(execution["instructions"], 8192)
        self.assertLessEqual(execution["blocks"], 1024)
        self.assertLessEqual(execution["active_frames_max"], 3)
        if item["return"] == reference.INVALID:
            self.assertEqual(item["before"], item["after"])
            self.assertEqual(execution["stores"], [])
            self.assertEqual(execution["divisions"], [])
            self.assertEqual(execution["gcd_calls"], [])
            return
        self.assertEqual(item["return"], 0)
        self.assertEqual(execution["active_frames_max"], 3)
        self.assertEqual([r[0] for r in execution["stores"]], list(range(8)))
        self.assertEqual([r[1] for r in execution["stores"]], list(output))
        unit = LOCAL_UNITS[item["export"]]
        ticks, raw_hz = item["arguments"]
        hz = raw_hz & U32
        common = gcd(unit, hz)
        numerator, denominator = unit // common, hz // common
        product = (ticks * numerator) & MASK
        dividend = ((product + denominator - 1) & MASK
                    if item["export"] == reference.MSECS else product)
        quotient = dividend // denominator
        narrowed = quotient & U32
        value = narrowed * 1000 if item["export"] == reference.NSECS else narrowed
        self.assertEqual(word(item), value)
        if item["export"] == reference.NSECS:
            self.assertLessEqual(value, U32 * 1000)
            self.assertEqual(value % 1000, 0)
        else:
            self.assertLessEqual(value, U32)
            self.assertEqual(output[4:], b"\0" * 4)
        self.assertEqual(len(execution["gcd_calls"]), 1)
        record = execution["gcd_calls"][0]
        self.assertEqual(record["arguments"], (unit, hz))
        self.assertEqual(record["return"], common)
        self.assertLessEqual(record["instructions"], 4096)
        self.assertLessEqual(record["blocks"], 512)
        self.assertEqual([d["arguments"] for d in execution["divisions"]],
                         [(unit, common), (hz, common), (dividend, denominator)])
        self.assertEqual([d["return"] for d in execution["divisions"]],
                         [numerator, denominator, quotient])
        for division in execution["divisions"]:
            value, divisor = division["arguments"]
            self.assertTrue(1 <= divisor <= 12287)
            self.assertEqual(division["rounds"], 64)
            self.assertEqual(division["instructions"],
                             904 + 3 * division["subtract_steps"])
            self.assertLess(division["max_remainder"], divisor)
            self.assertLess(division["max_candidate"], 2 * divisor)
            self.assertEqual(value, division["return"] * divisor +
                             division["final_remainder"])

    def test_01_complete_corpus_three_exports_and_all_profiles(self):
        selected = cases.cases()
        self.assertEqual(reference.EXPORTS, cases.EXPORTS)
        self.assertEqual(len(selected), 41121)
        self.assertEqual(len({case.name for case in selected}), len(selected))
        self.assertEqual(Counter(case.name.split("/", 1)[0] for case in selected),
                         {"all-profiles": 36828, "grid": 1530, "boundary": 1338,
                          "profile-alias": 540, "invalid-profile": 63,
                          "shape-first": 54, "seeded": 768})
        for function in reference.EXPORTS:
            profiles = [case.raw_hz for case in selected
                        if case.name.startswith("all-profiles/" + function + "/")]
            self.assertEqual(profiles, list(range(12, 12288)))
        for index, case in enumerate(selected):
            with self.subTest(case=case.name):
                item = observed(self.program, row(
                    case.name, case.function, case.raw_ticks,
                    case.raw_hz, case.output_length), index % 8)
                self.assert_observation(item)
                CORPUS_OBSERVATIONS.append(item)

    def test_02_seventy_two_literal_goldens_at_all_offsets(self):
        goldens = literal_goldens()
        self.assertEqual(len(goldens), 72)
        self.assertEqual(len({item[0] for item in goldens}), 72)
        functions = {"msecs": reference.MSECS, "usecs": reference.USECS,
                     "nsecs": reference.NSECS}
        self.assertEqual(Counter(item[1] for item in goldens),
                         {"msecs": 24, "usecs": 24, "nsecs": 24})
        for label, kind, ticks, hz, length, status, value in goldens:
            self.assertIn(kind, functions)
            function = functions[kind]
            self.assertEqual(reference.reference(function, ticks, hz, length),
                             (status, value))
            for offset in range(8):
                item = observed(self.program, row(
                    "literal/" + label, function, ticks, hz, length), offset)
                self.assert_observation(item)
                self.assertEqual(item["return"], status)
                if status == 0:
                    self.assertEqual(word(item), value)
                GOLDEN_OBSERVATIONS.append(item)

    def test_03_shapes_refuse_before_gcd_division_or_store(self):
        for function in reference.EXPORTS:
            for length in (0, 1, 2, 7, 9, 15, 16, 17, 31, 64):
                for hz in (0, 12, 12287, MASK):
                    item = observed(self.program, row(
                        f"shape/{function}/{length}/{hz}", function,
                        MASK, hz, length), length % 8)
                    self.assert_observation(item)
                    self.assertEqual(item["return"], reference.INVALID)
                    self.assertEqual(item["execution"]["gcd_calls"], [])
                    self.assertEqual(item["execution"]["divisions"], [])
                    PROPERTY_OBSERVATIONS.append(item)

    def test_04_low32_hz_aliases_preserve_full_input_words(self):
        for function in reference.EXPORTS:
            for hz in (12, 13, 125, 1000, 2000, 12287):
                for upper in (1, 0x80000000, U32):
                    for ticks in (1, MASK):
                        raw_hz = (upper << 32) | hz
                        item = observed(self.program, row(
                            f"alias/{function}/{hz}/{upper}/{ticks}",
                            function, ticks, raw_hz), upper % 8)
                        self.assert_observation(item)
                        self.assertEqual(item["arguments"], (ticks, raw_hz))
                        self.assertEqual(word(item),
                                         reference.reference(function, ticks, hz)[1])
                        PROPERTY_OBSERVATIONS.append(item)

    def test_05_invalid_profiles_leave_whole_allocation_unchanged(self):
        for function in reference.EXPORTS:
            for hz in (0, 1, 11, 12288, 65535, U32,
                       1 << 32, (1 << 32) | 11, MASK):
                for offset in (0, 7):
                    item = observed(self.program, row(
                        f"invalid/{function}/{hz}/{offset}",
                        function, MASK, hz), offset)
                    self.assert_observation(item)
                    self.assertEqual(item["return"], reference.INVALID)
                    self.assertEqual(item["before"], item["after"])
                    PROPERTY_OBSERVATIONS.append(item)

    def test_06_milliseconds_narrow_only_after_full_width_arithmetic(self):
        for ticks in (0, 1, 255, 256, U32, 1 << 32, 1 << 63,
                      (1 << 63) + 1, MASK - 1, MASK,
                      0x0102030405060708, 0xFFEEDDCCBBAA9988):
            for offset in range(8):
                item = observed(self.program, row(
                    f"narrow/{ticks}/{offset}",
                    reference.MSECS, ticks, 1000), offset)
                self.assert_observation(item)
                self.assertEqual(item["return"], 0)
                self.assertEqual(item["arguments"], (ticks, 1000))
                self.assertEqual(item["execution"]["divisions"][-1]["return"], ticks)
                self.assertEqual(word(item), ticks & U32)
                PROPERTY_OBSERVATIONS.append(item)

    def test_07_positive_binary_gcd_full_transition_invariants(self):
        profiles = sorted(set(cases.PROFILES) | {15, 1536, 2560, 6144, 10240})
        for function in reference.EXPORTS:
            unit = LOCAL_UNITS[function]
            for hz in profiles:
                item = observed(self.program, row(
                    f"gcd/{function}/{hz}", function, MASK, hz),
                    hz % 8, trace_gcd=True)
                self.assert_observation(item)
                record = item["execution"]["gcd_calls"][0]
                states = record["block_states"]
                self.assertEqual(states[0], ("start", (unit, hz)))
                self.assertEqual(states[-1][0], "done")
                self.assertEqual(record["blocks"], len(states))
                self.assertEqual(record["instructions"], sum(
                    len(self.program[vm.GCD]["blocks"][label]["instructions"])
                    for label, _ in states))
                visits = Counter(label for label, _ in states)
                for field, label in (
                        ("common_shifts", "common_shift"), ("a_shifts", "a_shift"),
                        ("b_shifts", "b_shift"), ("subtractions", "subtract")):
                    self.assertEqual(record[field], visits[label])
                # Each odd-pair subtraction followed by normalization halves
                # the pair sum. Every shift drops a positive operand bit.
                self.assertLessEqual(record["subtractions"], 32)
                self.assertLessEqual(record["common_shifts"] +
                                     record["a_shifts"] + record["b_shifts"], 64)
                for index, (label, values) in enumerate(states):
                    if label == "start":
                        continue
                    if label == "done":
                        a, scale = values
                        self.assertEqual(a * scale, gcd(unit, hz))
                        self.assertGreater(a, 0)
                        self.assertEqual(a & 1, 1)
                        continue
                    a, b, scale = values
                    self.assertGreater(a, 0)
                    self.assertGreaterEqual(b, 0)
                    self.assertGreater(scale, 0)
                    self.assertEqual(scale & (scale - 1), 0)
                    self.assertEqual(gcd(a, b) * scale, gcd(unit, hz))
                    if label == "common_shift":
                        self.assertEqual((a | b) & 1, 0)
                        expected = ("common", (a // 2, b // 2, scale * 2))
                    elif label == "a_shift":
                        self.assertEqual(a & 1, 0)
                        self.assertEqual(b & 1, 1)
                        expected = ("a_odd", (a // 2, b, scale))
                    elif label == "b_shift":
                        self.assertEqual(a & 1, 1)
                        self.assertGreater(b, 0)
                        self.assertEqual(b & 1, 0)
                        expected = ("b_odd", (a, b // 2, scale))
                    elif label == "order":
                        self.assertEqual((a & 1, b & 1), (1, 1))
                        expected = ("subtract", (min(a, b), max(a, b), scale))
                    elif label == "subtract":
                        self.assertLessEqual(a, b)
                        expected = ("b_active", (a, b - a, scale))
                    else:
                        continue
                    self.assertEqual(states[index + 1], expected)
                    if label != "order":
                        self.assertLess(sum(expected[1][:2]), a + b)
                GCD_OBSERVATIONS.append(item)

    def test_08_original_divider_full_sixty_four_round_invariant(self):
        for divisor in (1, 2, 3, 5, 125, 512, 1000, 12287):
            values = sorted({0, 1, divisor - 1, divisor, divisor + 1,
                             1 << 63, MASK - 1, MASK})
            for value in values:
                execution = vm.run(self.program, vm.DIVIDER, value, divisor,
                                   trace_divider=True)
                self.assertEqual(execution["return"], value // divisor)
                self.assertEqual(execution["stores"], [])
                self.assertEqual(execution["gcd_calls"], [])
                self.assertEqual(execution["active_frames_max"], 1)
                self.assertLessEqual(execution["instructions"], 1096)
                self.assertEqual(execution["blocks"], 195)
                division, = execution["divisions"]
                self.assertEqual(division["rounds"], 64)
                self.assertEqual(len(division["loop_states"]), 65)
                self.assertEqual([state[2] for state in division["loop_states"]],
                                 list(range(64, -1, -1)))
                for numerator, denominator, index, quotient, remainder in division["loop_states"]:
                    self.assertEqual((numerator, denominator), (value, divisor))
                    self.assertEqual(value >> index, quotient * divisor + remainder)
                    self.assertTrue(0 <= remainder < divisor)
                    self.assertTrue(0 <= quotient < (1 << (64 - index)))
                self.assertEqual(division["final_remainder"], value % divisor)
                self.assertLess(division["max_candidate"], 2 * divisor)
                self.assertEqual(execution["instructions"],
                                 904 + 3 * division["subtract_steps"])
                DIVIDER_OBSERVATIONS.append({
                    "id": f"divider/{value}/{divisor}", "execution": execution})

    def test_09_wrong_width_rounding_and_scaling_formulas_have_witnesses(self):
        witnesses = (
            ("wide-product", reference.USECS, MASK, 17),
            ("unreduced-ratio", reference.USECS, MASK, 25),
            ("msecs-floor", reference.MSECS, 1, 13),
            ("bias-without-wrap", reference.MSECS, MASK, 3000),
            ("missing-u32-narrow", reference.MSECS, 1 << 32, 1000),
            ("narrow-before-divide", reference.USECS, MASK, 13),
            ("direct-nanoseconds", reference.NSECS, 1, 13),
            ("scale-before-narrow", reference.NSECS, MASK, 1000),
        )
        for kind, function, ticks, hz in witnesses:
            unit = LOCAL_UNITS[function]
            common = gcd(unit, hz)
            numerator, denominator = unit // common, hz // common
            product = (ticks * numerator) & MASK
            if kind == "wide-product":
                wrong = ((ticks * numerator) // denominator) & U32
            elif kind == "unreduced-ratio":
                wrong = (((ticks * unit) & MASK) // hz) & U32
            elif kind == "msecs-floor":
                wrong = (product // denominator) & U32
            elif kind == "bias-without-wrap":
                wrong = ((product + denominator - 1) // denominator) & U32
            elif kind == "missing-u32-narrow":
                wrong = product // denominator
            elif kind == "narrow-before-divide":
                wrong = (product & U32) // denominator
            elif kind == "direct-nanoseconds":
                wrong = (ticks * 1000000000) // hz
            else:
                wrong = ((product // denominator) * 1000) & U32
            status, expected = reference.reference(function, ticks, hz)
            self.assertEqual(status, 0)
            self.assertNotEqual(wrong, expected)
            item = observed(self.program, row(
                "wrong-formula/" + kind, function, ticks, hz))
            self.assert_observation(item)
            PROPERTY_OBSERVATIONS.append({"kind": kind, "wrong_value": wrong,
                                          "observation": item})

    def test_10_denominator_one_uses_original_unsigned_return_width(self):
        for function in reference.EXPORTS:
            unit = LOCAL_UNITS[function]
            for hz in range(12, 12288):
                if unit % hz:
                    continue
                factor = unit // hz
                for ticks in sorted({0, 1, MASK // factor, MASK}):
                    item = observed(self.program, row(
                        f"direct/{function}/{hz}/{ticks}",
                        function, ticks, hz), hz % 8)
                    self.assert_observation(item)
                    expected = (ticks * factor) & U32
                    if function == reference.NSECS:
                        expected *= 1000
                    self.assertEqual(word(item), expected)
                    self.assertEqual(item["execution"]["divisions"][1]["return"], 1)
                    PROPERTY_OBSERVATIONS.append(item)

    def test_11_whole_source_abi_and_independent_metadata_size(self):
        checked = author.verify(ROOT)
        self.assertEqual(checked["status"], "SOURCE_IDENTITIES_VERIFIED")
        self.assertEqual(checked["pins"], 23)
        self.assertEqual(checked["exports"], list(reference.EXPORTS))
        self.assertEqual(author.render_source(ROOT), self.source)
        self.assertEqual(checked["source_tests"], 0)
        self.assertEqual(checked["native_calls"], 0)
        abi = json.loads(ABI_PATH.read_text("ascii"))
        self.assertEqual(tuple(self.program),
                         (vm.MSECS, vm.USECS, vm.NSECS, vm.CONVERT, vm.GCD, vm.DIVIDER))
        self.assertEqual(abi["source_counts"], {
            "functions": len(self.program),
            "blocks": sum(len(f["blocks"]) for f in self.program.values()),
            "instructions": sum(len(b["instructions"])
                                for f in self.program.values()
                                for b in f["blocks"].values())})
        self.assertEqual(abi["source_counts"],
                         {"functions": 6, "blocks": 26, "instructions": 149})
        self.assertNotIn("\n\n", self.source)
        self.assertEqual((abi["export_count"], abi["import_count"]), (3, 0))
        self.assertEqual(abi["imports"], [])
        records = abi["exports"]
        self.assertEqual([record["name"] for record in records],
                         list(reference.EXPORTS))
        self.assertEqual(32 + 320 * len(records), 992)
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 992)
        for record in records:
            self.assertEqual(record["parameter_codes"], [1, 1, 7])
            self.assertEqual(record["scalar_register_words"], 4)
            self.assertEqual(record["result_code"], 1)
            self.assertEqual(record["effect_mask"], 12)
            self.assertEqual(record["metadata_contract"], 1)
        flattened = lambda name: sum(2 if typ == "mutbuf" else 1
                                     for typ in vm.SIGNATURES[name][0])
        self.assertEqual([flattened(name) for name in reference.EXPORTS], [4, 4, 4])
        self.assertEqual(flattened(vm.CONVERT), 6)
        self.assertEqual(abi["private_call_abi"],
                         {"convert_scalar_register_words": 6,
                          "public_scalar_register_words": 4})
        self.assertEqual(abi["result_widths"], {
            "microseconds": 32, "milliseconds": 32,
            "nanoseconds": 64, "nanoseconds_max": "4294967295000"})
        self.assertEqual(abi["output_bytes"], 8)
        self.assertEqual(abi["output_fields"][0]["encoding"], "little-endian u64")
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")

    def test_12_complete_linux_lock_widths_and_rounding_include_chain(self):
        inputs = author.read_pins(ROOT)
        lock = json.loads(LOCK_PATH.read_text("ascii"))
        self.assertEqual(len(inputs), 23)
        self.assertEqual(len(lock["files"]), 20)
        self.assertEqual(lock["commit"],
                         "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual({p["path"] for p in author.PINS}, set(inputs))
        for pin in author.PINS:
            raw = inputs[pin["path"]]
            self.assertEqual(len(raw), pin["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pin["sha256"])
            git = hashlib.sha1(b"blob " + str(len(raw)).encode() +
                               b"\0" + raw).hexdigest()
            self.assertEqual(git, pin["git_blob"])
            self.assertEqual(pin["mode"], 0o644)
        pin_map = {pin["path"]: pin for pin in author.PINS}
        for record in lock["files"]:
            self.assertEqual(record["path"], record["local_path"])
            pin = pin_map[record["local_path"]]
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(record[field], pin[field])
        generator = inputs[
            "tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc"]
        self.assertEqual(len(generator), 3093)
        self.assertEqual(generator.decode("ascii"),
                         author.LINUX_DEFINITIONS["generated_timeconst"])
        self.assertIsNone(author.verify_linux_definitions(inputs))
        changes = (
            ("tests/linux_reference/time64_locked/kernel/time/time.c",
             "return DIV_ROUND_UP(j * HZ_TO_MSEC_NUM, HZ_TO_MSEC_DEN);",
             "return DIV_ROUND_UP(j * HZ_TO_USEC_NUM, HZ_TO_MSEC_DEN);"),
            ("tests/linux_reference/time64_locked/kernel/time/time.c",
             "return (j * HZ_TO_USEC_NUM) / HZ_TO_USEC_DEN;",
             "return (j * HZ_TO_NSEC_NUM) / HZ_TO_USEC_DEN;"),
            ("tests/linux_reference/time64_locked/kernel/time/time.c",
             "unsigned int jiffies_to_msecs(const unsigned long j)",
             "unsigned long jiffies_to_msecs(const unsigned long j)"),
            ("tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
             "return (u64)jiffies_to_usecs(j) * NSEC_PER_USEC;",
             "return (u64)jiffies_to_usecs(j) * NSEC_PER_SEC;"),
            ("tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/const.h",
             "#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))",
             "#define __KERNEL_DIV_ROUND_UP(n, d) ((n) / (d))"),
            ("tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc",
             "cd=gcd(hz,1000000)", "cd=gcd(hz,1000000000)"),
        )
        for path, before, after in changes:
            changed = dict(inputs)
            changed[path] = replace_once(inputs[path].decode("ascii"),
                                         before, after).encode("ascii")
            with self.assertRaises(ValueError):
                author.verify_linux_definitions(changed)
            PARSER_OBSERVATIONS.append({
                "kind": "locked-source-refusal", "path": path,
                "before": before, "after": after})

    def test_13_whole_hia_inverse_and_complete_unchanged_arithmetic_helpers(self):
        parent = PARENT_SOURCE.read_text("ascii")
        self.assertEqual(hashlib.sha256(parent.encode("ascii")).hexdigest(),
                         "4e0571b7efb44eb63faad5714f4bac1d2152df4ea6d75ae08b69127dd6915a85")
        self.assertEqual(len(HIA_EDITS), 11)
        forward = parent
        for edit in HIA_EDITS:
            self.assertEqual(forward.count(edit["old"]), edit["count"])
            self.assertEqual(forward.index(edit["old"]), edit["position"])
            forward = forward.replace(edit["old"], edit["new"], edit["count"])
        self.assertEqual(forward, self.source)
        inverse = self.source
        for edit in reversed(HIA_EDITS):
            self.assertEqual(inverse.count(edit["new"]), edit["count"])
            inverse = inverse.replace(edit["new"], edit["old"], edit["count"])
        self.assertEqual(inverse, parent)
        before_namespace = "jiffies64_units_"
        marker = "fn " + before_namespace + "gcd("
        self.assertEqual(parent.count(marker), 1)
        complete_old = parent[parent.index(marker):]
        complete_new = self.source[self.source.index("fn " + vm.GCD + "("):]
        self.assertEqual(complete_new.replace("jiffies_word_units_", before_namespace),
                         complete_old)
        self.assertEqual(complete_old.replace(before_namespace, "jiffies_word_units_"),
                         complete_new)
        self.assertEqual(complete_new, author.EXPECTED_HELPERS)

    def test_14_complete_typed_interpreter_inverse(self):
        parent = PARENT_TEXT.read_text("ascii")
        candidate = Path(vm.__file__).read_text("ascii")
        self.assertEqual(hashlib.sha256(parent.encode("ascii")).hexdigest(),
                         "b3b94e736e161eda8f8675cc1fe7d6bea6525988fd44a4279e2ae2fe72c9e73f")
        self.assertEqual(len(TEXT_EDITS), 10)
        forward = parent
        for edit in TEXT_EDITS:
            self.assertEqual(forward.count(edit["old"]), edit["count"])
            self.assertEqual(forward.index(edit["old"]), edit["position"])
            forward = forward.replace(edit["old"], edit["new"], edit["count"])
        self.assertEqual(forward, candidate)
        inverse = candidate
        for edit in reversed(TEXT_EDITS):
            self.assertEqual(inverse.count(edit["new"]), edit["count"])
            inverse = inverse.replace(edit["new"], edit["old"], edit["count"])
        self.assertEqual(inverse, parent)

    def test_15_typed_carriers_and_trace_flags_are_not_coerced(self):
        for ticks, hz in ((-1, 12), (1 << 64, 12), (True, 12),
                          (0, -1), (0, 1 << 64), (0, False)):
            with self.assertRaises(ValueError):
                vm.run(self.program, vm.NSECS, ticks, hz, bytearray(8))
        for output in (bytes(8), memoryview(bytes(8)),
                       memoryview(bytearray(16))[::2],
                       memoryview(bytearray(16)).cast("Q")):
            with self.assertRaises(ValueError):
                vm.run(self.program, vm.NSECS, 0, 12, output)
        for keyword in ("trace_gcd", "trace_divider"):
            with self.assertRaises(ValueError):
                vm.run(self.program, vm.NSECS, 0, 12, bytearray(8),
                       **{keyword: 1})
        for fuel in (0, -1, True, 8193):
            with self.assertRaises(ValueError):
                vm.run(self.program, vm.NSECS, 0, 12, bytearray(8), fuel=fuel)
        with self.assertRaises(ValueError):
            vm.run(self.program, "unknown", 0, 12, bytearray(8))
        with self.assertRaises(ValueError):
            vm.run(self.program, vm.NSECS, 0, bytearray(8))

    def test_16_bounded_fuel_refusals_are_explicit_and_preserve_output(self):
        for function in reference.EXPORTS:
            for fuel in (1, 2, 8, 32):
                output = bytearray(range(8))
                before = bytes(output)
                with self.assertRaisesRegex(ValueError, "fuel"):
                    vm.run(self.program, function, MASK, 13, output, fuel=fuel)
                self.assertEqual(bytes(output), before)
                PARSER_OBSERVATIONS.append({
                    "kind": "bounded-execution-refusal", "export": function,
                    "fuel": fuel, "output_before": before.hex(),
                    "output_after": bytes(output).hex()})

    def test_17_semantic_source_mutants_have_independent_witnesses(self):
        n, m, u = reference.NSECS, reference.MSECS, reference.USECS
        nsec_prefix = (
            "fn " + n + "(raw_ticks:u64,raw_hz:u64,output:mutbuf) -> (u64) "
            "effects(write,trap) entry(start)\n"
            "block start(raw_ticks:u64,raw_hz:u64,output:mutbuf)\n"
            '  unit:u64 = const() {"value":1000000}')
        mutants = (
            ("nsec-unit", nsec_prefix, nsec_prefix.replace("1000000", "1000000000"),
             n, 1, 13, False),
            ("msec-floor-mode", 'mode:u64 = const() {"value":1}',
             'mode:u64 = const() {"value":0}', m, 1, 13, False),
            ("usec-ceil-mode", 'mode:u64 = const() {"value":0}',
             'mode:u64 = const() {"value":1}', u, 1, 13, False),
            ("nsec-no-scale-mode", 'mode:u64 = const() {"value":2}',
             'mode:u64 = const() {"value":0}', n, 1, 13, False),
            ("shape-seven", 'required_length:usize = const() {"value":8}',
             'required_length:usize = const() {"value":7}', n, 1, 13, False),
            ("no-low32", 'u32_mask:u64 = const() {"value":4294967295}',
             'u32_mask:u64 = const() {"value":18446744073709551615}',
             m, 1, (1 << 32) | 1000, False),
            ("lower-thirteen", 'lower_hz:u64 = const() {"value":12}',
             'lower_hz:u64 = const() {"value":13}', n, 1, 12, False),
            ("upper-too-small", 'profile_limit:u64 = const() {"value":12288}',
             'profile_limit:u64 = const() {"value":12287}', n, 1, 12287, False),
            ("upper-inclusive", "compare.gt(profile_limit,lower_profile)",
             "compare.ge(profile_limit,lower_profile)", m, 1, 12288, False),
            ("sum-not-product", "int.mul.wrap(profile_ticks,numerator)",
             "int.add.wrap(profile_ticks,numerator)", n, 7, 13, False),
            ("profile-as-numerator-divisor", "numerator:u64 = call(profile_unit,common_divisor)",
             "numerator:u64 = call(profile_unit,profile_hz)", n, 1, 13, False),
            ("denominator-one", "denominator:u64 = call(profile_hz,common_divisor)",
             "denominator:u64 = call(profile_hz,profile_hz)", n, 1, 13, False),
            ("gcd-as-denominator", "quotient:u64 = call(rounded_product,denominator)",
             "quotient:u64 = call(rounded_product,common_divisor)", n, 1, 13, False),
            ("both-even-and", "bit.or(a_low,b_low)", "bit.and(a_low,b_low)",
             n, 1, 13, True),
            ("wrong-common-scale", 'shift_two:u64 = const() {"value":2}',
             'shift_two:u64 = const() {"value":3}', n, 1, 12, False),
            ("discard-common-scale", "int.mul.wrap(shift_scale,shift_two)",
             "int.mul.wrap(shift_scale,shift_one)", n, MASK, 24, False),
            ("add-final-scale", "int.mul.wrap(done_a,done_scale)",
             "int.add.wrap(done_a,done_scale)", n, 1, 13, False),
            ("zero-b-never-done", "compare.gt(active_b,active_zero)",
             "compare.ge(active_b,active_zero)", n, 1, 13, True),
            ("sum-never-zero", "int.sub.wrap(large_value,small_value)",
             "int.add.wrap(large_value,small_value)", n, 1, 13, True),
            ("sixty-three-bits", 'bit_count:u64 = const() {"value":64}',
             'bit_count:u64 = const() {"value":63}', n, MASK, 13, False),
            ("divider-equality", "compare.ge(remainder_candidate,bit_divisor)",
             "compare.gt(remainder_candidate,bit_divisor)", n, 1, 13, False),
            ("wide-byte-shift", 'byte_shift_4:u64 = const() {"value":32}',
             'byte_shift_4:u64 = const() {"value":24}', n, MASK, 1000, False),
            ("missing-byte-seven", "  _ = buffer.store(result_output,address_7,octet_7)\n",
             "", m, 0, 1000, False),
            ("success-status", 'success:u64 = const() {"value":0}',
             'success:u64 = const() {"value":1}', m, 1, 1000, False),
            ("wrong-errno", 'invalid_errno:u64 = const() {"value":18446744073709551594}',
             'invalid_errno:u64 = const() {"value":18446744073709551615}',
             m, MASK, 11, False),
            ("no-u32-result", 'result_mask:u64 = const() {"value":4294967295}',
             'result_mask:u64 = const() {"value":18446744073709551615}',
             m, 1 << 32, 1000, False),
            ("narrow-by-add", "bit.and(quotient,result_mask)",
             "int.add.wrap(quotient,result_mask)", m, 1, 1000, False),
            ("subtract-round-bias", "int.add.wrap(wrapped_product,round_bias)",
             "int.sub.wrap(wrapped_product,round_bias)", m, 1, 13, False),
            ("denominator-plus-one-bias", "int.sub.wrap(denominator,profile_one)",
             "int.add.wrap(denominator,profile_one)", m, 0, 1000, False),
            ("scale-extra-off-one", 'scale_extra:u64 = const() {"value":999}',
             'scale_extra:u64 = const() {"value":1000}', n, 1, 13, False),
        )
        self.assertEqual(len(mutants), 30)
        self.assertEqual(len({item[0] for item in mutants}), 30)
        for label, before, after, function, ticks, hz, expects_fuel in mutants:
            with self.subTest(mutant=label):
                source = replace_once(self.source, before, after)
                program = vm.parse(source)
                case = row("mutant/" + label, function, ticks, hz)
                baseline = observed(self.program, case)
                self.assert_observation(baseline)
                record = {"id": label, "before": before, "after": after,
                          "source_sha256": hashlib.sha256(source.encode("ascii")).hexdigest(),
                          "baseline": baseline}
                if expects_fuel:
                    output = bytearray(range(8))
                    initial = bytes(output)
                    with self.assertRaisesRegex(ValueError, "fuel") as caught:
                        vm.run(program, function, ticks, hz, output)
                    self.assertEqual(bytes(output), initial)
                    record.update({"bounded_refusal": str(caught.exception),
                                   "output_before": initial.hex(),
                                   "output_after": bytes(output).hex()})
                else:
                    item = observed(program, case)
                    self.assertNotEqual((item["return"], item["after"]),
                                        (item["expected_return"], item["expected_after"]))
                    record["mutant_observation"] = item
                MUTANT_OBSERVATIONS.append(record)

    def test_18_structural_mutants_are_rejected_by_typed_parser(self):
        first_signature = (
            "fn " + vm.MSECS +
            "(raw_ticks:u64,raw_hz:u64,output:mutbuf) -> (u64) "
            "effects(write,trap) entry(start)")
        first_unit = '  unit:u64 = const() {"value":1000}'
        first_call = (
            first_unit + "\n" + '  mode:u64 = const() {"value":1}\n' +
            '  status:u64 = call(raw_ticks,raw_hz,unit,mode,output) '
            '{"function":"jiffies_word_units_convert"}')
        invalid_tail = (
            "block invalid()\n"
            '  invalid_errno:u64 = const() {"value":18446744073709551594}\n'
            "  ret(invalid_errno)\nend\nfn jiffies_word_units_gcd")
        changes = (
            ("profile", "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
             "hia-asm.v1 hepta.hia.program.kernel.v1 selfhost_elf"),
            ("export-order", "exports(" + vm.MSECS + "," + vm.USECS + "," + vm.NSECS + ")",
             "exports(" + vm.NSECS + "," + vm.USECS + "," + vm.MSECS + ")"),
            ("blank-line", "\nfn jiffies_word_units_gcd(",
             "\n\nfn jiffies_word_units_gcd("),
            ("unknown-function", "fn jiffies_word_units_gcd(", "fn unlisted_gcd("),
            ("bool-result", first_signature,
             first_signature.replace("-> (u64)", "-> (bool)")),
            ("read-only-view", first_signature,
             first_signature.replace("output:mutbuf", "output:readbuf")),
            ("missing-write-effect", first_signature,
             first_signature.replace("effects(write,trap)", "effects(trap)")),
            ("bool-constant", first_unit, '  unit:u64 = const() {"value":true}'),
            ("overflow-constant", first_unit,
             '  unit:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-json-key", first_unit,
             '  unit:u64 = const() {"value":1000,"value":1}'),
            ("extra-json-key", first_unit,
             '  unit:u64 = const() {"value":1000,"extra":0}'),
            ("mixed-comparison-types", "compare.eq(output_length,required_length)",
             "compare.eq(output_length,raw_ticks)"),
            ("undefined-ssa", "buffer.len(output)", "buffer.len(missing_output)"),
            ("duplicate-ssa", first_unit,
             first_unit + '\n  unit:u64 = const() {"value":0}'),
            ("nonbool-branch", "branch valid_shape normalize(",
             "branch raw_ticks normalize("),
            ("missing-edge", "branch valid_shape normalize(",
             "branch valid_shape absent("),
            ("missing-terminal", first_call + "\n  ret(status)", first_call),
            ("unknown-operation", "int.mul.wrap(profile_ticks,numerator)",
             "int.div.raw(profile_ticks,numerator)"),
            ("unknown-call", first_call,
             first_call.replace('"jiffies_word_units_convert"', '"unlisted_convert"')),
            ("missing-mode-carrier", first_call,
             first_call.replace("call(raw_ticks,raw_hz,unit,mode,output)",
                                "call(raw_ticks,raw_hz,unit,output)")),
            ("changed-call-graph",
             'common_divisor:u64 = call(profile_unit,profile_hz) '
             '{"function":"jiffies_word_units_gcd"}',
             'common_divisor:u64 = call(profile_unit,profile_hz) '
             '{"function":"jiffies_word_units_div_u64_u32"}'),
            ("unreachable-block", invalid_tail,
             invalid_tail.replace(
                 "\nend\nfn",
                 '\nblock orphan()\n  dead:u64 = const() {"value":0}\n'
                 "  ret(dead)\nend\nfn")),
            ("missing-end", "\nend\nfn jiffies_word_units_gcd(",
             "\nfn jiffies_word_units_gcd("),
        )
        mutated = [(label, replace_once(self.source, before, after))
                   for label, before, after in changes]
        mutated.extend((
            ("missing-final-newline", self.source[:-1]),
            ("trailing-code", self.source + "unexpected\n"),
        ))
        self.assertEqual(len(mutated), 25)
        self.assertEqual(len({label for label, _ in mutated}), 25)
        for label, source in mutated:
            with self.subTest(mutant=label):
                with self.assertRaises(ValueError) as caught:
                    vm.parse(source)
                PARSER_OBSERVATIONS.append({
                    "kind": "typed-parser-refusal", "id": label,
                    "source_sha256": hashlib.sha256(source.encode("ascii")).hexdigest(),
                    "message": str(caught.exception)})

    def test_19_oracle_and_case_sources_are_independent(self):
        permitted = {"__future__", "math", "dataclasses"}
        for module in (reference, cases):
            source = Path(module.__file__).read_text("ascii")
            tree = ast.parse(source)
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".", 1)[0]
                                    for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.level, 0)
                    imported.add((node.module or "").split(".", 1)[0])
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("exec", "eval", "compile",
                                                   "__import__"))
            self.assertLessEqual(imported, permitted)
            self.assertNotIn("author_linux", source)
            self.assertNotIn(".hepta", source)
        self.assertEqual(LOCAL_UNITS, {
            reference.MSECS: 1000, reference.USECS: 1000000,
            reference.NSECS: 1000000})
        self.assertEqual(LOCAL_UNITS, cases.UNITS)
        self.assertEqual(reference.EXPORTS,
                         (reference.MSECS, reference.USECS, reference.NSECS))

    def test_20_reduced_constants_have_independent_prime_factor_check(self):
        # The original NUM/DEN are reductions of 10**3 or 10**6.
        for function, exponent in ((reference.MSECS, 3),
                                   (reference.USECS, 6), (reference.NSECS, 6)):
            unit = 10 ** exponent
            for hz in range(12, 12288):
                residual = hz
                common = 1
                for prime in (2, 5):
                    for _ in range(exponent):
                        if residual % prime:
                            break
                        residual //= prime
                        common *= prime
                self.assertEqual(common, gcd(unit, hz))
                numerator, denominator = unit // common, hz // common
                self.assertEqual(denominator, residual)
                self.assertEqual(numerator * hz, denominator * unit)
                self.assertEqual(gcd(numerator, denominator), 1)
                self.assertTrue(1 <= denominator <= 12287)
                self.assertTrue(1 <= numerator <= unit)
                self.assertEqual(denominator == 1, unit % hz == 0)
                PROPERTY_OBSERVATIONS.append({
                    "kind": "prime-factor-reduction", "export": function,
                    "unit": unit, "hz": hz, "common": common,
                    "numerator": numerator, "denominator": denominator})

    def test_21_case_identity_determinism_and_raw_word_ranges(self):
        first, second = cases.cases(), cases.cases()
        self.assertIs(type(first), tuple)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 41121)
        self.assertEqual(len({case.name for case in first}), len(first))
        self.assertTrue(cases.Case.__dataclass_params__.frozen)
        for case in first:
            self.assertIs(type(case.name), str)
            self.assertIn(case.function, reference.EXPORTS)
            self.assertIs(type(case.raw_ticks), int)
            self.assertIs(type(case.raw_hz), int)
            self.assertTrue(0 <= case.raw_ticks <= MASK)
            self.assertTrue(0 <= case.raw_hz <= MASK)
            self.assertIs(type(case.output_length), int)
            self.assertTrue(0 <= case.output_length <= 4096)
        with self.assertRaises(AttributeError):
            first[0].raw_ticks = 1
        self.assertEqual(first, second)
        self.assertTrue(any(case.raw_ticks == MASK for case in first))
        self.assertTrue(any(case.raw_hz > U32 for case in first))
        statuses = Counter(reference.reference(
            case.function, case.raw_ticks, case.raw_hz, case.output_length)[0]
                           for case in first)
        self.assertEqual(statuses, {0: 41004, reference.INVALID: 117})

    def test_22_python_interface_errors_are_not_native_errno(self):
        for function in reference.EXPORTS:
            for ticks, hz in ((True, 12), (0, False), (1.0, 12), (0, "12"),
                              (-1, 12), (1 << 64, 12), (0, -1), (0, 1 << 64)):
                with self.assertRaises(ValueError):
                    reference.reference(function, ticks, hz)
            for length in (True, 8.0, "8", -1):
                with self.assertRaises(ValueError):
                    reference.reference(function, 0, 12, length)
            for length in (0, 7, 9, 4096):
                self.assertEqual(reference.expected_bytes(
                    function, MASK, MASK, length), (reference.INVALID, None))
        with self.assertRaises(ValueError):
            reference.reference("unknown", 0, 12)
        with self.assertRaises(ValueError):
            reference.reference(False, 0, 12)
        self.assertEqual(reference.expected_bytes(reference.MSECS, MASK, 1000),
                         (0, b"\xff" * 4 + b"\0" * 4))

    def test_23_whole_allocation_observer_rejects_corrupted_records(self):
        baseline = observed(self.program, row(
            "observer/base", reference.MSECS, 0x1122334455667788, 1000), 3)
        self.assert_observation(baseline)
        begin = baseline["view_offset_bytes"]
        mutations = []
        for label, index in (("prefix", 0), ("output", begin + 7), ("suffix", -1)):
            changed = deepcopy(baseline)
            raw = bytearray.fromhex(changed["after"])
            raw[index] ^= 1
            changed["after"] = raw.hex()
            mutations.append((label, changed))
        for label, field, value in (
                ("raw-return-high-bit", "return", 1 << 32),
                ("bool-return", "return", False),
                ("expected-return", "expected_return", 1),
                ("alignment-offset", "alignment_offset", 4),
                ("view-offset", "view_offset_bytes", begin + 1),
                ("output-length", "output_bytes", 7),
                ("changed-case", "case_unchanged", False),
                ("changed-arguments", "arguments", (0x1122334455667788, 2000)),
                ("truncated-allocation", "after", baseline["after"][:-2]),
                ("extended-allocation", "after", baseline["after"] + "00")):
            changed = deepcopy(baseline)
            changed[field] = value
            mutations.append((label, changed))
        changed = deepcopy(baseline)
        changed["execution"]["return"] = 1
        mutations.append(("execution-return", changed))
        changed = deepcopy(baseline)
        raw = bytearray.fromhex(changed["after"])
        raw[0] ^= 1
        changed["after"] = changed["expected_after"] = raw.hex()
        mutations.append(("forged-expected-guard", changed))
        self.assertEqual(len(mutations), 15)
        for label, changed in mutations:
            with self.subTest(mutation=label):
                with self.assertRaises(AssertionError) as caught:
                    self.assert_observation(changed)
                PROPERTY_OBSERVATIONS.append({
                    "kind": "observation-refusal", "id": label,
                    "baseline": baseline, "changed": changed,
                    "message": str(caught.exception)})

    def test_24_optional_traces_do_not_change_interpreted_results(self):
        for function in reference.EXPORTS:
            for hz in (12, 13, 1000, 12287):
                for ticks in (0, MASK):
                    case = row(f"trace/{function}/{hz}/{ticks}", function, ticks, hz)
                    plain = observed(self.program, case, hz % 8)
                    traced = observed(self.program, case, hz % 8,
                                      trace_gcd=True, trace_divider=True)
                    self.assert_observation(plain)
                    self.assert_observation(traced)
                    for field in ("before", "after", "expected_after", "return",
                                  "expected_return", "arguments", "output_bytes",
                                  "alignment_offset", "view_offset_bytes"):
                        self.assertEqual(plain[field], traced[field])
                    stripped = deepcopy(traced["execution"])
                    for record in plain["execution"]["gcd_calls"]:
                        self.assertNotIn("block_states", record)
                    for record in plain["execution"]["divisions"]:
                        self.assertNotIn("loop_states", record)
                    for record in stripped["gcd_calls"]:
                        self.assertTrue(record.pop("block_states"))
                    for record in stripped["divisions"]:
                        self.assertEqual(len(record.pop("loop_states")), 65)
                    self.assertEqual(stripped, plain["execution"])
                    PROPERTY_OBSERVATIONS.append({
                        "kind": "trace-equivalence", "plain": plain, "traced": traced})

    def test_25_original_linux_branches_equal_the_reduced_wide_oracle(self):
        branch_counts = Counter()
        for hz in range(12, 12288):
            for ticks in (0, 1, MASK):
                if hz <= 1000 and 1000 % hz == 0:
                    milliseconds = ((1000 // hz) * ticks) & U32
                    mbranch = "inline-exact-multiple"
                elif hz > 1000 and hz % 1000 == 0:
                    divisor = hz // 1000
                    milliseconds = (((ticks + divisor - 1) & MASK) // divisor) & U32
                    mbranch = "out-of-line-divisible-hz"
                else:
                    common = gcd(1000, hz)
                    product = (ticks * (1000 // common)) & MASK
                    denominator = hz // common
                    milliseconds = (((product + denominator - 1) & MASK) //
                                    denominator) & U32
                    mbranch = "out-of-line-reduced-ceiling"
                if 1000000 % hz == 0:
                    microseconds = ((1000000 // hz) * ticks) & U32
                    ubranch = "inline-exact-multiple"
                else:
                    common = gcd(1000000, hz)
                    microseconds = (((ticks * (1000000 // common)) & MASK) //
                                    (hz // common)) & U32
                    ubranch = "out-of-line-reduced-floor"
                nanoseconds = microseconds * 1000
                for function, expected in (
                        (reference.MSECS, milliseconds),
                        (reference.USECS, microseconds),
                        (reference.NSECS, nanoseconds)):
                    self.assertEqual(reference.reference(function, ticks, hz),
                                     (0, expected))
                branch_counts[("msecs", mbranch)] += 1
                branch_counts[("usecs", ubranch)] += 1
                PROPERTY_OBSERVATIONS.append({
                    "kind": "original-linux-branch-witness", "ticks": ticks,
                    "hz": hz, "milliseconds": milliseconds,
                    "microseconds": microseconds, "nanoseconds": nanoseconds,
                    "millisecond_branch": mbranch, "microsecond_branch": ubranch})
        self.assertEqual(set(branch_counts), {
            ("msecs", "inline-exact-multiple"),
            ("msecs", "out-of-line-divisible-hz"),
            ("msecs", "out-of-line-reduced-ceiling"),
            ("usecs", "inline-exact-multiple"),
            ("usecs", "out-of-line-reduced-floor")})
        self.assertEqual(sum(branch_counts.values()), 2 * 3 * 12276)

    def test_26_nanoseconds_widen_the_already_narrowed_microseconds(self):
        for hz in (12, 13, 125, 256, 1000, 2000, 3000, 12287):
            for ticks in (1, U32, U32 + 1, 1 << 63, MASK):
                micro = observed(self.program, row(
                    f"micro-projection/{hz}/{ticks}", reference.USECS, ticks, hz),
                    hz % 8)
                nano = observed(self.program, row(
                    f"nano-projection/{hz}/{ticks}", reference.NSECS, ticks, hz),
                    hz % 8)
                self.assert_observation(micro)
                self.assert_observation(nano)
                self.assertEqual(word(nano), word(micro) * 1000)
                self.assertEqual(micro["execution"]["divisions"],
                                 nano["execution"]["divisions"])
                self.assertEqual(micro["arguments"], nano["arguments"])
                self.assertLessEqual(word(micro), U32)
                self.assertLessEqual(word(nano), 4294967295000)
                PROPERTY_OBSERVATIONS.append({
                    "kind": "narrow-then-widen-projection",
                    "microseconds": micro, "nanoseconds": nano})
        self.assertEqual(reference.reference(reference.NSECS, 1, 13), (0, 76923000))
        self.assertEqual(reference.reference(reference.MSECS, MASK, 2000), (0, 0))
        self.assertEqual(reference.reference(reference.MSECS, MASK, 3000), (0, 0))

    def test_27_original_duplicate_ssa_is_rejected_before_execution(self):
        self.assertEqual(
            self.source.count("  rational_result:u64 = int.mul.wrap(narrowed_value,output_scale)\n  jump publish(rational_result,profile_output)\n"), 1)
        original = self.source.replace(
            "  rational_result:u64 = int.mul.wrap(narrowed_value,output_scale)\n  jump publish(rational_result,profile_output)\n", "  result_value:u64 = int.mul.wrap(narrowed_value,output_scale)\n  jump publish(result_value,profile_output)\n", 1)
        self.assertEqual(hashlib.sha256(original.encode("ascii")).hexdigest(),
                         "c6362adbc9cb1a561d852b7a4a553fd9bf3133415fe00a13db7ba291daf16010")
        before = dict(vm.COUNTERS)
        with self.assertRaisesRegex(ValueError, "function-wide SSA"):
            author.validate_function_ssa_names(original)
        with self.assertRaisesRegex(ValueError, "function-wide SSA"):
            vm.parse(original)
        for field in ("calls", "returns"):
            self.assertEqual(vm.COUNTERS[field], before[field])
        frozen_public = author.PUBLIC_SOURCE
        try:
            self.assertEqual(frozen_public.count("  rational_result:u64 = int.mul.wrap(narrowed_value,output_scale)\n  jump publish(rational_result,profile_output)\n"), 1)
            author.PUBLIC_SOURCE = frozen_public.replace(
                "  rational_result:u64 = int.mul.wrap(narrowed_value,output_scale)\n  jump publish(rational_result,profile_output)\n", "  result_value:u64 = int.mul.wrap(narrowed_value,output_scale)\n  jump publish(result_value,profile_output)\n", 1)
            with self.assertRaisesRegex(ValueError, "function-wide SSA"):
                author.render_source(ROOT)
        finally:
            author.PUBLIC_SOURCE = frozen_public
        self.assertEqual(author.render_source(ROOT), self.source)
        PARSER_OBSERVATIONS.append({
            "kind": "historical-function-wide-ssa-refusal",
            "source_sha256": hashlib.sha256(original.encode("ascii")).hexdigest(),
            "original_source_unchanged": self.source == SOURCE_PATH.read_text("ascii"),
            "new_interpreted_calls": vm.COUNTERS["calls"] - before["calls"],
            "new_interpreted_returns": vm.COUNTERS["returns"] - before["returns"]})

    def test_28_function_wide_ssa_scope_and_definition_categories(self):
        def renamed_block(label, old, new):
            marker = "\nblock " + label + "("
            self.assertEqual(self.source.count(marker), 1)
            begin = self.source.index(marker) + 1
            finish = min(self.source.index("\nend\n", begin),
                         self.source.index("\nblock ", begin))
            block = self.source[begin:finish]
            self.assertIsNotNone(re.search(r"\b" + re.escape(old) + r"\b", block))
            changed = re.sub(r"\b" + re.escape(old) + r"\b", new, block)
            return self.source[:begin] + changed + self.source[finish:]

        tables = author.validate_function_ssa_names(self.source)
        self.assertEqual(tuple(tables), tuple(vm.SIGNATURES))
        for function in reference.EXPORTS:
            # Signature parameters are references to the entry definitions.
            # Reusing names in different functions is permitted.
            self.assertEqual(tables[function].count("raw_ticks"), 1)
            self.assertEqual(tables[function].count("raw_hz"), 1)
            self.assertEqual(tables[function].count("output"), 1)
            self.assertEqual(tables[function].count("unit"), 1)
            self.assertEqual(tables[function].count("status"), 1)
        cases = (
            ("parameter-parameter", "normalize", "input_ticks", "raw_ticks"),
            ("instruction-parameter", "publish", "result_value", "rational_result"),
            ("parameter-instruction", "publish", "byte_shift_0", "profile_ticks"),
            ("instruction-instruction", "publish", "byte_shift_0", "lower_hz"),
            ("same-block-parameters", "normalize", "input_ticks", "input_hz"),
            ("same-block-results", "publish", "byte_shift_1", "byte_shift_0"),
        )
        before = dict(vm.COUNTERS)
        for label, block, old, new in cases:
            mutant = renamed_block(block, old, new)
            with self.subTest(mutation=label):
                with self.assertRaisesRegex(ValueError, "function-wide SSA"):
                    author.validate_function_ssa_names(mutant)
                with self.assertRaises(ValueError):
                    vm.parse(mutant)
            PARSER_OBSERVATIONS.append({
                "kind": "function-wide-ssa-refusal", "id": label,
                "block": block, "old": old, "new": new,
                "source_sha256": hashlib.sha256(mutant.encode("ascii")).hexdigest()})
        case_sensitive = renamed_block("publish", "byte_shift_0", "Lower_hz")
        self.assertEqual(tuple(author.validate_function_ssa_names(case_sensitive)),
                         tuple(tables))
        self.assertEqual(tuple(vm.parse(case_sensitive)), tuple(self.program))
        for field in ("calls", "returns"):
            self.assertEqual(vm.COUNTERS[field], before[field])


if __name__ == "__main__":
    unittest.main()
