#!/usr/bin/env python3
"""Pure source/model/typed-HIA controls for the two LP64 forward conversions."""
import ast
from collections import Counter
from copy import deepcopy
import hashlib
import json
from math import gcd
from pathlib import Path
import unittest

import author_linux_units_to_jiffies_hz_v1 as author
import linux_units_to_jiffies_hz_v1_reference as reference
import linux_units_to_jiffies_hz_v1_cases as cases
import linux_units_to_jiffies_hz_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "src/linux_units_to_jiffies_hz_v1.hepta"
ABI_PATH = ROOT / "compatibility/native-linux-units-to-jiffies-hz-v1-abi.json"
LOCK_PATH = ROOT / "compatibility/native-linux-units-to-jiffies-hz-v1-linux-source-lock.json"
FIXTURES = ROOT / "tests/fixtures/linux_units_to_jiffies_hz_v1"
PARENT_SOURCE = FIXTURES / "linux_jiffies_to_units_hz_v1.hepta.txt"
PARENT_TEXT = FIXTURES / "linux_jiffies_to_units_hz_v1_text.py.txt"
PARENT_AUTHOR = FIXTURES / "author_linux_jiffies_to_units_hz_v1.py.txt"
GOLDEN_PATH = FIXTURES / "literal_goldens.py.txt"
CONSTANT_PATH = FIXTURES / "fixed_point_constants.py.txt"
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
MAX_JIFFY_OFFSET = (1 << 62) - 2
UNITS = {reference.MSECS: 1000, reference.USECS: 1000000}
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
COEFFICIENT_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
GCD_OBSERVATIONS = []
DIVIDER_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() +
                                    b"\0" + raw).hexdigest()}


def replace_once(source, before, after):
    if source.count(before) != 1:
        raise ValueError("unique source mutation required")
    return source.replace(before, after, 1)


def row(label, function, units, hz, length=8):
    return {"id": label, "export": function, "values": [units, hz],
            "output_length": length}


def literal_data(path, name, width):
    tree = ast.parse(path.read_text("ascii"))
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign) or
            len(tree.body[0].targets) != 1 or
            not isinstance(tree.body[0].targets[0], ast.Name) or
            tree.body[0].targets[0].id != name):
        raise ValueError("literal-only data declaration")
    result = ast.literal_eval(tree.body[0].value)
    if type(result) is not tuple or any(
            type(item) is not tuple or len(item) != width for item in result):
        raise ValueError("complete literal rows")
    return result


def whole_function(source, name):
    tree = ast.parse(source)
    selected = [item for item in tree.body
                if isinstance(item, ast.FunctionDef) and item.name == name]
    if len(selected) != 1:
        raise ValueError("unique top-level complete function")
    node = selected[0]
    lines = source.splitlines(keepends=True)
    return "".join(lines[node.lineno - 1:node.end_lineno])


def complete_author_inverse(current, parent):
    result = current
    for name in ("verify_linux_definitions", "render_source", "verify"):
        result = replace_once(result, whole_function(result, name),
                              whole_function(parent, name))
    for name in ("restore_parent", "source_census"):
        # The author introduces exactly two complete top-level functions.
        result = replace_once(result, whole_function(result, name) + "\n", "")
    result = replace_once(
        result,
        '"""Reproduce pinned LP64 msecs/usecs-to-jiffies HIA and complete parent inverse."""',
        '"""Reproduce and verify pinned LP64 jiffies-to-units HIA source."""')
    for name in ("SOURCE_PATH", "ABI_PATH", "LOCK_PATH", "PARENT_PATH",
                 "PINS", "ABI_BASE", "LOCK_BASE", "PUBLIC_SOURCE",
                 "LINUX_DEFINITIONS", "EXPECTED_HELPERS"):
        old = [line for line in parent.splitlines(keepends=True)
               if line.startswith(name + "=")]
        new = [line for line in result.splitlines(keepends=True)
               if line.startswith(name + "=")]
        if len(old) != 1 or len(new) != 1:
            raise ValueError("one complete literal constant line")
        result = replace_once(result, new[0], old[0])
    extra = [line for line in result.splitlines(keepends=True)
             if line.startswith("EXPECTED_PARENT_PUBLIC=")]
    if len(extra) != 1:
        raise ValueError("one complete parent-prefix literal")
    return replace_once(result, extra[0], "")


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


TEXT_EDITS = json.loads("[{\"label\":\"doc\",\"old\":\"\\\"\\\"\\\"Bounded typed interpreter of actual LP64 jiffies-to-units HIA; no machine code.\\\"\\\"\\\"\",\"new\":\"\\\"\\\"\\\"Bounded typed interpreter of actual LP64 units-to-jiffies HIA; no machine code.\\\"\\\"\\\"\",\"count\":1,\"position\":23},{\"label\":\"public-msecs\",\"old\":\"MSECS = \\\"native_linux_jiffies_to_msecs_hz_v1\\\"\",\"new\":\"MSECS = \\\"native_linux_msecs_to_jiffies_hz_v1\\\"\",\"count\":1,\"position\":173},{\"label\":\"public-usecs\",\"old\":\"USECS = \\\"native_linux_jiffies_to_usecs_hz_v1\\\"\",\"new\":\"USECS = \\\"native_linux_usecs_to_jiffies_hz_v1\\\"\",\"count\":1,\"position\":219},{\"label\":\"remove-third-public\",\"old\":\"NSECS = \\\"native_linux_jiffies_to_nsecs_hz_v1\\\"\\n\",\"new\":\"\",\"count\":1,\"position\":265},{\"label\":\"private-prefix\",\"old\":\"jiffies_word_units_\",\"new\":\"units_jiffies_\",\"count\":3,\"position\":276},{\"label\":\"two-signatures\",\"old\":\"    NSECS: ((\\\"u64\\\", \\\"u64\\\", \\\"mutbuf\\\"), (\\\"write\\\", \\\"trap\\\")),\\n\",\"new\":\"\",\"count\":1,\"position\":587},{\"label\":\"new-instruction-fuel\",\"old\":\"INSTRUCTION_FUEL = {MSECS: 8192, USECS: 8192, NSECS: 8192, CONVERT: 8192, GCD: 4096, DIVIDER: 1096}\",\"new\":\"INSTRUCTION_FUEL = {MSECS: 16384, USECS: 16384, CONVERT: 16384, GCD: 4096, DIVIDER: 1096}\",\"count\":1,\"position\":743},{\"label\":\"new-block-fuel\",\"old\":\"BLOCK_FUEL = {MSECS: 1024, USECS: 1024, NSECS: 1024, CONVERT: 1024, GCD: 512, DIVIDER: 195}\",\"new\":\"BLOCK_FUEL = {MSECS: 2048, USECS: 2048, CONVERT: 2048, GCD: 512, DIVIDER: 195}\",\"count\":1,\"position\":833},{\"label\":\"source-bound\",\"old\":\"0 < len(source) <= 16384\",\"new\":\"0 < len(source) <= 24576\",\"count\":1,\"position\":2061},{\"label\":\"public-header\",\"old\":\"\\\"exports(\\\" + MSECS + \\\",\\\" + USECS + \\\",\\\" + NSECS + \\\")\\\"\",\"new\":\"\\\"exports(\\\" + MSECS + \\\",\\\" + USECS + \\\")\\\"\",\"count\":1,\"position\":2301},{\"label\":\"complete-functions\",\"old\":\"(MSECS, USECS, NSECS, CONVERT, GCD, DIVIDER)\",\"new\":\"(MSECS, USECS, CONVERT, GCD, DIVIDER)\",\"count\":1,\"position\":3961},{\"label\":\"converter-block-bound\",\"old\":\"1 <= len(blocks) <= 14\",\"new\":\"1 <= len(blocks) <= 20\",\"count\":1,\"position\":4168},{\"label\":\"call-graph\",\"old\":\"{MSECS: {CONVERT}, USECS: {CONVERT}, NSECS: {CONVERT},\",\"new\":\"{MSECS: {CONVERT}, USECS: {CONVERT},\",\"count\":1,\"position\":10355},{\"label\":\"graph-description\",\"old\":\"exact six-function acyclic local call graph\",\"new\":\"exact five-function acyclic local call graph\",\"count\":1,\"position\":10481},{\"label\":\"coefficient-context\",\"old\":\"\\\"block_visits\\\": {}, \\\"gcd_calls\\\": [],\",\"new\":\"\\\"block_visits\\\": {}, \\\"gcd_calls\\\": [], \\\"coefficient_values\\\": [],\",\"count\":1,\"position\":11815},{\"label\":\"coefficient-block-observation\",\"old\":\"            if gcd_record is not None:\\n                gcd_record[\\\"blocks\\\"] += 1\",\"new\":\"            if name == CONVERT and label == \\\"coefficient_value\\\":\\n                context[\\\"coefficient_values\\\"].append({\\n                    \\\"hz\\\": scope[\\\"value_hz\\\"], \\\"unit\\\": scope[\\\"value_unit\\\"],\\n                    \\\"reduced_denominator\\\": scope[\\\"value_denominator\\\"],\\n                    \\\"scale\\\": scope[\\\"value_scale\\\"], \\\"shift\\\": scope[\\\"value_shift\\\"],\\n                    \\\"trial_numerator\\\": scope[\\\"value_numerator\\\"]})\\n            if gcd_record is not None:\\n                gcd_record[\\\"blocks\\\"] += 1\",\"count\":1,\"position\":13480},{\"label\":\"coefficient-assignment-observation\",\"old\":\"                    if division is not None and target == \\\"remainder_candidate\\\":\",\"new\":\"                    if name == CONVERT and target in (\\n                            \\\"final_multiplier\\\", \\\"adjustment_ceiling\\\",\\n                            \\\"final_adjustment\\\", \\\"fixed_accumulator\\\", \\\"fixed_result\\\"):\\n                        require(bool(context[\\\"coefficient_values\\\"]), \\\"coefficient observation phase\\\")\\n                        context[\\\"coefficient_values\\\"][-1][target] = value\\n                    if division is not None and target == \\\"remainder_candidate\\\":\",\"count\":1,\"position\":17560}]")

def semantic_mutations():
    m, u = reference.MSECS, reference.USECS
    return (
        ("units-low32",
         "normalized_units:u64 = bit.and(input_units,u32_mask)",
         "normalized_units:u64 = bit.or(input_units,u32_mask)",
         row("units-low32", m, (1 << 32) | 1, 1000)),
        ("hz-low32",
         "normalized_hz:u64 = bit.and(input_hz,u32_mask)",
         "normalized_hz:u64 = bit.or(input_hz,u32_mask)",
         row("hz-low32", u, 1, (1 << 32) | 13)),
        ("shape-first",
         'required_length:usize = const() {"value":8}',
         'required_length:usize = const() {"value":7}',
         row("shape-first", m, 1, 1000)),
        ("lower-profile",
         'lower_hz:u64 = const() {"value":12}',
         'lower_hz:u64 = const() {"value":13}',
         row("lower-profile", m, 1, 12)),
        ("upper-profile",
         'profile_limit:u64 = const() {"value":12288}',
         'profile_limit:u64 = const() {"value":12287}',
         row("upper-profile", u, 0, 12287)),
        ("signed-inclusive",
         "signed_negative:bool = compare.ge(signed_units,int_sign)",
         "signed_negative:bool = compare.gt(signed_units,int_sign)",
         row("signed-inclusive", m, 1 << 31, 1000)),
        ("unsigned-usecs",
         "is_msecs:bool = compare.eq(guard_mode,mode_one)",
         "is_msecs:bool = compare.le(guard_mode,mode_one)",
         row("unsigned-usecs", u, 1 << 31, 1000)),
        ("conditional-msecs-threshold",
         "net_multiply:bool = compare.gt(check_hz,thousand)",
         "net_multiply:bool = compare.le(check_hz,thousand)",
         row("conditional-msecs-threshold", m, 2147483647, 17)),
        ("strict-threshold",
         "above_threshold:bool = compare.gt(threshold_units,reverse_threshold)",
         "above_threshold:bool = compare.ge(threshold_units,reverse_threshold)",
         row("strict-threshold", u, 3369016280, 2027)),
        ("narrow-reverse-threshold",
         "reverse_threshold:u64 = bit.and(reverse_quotient,threshold_mask)",
         "reverse_threshold:u64 = bit.or(reverse_quotient,threshold_mask)",
         row("narrow-reverse-threshold", u, U32, 1000)),
        ("milliseconds-reverse-ceiling",
         "reverse_bias:u64 = int.mul.wrap(threshold_mode,denominator_bias)",
         "reverse_bias:u64 = int.sub.wrap(threshold_mode,threshold_mode)",
         row("milliseconds-reverse-ceiling", m, 1431655765, 3000)),
        ("reverse-multiplication",
         "reverse_product:u64 = int.mul.wrap(maximum_jiffy,threshold_numerator)",
         "reverse_product:u64 = int.add.wrap(maximum_jiffy,threshold_numerator)",
         row("reverse-multiplication", m, 1, 2027)),
        ("direct-divide-ceiling",
         "divide_bias:u64 = int.sub.wrap(divide_factor,divide_one)",
         "divide_bias:u64 = int.sub.wrap(divide_one,divide_one)",
         row("direct-divide-ceiling", m, 1, 125)),
        ("LP64-product-width",
         "  jump publish(multiplied_units,product_output)\n",
         '  bad_mask:u64 = const() {"value":4294967295}\n'
         "  bad_narrow:u64 = bit.and(multiplied_units,bad_mask)\n"
         "  jump publish(bad_narrow,product_output)\n",
         row("LP64-product-width", m, 2147483647, 5000)),
        ("direct-multiplication",
         "multiplied_units:u64 = int.mul.wrap(product_units,product_factor)",
         "multiplied_units:u64 = int.add.wrap(product_units,product_factor)",
         row("direct-multiplication", m, 2147483647, 5000)),
        ("fixed-multiplier-ceiling",
         "multiplier_bias:u64 = int.sub.wrap(value_unit,value_one)",
         "multiplier_bias:u64 = int.sub.wrap(value_one,value_one)",
         row("fixed-multiplier-ceiling", m, 2147483647, 17)),
        ("geometric-search",
         "doubled_scale:u64 = int.mul.wrap(next_scale,next_two)",
         "doubled_scale:u64 = int.add.wrap(next_scale,next_two)",
         row("geometric-search", m, 1, 13)),
        ("shift-count",
         "advanced_shift:u64 = int.add.wrap(next_shift,next_one)",
         "advanced_shift:u64 = int.add.wrap(next_shift,next_two)",
         row("shift-count", m, 1, 13)),
        ("unsafe-wide-adjustment",
         "  adjustment_numerator:u64 = int.add.wrap(value_scale,adjustment_bias)\n"
         '  adjustment_ceiling:u64 = call(adjustment_numerator,value_denominator) {"function":"units_jiffies_div_u64_u32"}\n'
         "  final_adjustment:u64 = int.sub.wrap(value_scale,adjustment_ceiling)\n",
         "  adjustment_numerator:u64 = int.mul.wrap(value_scale,adjustment_bias)\n"
         '  adjustment_ceiling:u64 = call(adjustment_numerator,value_denominator) {"function":"units_jiffies_div_u64_u32"}\n'
         "  final_adjustment:u64 = int.mul.wrap(adjustment_ceiling,value_one)\n",
         row("unsafe-wide-adjustment", u, 1, 13)),
        ("missing-adjustment",
         "final_adjustment:u64 = int.sub.wrap(value_scale,adjustment_ceiling)",
         "final_adjustment:u64 = int.sub.wrap(value_one,value_one)",
         row("missing-adjustment", u, 1, 13)),
        ("fixed-addition",
         "fixed_accumulator:u64 = int.add.wrap(fixed_product,final_adjustment)",
         "fixed_accumulator:u64 = int.sub.wrap(fixed_product,final_adjustment)",
         row("fixed-addition", m, 1, 13)),
        ("fixed-shift",
         "fixed_result:u64 = int.shr.checked(fixed_accumulator,value_shift)",
         "fixed_result:u64 = int.shr.checked(fixed_accumulator,value_one)",
         row("fixed-shift", u, 1, 13)),
        ("little-endian-output",
         'byte_shift_0:u64 = const() {"value":0}',
         'byte_shift_0:u64 = const() {"value":56}',
         row("little-endian-output", m, 1, 1000)),
        ("success-status",
         'success:u64 = const() {"value":0}',
         'success:u64 = const() {"value":1}',
         row("success-status", m, 0, 1000)),
    )


def mutant_attempt(program, case, alignment):
    length = case["output_length"]
    prefix = bytes((0x83 + 29 * i) & 255 for i in range(32 + alignment))
    payload = bytes((0x35 + 43 * i) & 255 for i in range(length))
    suffix = bytes((0xE1 + 17 * i) & 255 for i in range(32))
    allocation = bytearray(prefix + payload + suffix)
    before = bytes(allocation)
    view = memoryview(allocation)[len(prefix):len(prefix) + length]
    execution, error = None, None
    try:
        execution = vm.run(program, case["export"], *case["values"], view)
    except ValueError as caught:
        error = {"type": type(caught).__name__, "message": str(caught)}
    expected_return, expected_output = reference.expected_bytes(
        case["export"], *case["values"], length)
    expected_after = before if expected_output is None else (
        prefix + expected_output + suffix)
    return {"case": case, "alignment": alignment,
            "before": before.hex(), "after": bytes(allocation).hex(),
            "expected_after": expected_after.hex(),
            "expected_return": expected_return,
            "execution": execution, "error": error}


def parser_mutations(source):
    edits = (
        ("missing-newline", source[:-1]),
        ("blank-line", replace_once(source, "\nfn units_jiffies_convert(",
                                     "\n\nfn units_jiffies_convert(")),
        ("wrong-profile", source.replace("hepta.hia.program.disjoint.v1",
                                         "hepta.hia.program.views.v1", 1)),
        ("export-order", replace_once(
            source, "exports(" + reference.MSECS + "," + reference.USECS + ")",
            "exports(" + reference.USECS + "," + reference.MSECS + ")")),
        ("duplicate-export", replace_once(
            source, "exports(" + reference.MSECS + "," + reference.USECS + ")",
            "exports(" + reference.MSECS + "," + reference.MSECS + ")")),
        ("missing-export", replace_once(
            source, "exports(" + reference.MSECS + "," + reference.USECS + ")",
            "exports(" + reference.MSECS + ")")),
        ("overflow-constant", replace_once(
            source, 'int_sign:u64 = const() {"value":2147483648}',
            'int_sign:u64 = const() {"value":18446744073709551616}')),
        ("boolean-constant", replace_once(
            source, 'int_sign:u64 = const() {"value":2147483648}',
            'int_sign:u64 = const() {"value":true}')),
        ("duplicate-json-key", replace_once(
            source, 'int_sign:u64 = const() {"value":2147483648}',
            'int_sign:u64 = const() {"value":1,"value":2147483648}')),
        ("unknown-operation", replace_once(
            source, "int.mul.wrap(maximum_jiffy,threshold_numerator)",
            "int.divide(maximum_jiffy,threshold_numerator)")),
        ("mixed-arithmetic-types", replace_once(
            source, 'value_one:u64 = const() {"value":1}',
            'value_one:usize = const() {"value":1}')),
        ("public-scalar-type", source.replace(
            "raw_units:u64,raw_hz:u64,output:mutbuf",
            "raw_units:u64,raw_hz:usize,output:mutbuf", 1)),
        ("public-readonly-view", source.replace(
            "raw_units:u64,raw_hz:u64,output:mutbuf",
            "raw_units:u64,raw_hz:u64,output:readbuf", 1)),
        ("missing-effect", source.replace("effects(write,trap)", "effects(write)", 1)),
        ("unknown-call", replace_once(
            source, 'call(profile_unit,profile_hz) {"function":"units_jiffies_gcd"}',
            'call(profile_unit,profile_hz) {"function":"external_gcd"}')),
        ("call-arity", replace_once(
            source, 'call(profile_unit,profile_hz) {"function":"units_jiffies_gcd"}',
            'call(profile_unit) {"function":"units_jiffies_gcd"}')),
        ("recursive-wrong-signature", replace_once(
            source, 'call(profile_unit,profile_hz) {"function":"units_jiffies_gcd"}',
            'call(profile_unit,profile_hz) {"function":"units_jiffies_convert"}')),
        ("duplicate-ssa", source.replace('mode:u64 = const() {"value":1}',
                                         'unit:u64 = const() {"value":1}', 1)),
        ("edge-arity", replace_once(
            source, "normalize(raw_units,raw_hz,unit,mode,output) invalid()",
            "normalize(raw_units,raw_hz,unit,mode) invalid()")),
        ("nonboolean-branch", replace_once(
            source, "branch valid_shape normalize(", "branch output_length normalize(")),
        ("missing-terminal", source.replace("  ret(status)\n", "", 1)),
        ("instruction-after-terminal", source.replace(
            "  ret(status)\n", '  ret(status)\n  illegal:u64 = const() {"value":0}\n', 1)),
        ("missing-function-end", source.replace("end\nfn ", "fn ", 1)),
        ("unreachable-block", replace_once(
            source, "\nend\nfn units_jiffies_gcd(",
            '\nblock orphan()\n  unreachable:u64 = const() {"value":0}\n'
            "  ret(unreachable)\nend\nfn units_jiffies_gcd(")),
    )
    return edits


class UnitsToJiffiesHzControls(unittest.TestCase):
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
        begin, length = item["view_offset_bytes"], item["output_bytes"]
        self.assertEqual(begin, 32 + item["alignment_offset"])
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
        self.assertEqual(item["return"], status)
        self.assertEqual(item["after"], expected.hex())
        self.assertIs(item["case_unchanged"], True)
        execution = item["execution"]
        self.assertEqual(execution["return"], item["return"])
        self.assertLessEqual(execution["instructions"], 16384)
        self.assertLessEqual(execution["blocks"], 2048)
        self.assertLessEqual(execution["active_frames_max"], 3)
        self.assertLessEqual(len(execution["divisions"]), 5)
        if status == reference.INVALID:
            self.assertEqual(item["before"], item["after"])
            self.assertEqual(execution["stores"], [])
            self.assertEqual(execution["divisions"], [])
            self.assertEqual(execution["gcd_calls"], [])
            self.assertEqual(execution["coefficient_values"], [])
            self.assertEqual(execution["active_frames_max"], 2)
            return
        self.assertEqual(status, 0)
        self.assertEqual([r[0] for r in execution["stores"]], list(range(8)))
        self.assertEqual([r[1] for r in execution["stores"]], list(output))
        raw_units, raw_hz = item["arguments"]
        value, hz = raw_units & U32, raw_hz & U32
        unit = UNITS[item["export"]]
        if item["export"] == reference.MSECS and value >= (1 << 31):
            self.assertEqual(word(item), MAX_JIFFY_OFFSET)
            self.assertEqual(execution["gcd_calls"], [])
            self.assertEqual(execution["divisions"], [])
            self.assertEqual(execution["coefficient_values"], [])
            self.assertEqual(execution["active_frames_max"], 2)
            return
        self.assertEqual(execution["active_frames_max"], 3)
        self.assertEqual(len(execution["gcd_calls"]), 1)
        common = gcd(unit, hz)
        numerator, denominator = unit // common, hz // common
        record = execution["gcd_calls"][0]
        self.assertEqual(record["arguments"], (unit, hz))
        self.assertEqual(record["return"], common)
        self.assertLessEqual(record["instructions"], 4096)
        self.assertLessEqual(record["blocks"], 512)
        expected_divisions = [(unit, common), (hz, common)]
        threshold_checked = item["export"] == reference.USECS or hz > 1000
        saturated = False
        if threshold_checked:
            product = (MAX_JIFFY_OFFSET * numerator) & MASK
            dividend = ((product + denominator - 1) & MASK
                        if item["export"] == reference.MSECS else product)
            expected_divisions.append((dividend, denominator))
            saturated = value > ((dividend // denominator) & U32)
        fixed = False
        if not saturated:
            if denominator == 1:
                expected_divisions.append((value + numerator - 1, numerator))
            elif item["export"] == reference.MSECS and numerator == 1:
                pass
            else:
                fixed = True
                multiplier, adjustment, shift = reference.fixed_point_constants(hz, unit)
                scale = 1 << shift
                expected_divisions.extend([
                    (scale * hz + unit - 1, unit),
                    (scale + numerator - 1, numerator)])
                self.assertEqual(execution["coefficient_values"], [{
                    "hz": hz, "unit": unit, "reduced_denominator": numerator,
                    "scale": scale, "shift": shift, "trial_numerator": scale * hz,
                    "final_multiplier": multiplier,
                    "adjustment_ceiling": (scale + numerator - 1) // numerator,
                    "final_adjustment": adjustment,
                    "fixed_accumulator": (multiplier * value + adjustment) & MASK,
                    "fixed_result": word(item)}])
                visits = execution["block_visits"]
                self.assertEqual(visits[vm.CONVERT + ":coefficient_loop"], shift + 1)
                self.assertEqual(visits[vm.CONVERT + ":coefficient_next"], shift)
                self.assertLessEqual(shift, 48)
                self.assertLessEqual(scale * hz + unit - 1, MASK)
                self.assertLessEqual(scale + numerator - 1, MASK)
        if not fixed:
            self.assertEqual(execution["coefficient_values"], [])
        self.assertEqual([d["arguments"] for d in execution["divisions"]],
                         expected_divisions)
        for division in execution["divisions"]:
            dividend, divisor = division["arguments"]
            self.assertTrue(1 <= divisor <= 1000000)
            self.assertEqual(division["return"], dividend // divisor)
            self.assertEqual(division["rounds"], 64)
            self.assertEqual(division["instructions"],
                             904 + 3 * division["subtract_steps"])
            self.assertLessEqual(division["instructions"], 1096)
            self.assertLess(division["max_remainder"], divisor)
            self.assertLess(division["max_candidate"], 2 * divisor)
            self.assertEqual(dividend, division["return"] * divisor +
                             division["final_remainder"])

    def test_01_canonical_source_and_all_pins(self):
        result = author.verify(ROOT)
        self.assertEqual(result["status"], "SOURCE_IDENTITIES_VERIFIED")
        self.assertEqual(result["pins"], 28)
        self.assertEqual(result["source_counts"],
                         {"functions": 5, "blocks": 38, "instructions": 196})
        self.assertEqual(result["complete_helpers_rename_only"], 2)
        self.assertEqual(result["exports"], list(reference.EXPORTS))
        self.assertEqual(result["native_calls"], 0)
        inputs = author.read_pins(ROOT)
        self.assertEqual(len(inputs), 28)
        self.assertEqual(author.render_source(ROOT, inputs), self.source)
        self.assertEqual(author.restore_parent(self.source, inputs),
                         PARENT_SOURCE.read_bytes())
        self.assertEqual(author.restore_parent(self.source.encode(), inputs),
                         PARENT_SOURCE.read_bytes())
        lock = json.loads(LOCK_PATH.read_text("ascii"))
        self.assertEqual(lock["commit"],
                         "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 24)
        self.assertEqual(len({r["local_path"] for r in lock["files"]}), 24)
        pins = {r["path"]: r for r in author.PINS}
        for item in lock["files"]:
            pin = pins[item["local_path"]]
            self.assertEqual({k: item[k] for k in ("bytes", "sha256", "git_blob")},
                             {k: pin[k] for k in ("bytes", "sha256", "git_blob")})
        PROPERTY_OBSERVATIONS.append({"kind": "canonical-source", "report": result})

    def test_02_complete_parent_source_author_and_vm_inverses(self):
        parent_source = PARENT_SOURCE.read_text("ascii")
        parent_tail = parent_source[parent_source.index("fn jiffies_word_units_gcd("):]
        self.assertEqual(author.EXPECTED_HELPERS,
                         parent_tail.replace("jiffies_word_units_", "units_jiffies_"))
        published = parent_source[parent_source.index("block publish("):
                                  parent_source.index("fn jiffies_word_units_gcd(")]
        current = self.source[self.source.index("block publish("):
                              self.source.index("fn units_jiffies_gcd(")]
        self.assertEqual(current, published)
        old_author = PARENT_AUTHOR.read_text("ascii")
        new_author = Path(author.__file__).read_text("ascii")
        self.assertEqual(complete_author_inverse(new_author, old_author), old_author)
        for name in ("_identity", "stable_read", "_root", "read_pins",
                     "_canonical_json", "main"):
            self.assertEqual(whole_function(new_author, name),
                             whole_function(old_author, name))
        old_vm = PARENT_TEXT.read_text("ascii")
        new_vm = Path(vm.__file__).read_text("ascii")
        changed = old_vm
        for edit in TEXT_EDITS:
            self.assertEqual(changed.count(edit["old"]), edit["count"])
            self.assertEqual(changed.index(edit["old"]), edit["position"])
            changed = changed.replace(edit["old"], edit["new"])
        self.assertEqual(changed, new_vm)
        for edit in reversed(TEXT_EDITS):
            position = edit["position"]
            if edit["count"] == 1:
                self.assertTrue(0 <= position <= len(changed))
                self.assertEqual(changed[position:position + len(edit["new"])], edit["new"])
                changed = changed[:position] + edit["old"] + changed[position + len(edit["new"]):]
            else:
                self.assertTrue(edit["new"])
                self.assertEqual(changed.count(edit["new"]), edit["count"])
                self.assertEqual(changed.index(edit["new"]), position)
                changed = changed.replace(edit["new"], edit["old"])
        self.assertEqual(changed, old_vm)
        for name in ("require", "annotation", "parameters", "arguments",
                     "checked_value"):
            self.assertEqual(whole_function(new_vm, name), whole_function(old_vm, name))
        PROPERTY_OBSERVATIONS.append({
            "kind": "complete-parent-inverses",
            "hia": identity(parent_source.encode()),
            "author": identity(old_author.encode()), "vm": identity(old_vm.encode()),
            "typed_edits": len(TEXT_EDITS), "unchanged_author_functions": 6,
            "unchanged_typed_functions": 5, "rename_only_hia_helpers": 2})

    def test_03_complete_corpus_exact_profiles_and_raw_inputs(self):
        selected = cases.cases()
        self.assertEqual(reference.EXPORTS, cases.EXPORTS)
        self.assertEqual(len(selected), 52473)
        self.assertEqual(len({case.name for case in selected}), len(selected))
        self.assertEqual(Counter(case.function for case in selected),
                         {reference.MSECS: 26225, reference.USECS: 26248})
        self.assertEqual(Counter(case.name.split("/", 1)[0] for case in selected), {
            "all-profiles": 24552, "all-profile-upper": 24552, "grid": 1530,
            "threshold": 427, "raw-alias": 810, "invalid-profile": 42,
            "shape-first": 36, "literal-boundary-input": 12, "seeded": 512})
        for function in reference.EXPORTS:
            for prefix in ("all-profiles/", "all-profile-upper/"):
                profiles = [case.raw_hz for case in selected
                            if case.name.startswith(prefix + function + "/")]
                self.assertEqual(profiles, list(range(12, 12288)))
        for index, case in enumerate(selected):
            with self.subTest(case=case.name):
                item = observed(self.program, row(
                    case.name, case.function, case.raw_units,
                    case.raw_hz, case.output_length), index % 8)
                CORPUS_OBSERVATIONS.append(item)
                self.assert_observation(item)

    def test_04_116_literal_goldens_at_all_eight_offsets(self):
        goldens = literal_data(GOLDEN_PATH, "GOLDENS", 7)
        self.assertEqual(len(goldens), 116)
        self.assertEqual(len({item[0] for item in goldens}), 116)
        self.assertEqual(Counter(item[1] for item in goldens),
                         {"msecs": 60, "usecs": 56})
        functions = {"msecs": reference.MSECS, "usecs": reference.USECS}
        for label, kind, units, hz, length, status, expected in goldens:
            self.assertEqual(reference.reference(
                functions[kind], units, hz, length), (status, expected))
            for alignment in range(8):
                item = observed(self.program, row(
                    label, functions[kind], units, hz, length), alignment)
                GOLDEN_OBSERVATIONS.append({"literal": (
                    label, kind, units, hz, length, status, expected),
                    "observation": item})
                self.assert_observation(item)
                self.assertEqual(item["return"], status)
                if expected is not None:
                    self.assertEqual(word(item), expected)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 928)

    def test_05_24_literal_coefficients_thresholds_and_actual_fixed_paths(self):
        constants = literal_data(CONSTANT_PATH, "CONSTANTS", 6)
        self.assertEqual(len(constants), 24)
        self.assertEqual(len({(r[0], r[1]) for r in constants}), 24)
        functions = {"msecs": reference.MSECS, "usecs": reference.USECS}
        for kind, hz, shift, multiplier, adjustment, threshold in constants:
            function = functions[kind]
            unit = UNITS[function]
            self.assertEqual(reference.fixed_point_constants(hz, unit),
                             (multiplier, adjustment, shift))
            self.assertEqual(reference.reverse_threshold(function, hz), threshold)
            # Zero is admitted even at a zero reverse threshold. Special C
            # branches legitimately do not execute coefficient generation.
            item = observed(self.program, row(
                f"literal-coefficient/{kind}/{hz}", function, 0, hz), hz % 8)
            self.assert_observation(item)
            values = item["execution"]["coefficient_values"]
            fixed = unit % hz != 0 and not (
                function == reference.MSECS and hz % 1000 == 0)
            self.assertEqual(len(values), int(fixed))
            if fixed:
                self.assertEqual((values[0]["final_multiplier"],
                                  values[0]["final_adjustment"], values[0]["shift"]),
                                 (multiplier, adjustment, shift))
            COEFFICIENT_OBSERVATIONS.append({
                "literal": (kind, hz, shift, multiplier, adjustment, threshold),
                "uses_fixed_path": fixed, "observation": item})

    def test_06_all_24552_BC_coefficients_and_safe_adjustment_identity(self):
        unsafe_naive = 0
        min_shift, max_shift = 64, 0
        for function, unit in UNITS.items():
            for hz in range(12, 12288):
                # Literal C/BC-equation replay uses wide Python integers and
                # fmuls search. The independent oracle instead uses bit_length.
                shift = 0
                while ((1 << shift) * hz + unit - 1) // unit < (1 << 31):
                    shift += 1
                    self.assertLessEqual(shift, 48)
                scale = 1 << shift
                denominator = unit // gcd(unit, hz)
                multiplier = (scale * hz + unit - 1) // unit
                wide_product = scale * (denominator - 1)
                adjustment = wide_product // denominator
                safe_adjustment = scale - (scale + denominator - 1) // denominator
                self.assertEqual(adjustment, safe_adjustment)
                self.assertEqual(reference.fixed_point_constants(hz, unit),
                                 (multiplier, adjustment, shift))
                self.assertTrue((1 << 31) <= multiplier < (1 << 32))
                self.assertLess(scale * hz + unit - 1, 1 << 52)
                self.assertLessEqual(scale + denominator - 1, MASK)
                unsafe_naive += int(wide_product > MASK)
                min_shift, max_shift = min(min_shift, shift), max(max_shift, shift)
                COEFFICIENT_OBSERVATIONS.append({
                    "kind": "all-profile-bc-equation", "export": function,
                    "hz": hz, "unit": unit, "shift": shift,
                    "multiplier": multiplier, "adjustment": adjustment,
                    "reduced_denominator": denominator,
                    "naive_wide_product": wide_product,
                    "naive_u64_overflows": wide_product > MASK,
                    "safe_ceiling_numerator": scale + denominator - 1})
        self.assertEqual((unsafe_naive, min_shift, max_shift), (57, 28, 48))

    def test_07_original_branch_endpoints_and_nonideal_fixed_results(self):
        branch_counts = Counter()
        deviations = Counter()
        for function, unit in UNITS.items():
            for hz in range(12, 12288):
                common = gcd(unit, hz)
                numerator, denominator = unit // common, hz // common
                product = (MAX_JIFFY_OFFSET * numerator) & MASK
                dividend = ((product + denominator - 1) & MASK
                            if function == reference.MSECS else product)
                threshold = (dividend // denominator) & U32
                upper = (min((1 << 31) - 1, threshold) if hz > 1000
                         else (1 << 31) - 1) if function == reference.MSECS else threshold
                self.assertEqual(reference.reverse_threshold(function, hz), threshold)
                if unit % hz == 0:
                    factor = unit // hz
                    result = (upper + factor - 1) // factor
                    branch = "divide"
                elif function == reference.MSECS and hz % 1000 == 0:
                    result = upper * (hz // 1000)
                    branch = "multiply"
                else:
                    shift = 0
                    while ((1 << shift) * hz + unit - 1) // unit < (1 << 31):
                        shift += 1
                    scale = 1 << shift
                    multiplier = (scale * hz + unit - 1) // unit
                    adjustment = scale * (numerator - 1) // numerator
                    accumulator = multiplier * upper + adjustment
                    self.assertLessEqual(accumulator, MASK)
                    result = (accumulator & MASK) >> shift
                    branch = "fixed"
                ideal = (upper * hz + unit - 1) // unit
                branch_counts[(function, branch)] += 1
                deviations[function] += int(result != ideal)
                self.assertEqual(reference.reference(function, upper, hz), (0, result))
                PROPERTY_OBSERVATIONS.append({
                    "kind": "original-linux-admitted-endpoint", "export": function,
                    "hz": hz, "upper": upper, "threshold": threshold,
                    "branch": branch, "result": result, "ideal_ceil": ideal})
        self.assertEqual(dict(branch_counts), {
            (reference.MSECS, "divide"): 10,
            (reference.MSECS, "multiply"): 11,
            (reference.MSECS, "fixed"): 12255,
            (reference.USECS, "divide"): 29,
            (reference.USECS, "fixed"): 12247})
        self.assertEqual(dict(deviations),
                         {reference.MSECS: 2376, reference.USECS: 26})

    def test_08_shape_then_normalized_profile_refusal_precedence(self):
        for function in reference.EXPORTS:
            for length in (0, 1, 7, 9, 16, 4096):
                for hz in (0, 11, 13, 12288, MASK):
                    item = observed(self.program, row(
                        f"shape/{function}/{length}/{hz}", function, MASK, hz, length),
                        length % 8)
                    self.assert_observation(item)
                    self.assertEqual(item["execution"]["instructions"], 10)
                    self.assertEqual(item["execution"]["block_visits"], {
                        function + ":start": 1, vm.CONVERT + ":start": 1,
                        vm.CONVERT + ":invalid": 1})
                    PROPERTY_OBSERVATIONS.append(item)
            for hz, instructions in ((0, 16), (11, 16), (12288, 19), (U32, 19)):
                for high in (0, 1 << 32, 1 << 63):
                    item = observed(self.program, row(
                        f"hz-refusal/{function}/{hz}/{high}", function, MASK, high | hz), 7)
                    self.assert_observation(item)
                    self.assertEqual(item["execution"]["instructions"], instructions)
                    self.assertNotIn(vm.CONVERT + ":input_guard",
                                     item["execution"]["block_visits"])
                    PROPERTY_OBSERVATIONS.append(item)

    def test_09_signed_milliseconds_guard_is_before_arithmetic_only(self):
        for hz in (12, 13, 1000, 1001, 12287):
            for value in (1 << 31, U32, MASK):
                item = observed(self.program, row(
                    f"signed-input/{hz}/{value}", reference.MSECS, value, hz), hz % 8)
                self.assert_observation(item)
                self.assertEqual(word(item), MAX_JIFFY_OFFSET)
                self.assertEqual(item["execution"]["instructions"], 66)
                self.assertEqual(item["execution"]["gcd_calls"], [])
                self.assertEqual(item["execution"]["divisions"], [])
                PROPERTY_OBSERVATIONS.append(item)
        item = observed(self.program, row(
            "usecs-bit31-is-positive", reference.USECS, 1 << 31, 1000), 3)
        self.assert_observation(item)
        self.assertEqual(word(item), 2147484)
        self.assertNotIn(vm.CONVERT + ":msecs_guard", item["execution"]["block_visits"])
        PROPERTY_OBSERVATIONS.append(item)

    def test_10_strict_reverse_threshold_and_conditional_millisecond_guard(self):
        checked = 0
        for function in reference.EXPORTS:
            for hz in cases.PROFILES:
                if function == reference.MSECS and hz <= 1000:
                    continue
                threshold = reference.reverse_threshold(function, hz)
                if function == reference.MSECS and threshold >= (1 << 31):
                    continue
                for value in (max(0, threshold - 1), threshold, min(U32, threshold + 1)):
                    item = observed(self.program, row(
                        f"threshold-control/{function}/{hz}/{value}",
                        function, value, hz), hz % 8)
                    self.assert_observation(item)
                    if value > threshold:
                        self.assertEqual(word(item), MAX_JIFFY_OFFSET)
                        self.assertEqual(len(item["execution"]["divisions"]), 3)
                        self.assertEqual(item["execution"]["coefficient_values"], [])
                    else:
                        self.assertLess(word(item), MAX_JIFFY_OFFSET)
                    PROPERTY_OBSERVATIONS.append(item)
                    checked += 1
        self.assertGreater(checked, 100)
        item = observed(self.program, row(
            "no-net-multiplication-threshold", reference.MSECS, 2147483647, 17), 1)
        self.assert_observation(item)
        self.assertGreater(2147483647, reference.reverse_threshold(reference.MSECS, 17))
        self.assertEqual(word(item), 36507223)
        self.assertNotIn(vm.CONVERT + ":threshold", item["execution"]["block_visits"])
        PROPERTY_OBSERVATIONS.append(item)
        for hz in (4000, 8192, 12287):
            self.assertEqual(reference.reverse_threshold(reference.MSECS, hz), 0)
            for value, expected in ((0, 0), (1, MAX_JIFFY_OFFSET)):
                item = observed(self.program, row(
                    f"zero-threshold/{hz}/{value}", reference.MSECS, value, hz), 2)
                self.assert_observation(item)
                self.assertEqual(word(item), expected)
                PROPERTY_OBSERVATIONS.append(item)

    def test_11_LP64_special_multiplication_and_fixed_rounding_witnesses(self):
        rows = (
            (reference.MSECS, 2147483647, 5000, 10737418235),
            (reference.MSECS, 613566757, 7000, 4294967299),
            (reference.MSECS, 1717986919, 10000, 17179869190),
            (reference.MSECS, 2147483646, 17, 36507222),
            (reference.MSECS, 2147483647, 17, 36507223),
            (reference.USECS, 3369016279, 2027, 6828996),
            (reference.USECS, 3369016280, 2027, 6828997),
        )
        for index, (function, value, hz, expected) in enumerate(rows):
            item = observed(self.program, row(
                f"literal-width-rounding/{index}", function, value, hz), index % 8)
            self.assert_observation(item)
            self.assertEqual(word(item), expected)
            if index < 3:
                self.assertGreater(expected, U32)
                self.assertNotEqual(expected, expected & U32)
                self.assertIn(vm.CONVERT + ":direct_multiply", item["execution"]["block_visits"])
            if index in (4, 6):
                unit = UNITS[function]
                self.assertEqual(expected, (value * hz + unit - 1) // unit + 1)
            PROPERTY_OBSERVATIONS.append(item)

    def test_12_high_word_aliases_preserve_all_observed_roots(self):
        for function in reference.EXPORTS:
            for hz in (12, 13, 17, 1000, 2027, 8192, 12287):
                for value in (0, 1, (1 << 31) - 1, 1 << 31, U32):
                    baseline = observed(self.program, row(
                        "alias-baseline", function, value, hz), 5)
                    self.assert_observation(baseline)
                    for high in (1 << 32, 1 << 63, U32 << 32):
                        item = observed(self.program, row(
                            f"alias/{function}/{hz}/{value}/{high}",
                            function, high | value, high | hz), 5)
                        self.assert_observation(item)
                        self.assertEqual(item["after"], baseline["after"])
                        self.assertEqual(item["return"], baseline["return"])
                        self.assertEqual(item["execution"], baseline["execution"])
                        PROPERTY_OBSERVATIONS.append({"kind": "raw-word-alias",
                                                      "baseline": baseline, "alias": item})

    def test_13_ninety_positive_gcd_traces_and_invariants(self):
        count = 0
        for unit in (1000, 1000000):
            for hz in cases.PROFILES:
                execution = vm.run(self.program, vm.GCD, unit, hz, trace_gcd=True)
                self.assertEqual(execution["return"], gcd(unit, hz))
                self.assertEqual(execution["stores"], [])
                self.assertEqual(execution["divisions"], [])
                self.assertEqual(execution["active_frames_max"], 1)
                self.assertEqual(len(execution["gcd_calls"]), 1)
                record = execution["gcd_calls"][0]
                self.assertEqual(record["return"], gcd(unit, hz))
                self.assertEqual(record["blocks"], len(record["block_states"]))
                self.assertLessEqual(record["instructions"], 4096)
                self.assertLessEqual(record["blocks"], 512)
                for label, values in record["block_states"]:
                    if label == "start":
                        self.assertEqual(values, (unit, hz))
                        continue
                    if label == "done":
                        a, scale = values
                        self.assertEqual(a * scale, gcd(unit, hz))
                    else:
                        a, b, scale = values
                        self.assertGreater(a, 0)
                        self.assertGreaterEqual(b, 0)
                        self.assertGreater(scale, 0)
                        self.assertEqual(scale & (scale - 1), 0)
                        self.assertEqual(gcd(a, b) * scale, gcd(unit, hz))
                GCD_OBSERVATIONS.append({"unit": unit, "hz": hz, "execution": execution})
                count += 1
        self.assertEqual(count, 90)

    def test_14_eighty_one_exact_division_traces(self):
        selected = [(value, divisor) for value in (0, 1, MASK)
                    for divisor in (1, 2, 3, 7, 13, 1000, 12287, 65537, 1000000)]
        state = 0xD1B54A32D192ED03
        for _ in range(54):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            value = state
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            selected.append((value, 1 + state % 1000000))
        self.assertEqual(len(selected), 81)
        for value, divisor in selected:
            execution = vm.run(self.program, vm.DIVIDER, value, divisor,
                               trace_divider=True)
            self.assertEqual(execution["return"], value // divisor)
            self.assertEqual(execution["stores"], [])
            self.assertEqual(execution["gcd_calls"], [])
            self.assertEqual(execution["active_frames_max"], 1)
            record, = execution["divisions"]
            self.assertEqual(record["rounds"], 64)
            self.assertEqual(len(record["loop_states"]), 65)
            self.assertEqual([state[2] for state in record["loop_states"]],
                             list(range(64, -1, -1)))
            for current_value, current_divisor, index, quotient, remainder in record["loop_states"]:
                self.assertEqual((current_value, current_divisor), (value, divisor))
                self.assertEqual(value >> index, quotient * divisor + remainder)
                self.assertTrue(0 <= remainder < divisor)
            self.assertEqual(record["max_candidate"] < 2 * divisor, True)
            self.assertEqual(record["instructions"], 904 + 3 * record["subtract_steps"])
            self.assertEqual(execution["blocks"], 195)
            DIVIDER_OBSERVATIONS.append({"value": value, "divisor": divisor,
                                         "execution": execution})

    def test_15_actual_search_bounds_and_safe_adjustment_witnesses(self):
        widest = 0
        overflow_witnesses = 0
        for function in reference.EXPORTS:
            for hz in (12, 13, 17, 31, 127, 1000, 2027, 8192, 12287):
                item = observed(self.program, row(
                    f"coefficient-path/{function}/{hz}", function, 0, hz), 7)
                self.assert_observation(item)
                for coefficient in item["execution"]["coefficient_values"]:
                    denominator = coefficient["reduced_denominator"]
                    naive = coefficient["scale"] * (denominator - 1)
                    self.assertEqual(coefficient["final_adjustment"], naive // denominator)
                    widest = max(widest, coefficient["shift"])
                    overflow_witnesses += int(naive > MASK)
                    if naive > MASK:
                        self.assertNotEqual(coefficient["final_adjustment"],
                                            (naive & MASK) // denominator)
                PROPERTY_OBSERVATIONS.append(item)
        self.assertEqual(widest, 48)
        self.assertGreater(overflow_witnesses, 0)

    def test_16_saved_observation_tampering_is_detected(self):
        baseline = observed(self.program, row(
            "observation-baseline", reference.MSECS, 2147483647, 17), 3)
        self.assert_observation(baseline)
        variants = []
        def changed(label, mutate):
            value = deepcopy(baseline)
            mutate(value)
            variants.append((label, value))
        changed("return", lambda x: x.update({"return": 1}))
        changed("expected-return", lambda x: x.update({"expected_return": 1}))
        changed("expected-after", lambda x: x.update({"expected_after": x["before"]}))
        changed("after-root", lambda x: x.update({"after": x["before"]}))
        changed("boolean-offset", lambda x: x.update({"alignment_offset": True}))
        changed("view-offset", lambda x: x.update({"view_offset_bytes": 34}))
        changed("output-length", lambda x: x.update({"output_bytes": 7}))
        changed("case-mutated", lambda x: x.update({"case_unchanged": False}))
        changed("arguments", lambda x: x.update({"arguments": (2147483646, 17)}))
        changed("instruction-bound", lambda x: x["execution"].update({"instructions": 16385}))
        changed("block-bound", lambda x: x["execution"].update({"blocks": 2049}))
        changed("frame-bound", lambda x: x["execution"].update({"active_frames_max": 4}))
        changed("stores", lambda x: x["execution"].update({"stores": []}))
        changed("divisions", lambda x: x["execution"].update({"divisions": []}))
        changed("gcd-return", lambda x: x["execution"]["gcd_calls"][0].update({"return": 2}))
        changed("coefficient-shift", lambda x: x["execution"]["coefficient_values"][0].update({"shift": 36}))
        self.assertEqual(len(variants), 16)
        for label, variant in variants:
            with self.subTest(control=label):
                with self.assertRaises(AssertionError) as caught:
                    self.assert_observation(variant)
                PROPERTY_OBSERVATIONS.append({
                    "kind": "observation-refusal", "id": label,
                    "baseline": baseline, "changed": variant,
                    "message": str(caught.exception)})

    def test_17_twenty_four_actual_typed_semantic_mutants(self):
        mutants = semantic_mutations()
        self.assertEqual(len(mutants), 24)
        self.assertEqual(len({item[0] for item in mutants}), 24)
        for index, (label, old, new, witness) in enumerate(mutants):
            with self.subTest(mutation=label):
                mutated = replace_once(self.source, old, new)
                program = vm.parse(mutated)
                baseline = observed(self.program, witness, index % 8)
                self.assert_observation(baseline)
                attempt = mutant_attempt(program, witness, index % 8)
                MUTANT_OBSERVATIONS.append({
                    "id": label, "old": old, "new": new,
                    "source_identity": identity(mutated.encode("ascii")),
                    "source": mutated, "baseline": baseline, "mutant": attempt})
                if attempt["error"] is None:
                    self.assertNotEqual(
                        (attempt["execution"]["return"], attempt["after"]),
                        (attempt["expected_return"], attempt["expected_after"]))
                else:
                    self.assertIn(label, ("geometric-search", "shift-count"))
                    self.assertEqual(attempt["after"], attempt["before"])

    def test_18_twenty_four_exact_typed_parser_refusals(self):
        negatives = parser_mutations(self.source)
        self.assertEqual(len(negatives), 24)
        self.assertEqual(len({item[0] for item in negatives}), 24)
        for label, source in negatives:
            before = dict(vm.COUNTERS)
            with self.subTest(parser=label):
                with self.assertRaises(ValueError) as caught:
                    vm.parse(source)
                self.assertEqual(vm.COUNTERS["calls"], before["calls"])
                PARSER_OBSERVATIONS.append({
                    "id": label, "source": source, "identity": identity(source.encode()),
                    "error": str(caught.exception),
                    "calls_before": before["calls"], "calls_after": vm.COUNTERS["calls"]})

    def test_19_python_carrier_and_view_refusals_preserve_roots(self):
        bad_raw = (-1, 1 << 64, True, 1.5, "1", None)
        for function in reference.EXPORTS:
            for bad in bad_raw:
                for index in (0, 1):
                    values = [1, 13]
                    values[index] = bad
                    root = bytearray(b"\x91" * 8)
                    before = bytes(root)
                    with self.assertRaises(ValueError) as model_error:
                        reference.reference(function, *values)
                    with self.assertRaises(ValueError) as vm_error:
                        vm.run(self.program, function, *values, root)
                    self.assertEqual(bytes(root), before)
                    PROPERTY_OBSERVATIONS.append({
                        "kind": "carrier-refusal", "export": function,
                        "argument": index, "type": type(bad).__name__, "repr": repr(bad),
                        "model_error": str(model_error.exception),
                        "vm_error": str(vm_error.exception), "before": before.hex(),
                        "after": bytes(root).hex()})
        for bad in (-1, True, 1.5, "8", None):
            with self.assertRaises(ValueError):
                reference.reference(reference.MSECS, 1, 13, bad)
        for bad in (b"\0" * 8, memoryview(b"\0" * 8),
                    memoryview(bytearray(16))[::2],
                    memoryview(bytearray(8)).cast("I")):
            before = bytes(bad)
            with self.assertRaises(ValueError) as caught:
                vm.run(self.program, reference.MSECS, 1, 13, bad)
            self.assertEqual(bytes(bad), before)
            PROPERTY_OBSERVATIONS.append({
                "kind": "view-refusal", "type": type(bad).__name__,
                "before": before.hex(), "after": bytes(bad).hex(),
                "error": str(caught.exception)})
        for function in ("unknown", "", 1, True):
            with self.assertRaises(ValueError):
                reference.reference(function, 1, 13)
            with self.assertRaises(ValueError):
                vm.run(self.program, function, 1, 13, bytearray(8))

    def test_20_exact_pin_byte_changes_and_missing_inputs_refused(self):
        original = author.read_pins(ROOT)
        author.verify_linux_definitions(original)
        originals = {path: identity(raw) for path, raw in original.items()}
        for pin in author.PINS:
            changed = dict(original)
            data = changed[pin["path"]]
            self.assertGreater(len(data), 0)
            changed[pin["path"]] = bytes((data[0] ^ 1,)) + data[1:]
            with self.assertRaises(ValueError) as caught:
                author.verify_linux_definitions(changed)
            PROPERTY_OBSERVATIONS.append({
                "kind": "author-pin-byte-refusal", "path": pin["path"],
                "original": originals[pin["path"]],
                "changed": identity(changed[pin["path"]]),
                "transformation": "xor first byte with 1",
                "error": str(caught.exception)})
        missing = dict(original)
        removed = next(iter(missing))
        del missing[removed]
        with self.assertRaises(ValueError):
            author.verify_linux_definitions(missing)
        extra = dict(original)
        extra["unlisted"] = b""
        with self.assertRaises(ValueError):
            author.verify_linux_definitions(extra)
        wrong_type = dict(original)
        wrong_type[removed] = bytearray(original[removed])
        with self.assertRaises(ValueError):
            author.verify_linux_definitions(wrong_type)
        self.assertEqual({path: identity(raw) for path, raw in original.items()}, originals)

    def test_21_actual_ABI_shape_metadata_and_qualification_scope(self):
        abi = json.loads(ABI_PATH.read_text("ascii"))
        self.assertEqual(abi, author.ABI_BASE)
        self.assertEqual(abi["source_counts"],
                         {"functions": 5, "blocks": 38, "instructions": 196})
        self.assertEqual(abi["exports"], [
            {"name": function,
             "parameters": ["raw_units:u64", "raw_hz:u64", "output:mutbuf"],
             "parameter_codes": [1, 1, 7], "scalar_register_words": 4,
             "result": "u64", "result_code": 1, "effects": ["write", "trap"],
             "effect_mask": 12, "metadata_contract": 1}
            for function in reference.EXPORTS])
        self.assertEqual(abi["imports"], [])
        self.assertEqual((abi["export_count"], abi["import_count"]), (2, 0))
        self.assertEqual(abi["expected_object"]["abi_records"], 2)
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 32 + 320 * 2)
        self.assertEqual(32 + 320 * 2, 672)
        self.assertEqual(abi["output_bytes"], 8)
        self.assertEqual(int(abi["invalid_return"]), MASK - 21)
        self.assertEqual(int(abi["maximum_jiffy_offset"]), MAX_JIFFY_OFFSET)
        self.assertEqual(abi["source_identity"],
                         {**identity(self.source.encode()), "mode": 0o644})
        self.assertEqual(abi["linux_reference"],
                         {"commit": abi["linux_commit"], "lock": abi["linux_source_lock"]})
        self.assertEqual(abi["private_call_abi"]["convert_scalar_register_words"], 6)
        self.assertEqual(abi["compiler_executions"], 0)
        self.assertEqual(abi["native_calls"], 0)
        self.assertIs(abi["default_runtime_integrated"], False)
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        for function in reference.EXPORTS:
            self.assertEqual(tuple(t for _, t in self.program[function]["parameters"]),
                             ("u64", "u64", "mutbuf"))
        self.assertEqual(tuple(t for _, t in self.program[vm.CONVERT]["parameters"]),
                         ("u64", "u64", "u64", "u64", "mutbuf"))
        PROPERTY_OBSERVATIONS.append({
            "kind": "ABI-contract-source-expectation", "abi": abi,
            "compiled_metadata_credit": False, "machine_stack_credit": False})

    def test_22_sequential_view_reuse_preserves_every_guard_and_refusal(self):
        for alignment in range(8):
            prefix = bytes((0x23 + i * 13) & 255 for i in range(32 + alignment))
            suffix = bytes((0xA7 + i * 19) & 255 for i in range(32))
            allocation = bytearray(prefix + b"\xD9" * 8 + suffix)
            start = len(prefix)
            sequence = (
                (reference.MSECS, 1, 1000, 8),
                (reference.USECS, 3369016280, 2027, 8),
                (reference.MSECS, 2147483647, 5000, 8),
                (reference.MSECS, MASK, 0, 8),
                (reference.USECS, MASK, 13, 7),
                (reference.MSECS, 0, 8192, 8),
                (reference.MSECS, 1, 8192, 8),
            )
            for index, (function, value, hz, length) in enumerate(sequence):
                before = bytes(allocation)
                execution = vm.run(self.program, function, value, hz,
                                   memoryview(allocation)[start:start + length])
                status, output = reference.expected_bytes(function, value, hz, length)
                expected = before if output is None else (
                    before[:start] + output + before[start + length:])
                self.assertEqual(execution["return"], status)
                self.assertEqual(bytes(allocation), expected)
                self.assertEqual(bytes(allocation[:start]), prefix)
                self.assertEqual(bytes(allocation[start + 8:]), suffix)
                if status == reference.INVALID:
                    self.assertEqual(execution["stores"], [])
                PROPERTY_OBSERVATIONS.append({
                    "kind": "sequential-view-reuse", "alignment": alignment,
                    "step": index, "arguments": (function, value, hz, length),
                    "before": before.hex(), "after": bytes(allocation).hex(),
                    "expected_after": expected.hex(), "execution": execution})

    def test_23_optional_traces_leave_full_interpretation_identical(self):
        for function in reference.EXPORTS:
            for hz in (12, 13, 1000, 2027, 12287):
                for value in (0, (1 << 31) - 1):
                    case = row(f"trace/{function}/{hz}/{value}", function, value, hz)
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
                    for record in stripped["gcd_calls"]:
                        self.assertTrue(record.pop("block_states"))
                    for record in stripped["divisions"]:
                        self.assertEqual(len(record.pop("loop_states")), 65)
                    self.assertEqual(stripped, plain["execution"])
                    PROPERTY_OBSERVATIONS.append({
                        "kind": "trace-equivalence", "plain": plain, "traced": traced})

    def test_24_explicit_instruction_fuel_and_argument_boundary_refusals(self):
        for fuel in (0, -1, True, 1.5, 16385):
            allocation = bytearray(b"\xC1" * 8)
            with self.assertRaises(ValueError) as caught:
                vm.run(self.program, reference.MSECS, 1, 13, allocation, fuel=fuel)
            self.assertEqual(allocation, bytearray(b"\xC1" * 8))
            PROPERTY_OBSERVATIONS.append({"kind": "fuel-carrier-refusal",
                                          "fuel": fuel, "error": str(caught.exception)})
        for fuel in (1, 4, 9, 10):
            allocation = bytearray(b"\xC1" * 8)
            with self.assertRaises(ValueError) as caught:
                vm.run(self.program, reference.MSECS, 1, 13, allocation, fuel=fuel)
            self.assertEqual(allocation, bytearray(b"\xC1" * 8))
            self.assertIn("instruction fuel", str(caught.exception))
            PROPERTY_OBSERVATIONS.append({"kind": "short-fuel-refusal",
                                          "fuel": fuel, "error": str(caught.exception)})
        allocation = bytearray(b"\xAB" * 7)
        result = vm.run(self.program, reference.MSECS, MASK, 0, allocation, fuel=10)
        self.assertEqual(result["return"], reference.INVALID)
        self.assertEqual(result["instructions"], 10)
        self.assertEqual(allocation, bytearray(b"\xAB" * 7))
        for values in ((1,), (1, 13), (1, 13, bytearray(8), 0)):
            with self.assertRaises(ValueError):
                vm.run(self.program, reference.MSECS, *values)
        for trace in (1, None, "yes"):
            with self.assertRaises(ValueError):
                vm.run(self.program, reference.MSECS, 1, 13, bytearray(8),
                       trace_divider=trace)

    def test_25_all_publication_stores_and_whole_source_refusals(self):
        stores = []
        blocks = instructions = 0
        for function, description in self.program.items():
            blocks += len(description["blocks"])
            for label, block in description["blocks"].items():
                instructions += len(block["instructions"])
                for operation in block["instructions"]:
                    if operation[0] == "store":
                        stores.append((function, label, operation[1]))
        self.assertEqual((len(self.program), blocks, instructions), (5, 38, 196))
        self.assertEqual(len(stores), 8)
        self.assertEqual({(function, label) for function, label, _ in stores},
                         {(vm.CONVERT, "publish")})
        self.assertEqual([args[1] for _, _, args in stores],
                         [f"address_{index}" for index in range(8)])
        inputs = author.read_pins(ROOT)
        mutations = (
            self.source[:-1],
            self.source + "\n",
            self.source.replace('required_length:usize = const() {"value":8}',
                                'required_length:usize = const() {"value":7}', 1),
            self.source.replace("fn units_jiffies_gcd(", "fn other_gcd(", 1),
        )
        for index, changed in enumerate(mutations):
            with self.assertRaises(ValueError) as caught:
                author.restore_parent(changed, inputs)
            PROPERTY_OBSERVATIONS.append({
                "kind": "whole-source-inverse-refusal", "index": index,
                "changed_source": changed, "error": str(caught.exception)})
        self.assertEqual(author.source_census(self.source),
                         {"functions": 5, "blocks": 38, "instructions": 196})

    def test_26_oracle_corpus_and_literals_have_no_producer_dependency(self):
        for module, expected in ((reference, {"math"}), (cases, {"dataclasses", "math"})):
            tree = ast.parse(Path(module.__file__).read_text("ascii"))
            imports = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
            self.assertEqual(imports, expected)
            self.assertFalse({"vm", "author", "ctypes", "subprocess"} & imports)
        for path, name, width, count in (
                (GOLDEN_PATH, "GOLDENS", 7, 116),
                (CONSTANT_PATH, "CONSTANTS", 6, 24)):
            values = literal_data(path, name, width)
            self.assertEqual(len(values), count)
            self.assertFalse(any(isinstance(node, (ast.Call, ast.Import, ast.ImportFrom))
                                 for node in ast.walk(ast.parse(path.read_text("ascii")))))
        for hz in (12, 13, 1000, 2027, 12287):
            for function in reference.EXPORTS:
                self.assertEqual(reference.reference(function, 0, hz), (0, 0))
                for value in (0, 1, (1 << 31) - 1, 1 << 31, U32, MASK):
                    status, answer = reference.reference(function, value, hz)
                    self.assertEqual(status, 0)
                    self.assertTrue(0 <= answer <= MAX_JIFFY_OFFSET)
        for hz in (True, 0, 11, 12288, MASK, 1.5):
            with self.assertRaises(ValueError):
                reference.fixed_point_constants(hz, 1000)
        for unit in (True, 0, 1000000000, 1.5):
            with self.assertRaises(ValueError):
                reference.fixed_point_constants(13, unit)


if __name__ == "__main__":
    unittest.main()
