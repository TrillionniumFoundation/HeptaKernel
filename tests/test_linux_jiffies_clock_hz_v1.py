#!/usr/bin/env python3
"""Pure source/model/typed-HIA controls; no compiler or machine execution."""
from __future__ import annotations
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import stat
import unittest
import author_linux_jiffies_clock_hz_v1 as author
import linux_jiffies_clock_hz_v1_reference as reference
import linux_jiffies_clock_hz_v1_cases as corpus
import linux_jiffies_clock_hz_v1_text as text

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
FIXTURE = ROOT / "tests/fixtures/linux_jiffies_clock_hz_v1"
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROFILE_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
DIVIDER_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []
SOURCE_REFUSALS = []


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def literal(path, name):
    raw = path.read_bytes()
    tree = ast.parse(raw)
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign) or
            len(tree.body[0].targets) != 1 or
            not isinstance(tree.body[0].targets[0], ast.Name) or
            tree.body[0].targets[0].id != name):
        raise ValueError("single literal fixture assignment")
    return ast.literal_eval(tree.body[0].value)


def apply_edits(original, edits):
    current = original
    for edit in edits:
        old, new, position = edit["old"], edit["new"], edit["position"]
        if current[position:position + len(old)] != old:
            raise ValueError("complete positioned forward segment")
        if old and current.count(old) != edit["count"]:
            raise ValueError("forward occurrence count")
        current = current[:position] + new + current[position + len(old):]
    return current


def inverse_edits(candidate, edits):
    current = candidate
    for edit in reversed(edits):
        old, new, position = edit["old"], edit["new"], edit["position"]
        if current[position:position + len(new)] != new:
            raise ValueError("complete positioned reverse segment")
        current = current[:position] + old + current[position + len(new):]
    return current


def whole_functions(source):
    tree = ast.parse(source)
    return {node.name: ast.get_source_segment(source, node)
            for node in tree.body if isinstance(node, ast.FunctionDef)}


def guarded(program, name, function, raw_value, raw_hz, length, alignment=0):
    if type(alignment) is not int or not 0 <= alignment < 8:
        raise ValueError("bounded synthetic alignment")
    prefix = bytes((101 + index * 31) & 255 for index in range(32 + alignment))
    suffix = bytes((174 + index * 29) & 255 for index in range(32))
    initial = bytes((53 + index * 43) & 255 for index in range(length))
    root = bytearray(prefix + initial + suffix)
    before = bytes(root)
    view = memoryview(root)[len(prefix):len(prefix) + length]
    actual = text.run(program, function, raw_value, raw_hz, view)
    expected_status, expected_bytes = reference.expected_bytes(
        function, raw_value, raw_hz, length)
    expected_root = prefix + (initial if expected_bytes is None else expected_bytes) + suffix
    if type(actual["return"]) is not int or actual["return"] != expected_status:
        raise AssertionError("complete raw return differs")
    if bytes(root) != expected_root:
        raise AssertionError("complete root differs")
    if bytes(root[:len(prefix)]) != prefix or bytes(root[-len(suffix):]) != suffix:
        raise AssertionError("guard changed")
    if expected_status != 0 and bytes(root) != before:
        raise AssertionError("refused output changed")
    return {"id": name, "entry": function, "arguments": (raw_value, raw_hz),
            "alignment": alignment, "view_offset": len(prefix), "output_length": length,
            "return": actual["return"], "before": before.hex(), "after": bytes(root).hex(),
            "instructions": actual["instructions"], "blocks": actual["blocks"],
            "active_frames_max": actual["active_frames_max"],
            "stores": actual["stores"], "divisions": actual["divisions"]}


SEMANTIC_MUTANTS = (
    ("timespec-selector", "  operation:u64 = const() {\"value\":0}", "  operation:u64 = const() {\"value\":1}", "native_linux_jiffies_to_timespec64_hz_v1", (1, 100), 16),
    ("clock-word-selector", "  operation:u64 = const() {\"value\":1}", "  operation:u64 = const() {\"value\":3}", "native_linux_jiffies_to_clock_t_hz_v1", (18446744073709551615, 20), 8),
    ("reverse-selector", "  operation:u64 = const() {\"value\":2}", "  operation:u64 = const() {\"value\":1}", "native_linux_clock_t_to_jiffies_hz_v1", (1, 200), 8),
    ("clock64-selector", "  operation:u64 = const() {\"value\":3}", "  operation:u64 = const() {\"value\":1}", "native_linux_jiffies_64_to_clock_t_hz_v1", (18446744073709551615, 20), 8),
    ("profile-no-u32-mask", "  u32_mask:u64 = const() {\"value\":4294967295}", "  u32_mask:u64 = const() {\"value\":18446744073709551615}", "native_linux_jiffies_to_timespec64_hz_v1", (1, 4294967396), 16),
    ("profile-lower-exclusive", "  minimum_hz:u64 = const() {\"value\":12}", "  minimum_hz:u64 = const() {\"value\":13}", "native_linux_jiffies_to_timespec64_hz_v1", (1, 12), 16),
    ("profile-upper-too-low", "  maximum_hz_exclusive:u64 = const() {\"value\":12288}", "  maximum_hz_exclusive:u64 = const() {\"value\":12287}", "native_linux_jiffies_to_timespec64_hz_v1", (1, 12287), 16),
    ("profile-upper-inclusive", "compare.lt(lower_hz,maximum_hz_exclusive)", "compare.le(lower_hz,maximum_hz_exclusive)", "native_linux_jiffies_to_timespec64_hz_v1", (1, 12288), 16),
    ("timespec-shape-eight", "  timespec_size:usize = const() {\"value\":16}", "  timespec_size:usize = const() {\"value\":8}", "native_linux_jiffies_to_timespec64_hz_v1", (1, 100), 16),
    ("clock-shape-sixteen", "  clock_size:usize = const() {\"value\":8}", "  clock_size:usize = const() {\"value\":16}", "native_linux_jiffies_to_clock_t_hz_v1", (1, 100), 8),
    ("tick-rounding-removed", "  half_hz:u64 = int.shr.checked(tick_hz,half_shift)", "  half_hz:u64 = const() {\"value\":0}", "native_linux_jiffies_to_timespec64_hz_v1", (1, 1024), 16),
    ("tick-numerator-off-one", "  billion:u64 = const() {\"value\":1000000000}", "  billion:u64 = const() {\"value\":999999999}", "native_linux_jiffies_to_timespec64_hz_v1", (1, 1024), 16),
    ("split-wrong-second", "  split_billion:u64 = const() {\"value\":1000000000}", "  split_billion:u64 = const() {\"value\":1000000001}", "native_linux_jiffies_to_timespec64_hz_v1", (100, 100), 16),
    ("timespec-product-add", "int.mul.wrap(split_value,split_tick)", "int.add.wrap(split_value,split_tick)", "native_linux_jiffies_to_timespec64_hz_v1", (1, 100), 16),
    ("timespec-remainder-add", "int.sub.wrap(wrapped_nanoseconds,recovered_seconds)", "int.add.wrap(wrapped_nanoseconds,recovered_seconds)", "native_linux_jiffies_to_timespec64_hz_v1", (100, 100), 16),
    ("timespec-high-word-wrong-source", "int.shr.checked(timespec_nanoseconds,timespec_shift_8)", "int.shr.checked(timespec_seconds,timespec_shift_8)", "native_linux_jiffies_to_timespec64_hz_v1", (1, 13), 16),
    ("exact-overflow-strict", "compare.ge(exact_value,exact_threshold)", "compare.gt(exact_value,exact_threshold)", "native_linux_clock_t_to_jiffies_hz_v1", (9223372036854775807, 200), 8),
    ("general-overflow-strict", "compare.ge(general_value,general_threshold)", "compare.gt(general_value,general_threshold)", "native_linux_clock_t_to_jiffies_hz_v1", (6148914691236517172, 12), 8),
    ("threshold-add-instead-of-wrapped-multiply", "int.mul.wrap(divided_maximum,general_user_hz)", "int.add.wrap(divided_maximum,general_user_hz)", "native_linux_clock_t_to_jiffies_hz_v1", (6148914691236517171, 12), 8),
    ("reverse-product-add", "int.mul.wrap(ratio_value,ratio_hz)", "int.add.wrap(ratio_value,ratio_hz)", "native_linux_clock_t_to_jiffies_hz_v1", (100, 13), 8),
    ("reverse-divisor-99", "  ratio_user_hz:u64 = const() {\"value\":100}", "  ratio_user_hz:u64 = const() {\"value\":99}", "native_linux_clock_t_to_jiffies_hz_v1", (1000, 13), 8),
    ("reverse-exact-product-add", "int.mul.wrap(multiply_value,multiply_factor)", "int.add.wrap(multiply_value,multiply_factor)", "native_linux_clock_t_to_jiffies_hz_v1", (3, 200), 8),
    ("forward-scaled-product-add", "int.mul.wrap(scale_value,scale_tick)", "int.add.wrap(scale_value,scale_tick)", "native_linux_jiffies_to_clock_t_hz_v1", (2, 13), 8),
    ("forward-divisor-one-million", "  general_clock_tick:u64 = const() {\"value\":10000000}", "  general_clock_tick:u64 = const() {\"value\":1000000}", "native_linux_jiffies_to_clock_t_hz_v1", (1, 13), 8),
    ("small-word-product-add", "int.mul.wrap(word_value,word_factor)", "int.add.wrap(word_value,word_factor)", "native_linux_jiffies_to_clock_t_hz_v1", (18446744073709551615, 20), 8),
    ("small-u64-product-add", "int.mul.wrap(wide_value,wide_user_hz)", "int.add.wrap(wide_value,wide_user_hz)", "native_linux_jiffies_64_to_clock_t_hz_v1", (18446744073709551615, 20), 8),
    ("identity-large-add", "  large_clock_result:u64 = call(large_value,large_divisor) {\"function\":\"jiffies_clock_div_u64_u32\"}", "  large_clock_result:u64 = int.add.wrap(large_value,large_divisor)", "native_linux_jiffies_to_clock_t_hz_v1", (1, 100), 8),
    ("divider-strict-take", "compare.ge(remainder_candidate,bit_divisor)", "compare.gt(remainder_candidate,bit_divisor)", "jiffies_clock_div_u64_u32", (1, 1), None),
    ("divider-63-bits", "  bit_count:u64 = const() {\"value\":64}", "  bit_count:u64 = const() {\"value\":63}", "jiffies_clock_div_u64_u32", (9223372036854775808, 1), None),
    ("divider-initial-remainder", "  initial_remainder:u64 = const() {\"value\":0}", "  initial_remainder:u64 = const() {\"value\":1}", "jiffies_clock_div_u64_u32", (0, 3), None),
    ("divider-shift-left", "int.shr.checked(bit_value,next_index)", "int.shl.checked(bit_value,next_index)", "jiffies_clock_div_u64_u32", (2, 1), None),
    ("divider-index-increases", "int.sub.wrap(bit_index,one)", "int.add.wrap(bit_index,one)", "jiffies_clock_div_u64_u32", (2, 1), None),
)

PARSER_MUTANTS = (
    ("profile-header", "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "hia-asm.v1 hepta.hia.program.views.v1 selfhost_elf", None),
    ("public-export-order", "exports(native_linux_jiffies_to_timespec64_hz_v1,native_linux_jiffies_to_clock_t_hz_v1,native_linux_clock_t_to_jiffies_hz_v1,native_linux_jiffies_64_to_clock_t_hz_v1)", "exports(native_linux_jiffies_to_clock_t_hz_v1,native_linux_jiffies_to_timespec64_hz_v1,native_linux_clock_t_to_jiffies_hz_v1,native_linux_jiffies_64_to_clock_t_hz_v1)", None),
    ("missing-final-newline", None, None, None),
    ("blank-between-functions", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\n", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\n\n", None),
    ("read-only-output-signature", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf)", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:readbuf)", None),
    ("negative-constant", "  operation_limit:u64 = const() {\"value\":4}", "  operation_limit:u64 = const() {\"value\":-1}", None),
    ("bool-as-word-constant", "  operation_limit:u64 = const() {\"value\":4}", "  operation_limit:u64 = const() {\"value\":true}", None),
    ("duplicate-annotation-key", "  operation_limit:u64 = const() {\"value\":4}", "  operation_limit:u64 = const() {\"value\":4,\"value\":4}", None),
    ("extra-constant-annotation", "  operation_limit:u64 = const() {\"value\":4}", "  operation_limit:u64 = const() {\"value\":4,\"other\":0}", None),
    ("unadmitted-operation", "bit.and(input_hz,u32_mask)", "bit.xor(input_hz,u32_mask)", None),
    ("extra-bit-annotation", "bit.and(input_hz,u32_mask)", "bit.and(input_hz,u32_mask) {\"extra\":0}", None),
    ("wrong-local-call-annotation-key", "  tick_nsec:u64 = call(rounded_numerator,tick_hz) {\"function\":\"jiffies_clock_div_u64_u32\"}", "  tick_nsec:u64 = call(rounded_numerator,tick_hz) {\"target\":\"jiffies_clock_div_u64_u32\"}", None),
    ("missing-required-trap", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap)", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write)", None),
    ("unknown-function", "fn jiffies_clock_div_u64_u32(", "fn missing_divider(", None),
    ("function-order", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\nfn native_linux_jiffies_to_clock_t_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":1}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\n", "fn native_linux_jiffies_to_clock_t_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":1}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\nfn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\n", None),
    ("global-parameter-duplicate", "block publish_clock(clock_word:u64,clock_output:mutbuf)", "block publish_clock(input_value:u64,clock_output:mutbuf)", "function-wide SSA parameter"),
    ("global-instruction-duplicate", "  general_mask:u64 = const() {\"value\":18446744073709551615}", "  exact_mask:u64 = const() {\"value\":18446744073709551615}", "function-wide SSA instruction"),
    ("instruction-block-parameter-collision", "  exact_mask:u64 = const() {\"value\":18446744073709551615}", "  clock_word:u64 = const() {\"value\":18446744073709551615}", "function-wide SSA instruction"),
    ("duplicate-block-parameter", "block upper_bound(lower_value:u64,lower_hz:u64,lower_operation:u64,lower_output:mutbuf)", "block upper_bound(lower_value:u64,lower_value:u64,lower_operation:u64,lower_output:mutbuf)", None),
    ("unknown-edge", "jump publish_clock(reverse_exact_result,multiply_output)", "jump missing_publish(reverse_exact_result,multiply_output)", None),
    ("edge-missing-argument", "jump publish_clock(reverse_exact_result,multiply_output)", "jump publish_clock(reverse_exact_result)", None),
    ("edge-wrong-type-order", "jump publish_clock(reverse_exact_result,multiply_output)", "jump publish_clock(multiply_output,reverse_exact_result)", None),
    ("u64-branch-condition", "branch needs_reverse reverse_prepare", "branch route_value reverse_prepare", None),
    ("instruction-after-terminal", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\n", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\n  ret(status)\nend\n", None),
    ("store-u64-not-u8", "buffer.store(clock_output,clock_address_0,clock_byte_0)", "buffer.store(clock_output,clock_address_0,clock_word)", None),
    ("wrong-cast-mode", "  clock_byte_0:u8 = int.cast(clock_shifted_0) {\"mode\":\"wrap\"}", "  clock_byte_0:u8 = int.cast(clock_shifted_0) {\"mode\":\"checked\"}", None),
    ("missing-private-function", "fn jiffies_clock_div_u64_u32(value:u64,divisor:u64) -> (u64) effects(trap) entry(start)\nblock start(value:u64,divisor:u64)\n  bit_count:u64 = const() {\"value\":64}\n  initial_quotient:u64 = const() {\"value\":0}\n  initial_remainder:u64 = const() {\"value\":0}\n  jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)\nblock loop(loop_value:u64,loop_divisor:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64)\n  zero:u64 = const() {\"value\":0}\n  more:bool = compare.gt(loop_index,zero)\n  branch more next_bit(loop_value,loop_divisor,loop_index,loop_quotient,loop_remainder) done(loop_quotient)\nblock next_bit(bit_value:u64,bit_divisor:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64)\n  one:u64 = const() {\"value\":1}\n  two:u64 = const() {\"value\":2}\n  next_index:u64 = int.sub.wrap(bit_index,one)\n  shifted_value:u64 = int.shr.checked(bit_value,next_index)\n  digit:u64 = bit.and(shifted_value,one)\n  doubled_remainder:u64 = int.mul.wrap(bit_remainder,two)\n  remainder_candidate:u64 = int.add.wrap(doubled_remainder,digit)\n  doubled_quotient:u64 = int.mul.wrap(bit_quotient,two)\n  takes_one:bool = compare.ge(remainder_candidate,bit_divisor)\n  branch takes_one subtract(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate) keep(bit_value,bit_divisor,next_index,doubled_quotient,remainder_candidate)\nblock subtract(subtract_value:u64,subtract_divisor:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64)\n  subtract_one:u64 = const() {\"value\":1}\n  advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)\n  reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)\n  jump loop(subtract_value,subtract_divisor,subtract_index,advanced_quotient,reduced_remainder)\nblock keep(keep_value:u64,keep_divisor:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64)\n  jump loop(keep_value,keep_divisor,keep_index,keep_quotient,keep_remainder)\nblock done(done_quotient:u64)\n  ret(done_quotient)\nend\n", "", None),
    ("duplicate-public-function", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\n", "fn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\nfn native_linux_jiffies_to_timespec64_hz_v1(raw_value:u64,raw_hz:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(raw_value:u64,raw_hz:u64,output:mutbuf)\n  operation:u64 = const() {\"value\":0}\n  status:u64 = call(raw_value,raw_hz,operation,output) {\"function\":\"jiffies_clock_convert\"}\n  ret(status)\nend\n", None),
)

class JiffiesClockSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE_PATH).read_text("ascii")
        cls.program = text.parse(cls.source)
        cls.inputs = author.read_pins(ROOT)
        cls.rows = corpus.cases()
        cls.abi = json.loads((ROOT / author.ABI_PATH).read_bytes())
        cls.lock = json.loads((ROOT / author.LOCK_PATH).read_bytes())
        cls.proof = json.loads((FIXTURE / "whole-parent-inverse.json").read_bytes())

    def test_01_complete_author_pins_source_and_metadata(self):
        result = author.verify(ROOT)
        self.assertEqual(result["status"], "SOURCE_IDENTITIES_VERIFIED")
        self.assertEqual(result["pins"], 34)
        self.assertEqual(result["source_counts"], {"functions": 6, "blocks": 35, "instructions": 253})
        self.assertEqual(result["complete_helpers_rename_only"], 1)
        self.assertEqual(author.render_source(ROOT, self.inputs), self.source)
        self.assertEqual(tuple(row["name"] for row in self.abi["exports"]), reference.EXPORTS)
        self.assertEqual((self.abi["export_count"], self.abi["import_count"]), (4, 0))
        self.assertEqual(self.abi["imports"], [])
        self.assertEqual(self.abi["expected_object"]["metadata_bytes"], 32 + 320 * 4)
        self.assertEqual(self.abi["expected_object"]["metadata_bytes"], 1312)
        for index, row in enumerate(self.abi["exports"]):
            self.assertEqual(row["parameter_codes"], [1, 1, 7])
            self.assertEqual(row["scalar_register_words"], 4)
            self.assertEqual((row["result_code"], row["effect_mask"], row["metadata_contract"]), (1, 12, 1))
            self.assertEqual(row["output_bytes"], 16 if index == 0 else 8)
        self.assertEqual(self.abi["linux_reference"],
                         {"commit": self.lock["commit"], "lock": author.LOCK_PATH})
        self.assertFalse(self.abi["default_runtime_integrated"])
        self.assertEqual(self.abi["full_linux_acceptance"], "HOLD")

    def test_02_whole_source_author_and_interpreter_inverses(self):
        self.assertEqual(author.restore_parent(self.source, self.inputs), self.inputs[author.PARENT_PATH])
        for name in ("source", "author", "typed"):
            row = self.proof[name]
            original = (ROOT / row["parent_path"]).read_text("ascii")
            candidate = (ROOT / row["candidate_path"]).read_text("ascii")
            self.assertEqual(identity(original.encode()), row["parent_identity"])
            self.assertEqual(identity(candidate.encode()), row["candidate_identity"])
            self.assertEqual(apply_edits(original, row["edits"]), candidate)
            self.assertEqual(inverse_edits(candidate, row["edits"]), original)
        parent_vm = (FIXTURE / "linux_units_to_jiffies_hz_v1_text.py.txt").read_text("ascii")
        current_vm = (ROOT / "tests/linux_jiffies_clock_hz_v1_text.py").read_text("ascii")
        before, after = whole_functions(parent_vm), whole_functions(current_vm)
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(before[name], after[name])
        parent_author = (FIXTURE / "author_linux_units_to_jiffies_hz_v1.py.txt").read_text("ascii")
        current_author = (ROOT / "tools/author_linux_jiffies_clock_hz_v1.py").read_text("ascii")
        old, new = whole_functions(parent_author), whole_functions(current_author)
        for name in ("_identity", "stable_read", "_root", "read_pins",
                     "verify_linux_definitions", "source_census", "_canonical_json", "main"):
            self.assertEqual(old[name], new[name])

    def test_03_complete_primary_definitions_and_target_widths(self):
        author.verify_linux_definitions(self.inputs)
        linux = {row["local_path"]: row for row in self.lock["files"]}
        self.assertEqual(len(linux), 29)
        pins = {row["path"]: row for row in author.PINS}
        for path, row in linux.items():
            self.assertEqual(row["path"], path)
            for field in ("bytes", "mode", "sha256", "git_blob"):
                self.assertEqual(row[field], pins[path][field])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        target = self.lock["semantic_target"]
        self.assertEqual(target["USER_HZ"], 100)
        self.assertEqual(target["clock_t_bits"], 64)
        self.assertTrue(target["clock_t_signed"])
        self.assertEqual(target["unsigned_long_bits"], 64)
        self.assertEqual(target["compiler_integer_implementation"]["commit"],
                         "04696df09633baf97cdbbdd6e9929b9d472161d3")
        self.assertEqual(self.lock["source_phase"],
                         "Prepared source/model/typed-interpreter candidate, not executed or qualified.")
        self.assertEqual(set(author.LINUX_DEFINITIONS), {
            "jiffies_to_timespec64", "jiffies_to_clock_t", "clock_t_to_jiffies",
            "jiffies_64_to_clock_t", "tick_nsec", "user_hz", "user_hz_default",
            "kernel_long", "kernel_clock_t", "clock_t", "timespec64",
            "gnu_integer_implementation"})

    def test_04_all_original_cases_and_complete_guarded_roots(self):
        self.assertEqual(len(self.rows), 53892)
        self.assertEqual(len({row.name for row in self.rows}), len(self.rows))
        self.assertEqual(Counter(row.function for row in self.rows),
                         dict.fromkeys(reference.EXPORTS, 13473))
        results = Counter()
        for index, row in enumerate(self.rows):
            observed = guarded(self.program, row.name, row.function, row.raw_value,
                               row.raw_hz, row.output_length, index % 8)
            self.assertLessEqual(observed["instructions"], 6144)
            self.assertLessEqual(observed["blocks"], 896)
            self.assertLessEqual(observed["active_frames_max"], 3)
            self.assertLessEqual(len(observed["divisions"]), 4)
            CORPUS_OBSERVATIONS.append(observed)
            results[observed["return"]] += 1
        self.assertEqual(results, {0: 53712, reference.INVALID: 180})

    def test_05_all_literal_goldens_at_eight_offsets(self):
        rows = literal(FIXTURE / "literal_goldens.py.txt", "GOLDENS")
        self.assertEqual(len(rows), 112)
        names = {"timespec": reference.TIMESPEC, "clock": reference.CLOCK,
                 "reverse": reference.REVERSE, "clock64": reference.CLOCK64}
        for label, kind, value, hz, length, status, words in rows:
            entry = names[kind]
            self.assertEqual(reference.reference(entry, value, hz, length), (status, words))
            for alignment in range(8):
                observation = guarded(self.program, label, entry, value, hz, length, alignment)
                self.assertEqual(observation["return"], status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 896)

    def test_06_all_hz_profiles_and_twenty_seven_literal_constants(self):
        exact = []
        for hz in range(12, 12288):
            quotient, remainder = divmod(1000000000, hz)
            rounded = quotient + int(2 * remainder >= hz)
            self.assertEqual(reference.tick_nsec(hz), rounded)
            self.assertLessEqual(abs(rounded * hz - 1000000000), hz // 2)
            if rounded % 10000000 == 0:
                exact.append(hz)
            threshold = (MASK // (hz // 100) if hz % 100 == 0
                         else ((MASK // hz) * 100) % (1 << 64))
            self.assertEqual(reference.reverse_threshold(hz), threshold)
            PROFILE_OBSERVATIONS.append({
                "hz": hz, "tick_nsec": rounded, "reverse_threshold": threshold,
                "exact_tick_ratio": rounded % 10000000 == 0})
        self.assertEqual(exact, [20, 25, 50, 100])
        rows = literal(FIXTURE / "profile_goldens.py.txt", "PROFILE_GOLDENS")
        self.assertEqual(len(rows), 27)
        for hz, tick, threshold, branch in rows:
            self.assertEqual(reference.tick_nsec(hz), tick)
            self.assertEqual(reference.reverse_threshold(hz), threshold)
            self.assertEqual(int(tick % 10000000 == 0), branch)

    def test_07_shape_then_lower_then_upper_refusal_before_division(self):
        for entry in reference.EXPORTS:
            required = reference.OUTPUT_BYTES[entry]
            for length in (0, 1, 7, 8, 9, 15, 16, 17):
                if length == required:
                    continue
                for hz in (0, 13, 12288):
                    output = bytearray([0xA7] * length)
                    before = bytes(output)
                    answer = text.run(self.program, entry, MASK, hz, output)
                    self.assertEqual(answer["return"], reference.INVALID)
                    self.assertEqual(bytes(output), before)
                    self.assertEqual(answer["instructions"], 15)
                    self.assertEqual(answer["divisions"], [])
                    self.assertEqual(answer["stores"], [])
                    self.assertNotIn(text.CONVERT + ":normalize", answer["block_visits"])
                    SOURCE_REFUSALS.append({"kind": "shape", "entry": entry,
                        "length": length, "hz": hz, "before": before.hex(),
                        "after": bytes(output).hex(), "actual": answer})
            for hz, instructions in ((0, 20), (11, 20), (12288, 23), (U32, 23)):
                output = bytearray([0xB8] * required)
                before = bytes(output)
                answer = text.run(self.program, entry, MASK, hz, output)
                self.assertEqual(answer["return"], reference.INVALID)
                self.assertEqual(answer["instructions"], instructions)
                self.assertEqual(bytes(output), before)
                self.assertEqual(answer["divisions"], [])
                self.assertEqual(answer["stores"], [])
                self.assertEqual(answer["active_frames_max"], 2)
                SOURCE_REFUSALS.append({"kind": "profile", "entry": entry,
                    "hz": hz, "before": before.hex(), "after": bytes(output).hex(),
                    "actual": answer})

    def test_08_timespec_recomposition_and_signed_field_ranges(self):
        for hz in corpus.PROFILES:
            tick = reference.tick_nsec(hz)
            for value in (0, 1, 100, (1 << 32), 1 << 63, MASK // tick, MASK):
                status, words = reference.reference(reference.TIMESPEC, value, hz)
                seconds, nanoseconds = words
                self.assertEqual(status, 0)
                self.assertTrue(0 <= seconds < (1 << 63))
                self.assertTrue(0 <= nanoseconds < 1000000000)
                self.assertEqual(seconds * 1000000000 + nanoseconds,
                                 value * tick % (1 << 64))
                observation = guarded(self.program, f"timespec/{hz}/{value}",
                                      reference.TIMESPEC, value, hz, 16, value % 8)
                self.assertEqual(len(observation["stores"]), 16)
                self.assertEqual([offset for offset, _ in observation["stores"]], list(range(16)))
                PROPERTY_OBSERVATIONS.append(observation)

    def test_09_unsigned_product_wrap_is_not_saturation_or_unbounded_time(self):
        for hz in (12, 13, 20, 100, 1024, 12287):
            tick = reference.tick_nsec(hz)
            boundary = MASK // tick
            earlier = reference.reference(reference.TIMESPEC, boundary, hz)[1]
            later = reference.reference(reference.TIMESPEC, boundary + 1, hz)[1]
            self.assertGreater(earlier, later)
            self.assertNotEqual(later[0] * 1000000000 + later[1],
                                (boundary + 1) * tick)
            for value in (boundary - 1, boundary, boundary + 1):
                PROPERTY_OBSERVATIONS.append(guarded(
                    self.program, f"wrap-boundary/{hz}/{value}",
                    reference.TIMESPEC, value, hz, 16, 7))

    def test_10_word_and_u64_clock_orders_have_real_distinct_high_word_results(self):
        for hz in (20, 25, 50):
            word = reference.reference(reference.CLOCK, MASK, hz)[1][0]
            wide = reference.reference(reference.CLOCK64, MASK, hz)[1][0]
            self.assertEqual(word, (MASK * (100 // hz)) & MASK)
            self.assertEqual(wide, ((MASK * 100) & MASK) // hz)
            self.assertNotEqual(word, wide)
            for entry in (reference.CLOCK, reference.CLOCK64):
                PROPERTY_OBSERVATIONS.append(guarded(
                    self.program, f"distinct-order/{entry}/{hz}", entry, MASK, hz, 8, 3))
        self.assertEqual(reference.reference(reference.CLOCK, MASK, 20),
                         (0, (18446744073709551611,)))
        self.assertEqual(reference.reference(reference.CLOCK64, MASK, 20),
                         (0, (922337203685477575,)))

    def test_11_reverse_threshold_is_inclusive_and_has_its_own_wrap(self):
        for hz in corpus.PROFILES:
            threshold = reference.reverse_threshold(hz)
            self.assertTrue(0 < threshold <= MASK)
            self.assertEqual(reference.reference(reference.REVERSE, threshold, hz),
                             (0, (MASK,)))
            if hz % 100 == 0:
                self.assertEqual(threshold, MASK // (hz // 100))
            else:
                self.assertEqual(threshold, ((MASK // hz) * 100) & MASK)
            for delta in (-1, 0, 1):
                value = threshold + delta
                if value > MASK:
                    continue
                PROPERTY_OBSERVATIONS.append(guarded(
                    self.program, f"reverse-threshold/{hz}/{delta}",
                    reference.REVERSE, value, hz, 8, 5))
        threshold = reference.reverse_threshold(200)
        self.assertEqual(threshold, 9223372036854775807)
        self.assertEqual(reference.reference(reference.REVERSE, threshold - 1, 200),
                         (0, (18446744073709551612,)))
        self.assertEqual(reference.reference(reference.REVERSE, threshold, 200),
                         (0, (MASK,)))
        self.assertEqual(reference.reverse_threshold(12), 6148914691236517172)
        value = reference.reverse_threshold(12) - 1
        exact = reference.reference(reference.REVERSE, value, 12)[1][0]
        self.assertNotEqual(exact, value * 12 // 100)

    def test_12_hz_high_bits_alias_but_value_high_bits_remain_significant(self):
        for entry in reference.EXPORTS:
            length = reference.OUTPUT_BYTES[entry]
            for hz in (12, 20, 100, 1024, 12287):
                for high in (1 << 32, 1 << 63, U32 << 32):
                    for value in (1, 1 << 32, MASK):
                        self.assertEqual(reference.reference(entry, value, high | hz),
                                         reference.reference(entry, value, hz))
                        PROPERTY_OBSERVATIONS.append(guarded(
                            self.program, f"raw-profile-alias/{entry}/{hz}/{high}/{value}",
                            entry, value, high | hz, length, 1))
        for entry in reference.EXPORTS:
            low = reference.reference(entry, 0, 100)
            high = reference.reference(entry, 1 << 32, 100)
            self.assertNotEqual(low, high)

    def test_13_user_hz_identity_and_general_forward_agreement(self):
        for value in (0, 1, 99, 1 << 32, 1 << 63, MASK):
            for entry in (reference.CLOCK, reference.REVERSE, reference.CLOCK64):
                self.assertEqual(reference.reference(entry, value, 100), (0, (value,)))
                PROPERTY_OBSERVATIONS.append(guarded(
                    self.program, f"user-hz-identity/{entry}/{value}", entry, value, 100, 8, 2))
        for hz in (12, 13, 16, 24, 99, 100, 101, 128, 200, 1024, 12287):
            for value in (0, 1, 1 << 32, MASK):
                self.assertEqual(reference.reference(reference.CLOCK, value, hz),
                                 reference.reference(reference.CLOCK64, value, hz))

    def test_14_full_word_results_are_data_and_never_negative_status(self):
        for entry in (reference.CLOCK, reference.REVERSE, reference.CLOCK64):
            observed = guarded(self.program, "all-one-data/" + entry, entry, MASK, 100, 8, 7)
            self.assertEqual(observed["return"], 0)
            final = bytes.fromhex(observed["after"])
            start = observed["view_offset"]
            self.assertEqual(final[start:start + 8], b"\xff" * 8)
            PROPERTY_OBSERVATIONS.append(observed)
        signed_clock = reference.reference(reference.CLOCK, MASK, 100)[1][0]
        self.assertEqual(signed_clock - (1 << 64), -1)
        self.assertEqual(reference.reference(reference.REVERSE, MASK, 200)[0], 0)

    def test_15_complete_divider_81_traces_and_exact_fuel(self):
        numerators = (0, 1, 2, 3, 1 << 32, (1 << 63) - 1, 1 << 63, MASK - 1, MASK)
        divisors = (1, 2, 3, 7, 10, 100, 12287, 1000000000, U32)
        for numerator in numerators:
            for divisor in divisors:
                answer = text.run(self.program, text.DIVIDER,
                                  numerator, divisor, trace_divider=True)
                self.assertEqual(answer["return"], numerator // divisor)
                self.assertEqual(len(answer["divisions"]), 1)
                division = answer["divisions"][0]
                self.assertEqual(division["rounds"], 64)
                self.assertEqual(division["final_remainder"], numerator % divisor)
                self.assertLess(division["max_remainder"], divisor)
                self.assertLess(division["max_candidate"], 2 * divisor)
                self.assertLess(division["max_candidate"], 1 << 33)
                self.assertEqual(answer["instructions"], 904 + 3 * division["subtract_steps"])
                self.assertEqual(answer["blocks"], 195)
                self.assertEqual(len(division["loop_states"]), 65)
                for index, state in enumerate(division["loop_states"]):
                    value, denom, remaining, quotient, remainder = state
                    self.assertEqual((value, denom, remaining), (numerator, divisor, 64 - index))
                    prefix = numerator >> remaining
                    self.assertEqual((quotient, remainder), divmod(prefix, divisor))
                DIVIDER_OBSERVATIONS.append(answer)
        self.assertEqual(len(DIVIDER_OBSERVATIONS), 81)

    def test_18_python_carriers_and_private_contract_refusals(self):
        for entry in reference.EXPORTS:
            output = bytearray(reference.OUTPUT_BYTES[entry])
            for bad in (True, -1, 1 << 64, 1.0, "1", None):
                with self.assertRaises(ValueError):
                    reference.reference(entry, bad, 100)
                with self.assertRaises(ValueError):
                    reference.reference(entry, 1, bad)
                with self.assertRaises(ValueError):
                    text.run(self.program, entry, bad, 100, output)
                with self.assertRaises(ValueError):
                    text.run(self.program, entry, 1, bad, output)
            for bad in (b"12345678", memoryview(b"12345678"),
                        memoryview(bytearray(16))[::2], memoryview(bytearray(16)).cast("Q")):
                with self.assertRaises(ValueError):
                    text.run(self.program, entry, 1, 100, bad)
        for divisor in (0, U32 + 1, MASK):
            with self.assertRaisesRegex(ValueError, "private nonzero u32 divisor contract"):
                text.run(self.program, text.DIVIDER, MASK, divisor)
        with self.assertRaises(ValueError):
            text.run(self.program, "missing", 1, 100, bytearray(8))
        with self.assertRaises(ValueError):
            reference.reference(reference.CLOCK, 1, 100, True)
        with self.assertRaises(ValueError):
            reference.reference(reference.CLOCK, 1, 100, -1)

    def test_19_instruction_fuel_is_checked_without_partial_output(self):
        for entry in reference.EXPORTS:
            output = bytearray([0x77] * reference.OUTPUT_BYTES[entry])
            before = bytes(output)
            for fuel in (0, -1, True, 6145):
                with self.assertRaises(ValueError):
                    text.run(self.program, entry, 1, 100, output, fuel=fuel)
                self.assertEqual(bytes(output), before)
            with self.assertRaisesRegex(ValueError, "transitive instruction fuel"):
                text.run(self.program, entry, 1, 100, output, fuel=1)
            self.assertEqual(bytes(output), before)
        answer = text.run(self.program, text.DIVIDER, MASK, 1)
        self.assertEqual((answer["instructions"], answer["blocks"]), (1096, 195))
        with self.assertRaisesRegex(ValueError, "transitive instruction fuel"):
            text.run(self.program, text.DIVIDER, MASK, 1, fuel=1095)

    def test_20_private_selector_rejects_unknown_without_output_access(self):
        for operation in (4, 5, U32, MASK):
            for length in (0, 8, 16):
                root = bytearray([0x68] * length)
                before = bytes(root)
                answer = text.run(self.program, text.CONVERT, MASK, 0, operation, root)
                self.assertEqual(answer["return"], reference.INVALID)
                self.assertEqual(answer["instructions"], 5)
                self.assertEqual((answer["divisions"], answer["stores"]), ([], []))
                self.assertEqual(bytes(root), before)
                self.assertNotIn(text.CONVERT + ":shape_select", answer["block_visits"])
        for operation, entry in enumerate(reference.EXPORTS):
            root = bytearray(reference.OUTPUT_BYTES[entry])
            status, expected = reference.expected_bytes(entry, MASK, 20)
            answer = text.run(self.program, text.CONVERT, MASK, 20, operation, root)
            self.assertEqual((answer["return"], bytes(root)), (status, expected))

    def test_16_thirty_two_actual_hia_semantic_mutants_have_counterexamples(self):
        self.assertEqual(len(SEMANTIC_MUTANTS), 32)
        for label, old, new, entry, arguments, length in SEMANTIC_MUTANTS:
            with self.subTest(mutant=label):
                self.assertEqual(self.source.count(old), 1)
                changed = self.source.replace(old, new, 1)
                program = text.parse(changed)
                if entry == text.DIVIDER:
                    expected = arguments[0] // arguments[1]
                    baseline = text.run(self.program, entry, *arguments)
                    self.assertEqual(baseline["return"], expected)
                    try:
                        actual = text.run(program, entry, *arguments)
                    except ValueError as error:
                        self.assertEqual(label, "divider-index-increases")
                        self.assertIn("checked shift range", str(error))
                        record = {"exception": str(error)}
                    else:
                        self.assertNotEqual(actual["return"], expected)
                        record = {"actual": actual}
                    MUTANT_OBSERVATIONS.append({
                        "id": label, "source": identity(changed.encode()),
                        "entry": entry, "arguments": arguments, "expected": expected,
                        "baseline": baseline, **record})
                    continue
                baseline = guarded(self.program, "baseline/" + label,
                                   entry, *arguments, length, 7)
                prefix, initial, suffix = b"\x91" * 39, b"\x63" * length, b"\xB2" * 32
                root = bytearray(prefix + initial + suffix)
                before = bytes(root)
                view = memoryview(root)[len(prefix):len(prefix) + length]
                status, expected = reference.expected_bytes(entry, *arguments, length)
                actual = text.run(program, entry, *arguments, view)
                expected_root = prefix + (initial if expected is None else expected) + suffix
                self.assertNotEqual((actual["return"], bytes(root)), (status, expected_root))
                MUTANT_OBSERVATIONS.append({
                    "id": label, "source": identity(changed.encode()), "entry": entry,
                    "arguments": arguments, "length": length, "expected_return": status,
                    "expected_after": expected_root.hex(), "before": before.hex(),
                    "after": bytes(root).hex(), "actual": actual, "baseline": baseline})
        self.assertEqual(len(MUTANT_OBSERVATIONS), 32)

    def test_17_twenty_eight_typed_parser_refusals(self):
        self.assertEqual(len(PARSER_MUTANTS), 28)
        for label, old, new, expected_error in PARSER_MUTANTS:
            with self.subTest(parser=label):
                if old is None:
                    changed = self.source[:-1]
                else:
                    self.assertEqual(self.source.count(old), 1)
                    changed = self.source.replace(old, new, 1)
                try:
                    text.parse(changed)
                except ValueError as error:
                    if expected_error is not None:
                        self.assertIn(expected_error, str(error))
                    PARSER_OBSERVATIONS.append({
                        "id": label, "source": identity(changed.encode()),
                        "error": str(error), "source_text": changed})
                else:
                    self.fail("parser accepted " + label)
        self.assertEqual(len(PARSER_OBSERVATIONS), 28)

    def test_21_all_ssa_definitions_are_unique_across_the_entire_function(self):
        definitions = {}
        current = None
        for line in self.source.splitlines():
            function = re.fullmatch(r"fn ([A-Za-z_0-9]+)\(.*", line)
            if function:
                current = function.group(1)
                self.assertNotIn(current, definitions)
                definitions[current] = []
                continue
            block = re.fullmatch(r"block [A-Za-z_0-9]+\((.*)\)", line)
            if block:
                definitions[current].extend(
                    field.split(":")[0] for field in block.group(1).split(",") if field)
                continue
            assignment = re.match(r"  ([A-Za-z_0-9]+):", line)
            if assignment:
                definitions[current].append(assignment.group(1))
        self.assertEqual(len(definitions), 6)
        for name, names in definitions.items():
            self.assertEqual(len(names), len(set(names)), name)
        self.assertEqual(len(definitions[text.CONVERT]), 252)
        self.assertEqual(len(definitions[text.DIVIDER]), 40)

    def test_22_every_original_pin_change_is_refused_in_memory(self):
        for pin in author.PINS:
            changed = dict(self.inputs)
            original = changed[pin["path"]]
            self.assertTrue(original)
            changed[pin["path"]] = bytes([original[0] ^ 1]) + original[1:]
            with self.assertRaisesRegex(ValueError, "pinned input bytes changed"):
                author.verify_linux_definitions(changed)
            SOURCE_REFUSALS.append({"kind": "pinned-byte-change",
                "path": pin["path"], "original": identity(original),
                "changed": identity(changed[pin["path"]])})
        missing = dict(self.inputs)
        missing.pop(next(iter(missing)))
        with self.assertRaises(ValueError):
            author.verify_linux_definitions(missing)
        extra = dict(self.inputs, extra=b"")
        with self.assertRaises(ValueError):
            author.verify_linux_definitions(extra)

    def test_23_canonical_source_inverse_refuses_every_changed_region(self):
        for old, new in (
                ('"value":4}', '"value":5}'),
                ('"value":1000000000}', '"value":1000000001}'),
                ('compare.ge(exact_value,exact_threshold)', 'compare.gt(exact_value,exact_threshold)'),
                ('"value":64}', '"value":63}')):
            self.assertIn(old, self.source)
            changed = self.source.replace(old, new, 1)
            with self.assertRaises(ValueError):
                author.restore_parent(changed, self.inputs)
        with self.assertRaises(ValueError):
            author.restore_parent(self.source + "\n", self.inputs)
        self.assertEqual((ROOT / author.ABI_PATH).read_bytes(), author._canonical_json(author.ABI_BASE))
        self.assertEqual((ROOT / author.LOCK_PATH).read_bytes(), author._canonical_json(author.LOCK_BASE))

    def test_24_no_machine_import_or_unbounded_project_surface(self):
        source_paths = (
            ROOT / "tools/author_linux_jiffies_clock_hz_v1.py",
            ROOT / "tests/linux_jiffies_clock_hz_v1_reference.py",
            ROOT / "tests/linux_jiffies_clock_hz_v1_cases.py",
            ROOT / "tests/linux_jiffies_clock_hz_v1_text.py")
        forbidden = {"ctypes", "subprocess", "socket", "os", "multiprocessing"}
        for path in source_paths:
            tree = ast.parse(path.read_bytes())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    self.assertFalse({part.name.split(".")[0] for part in node.names} & forbidden)
                if isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], forbidden)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("eval", "exec", "compile", "__import__"))
        self.assertEqual(set(text.SIGNATURES), set(reference.EXPORTS) | {text.CONVERT, text.DIVIDER})
        self.assertEqual(text.INSTRUCTION_FUEL[text.DIVIDER], 1096)
        self.assertEqual(text.BLOCK_FUEL[text.DIVIDER], 195)

    def test_25_corpus_is_deterministic_and_preserves_full_word_inputs(self):
        again = corpus.cases()
        self.assertEqual(again, self.rows)
        self.assertEqual(len({row.name for row in self.rows}), 53892)
        self.assertTrue(any(row.raw_value >= 1 << 63 for row in self.rows))
        self.assertTrue(any(row.raw_hz >= 1 << 63 for row in self.rows))
        for entry in reference.EXPORTS:
            profiles = {row.raw_hz for row in self.rows
                        if row.function == entry and row.name.startswith("all-profiles/")}
            self.assertEqual(profiles, set(range(12, 12288)))
        self.assertTrue(all(type(row.raw_value) is int and 0 <= row.raw_value <= MASK
                            and type(row.raw_hz) is int and 0 <= row.raw_hz <= MASK
                            for row in self.rows))

    def test_26_ordinary_profile_lock_is_retained_and_no_capacity_credit_added(self):
        path = ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json"
        raw = path.read_bytes()
        self.assertEqual(identity(raw)["git_blob"], "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f")
        lock = json.loads(raw)
        self.assertFalse(lock["capacity_extension"])
        self.assertEqual(lock["link_payload_limits"],
                         {"blocks": 1536, "functions": 128, "instructions": 8192})
        self.assertEqual(self.abi["source_counts"], {"functions": 6, "blocks": 35, "instructions": 253})
        self.assertEqual(self.abi["compiler_execution"], 0)
        self.assertEqual(self.abi["native_execution"], 0)
        self.assertFalse(self.abi["default_runtime_integrated"])


if __name__ == "__main__":
    unittest.main()
