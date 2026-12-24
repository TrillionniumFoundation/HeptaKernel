#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure captured bitmap binary source controls; no compiler, gate or native execution."""
import argparse
import ast
import copy
import hashlib
import importlib
import json
from pathlib import Path
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = None
author = ref = cases = vm = None
SOURCE = PROGRAM = None
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
EXPORTS = ("native_linux_bitmap_and32_v1","native_linux_bitmap_or32_v1","native_linux_bitmap_xor32_v1","native_linux_bitmap_andnot32_v1","native_linux_bitmap_and64_v1","native_linux_bitmap_or64_v1","native_linux_bitmap_xor64_v1","native_linux_bitmap_andnot64_v1",)
WIDTHS = (32, 32, 32, 32, 64, 64, 64, 64)
OPERATIONS = ("and", "or", "xor", "andnot", "and", "or", "xor", "andnot")
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_binary_v1"

def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}

def snapshot(paths):
    rows = []
    for path in paths:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("regular single-link declared source")
        rows.append({"path": str(path.relative_to(ROOT)), "mode": st.st_mode & 0o777,
                     **identity(path.read_bytes())})
    return rows

def replace_once(text, old, new):
    if type(old) is not str or not old or text.count(old) != 1:
        raise ValueError("unique complete-text mutation")
    return text.replace(old, new, 1)


def scoped_replace(text, entry, old, new):
    if entry is None:
        return replace_once(text, old, new)
    start = text.index("fn " + entry + "(")
    end = text.index("\nend\n", start) + len("\nend\n")
    return text[:start] + replace_once(text[start:end], old, new) + text[end:]


def literal_rows():
    tree = ast.parse((FIXTURES / "literal-goldens.py.txt").read_text(encoding="ascii"))
    matches = [node.value for node in tree.body if isinstance(node, ast.Assign) and
               len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
               node.targets[0].id == "LITERALS"]
    if len(matches) != 1:
        raise ValueError("one literal assignment")
    rows = ast.literal_eval(matches[0])
    if type(rows) is not tuple or len(rows) != 192:
        raise ValueError("192 independent literal rows")
    for row in rows:
        if type(row) is not tuple or len(row) != 9:
            raise ValueError("complete literal shape")
        if any(type(row[index]) is not str for index in (0, 1, 2, 5, 7)):
            raise ValueError("literal exact text")
        if any(type(row[index]) is not int or not 0 <= row[index] <= MASK64 for index in (3, 4, 6)):
            raise ValueError("literal exact full-width carriers")
        if row[8] is not None and (type(row[8]) is not int or not 0 <= row[8] <= 4096):
            raise ValueError("optional complete byte extent")
    return rows


def make_case(label, entry, pair, count, right, destination):
    return {"label": label, "entry": entry,
            "arguments": (bytes(pair), count, right, bytearray(destination))}


def record_case(case, *, program=None, offset=0):
    if type(offset) is not int or not 0 <= offset <= 7:
        raise ValueError("exact bounded allocation offset")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(arguments) is not tuple or len(arguments) != 4:
        raise ValueError("complete paired capture arguments")
    pair, count, right, initial = arguments
    if type(pair) is not bytes or type(initial) is not bytearray:
        raise TypeError("independent immutable captured pair and mutable output")
    if any(type(value) is not int or not 0 <= value <= MASK64 for value in (count, right)):
        raise ValueError("exact raw u64 count and right offset")
    before_output = bytes(initial)
    prefix = 32 + offset
    output_root = bytearray(b"\xc7" * prefix + before_output + b"\x59" * 32)
    output_before = bytes(output_root)
    output_view = memoryview(output_root)[prefix:prefix + len(before_output)]
    input_root = bytearray(b"\xa3" * prefix + pair + b"\x7d" * 32)
    input_before = bytes(input_root)
    input_view = memoryview(input_root)[prefix:prefix + len(pair)].toreadonly()
    expected = ref.expected(entry, pair, count, right, before_output)
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry,
                        input_view, count, right, output_view, trace=True)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    return {"case": label, "entry": entry, "raw_nbits": count,
            "raw_right_offset": right, "offset": offset,
            "captured_pair": pair.hex(), "output_before": before_output.hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected["return"],
            "required_bytes": expected["required_bytes"],
            "input_root_before": input_before.hex(), "input_root_after": bytes(input_root).hex(),
            "output_root_before": output_before.hex(), "output_root_after": bytes(output_root).hex(),
            "expected_output_root_after": wanted_root.hex(), "actual_interpreter": actual}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "raw_nbits", "raw_right_offset", "offset", "captured_pair",
        "output_before", "return_u64", "exception", "expected_return_u64", "required_bytes",
        "input_root_before", "input_root_after", "output_root_before", "output_root_after",
        "expected_output_root_after", "actual_interpreter"}, "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact label and known entry")
    need(all(type(row[key]) is int and 0 <= row[key] <= MASK64
             for key in ("raw_nbits", "raw_right_offset")), "raw carriers are never bool or float")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact allocation offset")
    decoded = {}
    for field in ("captured_pair", "output_before", "input_root_before", "input_root_after",
                  "output_root_before", "output_root_after", "expected_output_root_after"):
        need(type(row[field]) is str, "exact hex string")
        try:
            decoded[field] = bytes.fromhex(row[field])
        except ValueError as error:
            raise ValueError("complete canonical hex") from error
        need(decoded[field].hex() == row[field], "canonical complete hex")
    expected = ref.expected(row["entry"], decoded["captured_pair"], row["raw_nbits"],
                            row["raw_right_offset"], decoded["output_before"])
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int,
         "exact result carriers")
    need(row["return_u64"] == row["expected_return_u64"] == expected["return"],
         "independent complete return")
    need(row["required_bytes"] is None if expected["required_bytes"] is None else
         type(row["required_bytes"]) is int and row["required_bytes"] == expected["required_bytes"],
         "exact optional extent")
    prefix = 32 + row["offset"]
    need(decoded["output_root_before"] == b"\xc7" * prefix + decoded["output_before"] + b"\x59" * 32,
         "complete original output allocation")
    need(decoded["input_root_before"] == b"\xa3" * prefix + decoded["captured_pair"] + b"\x7d" * 32,
         "complete original paired input allocation")
    need(decoded["input_root_after"] == decoded["input_root_before"], "entire paired input unchanged")
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    need(decoded["output_root_after"] == wanted_root == decoded["expected_output_root_after"],
         "complete output allocation including suffix and both guards")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpreter returned")
    need(set(actual) == {"return", "instructions", "blocks", "loads", "stores",
                         "block_visits", "active_frames_max"}, "complete interpreter schema")
    need(type(actual["return"]) is int and actual["return"] == expected["return"], "typed VM return")
    need(type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1,
         "one call-free frame")
    need(type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
         type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192, "bounded exact counters")
    visits = actual["block_visits"]
    need(type(visits) is dict and visits, "nonempty block census")
    need(all(type(key) is str and key.startswith(row["entry"] + ":") and
             key.split(":", 1)[1] in PROGRAM[row["entry"]]["blocks"] and
             type(value) is int and value > 0 for key, value in visits.items()), "typed block visits")
    need(sum(visits.values()) == actual["blocks"], "full block census")
    required = expected["required_bytes"] or 0
    operation = OPERATIONS[EXPORTS.index(row["entry"])]
    active = (((row["raw_nbits"] & 0xffffffff) + 7) // 8
              if required and operation in ("and", "andnot") else required)
    stores, loads = actual["stores"], actual["loads"]
    need(type(stores) is list and type(loads) is list, "exact memory-event containers")
    need(len(stores) == required and len(loads) == 2 * active, "complete byte-event counts")
    for index, event in enumerate(stores):
        need(type(event) in (tuple, list) and len(event) == 2 and
             all(type(value) is int for value in event), "typed store fields")
        need(event[0] == index and event[1] == expected["output"][index],
             "ascending complete byte stores")
    for index, event in enumerate(loads):
        need(type(event) in (tuple, list) and len(event) == 3 and
             type(event[0]) is str and event[0] == row["entry"] and
             type(event[1]) is int and type(event[2]) is int, "typed load fields")
        address = index // 2 + (row["raw_right_offset"] if index % 2 else 0)
        need(event[1] == address and event[2] == decoded["captured_pair"][address],
             "complete alternating left and full-u64-offset right loads")
    if expected["required_bytes"] is None:
        need(decoded["output_root_before"] == decoded["output_root_after"],
             "rejection does not partly write the output")
    else:
        need(row["return_u64"] in ((0, 1) if operation in ("and", "andnot") else (0,)),
             "Linux bool versus void success remains distinct")


def require_case(test, case, destination, *, offset=0):
    row = record_case(case, offset=offset)
    destination.append(row)
    validate_observation(row)
    test.assertIs(type(row["return_u64"]), int)
    return row


def full_inverse(test, proof_name, parent_name, current_path):
    proof = json.loads((FIXTURES / proof_name).read_bytes())
    parent = (FIXTURES / parent_name).read_text(encoding="ascii")
    current = parent
    for edit in proof["edits"]:
        position = edit["position"]
        test.assertIs(type(position), int)
        test.assertEqual(current[position:position + len(edit["old"])], edit["old"])
        if edit["old"]:
            test.assertEqual(current.count(edit["old"]), edit["count"])
        current = current[:position] + edit["new"] + current[position + len(edit["old"]):]
    candidate = (ROOT / current_path).read_text(encoding="ascii")
    test.assertEqual(current, candidate)
    for edit in reversed(proof["edits"]):
        position = edit["position"]
        test.assertEqual(current[position:position + len(edit["new"])], edit["new"])
        current = current[:position] + edit["old"] + current[position + len(edit["new"]):]
    test.assertEqual(current, parent)
    for value, key in ((parent, "parent"), (candidate, "candidate")):
        test.assertEqual(identity(value.encode("ascii")),
                         {name: proof[key][name] for name in ("bytes", "sha256", "git_blob")})
    return len(proof["edits"])

SEMANTIC_MUTANTS = (
    ("native_linux_bitmap_and32_v1/low32", "native_linux_bitmap_and32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/destination-cap", "native_linux_bitmap_and32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_and32_v1/pair-cap", "native_linux_bitmap_and32_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_and32_v1/bounded-count", "native_linux_bitmap_and32_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/nonempty-skipped", "native_linux_bitmap_and32_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/output-extent", "native_linux_bitmap_and32_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/left-extent", "native_linux_bitmap_and32_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffff", 32, 0, "a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/right-offset", "native_linux_bitmap_and32_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/right-remaining", "native_linux_bitmap_and32_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffff", 32, 3, "a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/right-extent", "native_linux_bitmap_and32_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/word-rounding", "native_linux_bitmap_and32_v1", "ex_log_word:u64 = const() {\"value\":5}", "ex_log_word:u64 = const() {\"value\":6}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 33, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/word-bytes", "native_linux_bitmap_and32_v1", "ex_log_bytes:u64 = const() {\"value\":2}", "ex_log_bytes:u64 = const() {\"value\":3}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/right-address", "native_linux_bitmap_and32_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/store-index", "native_linux_bitmap_and32_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/failure-code", "native_linux_bitmap_and32_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/loop-last", "native_linux_bitmap_and32_v1", "wr_more:bool = compare.lt(wr_next,wr_full)", "wr_more:bool = compare.gt(wr_next,wr_full)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/operation", "native_linux_bitmap_and32_v1", "wr_value:u64 = bit.and(wr_left,wr_right_value)", "wr_value:u64 = bit.or(wr_left,wr_right_value)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/return", "native_linux_bitmap_and32_v1", "fi_nonzero:bool = compare.ne(fi_acc,fi_zero)", "fi_nonzero:bool = compare.eq(fi_acc,fi_zero)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/partial-mask", "native_linux_bitmap_and32_v1", "pa_masked:u64 = bit.and(pa_value,pa_mask)", "pa_masked:u64 = bit.or(pa_value,pa_mask)", "ffffffffffffffffffffffffffffffff", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/whole-word-zero-padding", "native_linux_bitmap_and32_v1", "pd_zero:u8 = const() {\"value\":0}", "pd_zero:u8 = const() {\"value\":255}", "03030303030303030101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/partial-bool-mask", "native_linux_bitmap_and32_v1", "pa_accum:u64 = bit.or(pa_acc,pa_masked)", "pa_accum:u64 = bit.or(pa_acc,pa_value)", "80808080808080808080808080808080", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and32_v1/whole-byte-bool-accumulator", "native_linux_bitmap_and32_v1", "wr_accum:u64 = bit.or(wr_acc,wr_value)", "wr_accum:u64 = bit.and(wr_acc,wr_value)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/low32", "native_linux_bitmap_or32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/destination-cap", "native_linux_bitmap_or32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_or32_v1/pair-cap", "native_linux_bitmap_or32_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_or32_v1/bounded-count", "native_linux_bitmap_or32_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/nonempty-skipped", "native_linux_bitmap_or32_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/output-extent", "native_linux_bitmap_or32_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/left-extent", "native_linux_bitmap_or32_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffff", 32, 0, "a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/right-offset", "native_linux_bitmap_or32_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/right-remaining", "native_linux_bitmap_or32_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffff", 32, 3, "a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/right-extent", "native_linux_bitmap_or32_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/word-rounding", "native_linux_bitmap_or32_v1", "ex_log_word:u64 = const() {\"value\":5}", "ex_log_word:u64 = const() {\"value\":6}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 33, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/word-bytes", "native_linux_bitmap_or32_v1", "ex_log_bytes:u64 = const() {\"value\":2}", "ex_log_bytes:u64 = const() {\"value\":3}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/right-address", "native_linux_bitmap_or32_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/store-index", "native_linux_bitmap_or32_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/failure-code", "native_linux_bitmap_or32_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/loop-last", "native_linux_bitmap_or32_v1", "wr_more:bool = compare.lt(wr_next,wr_limit)", "wr_more:bool = compare.gt(wr_next,wr_limit)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/operation", "native_linux_bitmap_or32_v1", "wr_value:u64 = bit.or(wr_left,wr_right_value)", "wr_value:u64 = bit.and(wr_left,wr_right_value)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or32_v1/return", "native_linux_bitmap_or32_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/low32", "native_linux_bitmap_xor32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/destination-cap", "native_linux_bitmap_xor32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_xor32_v1/pair-cap", "native_linux_bitmap_xor32_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_xor32_v1/bounded-count", "native_linux_bitmap_xor32_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/nonempty-skipped", "native_linux_bitmap_xor32_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/output-extent", "native_linux_bitmap_xor32_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/left-extent", "native_linux_bitmap_xor32_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffff", 32, 0, "a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/right-offset", "native_linux_bitmap_xor32_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/right-remaining", "native_linux_bitmap_xor32_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffff", 32, 3, "a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/right-extent", "native_linux_bitmap_xor32_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/word-rounding", "native_linux_bitmap_xor32_v1", "ex_log_word:u64 = const() {\"value\":5}", "ex_log_word:u64 = const() {\"value\":6}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 33, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/word-bytes", "native_linux_bitmap_xor32_v1", "ex_log_bytes:u64 = const() {\"value\":2}", "ex_log_bytes:u64 = const() {\"value\":3}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/right-address", "native_linux_bitmap_xor32_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/store-index", "native_linux_bitmap_xor32_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/failure-code", "native_linux_bitmap_xor32_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/loop-last", "native_linux_bitmap_xor32_v1", "wr_more:bool = compare.lt(wr_next,wr_limit)", "wr_more:bool = compare.gt(wr_next,wr_limit)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/operation", "native_linux_bitmap_xor32_v1", "wr_value:u64 = int.sub.wrap(wr_union,wr_common)", "wr_value:u64 = int.add.wrap(wr_union,wr_common)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor32_v1/return", "native_linux_bitmap_xor32_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/low32", "native_linux_bitmap_andnot32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/destination-cap", "native_linux_bitmap_andnot32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_andnot32_v1/pair-cap", "native_linux_bitmap_andnot32_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_andnot32_v1/bounded-count", "native_linux_bitmap_andnot32_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/nonempty-skipped", "native_linux_bitmap_andnot32_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/output-extent", "native_linux_bitmap_andnot32_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/left-extent", "native_linux_bitmap_andnot32_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffff", 32, 0, "a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/right-offset", "native_linux_bitmap_andnot32_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/right-remaining", "native_linux_bitmap_andnot32_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffff", 32, 3, "a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/right-extent", "native_linux_bitmap_andnot32_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffff01010101", 32, 4, "a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/word-rounding", "native_linux_bitmap_andnot32_v1", "ex_log_word:u64 = const() {\"value\":5}", "ex_log_word:u64 = const() {\"value\":6}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 33, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/word-bytes", "native_linux_bitmap_andnot32_v1", "ex_log_bytes:u64 = const() {\"value\":2}", "ex_log_bytes:u64 = const() {\"value\":3}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/right-address", "native_linux_bitmap_andnot32_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/store-index", "native_linux_bitmap_andnot32_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/failure-code", "native_linux_bitmap_andnot32_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/loop-last", "native_linux_bitmap_andnot32_v1", "wr_more:bool = compare.lt(wr_next,wr_full)", "wr_more:bool = compare.gt(wr_next,wr_full)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/operation", "native_linux_bitmap_andnot32_v1", "wr_inverse:u64 = int.sub.wrap(wr_ff,wr_right_value)", "wr_inverse:u64 = bit.or(wr_ff,wr_right_value)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/return", "native_linux_bitmap_andnot32_v1", "fi_nonzero:bool = compare.ne(fi_acc,fi_zero)", "fi_nonzero:bool = compare.eq(fi_acc,fi_zero)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/partial-mask", "native_linux_bitmap_andnot32_v1", "pa_masked:u64 = bit.and(pa_value,pa_mask)", "pa_masked:u64 = bit.or(pa_value,pa_mask)", "ffffffffffffffff0000000000000000", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/whole-word-zero-padding", "native_linux_bitmap_andnot32_v1", "pd_zero:u8 = const() {\"value\":0}", "pd_zero:u8 = const() {\"value\":255}", "03030303030303030101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/partial-bool-mask", "native_linux_bitmap_andnot32_v1", "pa_accum:u64 = bit.or(pa_acc,pa_masked)", "pa_accum:u64 = bit.or(pa_acc,pa_value)", "80808080808080800000000000000000", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot32_v1/whole-byte-bool-accumulator", "native_linux_bitmap_andnot32_v1", "wr_accum:u64 = bit.or(wr_acc,wr_value)", "wr_accum:u64 = bit.and(wr_acc,wr_value)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/low32", "native_linux_bitmap_and64_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/destination-cap", "native_linux_bitmap_and64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_and64_v1/pair-cap", "native_linux_bitmap_and64_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_and64_v1/bounded-count", "native_linux_bitmap_and64_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/nonempty-skipped", "native_linux_bitmap_and64_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/output-extent", "native_linux_bitmap_and64_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/left-extent", "native_linux_bitmap_and64_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffffffffffff", 64, 0, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/right-offset", "native_linux_bitmap_and64_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/right-remaining", "native_linux_bitmap_and64_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffffffffffff", 64, 7, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/right-extent", "native_linux_bitmap_and64_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/word-rounding", "native_linux_bitmap_and64_v1", "ex_log_word:u64 = const() {\"value\":6}", "ex_log_word:u64 = const() {\"value\":5}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 65, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/word-bytes", "native_linux_bitmap_and64_v1", "ex_log_bytes:u64 = const() {\"value\":3}", "ex_log_bytes:u64 = const() {\"value\":2}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/right-address", "native_linux_bitmap_and64_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/store-index", "native_linux_bitmap_and64_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/failure-code", "native_linux_bitmap_and64_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/loop-last", "native_linux_bitmap_and64_v1", "wr_more:bool = compare.lt(wr_next,wr_full)", "wr_more:bool = compare.gt(wr_next,wr_full)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/operation", "native_linux_bitmap_and64_v1", "wr_value:u64 = bit.and(wr_left,wr_right_value)", "wr_value:u64 = bit.or(wr_left,wr_right_value)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/return", "native_linux_bitmap_and64_v1", "fi_nonzero:bool = compare.ne(fi_acc,fi_zero)", "fi_nonzero:bool = compare.eq(fi_acc,fi_zero)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/partial-mask", "native_linux_bitmap_and64_v1", "pa_masked:u64 = bit.and(pa_value,pa_mask)", "pa_masked:u64 = bit.or(pa_value,pa_mask)", "ffffffffffffffffffffffffffffffff", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/whole-word-zero-padding", "native_linux_bitmap_and64_v1", "pd_zero:u8 = const() {\"value\":0}", "pd_zero:u8 = const() {\"value\":255}", "03030303030303030101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/partial-bool-mask", "native_linux_bitmap_and64_v1", "pa_accum:u64 = bit.or(pa_acc,pa_masked)", "pa_accum:u64 = bit.or(pa_acc,pa_value)", "80808080808080808080808080808080", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_and64_v1/whole-byte-bool-accumulator", "native_linux_bitmap_and64_v1", "wr_accum:u64 = bit.or(wr_acc,wr_value)", "wr_accum:u64 = bit.and(wr_acc,wr_value)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/low32", "native_linux_bitmap_or64_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/destination-cap", "native_linux_bitmap_or64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_or64_v1/pair-cap", "native_linux_bitmap_or64_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_or64_v1/bounded-count", "native_linux_bitmap_or64_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/nonempty-skipped", "native_linux_bitmap_or64_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/output-extent", "native_linux_bitmap_or64_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/left-extent", "native_linux_bitmap_or64_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffffffffffff", 64, 0, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/right-offset", "native_linux_bitmap_or64_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/right-remaining", "native_linux_bitmap_or64_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffffffffffff", 64, 7, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/right-extent", "native_linux_bitmap_or64_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/word-rounding", "native_linux_bitmap_or64_v1", "ex_log_word:u64 = const() {\"value\":6}", "ex_log_word:u64 = const() {\"value\":5}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 65, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/word-bytes", "native_linux_bitmap_or64_v1", "ex_log_bytes:u64 = const() {\"value\":3}", "ex_log_bytes:u64 = const() {\"value\":2}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/right-address", "native_linux_bitmap_or64_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/store-index", "native_linux_bitmap_or64_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/failure-code", "native_linux_bitmap_or64_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/loop-last", "native_linux_bitmap_or64_v1", "wr_more:bool = compare.lt(wr_next,wr_limit)", "wr_more:bool = compare.gt(wr_next,wr_limit)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/operation", "native_linux_bitmap_or64_v1", "wr_value:u64 = bit.or(wr_left,wr_right_value)", "wr_value:u64 = bit.and(wr_left,wr_right_value)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_or64_v1/return", "native_linux_bitmap_or64_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/low32", "native_linux_bitmap_xor64_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/destination-cap", "native_linux_bitmap_xor64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_xor64_v1/pair-cap", "native_linux_bitmap_xor64_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_xor64_v1/bounded-count", "native_linux_bitmap_xor64_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/nonempty-skipped", "native_linux_bitmap_xor64_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/output-extent", "native_linux_bitmap_xor64_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/left-extent", "native_linux_bitmap_xor64_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffffffffffff", 64, 0, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/right-offset", "native_linux_bitmap_xor64_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/right-remaining", "native_linux_bitmap_xor64_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffffffffffff", 64, 7, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/right-extent", "native_linux_bitmap_xor64_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/word-rounding", "native_linux_bitmap_xor64_v1", "ex_log_word:u64 = const() {\"value\":6}", "ex_log_word:u64 = const() {\"value\":5}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 65, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/word-bytes", "native_linux_bitmap_xor64_v1", "ex_log_bytes:u64 = const() {\"value\":3}", "ex_log_bytes:u64 = const() {\"value\":2}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/right-address", "native_linux_bitmap_xor64_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/store-index", "native_linux_bitmap_xor64_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/failure-code", "native_linux_bitmap_xor64_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/loop-last", "native_linux_bitmap_xor64_v1", "wr_more:bool = compare.lt(wr_next,wr_limit)", "wr_more:bool = compare.gt(wr_next,wr_limit)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/operation", "native_linux_bitmap_xor64_v1", "wr_value:u64 = int.sub.wrap(wr_union,wr_common)", "wr_value:u64 = int.add.wrap(wr_union,wr_common)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_xor64_v1/return", "native_linux_bitmap_xor64_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/low32", "native_linux_bitmap_andnot64_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff0101010101010101", 4294967297, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/destination-cap", "native_linux_bitmap_andnot64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "", 0, 0, "a5"),
    ("native_linux_bitmap_andnot64_v1/pair-cap", "native_linux_bitmap_andnot64_v1", "cp_cap:usize = const() {\"value\":8192}", "cp_cap:usize = const() {\"value\":0}", "ff", 0, 0, ""),
    ("native_linux_bitmap_andnot64_v1/bounded-count", "native_linux_bitmap_andnot64_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/nonempty-skipped", "native_linux_bitmap_andnot64_v1", "no_empty:bool = compare.eq(no_bits,no_zero)", "no_empty:bool = compare.ne(no_bits,no_zero)", "ffffffffffffffff0101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/output-extent", "native_linux_bitmap_andnot64_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/left-extent", "native_linux_bitmap_andnot64_v1", "le_enough:bool = compare.ge(le_length64,le_required)", "le_enough:bool = compare.gt(le_length64,le_required)", "ffffffffffffffff", 64, 0, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/right-offset", "native_linux_bitmap_andnot64_v1", "ro_valid:bool = compare.le(ro_right,ro_length)", "ro_valid:bool = compare.ge(ro_right,ro_length)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/right-remaining", "native_linux_bitmap_andnot64_v1", "re_remaining:u64 = int.sub.wrap(re_length,re_right)", "re_remaining:u64 = int.add.wrap(re_length,re_right)", "ffffffffffffffff", 64, 7, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/right-extent", "native_linux_bitmap_andnot64_v1", "re_enough:bool = compare.ge(re_remaining,re_required)", "re_enough:bool = compare.gt(re_remaining,re_required)", "ffffffffffffffff0101010101010101", 64, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/word-rounding", "native_linux_bitmap_andnot64_v1", "ex_log_word:u64 = const() {\"value\":6}", "ex_log_word:u64 = const() {\"value\":5}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 65, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/word-bytes", "native_linux_bitmap_andnot64_v1", "ex_log_bytes:u64 = const() {\"value\":3}", "ex_log_bytes:u64 = const() {\"value\":2}", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0101010101010101010101010101010101010101010101010101010101010101", 1, 32, "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/right-address", "native_linux_bitmap_andnot64_v1", "wr_right_at:usize = int.add.wrap(wr_right,wr_at)", "wr_right_at:usize = int.add.wrap(wr_at,wr_at)", "f0f0f0f0f0f0f0f00f0f0f0f0f0f0f0f", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/store-index", "native_linux_bitmap_andnot64_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_one,wr_byte)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/failure-code", "native_linux_bitmap_andnot64_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "ffffffffffffffff0101010101010101", 32769, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/loop-last", "native_linux_bitmap_andnot64_v1", "wr_more:bool = compare.lt(wr_next,wr_full)", "wr_more:bool = compare.gt(wr_next,wr_full)", "ffffffffffffffff0101010101010101", 16, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/operation", "native_linux_bitmap_andnot64_v1", "wr_inverse:u64 = int.sub.wrap(wr_ff,wr_right_value)", "wr_inverse:u64 = bit.or(wr_ff,wr_right_value)", "03030303030303030101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/return", "native_linux_bitmap_andnot64_v1", "fi_nonzero:bool = compare.ne(fi_acc,fi_zero)", "fi_nonzero:bool = compare.eq(fi_acc,fi_zero)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/partial-mask", "native_linux_bitmap_andnot64_v1", "pa_masked:u64 = bit.and(pa_value,pa_mask)", "pa_masked:u64 = bit.or(pa_value,pa_mask)", "ffffffffffffffff0000000000000000", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/whole-word-zero-padding", "native_linux_bitmap_andnot64_v1", "pd_zero:u8 = const() {\"value\":0}", "pd_zero:u8 = const() {\"value\":255}", "03030303030303030101010101010101", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/partial-bool-mask", "native_linux_bitmap_andnot64_v1", "pa_accum:u64 = bit.or(pa_acc,pa_masked)", "pa_accum:u64 = bit.or(pa_acc,pa_value)", "80808080808080800000000000000000", 1, 8, "a5a5a5a5a5a5a5a5"),
    ("native_linux_bitmap_andnot64_v1/whole-byte-bool-accumulator", "native_linux_bitmap_andnot64_v1", "wr_accum:u64 = bit.or(wr_acc,wr_value)", "wr_accum:u64 = bit.and(wr_acc,wr_value)", "ffffffffffffffff0101010101010101", 8, 8, "a5a5a5a5a5a5a5a5"),
)

PARSER_REFUSALS = (
    ("profile", None, "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "hia-asm.v1 hepta.hia.program.other.v1 selfhost_elf"),
    ("exports", None, "exports(native_linux_bitmap_and32_v1,native_linux_bitmap_or32_v1,native_linux_bitmap_xor32_v1,native_linux_bitmap_andnot32_v1,native_linux_bitmap_and64_v1,native_linux_bitmap_or64_v1,native_linux_bitmap_xor64_v1,native_linux_bitmap_andnot64_v1)", "exports(native_linux_bitmap_or32_v1,native_linux_bitmap_xor32_v1,native_linux_bitmap_andnot32_v1,native_linux_bitmap_and64_v1,native_linux_bitmap_or64_v1,native_linux_bitmap_xor64_v1,native_linux_bitmap_andnot64_v1)"),
    ("unknown-export", "native_linux_bitmap_and32_v1", "fn native_linux_bitmap_and32_v1(", "fn unknown("),
    ("wrong-result-type", "native_linux_bitmap_and32_v1", " -> (u64) effects(read,write,trap)", " -> (usize) effects(read,write,trap)"),
    ("wrong-effects", "native_linux_bitmap_and32_v1", "effects(read,write,trap)", "effects(read,write)"),
    ("entry-label", "native_linux_bitmap_and32_v1", "entry(start)", "entry(missing)"),
    ("missing-end", "native_linux_bitmap_and32_v1", "\nend\n", "\n"),
    ("blank-line", "native_linux_bitmap_and32_v1", "block start(pair:readbuf,raw_nbits:u64,raw_right_offset:u64,destination:mutbuf)\n", "block start(pair:readbuf,raw_nbits:u64,raw_right_offset:u64,destination:mutbuf)\n\n"),
    ("view-type", "native_linux_bitmap_and32_v1", "fn native_linux_bitmap_and32_v1(pair:readbuf,raw_nbits:u64,raw_right_offset:u64,destination:mutbuf)", "fn native_linux_bitmap_and32_v1(pair:mutbuf,raw_nbits:u64,raw_right_offset:u64,destination:mutbuf)"),
    ("scalar-type", "native_linux_bitmap_and32_v1", "fn native_linux_bitmap_and32_v1(pair:readbuf,raw_nbits:u64,raw_right_offset:u64,destination:mutbuf)", "fn native_linux_bitmap_and32_v1(pair:readbuf,raw_nbits:u64,raw_right_offset:usize,destination:mutbuf)"),
    ("constant-bool", "native_linux_bitmap_and32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":true}"),
    ("constant-float", "native_linux_bitmap_and32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":4096.0}"),
    ("constant-negative", "native_linux_bitmap_and32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":-1}"),
    ("constant-overflow", "native_linux_bitmap_and32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":18446744073709551616}"),
    ("duplicate-json-key", "native_linux_bitmap_and32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":4096,\"value\":4096}"),
    ("unknown-json-field", "native_linux_bitmap_and32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":4096,\"extra\":0}"),
    ("unknown-opcode", "native_linux_bitmap_and32_v1", "compare.le(st_length,st_cap)", "unknown.op(st_length,st_cap)"),
    ("use-before-definition", "native_linux_bitmap_and32_v1", "compare.le(st_length,st_cap)", "compare.le(st_length,unknown_value)"),
    ("redefined-ssa", "native_linux_bitmap_and32_v1", "st_cap:usize = const()", "st_length:usize = const()"),
    ("unknown-edge", "native_linux_bitmap_and32_v1", "branch st_valid capture(pair,raw_nbits,raw_right_offset,destination) invalid()", "branch st_valid absent(pair,raw_nbits,raw_right_offset,destination) invalid()"),
    ("entry-edge", "native_linux_bitmap_and32_v1", "branch st_valid capture(pair,raw_nbits,raw_right_offset,destination) invalid()", "branch st_valid start(pair,raw_nbits,raw_right_offset,destination) invalid()"),
    ("edge-arity", "native_linux_bitmap_and32_v1", "branch st_valid capture(pair,raw_nbits,raw_right_offset,destination) invalid()", "branch st_valid capture(pair,raw_nbits,destination) invalid()"),
    ("edge-type", "native_linux_bitmap_and32_v1", "branch st_valid capture(pair,raw_nbits,raw_right_offset,destination) invalid()", "branch st_valid capture(raw_nbits,pair,raw_right_offset,destination) invalid()"),
    ("branch-type", "native_linux_bitmap_and32_v1", "branch st_valid capture(pair,raw_nbits,raw_right_offset,destination) invalid()", "branch st_length capture(pair,raw_nbits,raw_right_offset,destination) invalid()"),
    ("store-index-type", "native_linux_bitmap_and32_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_byte,wr_byte)"),
    ("store-value-type", "native_linux_bitmap_and32_v1", "buffer.store(wr_out,wr_at,wr_byte)", "buffer.store(wr_out,wr_at,wr_at)"),
    ("return-view", "native_linux_bitmap_and32_v1", "branch st_valid capture(pair,raw_nbits,raw_right_offset,destination) invalid()", "ret(pair)"),
    ("cast-mode", "native_linux_bitmap_and32_v1", "ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}", "ex_length64:u64 = int.cast(ex_length) {\"mode\":\"checked\"}"),
    ("load-mutbuf", "native_linux_bitmap_and32_v1", "buffer.load(wr_pair,wr_at)", "buffer.load(wr_out,wr_at)"),
    ("load-index-u8", "native_linux_bitmap_and32_v1", "buffer.load(wr_pair,wr_right_at)", "buffer.load(wr_pair,wr_left8)"),
    ("unreachable", "native_linux_bitmap_and32_v1", "\nend\n", "\nblock unreachable()\n  ghost:u64 = const() {\"value\":0}\n  ret(ghost)\nend\n"),
    ("after-terminal", "native_linux_bitmap_and32_v1", "  ret(rz_value)\n", "  ret(rz_value)\n  extra:u64 = const() {\"value\":0}\n"),
)

class Controls(unittest.TestCase):
    def test_01_complete_hia_scope_and_function_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 8, "blocks": 120, "instructions": 612})
        self.assertTrue(report["function_wide_ssa_unique"])
        self.assertEqual(tuple(PROGRAM), EXPORTS)
        self.assertEqual(tuple(author.EXPORTS), EXPORTS)
        self.assertEqual(len(author.PINS), 29)
        self.assertEqual(len(author.source_paths()), 40)
        for function in PROGRAM.values():
            self.assertLessEqual(len(function["blocks"]), 32)
            self.assertLessEqual(max(len(block["instructions"]) for block in function["blocks"].values()), 16)

    def test_02_complete_parent_lineage_and_preserved_helpers(self):
        self.assertEqual(full_inverse(self, "typed-whole-inverse.json", "typed-parent.py.txt",
                                      "tests/linux_bitmap_binary_v1_text.py"), 5)
        self.assertEqual(full_inverse(self, "author-whole-inverse.json", "author-parent.py.txt",
                                      "tools/author_linux_bitmap_binary_v1.py"), 3)
        self.assertEqual(full_inverse(self, "controls-whole-inverse.json", "controls-parent.py.txt",
                                      "tests/test_linux_bitmap_binary_v1.py"), 3)
        parent = (FIXTURES / "typed-parent.py.txt").read_text(encoding="ascii")
        candidate = (ROOT / "tests/linux_bitmap_binary_v1_text.py").read_text(encoding="ascii")
        def segment(text, name):
            tree = ast.parse(text)
            node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
            return ast.get_source_segment(text, node)
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(segment(parent, name), segment(candidate, name))
        old_controls = (FIXTURES / "controls-parent.py.txt").read_text(encoding="ascii")
        new_controls = Path(__file__).read_text(encoding="ascii")
        for name in ("identity", "snapshot", "replace_once", "scoped_replace", "require_case", "full_inverse"):
            self.assertEqual(segment(old_controls, name), segment(new_controls, name))

    def test_03_exact_eight_export_paired_abi_and_effects(self):
        abi = json.loads((ROOT / author.ABI).read_bytes())
        self.assertEqual(abi["source_counts"], {"functions": 8, "blocks": 120, "instructions": 612})
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(abi["expected_metadata_bytes"], 32 + 320 * len(abi["exports"]))
        self.assertEqual(abi["expected_metadata_bytes"], 2592)
        self.assertEqual(abi["export_count"], 8)
        self.assertEqual(tuple(row["name"] for row in abi["exports"]), EXPORTS)
        for row, width, operation in zip(abi["exports"], WIDTHS, OPERATIONS):
            self.assertEqual(row["parameter_codes"], [6, 1, 1, 7])
            self.assertEqual(row["scalar_register_words"], 6)
            self.assertEqual(row["effect_mask"], 14)
            self.assertEqual(row["output_argument_index"], 3)
            self.assertEqual(row["unsigned_int_bits"], 32)
            self.assertEqual(row["unsigned_long_bits"], width)
            self.assertEqual(row["operation"], operation)
            self.assertEqual(row["result_code"], 1)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["input"]["pair_max_bytes"], 8192)
        self.assertEqual(abi["input"]["logical_bitmap_max_bytes"], 4096)
        self.assertTrue(abi["input"]["right_source_slices_may_overlap_left"])
        self.assertTrue(abi["input"]["output_root_must_be_independent"])
        self.assertEqual(abi["source_interpreter_bounds"]["instruction_fuel"], 65536)
        self.assertEqual(abi["source_interpreter_bounds"]["block_fuel"], 8192)

    def test_04_complete_original_corpus(self):
        rows = list(cases.selected_cases())
        self.assertEqual(len(rows), 4640)
        self.assertEqual(len({row["label"] for row in rows}), 4640)
        for entry in EXPORTS:
            self.assertEqual(sum(row["entry"] == entry for row in rows), 580)
        for row in rows:
            require_case(self, row, CORPUS_OBSERVATIONS)

    def test_05_independent_literals_at_all_eight_offsets(self):
        for label, entry, pair_hex, count, right, initial_hex, result, output_hex, extent in literal_rows():
            pair, initial = bytes.fromhex(pair_hex), bytes.fromhex(initial_hex)
            expected = ref.expected(entry, pair, count, right, initial)
            self.assertIs(type(result), int)
            self.assertEqual(expected, {"return": result, "output": bytes.fromhex(output_hex),
                                        "required_bytes": extent})
            for offset in range(8):
                row = require_case(self, make_case(label, entry, pair, count, right, initial),
                                   GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], result)
                self.assertEqual(row["required_bytes"], extent)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 192 * 8)

    def test_06_all_left_bytes_against_four_right_patterns(self):
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            unit = width // 8
            for value in range(256):
                for index, right_value in enumerate((0, 255, value, 255 - value)):
                    left = bytes((value,)) + b"\x5a" * (unit - 1)
                    right = bytes((right_value,)) + b"\xc3" * (unit - 1)
                    offset = (value + index) % 8
                    row = require_case(self, make_case("byte/%s/%d/%d" % (entry, value, index),
                                       entry, left + right, width, unit, b"\xa5" * (unit + 1)),
                                       PROPERTY_OBSERVATIONS, offset=offset)
                    expected_byte = (value & right_value if operation == "and" else
                                     value | right_value if operation == "or" else
                                     value ^ right_value if operation == "xor" else
                                     value & (255 - right_value))
                    full = bytes.fromhex(row["output_root_after"])
                    self.assertEqual(full[32 + offset], expected_byte)
                    self.assertEqual(full[32 + offset + unit], 165)

    def test_07_zero_after_caps_before_extents_and_offset(self):
        shapes = ((b"", b""), (b"\x80", b"\xa5"),
                  (b"\x80" * 8192, b"\xa5" * 4096))
        for entry in EXPORTS:
            for count in (0, 1 << 32, 0xffffffff00000000):
                for index, (pair, initial) in enumerate(shapes):
                    for right in (0, MASK64):
                        row = require_case(self, make_case("empty/%s/%d/%d/%d" % (entry, count, index, right),
                                           entry, pair, count, right, initial), PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["return_u64"], 0)
                        self.assertEqual(row["required_bytes"], 0)
                        self.assertEqual(row["actual_interpreter"]["loads"], [])
                        self.assertEqual(row["actual_interpreter"]["stores"], [])
            for label, pair, initial in (("output", b"", b"\xa5" * 4097),
                                          ("pair", b"\x80" * 8193, b"")):
                row = require_case(self, make_case("oversize-empty/%s/%s" % (entry, label),
                                   entry, pair, 0, MASK64, initial), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertIsNone(row["required_bytes"])

    def test_08_complete_word_extent_and_operation_specific_tail(self):
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            for count in (1, 7, 8, width - 1, width, width + 1, 2 * width - 1):
                required = ((count + width - 1) // width) * (width // 8)
                left = b"\xff" * required
                right = bytes((0 if operation in ("xor", "andnot") else 255,)) * required
                pair, initial = left + right + b"\x29" * 3, b"\xa5" * (required + 3)
                row = require_case(self, make_case("whole-tail/%s/%d" % (entry, count),
                                   entry, pair, count, required, initial), PROPERTY_OBSERVATIONS)
                wanted = (((1 << count) - 1).to_bytes(required, "little")
                          if operation in ("and", "andnot") else b"\xff" * required)
                after = bytes.fromhex(row["output_root_after"])[32:32 + len(initial)]
                self.assertEqual(after, wanted + b"\xa5" * 3)
                self.assertEqual(row["return_u64"], 1 if operation in ("and", "andnot") else 0)
                shapes = (("output", pair, required, initial[:required - 1]),
                          ("left", pair[:required - 1], 0, initial),
                          ("right", pair[:2 * required - 1], required, initial))
                for label, short_pair, right_offset, output in shapes:
                    refused = require_case(self, make_case("short/%s/%d/%s" % (entry, count, label),
                                           entry, short_pair, count, right_offset, output),
                                           PROPERTY_OBSERVATIONS)
                    self.assertEqual(refused["return_u64"], EINVAL)
                    self.assertEqual(refused["input_root_before"], refused["input_root_after"])
                    self.assertEqual(refused["output_root_before"], refused["output_root_after"])

    def test_09_low32_counts_and_full_u64_right_offset(self):
        pair, initial = b"\x37" * 24 + b"\xc2" * 24, b"\xa5" * 24
        for entry in EXPORTS:
            for count in (0, 1, 31, 32, 33, 64, 65, 32769):
                baseline = ref.expected(entry, pair, count, 24, initial)
                for high in (1, 0x7fffffff, 0xffffffff):
                    raw = (high << 32) | count
                    row = require_case(self, make_case("count-alias/%s/%d/%d" % (entry, high, count),
                                       entry, pair, raw, 24, initial), PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["return_u64"], baseline["return"])
                    self.assertEqual(row["required_bytes"], baseline["required_bytes"])
                    self.assertEqual(bytes.fromhex(row["output_root_after"])[32:56], baseline["output"])
            for right in ((1 << 32) | 24, (0x7fffffff << 32) | 24,
                          (0xffffffff << 32) | 24, 1 << 63, MASK64):
                row = require_case(self, make_case("right-not-alias/%s/%d" % (entry, right),
                                   entry, pair, 1, right, initial), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertEqual(row["actual_interpreter"]["loads"], [])

    def test_10_maximum_bitmap_capacity_and_original_budgets(self):
        pair, initial = b"\x55" * 4096 + b"\xf3" * 4096, b"\xa5" * 4096
        costs = {"and": 49211, "or": 45099, "xor": 53291, "andnot": 53307}
        for entry, operation in zip(EXPORTS, OPERATIONS):
            row = require_case(self, make_case("full/" + entry, entry, pair, 32768, 4096, initial),
                               PROPERTY_OBSERVATIONS)
            actual = row["actual_interpreter"]
            self.assertEqual(actual["instructions"], costs[operation])
            self.assertEqual(actual["blocks"], 4109 if operation in ("and", "andnot") else 4106)
            self.assertEqual(len(actual["loads"]), 8192)
            self.assertEqual(len(actual["stores"]), 4096)
            for label, p, n, right, out in (
                    ("output-short", pair, 32768, 4096, initial[:-1]),
                    ("right-short", pair[:-1], 32768, 4096, initial),
                    ("count-bound", pair, 0xffffffff, 4096, initial),
                    ("right-wrap", pair, 32768, MASK64, initial)):
                refused = require_case(self, make_case("full-refusal/%s/%s" % (entry, label),
                                       entry, p, n, right, out), PROPERTY_OBSERVATIONS)
                self.assertEqual(refused["return_u64"], EINVAL)
                self.assertEqual(refused["actual_interpreter"]["stores"], [])

    def test_11_overlapping_readonly_slices_and_algebraic_identities(self):
        left = bytes((37 * index + 19) % 256 for index in range(24))
        right = bytes((91 * index + 3) % 256 for index in range(24))
        initial = b"\xa5" * 24
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            for count in (0, 1, width - 1, width, width + 1, 127):
                required = ((count + width - 1) // width) * (width // 8)
                row = require_case(self, make_case("self-overlap/%s/%d" % (entry, count),
                                   entry, left, count, 0, initial), PROPERTY_OBSERVATIONS)
                if operation == "and":
                    value = int.from_bytes(left[:required], "little") & ((1 << count) - 1)
                    expected = value.to_bytes(required, "little") + initial[required:]
                elif operation == "or":
                    expected = left[:required] + initial[required:]
                else:
                    expected = bytes(required) + initial[required:]
                self.assertEqual(bytes.fromhex(row["output_root_after"])[32:56], expected)
                self.assertEqual(row["required_bytes"], required)
                if operation != "andnot":
                    first = require_case(self, make_case("commute-a/%s/%d" % (entry, count),
                                         entry, left + right, count, 24, initial), PROPERTY_OBSERVATIONS)
                    second = require_case(self, make_case("commute-b/%s/%d" % (entry, count),
                                          entry, right + left, count, 24, initial), PROPERTY_OBSERVATIONS)
                    self.assertEqual(first["return_u64"], second["return_u64"])
                    self.assertEqual(first["output_root_after"], second["output_root_after"])

    def test_12_python_carrier_view_and_alias_refusals(self):
        for entry in EXPORTS:
            def rejected(label, arguments, roots):
                before = tuple(bytes(root) for root in roots)
                with self.assertRaises(ValueError, msg=label):
                    vm.run(PROGRAM, entry, *arguments)
                after = tuple(bytes(root) for root in roots)
                self.assertEqual(after, before)
                REFUSAL_OBSERVATIONS.append({"kind": label, "entry": entry,
                                             "roots_before": [value.hex() for value in before],
                                             "roots_after": [value.hex() for value in after],
                                             "refused": True})
            for field in (1, 2):
                for invalid in (False, True, 0.0, 1.0, -1, 1 << 64, None, "1"):
                    output = bytearray(b"\xa5" * 8)
                    arguments = [b"\x3c" * 16, 1, 8, output]
                    arguments[field] = invalid
                    rejected("python-scalar/%d/%r" % (field, invalid), arguments, (output,))
            output = bytearray(b"\xa5" * 16)
            rejected("readonly-output", (b"\x3c" * 16, 1, 8, memoryview(output).toreadonly()), (output,))
            rejected("strided-output", (b"\x3c" * 16, 1, 8, memoryview(output)[::2]), (output,))
            source = bytearray(b"\x3c" * 32)
            rejected("strided-input", (memoryview(source)[::2], 1, 8, output), (source, output))
            rejected("aliased-input-output", (memoryview(output).toreadonly(), 0, MASK64,
                                              memoryview(output)), (output,))
            rejected("input-type", ("not bytes", 1, 8, output), (output,))
            rejected("arity", (b"\x3c" * 16, 1, 8), (output,))

    def test_13_160_scoped_semantic_mutants(self):
        self.assertEqual(len(SEMANTIC_MUTANTS), 160)
        self.assertEqual(len({row[0] for row in SEMANTIC_MUTANTS}), 160)
        for label, entry, old, replacement, pair_hex, count, right, initial_hex in SEMANTIC_MUTANTS:
            mutated = scoped_replace(SOURCE, entry, old, replacement)
            program = vm.parse(mutated)
            case = make_case(label, entry, bytes.fromhex(pair_hex), count, right,
                             bytes.fromhex(initial_hex))
            row = record_case(case, program=program)
            with self.assertRaises(ValueError, msg=label):
                validate_observation(row)
            expected = (row["expected_return_u64"], row["expected_output_root_after"])
            actual = (row["return_u64"], row["output_root_after"])
            self.assertTrue(row["exception"] is not None or
                            type(row["return_u64"]) is not int or actual != expected, label)
            MUTANT_OBSERVATIONS.append({"label": label, "entry": entry,
                                        "mutated_source": identity(mutated.encode("ascii")),
                                        "actual": row, "distinguished": True})

    def test_14_thirty_two_parser_refusals(self):
        self.assertEqual(len(PARSER_REFUSALS), 32)
        for label, entry, old, replacement in PARSER_REFUSALS:
            mutated = scoped_replace(SOURCE, entry, old, replacement)
            with self.assertRaises((ValueError, TypeError), msg=label):
                vm.parse(mutated)
            PARSER_OBSERVATIONS.append({"label": label, "source": identity(mutated.encode("ascii")),
                                        "source_text": mutated, "refused": True})

    def test_15_strict_json_observer_types_and_empty_containers(self):
        for entry in EXPORTS:
            row = record_case(make_case("strict/" + entry, entry,
                                       b"\xff" * 8 + b"\x01" * 8, 1, 1, b"\xa5" * 8))
            baseline = json.loads(json.dumps(row))
            validate_observation(baseline)
            first_visit = next(iter(baseline["actual_interpreter"]["block_visits"]))
            changes = (
                (("raw_nbits",), True), (("raw_nbits",), 1.0),
                (("raw_right_offset",), True), (("raw_right_offset",), 1.0),
                (("offset",), False), (("offset",), 0.0),
                (("return_u64",), bool(row["return_u64"])),
                (("return_u64",), float(row["return_u64"])),
                (("expected_return_u64",), bool(row["expected_return_u64"])),
                (("expected_return_u64",), float(row["expected_return_u64"])),
                (("required_bytes",), float(row["required_bytes"])),
                (("actual_interpreter", "return"), bool(row["return_u64"])),
                (("actual_interpreter", "return"), float(row["return_u64"])),
                (("actual_interpreter", "active_frames_max"), True),
                (("actual_interpreter", "instructions"), float(row["actual_interpreter"]["instructions"])),
                (("actual_interpreter", "blocks"), float(row["actual_interpreter"]["blocks"])),
                (("actual_interpreter", "stores"), {}),
                (("actual_interpreter", "stores"), ""),
                (("actual_interpreter", "loads"), {}),
                (("actual_interpreter", "loads"), ""),
                (("actual_interpreter", "stores", 0, 0), False),
                (("actual_interpreter", "stores", 0, 0), 0.0),
                (("actual_interpreter", "stores", 0, 1), float(row["actual_interpreter"]["stores"][0][1])),
                (("actual_interpreter", "loads", 0, 1), False),
                (("actual_interpreter", "loads", 0, 1), 0.0),
                (("actual_interpreter", "loads", 0, 2), float(row["actual_interpreter"]["loads"][0][2])),
                (("actual_interpreter", "block_visits", first_visit), True),
                (("actual_interpreter", "block_visits", first_visit), 1.0),
                (("input_root_after",), ""),
                (("output_root_before",), ""),
                (("actual_interpreter",), []),
                (("exception",), {}),
            )
            self.assertEqual(len(changes), 32)
            for index, (path, value) in enumerate(changes):
                changed = copy.deepcopy(baseline)
                target = changed
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaises(ValueError, msg=str(path)):
                    validate_observation(changed)
                REFUSAL_OBSERVATIONS.append({"kind": "observer", "entry": entry,
                                             "label": str(index), "actual": changed, "refused": True})
            empty = json.loads(json.dumps(record_case(make_case("empty-strict/" + entry,
                                                entry, b"", 0, MASK64, b""))))
            validate_observation(empty)
            for field in ("stores", "loads"):
                for container in ({}, ""):
                    changed = copy.deepcopy(empty)
                    changed["actual_interpreter"][field] = container
                    with self.assertRaises(ValueError):
                        validate_observation(changed)
                    REFUSAL_OBSERVATIONS.append({"kind": "observer-empty", "entry": entry,
                                                 "field": field, "actual": changed, "refused": True})

    def test_16_full_linux_definitions_and_distinct_return_contracts(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(set(lock), {"commit", "definitions", "exact_source_notes", "files",
                                    "repository", "schema", "scope", "selected_functions"})
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(len(lock["files"]), 23)
        self.assertEqual(len(lock["definitions"]), 14)
        files = {row["upstream_path"]: row for row in lock["files"]}
        for definition in lock["definitions"]:
            text = (ROOT / files[definition["upstream_path"]]["local_path"]).read_text(encoding="ascii")
            self.assertEqual(text.count(definition["text"]), 1)
            self.assertEqual(text[:text.index(definition["text"])].count("\n") + 1, definition["first_line"])
            self.assertEqual(identity(definition["text"].encode("ascii")),
                             {key: definition[key] for key in ("bytes", "sha256", "git_blob")})
        for row in lock["files"]:
            self.assertEqual(set(row), {"bytes", "git_blob", "local_path", "mode", "sha256", "upstream_path"})
            self.assertEqual(identity((ROOT / row["local_path"]).read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
            self.assertEqual(row["mode"], 0o644)
        implementation = (ROOT / files["lib/bitmap.c"]["local_path"]).read_text(encoding="ascii")
        for spelling in ("bool __bitmap_and(", "bool __bitmap_andnot(",
                         "void __bitmap_or(", "void __bitmap_xor("):
            self.assertIn(spelling, implementation)
        self.assertIn("BITMAP_LAST_WORD_MASK(bits)", implementation)
        self.assertIn("BITS_TO_LONGS(bits)", implementation)
        generic = (ROOT / files["include/asm-generic/bitsperlong.h"]["local_path"]).read_text()
        self.assertIn("(nbits) <= BITS_PER_LONG && (nbits) > 0", generic)

    def test_17_complete_pin_identity_and_mode_refusals(self):
        original = author.PINS[0]
        self.assertEqual(identity(author.read_pin(original)),
                         {key: original[key] for key in ("bytes", "sha256", "git_blob")})
        for field, value in (("bytes", original["bytes"] + 1), ("sha256", "0" * 64),
                             ("git_blob", "0" * 40), ("mode", 0o600)):
            changed = dict(original)
            changed[field] = value
            with self.assertRaises(ValueError):
                author.read_pin(changed)
            REFUSAL_OBSERVATIONS.append({"kind": "pin", "field": field, "refused": True})
        self.assertEqual(author.PINS[0], original)

    def test_18_independent_word_branches_match_each_bit_model(self):
        left = bytes((37 * index + 19) % 256 for index in range(24))
        right = bytes((91 * index + 3) % 256 for index in range(24))
        initial = b"\xa5" * 27
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            unit, mask = width // 8, (1 << width) - 1
            for count in (1, width // 2, width, width + 1, 2 * width + 3):
                required = ((count + width - 1) // width) * unit
                wanted = bytearray(initial)
                for offset in range(0, required, unit):
                    a = int.from_bytes(left[offset:offset + unit], "little")
                    b = int.from_bytes(right[offset:offset + unit], "little")
                    value = (a & b if operation == "and" else
                             a | b if operation == "or" else
                             a ^ b if operation == "xor" else a & (mask - b))
                    if operation in ("and", "andnot") and offset + unit == required and count % width:
                        value &= (1 << (count % width)) - 1
                    wanted[offset:offset + unit] = value.to_bytes(unit, "little")
                expected_return = int(any(wanted[:required])) if operation in ("and", "andnot") else 0
                modeled = ref.expected(entry, left + right, count, 24, initial)
                self.assertEqual(modeled, {"return": expected_return,
                                          "output": bytes(wanted), "required_bytes": required})
                row = require_case(self, make_case("word-branch/%s/%d" % (entry, count),
                                   entry, left + right, count, 24, initial), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], expected_return)
                self.assertEqual(bytes.fromhex(row["output_root_after"])[32:59], bytes(wanted))

    def test_19_case_clones_preserve_full_raw_pair_and_carriers(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual(len(first), 4640)
        self.assertEqual(len(second), 4640)
        for left, right in zip(first, second):
            self.assertEqual(set(left), {"label", "entry", "arguments"})
            self.assertEqual(left, right)
            self.assertIs(type(left["arguments"]), tuple)
            self.assertEqual(len(left["arguments"]), 4)
            self.assertIs(type(left["arguments"][0]), bytes)
            self.assertIs(type(left["arguments"][3]), bytearray)
            self.assertIsNot(left["arguments"][3], right["arguments"][3])
            for value in left["arguments"][1:3]:
                self.assertIs(type(value), int)
                self.assertTrue(0 <= value <= MASK64)
        self.assertTrue(any(row["arguments"][1] > 0xffffffff for row in first))
        self.assertTrue(any(row["arguments"][2] > 0xffffffff for row in first))
        left = next(row for row in first if len(row["arguments"][3]) == 8)
        right = next(row for row in second if row["label"] == left["label"])
        before = bytes(right["arguments"][3])
        left["arguments"][3][0] ^= 255
        self.assertEqual(bytes(right["arguments"][3]), before)

    def test_20_exact_cost_formulas_and_short_fuel_no_stores(self):
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            for count in (0, 1, 7, 8, width, width + 1):
                row = require_case(self, make_case("cost/%s/%d" % (entry, count), entry,
                                   b"\x37" * 24 + b"\xc2" * 24, count, 24, b"\xa5" * 24),
                                   PROPERTY_OBSERVATIONS)
                required, actual = row["required_bytes"], row["actual_interpreter"]
                if required == 0:
                    instructions, blocks = 15, 4
                elif operation in ("and", "andnot"):
                    full, partial = count // 8, int(count % 8 != 0)
                    pad = required - full - partial
                    instructions = 59 + (12 if operation == "and" else 13) * full
                    instructions += (15 if operation == "and" else 16) * partial + 5 * pad
                    blocks = required + 13
                else:
                    instructions = 43 + (11 if operation == "or" else 13) * required
                    blocks = required + 10
                self.assertEqual(actual["instructions"], instructions)
                self.assertEqual(actual["blocks"], blocks)
                census = sum(visits * len(PROGRAM[entry]["blocks"][name.split(":", 1)[1]]["instructions"])
                             for name, visits in actual["block_visits"].items())
                self.assertEqual(census, instructions)
            output = bytearray(b"\xa5" * 8)
            before = bytes(output)
            with self.assertRaisesRegex(ValueError, "instruction fuel"):
                vm.run(PROGRAM, entry, b"\x3c" * 16, 1, 8, output, fuel=1)
            self.assertEqual(bytes(output), before)
            REFUSAL_OBSERVATIONS.append({"kind": "instruction-fuel", "entry": entry,
                                         "initial": before.hex(), "after": bytes(output).hex(),
                                         "refused": True})

def main():
    global OUTPUT, author, ref, cases, vm, SOURCE, PROGRAM
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    output = Path(args.output)
    if not output.is_absolute() or output.exists():
        raise ValueError("fresh absolute output required")
    if output != output.resolve():
        raise ValueError("canonical output path required")
    if output == ROOT or ROOT in output.parents:
        raise ValueError("source evidence must be outside the source root")
    output.mkdir(parents=True)
    OUTPUT = output
    previous_pycache_prefix = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
    author = importlib.import_module("author_linux_bitmap_binary_v1")
    ref = importlib.import_module("linux_bitmap_binary_v1_reference")
    cases = importlib.import_module("linux_bitmap_binary_v1_cases")
    vm = importlib.import_module("linux_bitmap_binary_v1_text")
    paths = author.source_paths()
    before = snapshot(paths)
    for row in before:
        destination = output / "sources" / row["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / row["path"]).read_bytes()
        if identity(data) != {key: row[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("snapshot byte identity")
        destination.write_bytes(data)
        destination.chmod(row["mode"])
    SOURCE = (ROOT / author.SOURCE).read_text(encoding="ascii")
    PROGRAM = vm.parse(SOURCE)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    streams = {}
    for name, rows in (
            ("corpus", CORPUS_OBSERVATIONS), ("goldens", GOLDEN_OBSERVATIONS),
            ("properties", PROPERTY_OBSERVATIONS), ("mutants", MUTANT_OBSERVATIONS),
            ("parser-refusals", PARSER_OBSERVATIONS),
            ("python-observer-pin-refusals", REFUSAL_OBSERVATIONS)):
        path = output / (name + ".jsonl")
        with path.open("w", encoding="ascii", newline="\n") as destination:
            for row in rows:
                destination.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        streams[name] = {"path": str(path), "rows": len(rows), **identity(path.read_bytes())}
    after = snapshot(paths)
    report = {
        "schema": "heptakernel.linux-bitmap-binary-v1-source-controls.v1",
        "status": "PASS" if result.wasSuccessful() and before == after else "FAIL",
        "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "source_read_scope": "Declared snapshots include documentary inputs; actual functional reads require the external audit record.",
        "counts": dict(vm.COUNTERS), "observation_streams": streams,
        "literal_vectors": len(literal_rows()), "semantic_mutants": len(MUTANT_OBSERVATIONS),
        "parser_refusals": len(PARSER_OBSERVATIONS), "alignment_offsets": list(range(8)),
        "corpus_cases": len(CORPUS_OBSERVATIONS),
        "corpus_per_entry": {entry: sum(row["entry"] == entry for row in CORPUS_OBSERVATIONS)
                             for entry in EXPORTS},
        "corpus_alignment_offset": 0,
        "all_left_bytes": list(range(256)),
        "right_byte_patterns": ["zero", "ones", "same", "complement"],
        "first_byte_offset_rule": "(left_value + pattern_index) % 8",
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192,
        "max_pair_bytes": 8192, "max_logical_bitmap_bytes": 4096, "max_bits": 32768,
        "right_offset_profile": "full raw u64",
        "wrapper_abi": [6, 1, 1, 7],
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent whole-buffer model only",
        "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
        "native_loads": 0, "native_calls": 0, "guest_executions": 0,
    }
    (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="ascii")
    print(json.dumps({"status": report["status"], "tests": result.testsRun,
                      "source_inputs": len(before), "corpus_rows": len(CORPUS_OBSERVATIONS)},
                     sort_keys=True))
    if report["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
