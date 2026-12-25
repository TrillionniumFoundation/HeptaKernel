#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure bounded generic bitmap shift source controls; no compiler, gate or native execution."""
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
EXPORTS = ("native_linux_bitmap_shift_left32_v1","native_linux_bitmap_shift_left64_v1","native_linux_bitmap_shift_right32_v1","native_linux_bitmap_shift_right64_v1",)
WIDTHS = (32, 64, 32, 64)
OPERATIONS = ("left", "left", "right", "right")
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_shift_v1"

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
    if type(rows) is not tuple or len(rows) != 128:
        raise ValueError("128 independent literal rows")
    for row in rows:
        if type(row) is not tuple or len(row) != 9:
            raise ValueError("complete literal shape")
        if any(type(row[index]) is not str for index in (0, 1, 2, 3, 7)):
            raise ValueError("literal exact text")
        if any(type(row[index]) is not int or not 0 <= row[index] <= MASK64 for index in (4, 5, 6)):
            raise ValueError("literal exact full-width carriers")
        if row[8] is not None and (type(row[8]) is not int or not 0 <= row[8] <= 4096):
            raise ValueError("optional complete byte extent")
    return rows


def make_case(label, entry, destination, shift, count, captured=b""):
    return {"label": label, "entry": entry,
            "arguments": (bytes(captured), bytearray(destination), shift, count)}


def record_case(case, *, program=None, offset=0):
    if type(offset) is not int or not 0 <= offset <= 7:
        raise ValueError("exact bounded allocation offset")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(arguments) is not tuple or len(arguments) != 4:
        raise ValueError("four complete typed arguments")
    captured, initial, shift, count = arguments
    if type(initial) is not bytearray or type(captured) is not bytes:
        raise TypeError("independent mutable destination and immutable source")
    if any(type(value) is not int or not 0 <= value <= MASK64 for value in (shift, count)):
        raise ValueError("exact raw u64 shift and nbits")
    before_output = bytes(initial)
    prefix = 32 + offset
    output_root = bytearray(b"\xc7" * prefix + before_output + b"\x59" * 32)
    output_before = bytes(output_root)
    output_view = memoryview(output_root)[prefix:prefix + len(before_output)]
    input_root = bytearray(b"\xa3" * prefix + captured + b"\x7d" * 32)
    input_before = bytes(input_root)
    input_view = memoryview(input_root)[prefix:prefix + len(captured)].toreadonly()
    expected = ref.expected(entry, captured, before_output, shift, count)
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry,
                        input_view, output_view, shift, count, trace=True)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    return {"case": label, "entry": entry, "raw_shift": shift, "raw_nbits": count,
            "offset": offset, "captured": captured.hex(), "output_before": before_output.hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected["return"],
            "required_bytes": expected["required_bytes"],
            "input_root_before": input_before.hex(), "input_root_after": bytes(input_root).hex(),
            "output_root_before": output_before.hex(), "output_root_after": bytes(output_root).hex(),
            "expected_output_root_after": wanted_root.hex(), "actual_interpreter": actual}


def memory_plan(entry, captured, initial, raw_shift, raw_count):
    operation, width = ref.ENTRIES[entry]
    shift, count = raw_shift & 0xffffffff, raw_count & 0xffffffff
    if len(initial) > 4096:
        return (), (), 6, 2
    if len(captured) > 4096:
        return (), (), 10, 3
    if count == 0:
        return (), (), 16, 4
    if count > 32768:
        return (), (), 19, 5
    words = (count + width - 1) // width
    n = words * (width // 8)
    if len(initial) < n:
        return (), (), 30, 6
    if len(captured) < n:
        return (), (), 34, 7
    if shift // width > words:
        return (), (), 38, 8
    off = shift // 8
    if operation == "left":
        if shift >= n * 8:
            return (), tuple(range(n)), 47 + 4 * n, n + 10
        copied = n - off
        return tuple(range(copied)), tuple(range(n)), 56 + 11 * copied + 4 * off, n + 10
    if shift >= count:
        return (), tuple(range(n)), 45 + 4 * n, n + 10
    valid = (count + 7) // 8
    copied = valid - off
    return (tuple(range(valid - 1, off - 1, -1)),
            tuple(range(copied - 1, -1, -1)) + tuple(range(copied, n)),
            71 + 12 * copied + 4 * (n - copied), n + 12)


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "raw_shift", "raw_nbits", "offset", "captured", "output_before",
        "return_u64", "exception", "expected_return_u64", "required_bytes",
        "input_root_before", "input_root_after", "output_root_before", "output_root_after",
        "expected_output_root_after", "actual_interpreter"}, "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact label and known entry")
    need(all(type(row[field]) is int and 0 <= row[field] <= MASK64
             for field in ("raw_shift", "raw_nbits")), "both raw carriers reject bool and float")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact allocation offset")
    decoded = {}
    for field in ("captured", "output_before", "input_root_before", "input_root_after",
                  "output_root_before", "output_root_after", "expected_output_root_after"):
        need(type(row[field]) is str, "exact hex string")
        try:
            decoded[field] = bytes.fromhex(row[field])
        except ValueError as error:
            raise ValueError("complete canonical hex") from error
        need(decoded[field].hex() == row[field], "canonical complete hex")
    args = (decoded["captured"], decoded["output_before"], row["raw_shift"], row["raw_nbits"])
    expected = ref.expected(row["entry"], *args)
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
    need(decoded["input_root_before"] == b"\xa3" * prefix + decoded["captured"] + b"\x7d" * 32,
         "complete original source allocation")
    need(decoded["input_root_after"] == decoded["input_root_before"], "entire source unchanged")
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    need(decoded["output_root_after"] == wanted_root == decoded["expected_output_root_after"],
         "complete output allocation including both guards")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpreter returned")
    need(set(actual) == {"return", "instructions", "blocks", "loads", "stores",
                         "block_visits", "active_frames_max"}, "complete interpreter schema")
    need(type(actual["return"]) is int and actual["return"] == expected["return"], "typed VM return")
    need(type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1,
         "one call-free frame")
    load_indices, store_indices, instructions, blocks = memory_plan(row["entry"], *args)
    need(type(actual["instructions"]) is int and actual["instructions"] == instructions <= 65536 and
         type(actual["blocks"]) is int and actual["blocks"] == blocks <= 8192,
         "exact branch and byte-event costs within unchanged budgets")
    visits = actual["block_visits"]
    need(type(visits) is dict and visits, "nonempty block census")
    need(all(type(key) is str and key.startswith(row["entry"] + ":") and
             key.split(":", 1)[1] in PROGRAM[row["entry"]]["blocks"] and
             type(value) is int and value > 0 for key, value in visits.items()), "typed block visits")
    need(sum(visits.values()) == actual["blocks"], "full block census")
    need(sum(len(PROGRAM[row["entry"]]["blocks"][key.split(":", 1)[1]]["instructions"]) * value
             for key, value in visits.items()) == actual["instructions"], "complete source IR census")
    stores, loads = actual["stores"], actual["loads"]
    need(type(stores) is list and type(loads) is list, "exact memory-event containers")
    need(len(stores) == len(store_indices) and len(loads) == len(load_indices), "complete event counts")
    for index, event in zip(store_indices, stores):
        need(type(event) in (tuple, list) and len(event) == 2 and
             all(type(value) is int for value in event), "typed store fields")
        need(event[0] == index and event[1] == expected["output"][index],
             "exact ordered full-extent output stores")
    for index, event in zip(load_indices, loads):
        need(type(event) in (tuple, list) and len(event) == 3 and
             type(event[0]) is str and event[0] == row["entry"] and
             type(event[1]) is int and type(event[2]) is int, "typed load fields")
        need(event[1] == index and event[2] == decoded["captured"][index],
             "exact ordered captured input loads")
    if expected["return"]:
        need(decoded["output_root_before"] == decoded["output_root_after"],
             "rejection does not partly write the output")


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
    ("32/left/nbits-low32", "native_linux_bitmap_shift_left32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 4294967297, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/shift-zero", "native_linux_bitmap_shift_left32_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = int.sub.wrap(no_shift,no_shift)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 33, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/destination-cap", "native_linux_bitmap_shift_left32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "a5", 0, 0, ""),
    ("32/left/source-cap", "native_linux_bitmap_shift_left32_v1", "cs_cap:usize = const() {\"value\":4096}", "cs_cap:usize = const() {\"value\":0}", "", 0, 0, "03"),
    ("32/left/bounded-count", "native_linux_bitmap_shift_left32_v1", "bo_cap:u64 = const() {\"value\":32768}", "bo_cap:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/destination-exact-extent", "native_linux_bitmap_shift_left32_v1", "ex_ok:bool = compare.ge(ex_len64,ex_required)", "ex_ok:bool = compare.gt(ex_len64,ex_required)", "a5a5a5a5", 0, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/source-exact-extent", "native_linux_bitmap_shift_left32_v1", "se_ok:bool = compare.ge(se_len64,se_required)", "se_ok:bool = compare.gt(se_len64,se_required)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 32, "e7e7e7e7"),
    ("32/left/word-rounding", "native_linux_bitmap_shift_left32_v1", "ex_word_log:u64 = const() {\"value\":5}", "ex_word_log:u64 = const() {\"value\":6}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 33, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/byte-extent", "native_linux_bitmap_shift_left32_v1", "ex_byte_log:u64 = const() {\"value\":2}", "ex_byte_log:u64 = const() {\"value\":3}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/off-equal-lim", "native_linux_bitmap_shift_left32_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.lt(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 32, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/off-greater-lim", "native_linux_bitmap_shift_left32_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.ge(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 64, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/success-status", "native_linux_bitmap_shift_left32_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "", 0, 0, ""),
    ("32/left/failure-status", "native_linux_bitmap_shift_left32_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":0}", "", 0, 1, ""),
    ("32/left/zero-count", "native_linux_bitmap_shift_left32_v1", "branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)", "branch no_empty invalid() bound(no_s,no_d,no_sh,no_nbits)", "", 0, 0, ""),
    ("32/left/bit-remainder", "native_linux_bitmap_shift_left32_v1", "ls_seven:u64 = const() {\"value\":7}", "ls_seven:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/byte-offset", "native_linux_bitmap_shift_left32_v1", "ls_three:u64 = const() {\"value\":3}", "ls_three:u64 = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 8, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/carry-distance", "native_linux_bitmap_shift_left32_v1", "ls_eight:u64 = const() {\"value\":8}", "ls_eight:u64 = const() {\"value\":7}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "8000000000000000000000000000000000000000000000000000000000000000"),
    ("32/left/initial-carry", "native_linux_bitmap_shift_left32_v1", "ls_prev:u64 = const() {\"value\":0}", "ls_prev:u64 = const() {\"value\":255}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "0000000000000000000000000000000000000000000000000000000000000000"),
    ("32/left/lower-direction", "native_linux_bitmap_shift_left32_v1", "lc_lower:u64 = int.shl.checked(lc_wide,lc_rem)", "lc_lower:u64 = int.shr.checked(lc_wide,lc_rem)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "0300000000000000000000000000000000000000000000000000000000000000"),
    ("32/left/carry-direction", "native_linux_bitmap_shift_left32_v1", "lc_carry:u64 = int.shr.checked(lc_prev,lc_back)", "lc_carry:u64 = int.shl.checked(lc_prev,lc_back)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "8000000000000000000000000000000000000000000000000000000000000000"),
    ("32/left/carry-combine", "native_linux_bitmap_shift_left32_v1", "lc_combined:u64 = bit.or(lc_lower,lc_carry)", "lc_combined:u64 = bit.and(lc_lower,lc_carry)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/carry-propagation", "native_linux_bitmap_shift_left32_v1", "branch lc_more left_copy(lc_s,lc_d,lc_snext,lc_dnext,lc_limit,lc_one,lc_rem,lc_back,lc_wide) success()", "branch lc_more left_copy(lc_s,lc_d,lc_snext,lc_dnext,lc_limit,lc_one,lc_rem,lc_back,lc_prev) success()", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "8000000000000000000000000000000000000000000000000000000000000000"),
    ("32/left/zero-prefix", "native_linux_bitmap_shift_left32_v1", "ls_bytezero:u8 = const() {\"value\":0}", "ls_bytezero:u8 = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 8, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/left/last-store-loop", "native_linux_bitmap_shift_left32_v1", "lc_more:bool = compare.lt(lc_dnext,lc_limit)", "lc_more:bool = compare.gt(lc_dnext,lc_limit)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/nbits-low32", "native_linux_bitmap_shift_left64_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 4294967297, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/shift-zero", "native_linux_bitmap_shift_left64_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = int.sub.wrap(no_shift,no_shift)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 65, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/destination-cap", "native_linux_bitmap_shift_left64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "a5", 0, 0, ""),
    ("64/left/source-cap", "native_linux_bitmap_shift_left64_v1", "cs_cap:usize = const() {\"value\":4096}", "cs_cap:usize = const() {\"value\":0}", "", 0, 0, "03"),
    ("64/left/bounded-count", "native_linux_bitmap_shift_left64_v1", "bo_cap:u64 = const() {\"value\":32768}", "bo_cap:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/destination-exact-extent", "native_linux_bitmap_shift_left64_v1", "ex_ok:bool = compare.ge(ex_len64,ex_required)", "ex_ok:bool = compare.gt(ex_len64,ex_required)", "a5a5a5a5a5a5a5a5", 0, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/source-exact-extent", "native_linux_bitmap_shift_left64_v1", "se_ok:bool = compare.ge(se_len64,se_required)", "se_ok:bool = compare.gt(se_len64,se_required)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 64, "e7e7e7e7e7e7e7e7"),
    ("64/left/word-rounding", "native_linux_bitmap_shift_left64_v1", "ex_word_log:u64 = const() {\"value\":6}", "ex_word_log:u64 = const() {\"value\":5}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 65, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/byte-extent", "native_linux_bitmap_shift_left64_v1", "ex_byte_log:u64 = const() {\"value\":3}", "ex_byte_log:u64 = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/off-equal-lim", "native_linux_bitmap_shift_left64_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.lt(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 64, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/off-greater-lim", "native_linux_bitmap_shift_left64_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.ge(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 128, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/success-status", "native_linux_bitmap_shift_left64_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "", 0, 0, ""),
    ("64/left/failure-status", "native_linux_bitmap_shift_left64_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":0}", "", 0, 1, ""),
    ("64/left/zero-count", "native_linux_bitmap_shift_left64_v1", "branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)", "branch no_empty invalid() bound(no_s,no_d,no_sh,no_nbits)", "", 0, 0, ""),
    ("64/left/bit-remainder", "native_linux_bitmap_shift_left64_v1", "ls_seven:u64 = const() {\"value\":7}", "ls_seven:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/byte-offset", "native_linux_bitmap_shift_left64_v1", "ls_three:u64 = const() {\"value\":3}", "ls_three:u64 = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 8, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/carry-distance", "native_linux_bitmap_shift_left64_v1", "ls_eight:u64 = const() {\"value\":8}", "ls_eight:u64 = const() {\"value\":7}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "8000000000000000000000000000000000000000000000000000000000000000"),
    ("64/left/initial-carry", "native_linux_bitmap_shift_left64_v1", "ls_prev:u64 = const() {\"value\":0}", "ls_prev:u64 = const() {\"value\":255}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "0000000000000000000000000000000000000000000000000000000000000000"),
    ("64/left/lower-direction", "native_linux_bitmap_shift_left64_v1", "lc_lower:u64 = int.shl.checked(lc_wide,lc_rem)", "lc_lower:u64 = int.shr.checked(lc_wide,lc_rem)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "0300000000000000000000000000000000000000000000000000000000000000"),
    ("64/left/carry-direction", "native_linux_bitmap_shift_left64_v1", "lc_carry:u64 = int.shr.checked(lc_prev,lc_back)", "lc_carry:u64 = int.shl.checked(lc_prev,lc_back)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "8000000000000000000000000000000000000000000000000000000000000000"),
    ("64/left/carry-combine", "native_linux_bitmap_shift_left64_v1", "lc_combined:u64 = bit.or(lc_lower,lc_carry)", "lc_combined:u64 = bit.and(lc_lower,lc_carry)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/carry-propagation", "native_linux_bitmap_shift_left64_v1", "branch lc_more left_copy(lc_s,lc_d,lc_snext,lc_dnext,lc_limit,lc_one,lc_rem,lc_back,lc_wide) success()", "branch lc_more left_copy(lc_s,lc_d,lc_snext,lc_dnext,lc_limit,lc_one,lc_rem,lc_back,lc_prev) success()", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "8000000000000000000000000000000000000000000000000000000000000000"),
    ("64/left/zero-prefix", "native_linux_bitmap_shift_left64_v1", "ls_bytezero:u8 = const() {\"value\":0}", "ls_bytezero:u8 = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 8, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/left/last-store-loop", "native_linux_bitmap_shift_left64_v1", "lc_more:bool = compare.lt(lc_dnext,lc_limit)", "lc_more:bool = compare.gt(lc_dnext,lc_limit)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/nbits-low32", "native_linux_bitmap_shift_right32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 4294967297, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/shift-zero", "native_linux_bitmap_shift_right32_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = int.sub.wrap(no_shift,no_shift)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 33, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/destination-cap", "native_linux_bitmap_shift_right32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "a5", 0, 0, ""),
    ("32/right/source-cap", "native_linux_bitmap_shift_right32_v1", "cs_cap:usize = const() {\"value\":4096}", "cs_cap:usize = const() {\"value\":0}", "", 0, 0, "03"),
    ("32/right/bounded-count", "native_linux_bitmap_shift_right32_v1", "bo_cap:u64 = const() {\"value\":32768}", "bo_cap:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/destination-exact-extent", "native_linux_bitmap_shift_right32_v1", "ex_ok:bool = compare.ge(ex_len64,ex_required)", "ex_ok:bool = compare.gt(ex_len64,ex_required)", "a5a5a5a5", 0, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/source-exact-extent", "native_linux_bitmap_shift_right32_v1", "se_ok:bool = compare.ge(se_len64,se_required)", "se_ok:bool = compare.gt(se_len64,se_required)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 32, "e7e7e7e7"),
    ("32/right/word-rounding", "native_linux_bitmap_shift_right32_v1", "ex_word_log:u64 = const() {\"value\":5}", "ex_word_log:u64 = const() {\"value\":6}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 33, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/byte-extent", "native_linux_bitmap_shift_right32_v1", "ex_byte_log:u64 = const() {\"value\":2}", "ex_byte_log:u64 = const() {\"value\":3}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/off-equal-lim", "native_linux_bitmap_shift_right32_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.lt(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 32, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/off-greater-lim", "native_linux_bitmap_shift_right32_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.ge(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 64, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/success-status", "native_linux_bitmap_shift_right32_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "", 0, 0, ""),
    ("32/right/failure-status", "native_linux_bitmap_shift_right32_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":0}", "", 0, 1, ""),
    ("32/right/zero-count", "native_linux_bitmap_shift_right32_v1", "branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)", "branch no_empty invalid() bound(no_s,no_d,no_sh,no_nbits)", "", 0, 0, ""),
    ("32/right/bit-remainder", "native_linux_bitmap_shift_right32_v1", "rs_seven:u64 = const() {\"value\":7}", "rs_seven:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/byte-offset", "native_linux_bitmap_shift_right32_v1", "rs_three:u64 = const() {\"value\":3}", "rs_three:u64 = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 8, 32, "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7"),
    ("32/right/source-tail-mask", "native_linux_bitmap_shift_right32_v1", "rm_firstmask:u64 = int.shr.checked(rm_fullmask,rm_pad)", "rm_firstmask:u64 = bit.or(rm_fullmask,rm_pad)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "8080808080808080808080808080808080808080808080808080808080808080"),
    ("32/right/only-final-source-mask", "native_linux_bitmap_shift_right32_v1", "branch rc_more right_copy(rc_s,rc_d,rc_snext,rc_dnext,rc_fill,rc_limit,rc_one,rc_zero,rc_rem,rc_back,rc_masked,rc_fullmask,rc_fullmask) right_tail(rc_d,rc_fill,rc_limit,rc_one)", "branch rc_more right_copy(rc_s,rc_d,rc_snext,rc_dnext,rc_fill,rc_limit,rc_one,rc_zero,rc_rem,rc_back,rc_masked,rc_mask,rc_fullmask) right_tail(rc_d,rc_fill,rc_limit,rc_one)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 33, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    ("32/right/initial-carry", "native_linux_bitmap_shift_right32_v1", "rm_prev:u64 = const() {\"value\":0}", "rm_prev:u64 = const() {\"value\":255}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "0000000000000000000000000000000000000000000000000000000000000000"),
    ("32/right/lower-direction", "native_linux_bitmap_shift_right32_v1", "rc_lower:u64 = int.shr.checked(rc_masked,rc_rem)", "rc_lower:u64 = int.shl.checked(rc_masked,rc_rem)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "0300000000000000000000000000000000000000000000000000000000000000"),
    ("32/right/carry-direction", "native_linux_bitmap_shift_right32_v1", "rc_carry:u64 = int.shl.checked(rc_prev,rc_back)", "rc_carry:u64 = int.shr.checked(rc_prev,rc_back)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "0001000000000000000000000000000000000000000000000000000000000000"),
    ("32/right/carry-combine", "native_linux_bitmap_shift_right32_v1", "rc_combined:u64 = bit.or(rc_lower,rc_carry)", "rc_combined:u64 = bit.and(rc_lower,rc_carry)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/last-store-loop", "native_linux_bitmap_shift_right32_v1", "rc_more:bool = compare.ne(rc_dst,rc_zero)", "rc_more:bool = compare.eq(rc_dst,rc_zero)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 32, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/right/zero-tail", "native_linux_bitmap_shift_right32_v1", "rt_zero:u8 = const() {\"value\":0}", "rt_zero:u8 = const() {\"value\":255}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "0100000000000000000000000000000000000000000000000000000000000000"),
    ("64/right/nbits-low32", "native_linux_bitmap_shift_right64_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 4294967297, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/shift-zero", "native_linux_bitmap_shift_right64_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = int.sub.wrap(no_shift,no_shift)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 65, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/destination-cap", "native_linux_bitmap_shift_right64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "a5", 0, 0, ""),
    ("64/right/source-cap", "native_linux_bitmap_shift_right64_v1", "cs_cap:usize = const() {\"value\":4096}", "cs_cap:usize = const() {\"value\":0}", "", 0, 0, "03"),
    ("64/right/bounded-count", "native_linux_bitmap_shift_right64_v1", "bo_cap:u64 = const() {\"value\":32768}", "bo_cap:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/destination-exact-extent", "native_linux_bitmap_shift_right64_v1", "ex_ok:bool = compare.ge(ex_len64,ex_required)", "ex_ok:bool = compare.gt(ex_len64,ex_required)", "a5a5a5a5a5a5a5a5", 0, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/source-exact-extent", "native_linux_bitmap_shift_right64_v1", "se_ok:bool = compare.ge(se_len64,se_required)", "se_ok:bool = compare.gt(se_len64,se_required)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 64, "e7e7e7e7e7e7e7e7"),
    ("64/right/word-rounding", "native_linux_bitmap_shift_right64_v1", "ex_word_log:u64 = const() {\"value\":6}", "ex_word_log:u64 = const() {\"value\":5}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 65, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/byte-extent", "native_linux_bitmap_shift_right64_v1", "ex_byte_log:u64 = const() {\"value\":3}", "ex_byte_log:u64 = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/off-equal-lim", "native_linux_bitmap_shift_right64_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.lt(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 64, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/off-greater-lim", "native_linux_bitmap_shift_right64_v1", "sb_ok:bool = compare.le(sb_off,sb_words)", "sb_ok:bool = compare.ge(sb_off,sb_words)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 128, 1, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/success-status", "native_linux_bitmap_shift_right64_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "", 0, 0, ""),
    ("64/right/failure-status", "native_linux_bitmap_shift_right64_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":0}", "", 0, 1, ""),
    ("64/right/zero-count", "native_linux_bitmap_shift_right64_v1", "branch no_empty success() bound(no_s,no_d,no_sh,no_nbits)", "branch no_empty invalid() bound(no_s,no_d,no_sh,no_nbits)", "", 0, 0, ""),
    ("64/right/bit-remainder", "native_linux_bitmap_shift_right64_v1", "rs_seven:u64 = const() {\"value\":7}", "rs_seven:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/byte-offset", "native_linux_bitmap_shift_right64_v1", "rs_three:u64 = const() {\"value\":3}", "rs_three:u64 = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 8, 64, "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7"),
    ("64/right/source-tail-mask", "native_linux_bitmap_shift_right64_v1", "rm_firstmask:u64 = int.shr.checked(rm_fullmask,rm_pad)", "rm_firstmask:u64 = bit.or(rm_fullmask,rm_pad)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "8080808080808080808080808080808080808080808080808080808080808080"),
    ("64/right/only-final-source-mask", "native_linux_bitmap_shift_right64_v1", "branch rc_more right_copy(rc_s,rc_d,rc_snext,rc_dnext,rc_fill,rc_limit,rc_one,rc_zero,rc_rem,rc_back,rc_masked,rc_fullmask,rc_fullmask) right_tail(rc_d,rc_fill,rc_limit,rc_one)", "branch rc_more right_copy(rc_s,rc_d,rc_snext,rc_dnext,rc_fill,rc_limit,rc_one,rc_zero,rc_rem,rc_back,rc_masked,rc_mask,rc_fullmask) right_tail(rc_d,rc_fill,rc_limit,rc_one)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 65, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    ("64/right/initial-carry", "native_linux_bitmap_shift_right64_v1", "rm_prev:u64 = const() {\"value\":0}", "rm_prev:u64 = const() {\"value\":255}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "0000000000000000000000000000000000000000000000000000000000000000"),
    ("64/right/lower-direction", "native_linux_bitmap_shift_right64_v1", "rc_lower:u64 = int.shr.checked(rc_masked,rc_rem)", "rc_lower:u64 = int.shl.checked(rc_masked,rc_rem)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "0300000000000000000000000000000000000000000000000000000000000000"),
    ("64/right/carry-direction", "native_linux_bitmap_shift_right64_v1", "rc_carry:u64 = int.shl.checked(rc_prev,rc_back)", "rc_carry:u64 = int.shr.checked(rc_prev,rc_back)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "0001000000000000000000000000000000000000000000000000000000000000"),
    ("64/right/carry-combine", "native_linux_bitmap_shift_right64_v1", "rc_combined:u64 = bit.or(rc_lower,rc_carry)", "rc_combined:u64 = bit.and(rc_lower,rc_carry)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/last-store-loop", "native_linux_bitmap_shift_right64_v1", "rc_more:bool = compare.ne(rc_dst,rc_zero)", "rc_more:bool = compare.eq(rc_dst,rc_zero)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 64, "038001e73c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/right/zero-tail", "native_linux_bitmap_shift_right64_v1", "rt_zero:u8 = const() {\"value\":0}", "rt_zero:u8 = const() {\"value\":255}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, 1, "0100000000000000000000000000000000000000000000000000000000000000"),
)

PARSER_REFUSALS = (
    ("32/left/readonly-signature", "native_linux_bitmap_shift_left32_v1", "fn native_linux_bitmap_shift_left32_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)", "fn native_linux_bitmap_shift_left32_v1(captured:mutbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)"),
    ("32/left/missing-read", "native_linux_bitmap_shift_left32_v1", "effects(read,write,trap)", "effects(write,trap)"),
    ("32/left/missing-write", "native_linux_bitmap_shift_left32_v1", "effects(read,write,trap)", "effects(read,trap)"),
    ("32/left/missing-trap", "native_linux_bitmap_shift_left32_v1", "effects(read,write,trap)", "effects(read,write)"),
    ("32/left/bool-constant", "native_linux_bitmap_shift_left32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":true}"),
    ("32/left/overflow-constant", "native_linux_bitmap_shift_left32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":18446744073709551616}"),
    ("32/left/duplicate-SSA", "native_linux_bitmap_shift_left32_v1", "st_ok:bool = compare.le(st_len,st_cap)", "st_len:bool = compare.le(st_len,st_cap)"),
    ("32/left/unknown-edge", "native_linux_bitmap_shift_left32_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok missing(captured,destination,raw_shift,raw_nbits) invalid()"),
    ("32/left/wrong-edge-type", "native_linux_bitmap_shift_left32_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok capture_source(destination,captured,raw_shift,raw_nbits) invalid()"),
    ("32/left/store-index-type", "native_linux_bitmap_shift_left32_v1", "_ = buffer.store(zf_d,zf_at,zf_byte)", "_ = buffer.store(zf_d,zf_byte,zf_at)"),
    ("32/left/undefined-scalar", "native_linux_bitmap_shift_left32_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = bit.and(undefined_word,no_mask)"),
    ("32/left/mutable-load", "native_linux_bitmap_shift_left32_v1", "lc_byte:u8 = buffer.load(lc_s,lc_src)", "lc_byte:u8 = buffer.load(lc_d,lc_src)"),
    ("64/left/readonly-signature", "native_linux_bitmap_shift_left64_v1", "fn native_linux_bitmap_shift_left64_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)", "fn native_linux_bitmap_shift_left64_v1(captured:mutbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)"),
    ("64/left/missing-read", "native_linux_bitmap_shift_left64_v1", "effects(read,write,trap)", "effects(write,trap)"),
    ("64/left/missing-write", "native_linux_bitmap_shift_left64_v1", "effects(read,write,trap)", "effects(read,trap)"),
    ("64/left/missing-trap", "native_linux_bitmap_shift_left64_v1", "effects(read,write,trap)", "effects(read,write)"),
    ("64/left/bool-constant", "native_linux_bitmap_shift_left64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":true}"),
    ("64/left/overflow-constant", "native_linux_bitmap_shift_left64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":18446744073709551616}"),
    ("64/left/duplicate-SSA", "native_linux_bitmap_shift_left64_v1", "st_ok:bool = compare.le(st_len,st_cap)", "st_len:bool = compare.le(st_len,st_cap)"),
    ("64/left/unknown-edge", "native_linux_bitmap_shift_left64_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok missing(captured,destination,raw_shift,raw_nbits) invalid()"),
    ("64/left/wrong-edge-type", "native_linux_bitmap_shift_left64_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok capture_source(destination,captured,raw_shift,raw_nbits) invalid()"),
    ("64/left/store-index-type", "native_linux_bitmap_shift_left64_v1", "_ = buffer.store(zf_d,zf_at,zf_byte)", "_ = buffer.store(zf_d,zf_byte,zf_at)"),
    ("64/left/undefined-scalar", "native_linux_bitmap_shift_left64_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = bit.and(undefined_word,no_mask)"),
    ("64/left/mutable-load", "native_linux_bitmap_shift_left64_v1", "lc_byte:u8 = buffer.load(lc_s,lc_src)", "lc_byte:u8 = buffer.load(lc_d,lc_src)"),
    ("32/right/readonly-signature", "native_linux_bitmap_shift_right32_v1", "fn native_linux_bitmap_shift_right32_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)", "fn native_linux_bitmap_shift_right32_v1(captured:mutbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)"),
    ("32/right/missing-read", "native_linux_bitmap_shift_right32_v1", "effects(read,write,trap)", "effects(write,trap)"),
    ("32/right/missing-write", "native_linux_bitmap_shift_right32_v1", "effects(read,write,trap)", "effects(read,trap)"),
    ("32/right/missing-trap", "native_linux_bitmap_shift_right32_v1", "effects(read,write,trap)", "effects(read,write)"),
    ("32/right/bool-constant", "native_linux_bitmap_shift_right32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":true}"),
    ("32/right/overflow-constant", "native_linux_bitmap_shift_right32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":18446744073709551616}"),
    ("32/right/duplicate-SSA", "native_linux_bitmap_shift_right32_v1", "st_ok:bool = compare.le(st_len,st_cap)", "st_len:bool = compare.le(st_len,st_cap)"),
    ("32/right/unknown-edge", "native_linux_bitmap_shift_right32_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok missing(captured,destination,raw_shift,raw_nbits) invalid()"),
    ("32/right/wrong-edge-type", "native_linux_bitmap_shift_right32_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok capture_source(destination,captured,raw_shift,raw_nbits) invalid()"),
    ("32/right/store-index-type", "native_linux_bitmap_shift_right32_v1", "_ = buffer.store(zf_d,zf_at,zf_byte)", "_ = buffer.store(zf_d,zf_byte,zf_at)"),
    ("32/right/undefined-scalar", "native_linux_bitmap_shift_right32_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = bit.and(undefined_word,no_mask)"),
    ("32/right/mutable-load", "native_linux_bitmap_shift_right32_v1", "rc_byte:u8 = buffer.load(rc_s,rc_src)", "rc_byte:u8 = buffer.load(rc_d,rc_src)"),
    ("64/right/readonly-signature", "native_linux_bitmap_shift_right64_v1", "fn native_linux_bitmap_shift_right64_v1(captured:readbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)", "fn native_linux_bitmap_shift_right64_v1(captured:mutbuf,destination:mutbuf,raw_shift:u64,raw_nbits:u64)"),
    ("64/right/missing-read", "native_linux_bitmap_shift_right64_v1", "effects(read,write,trap)", "effects(write,trap)"),
    ("64/right/missing-write", "native_linux_bitmap_shift_right64_v1", "effects(read,write,trap)", "effects(read,trap)"),
    ("64/right/missing-trap", "native_linux_bitmap_shift_right64_v1", "effects(read,write,trap)", "effects(read,write)"),
    ("64/right/bool-constant", "native_linux_bitmap_shift_right64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":true}"),
    ("64/right/overflow-constant", "native_linux_bitmap_shift_right64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":18446744073709551616}"),
    ("64/right/duplicate-SSA", "native_linux_bitmap_shift_right64_v1", "st_ok:bool = compare.le(st_len,st_cap)", "st_len:bool = compare.le(st_len,st_cap)"),
    ("64/right/unknown-edge", "native_linux_bitmap_shift_right64_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok missing(captured,destination,raw_shift,raw_nbits) invalid()"),
    ("64/right/wrong-edge-type", "native_linux_bitmap_shift_right64_v1", "branch st_ok capture_source(captured,destination,raw_shift,raw_nbits) invalid()", "branch st_ok capture_source(destination,captured,raw_shift,raw_nbits) invalid()"),
    ("64/right/store-index-type", "native_linux_bitmap_shift_right64_v1", "_ = buffer.store(zf_d,zf_at,zf_byte)", "_ = buffer.store(zf_d,zf_byte,zf_at)"),
    ("64/right/undefined-scalar", "native_linux_bitmap_shift_right64_v1", "no_sh:u64 = bit.and(no_shift,no_mask)", "no_sh:u64 = bit.and(undefined_word,no_mask)"),
    ("64/right/mutable-load", "native_linux_bitmap_shift_right64_v1", "rc_byte:u8 = buffer.load(rc_s,rc_src)", "rc_byte:u8 = buffer.load(rc_d,rc_src)"),
)

class Controls(unittest.TestCase):
    def test_01_complete_hia_scope_and_function_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 4, "blocks": 62, "instructions": 352})
        self.assertTrue(report["function_wide_ssa_unique"])
        self.assertEqual(tuple(PROGRAM), EXPORTS)
        self.assertEqual(tuple(author.EXPORTS), EXPORTS)
        self.assertEqual(len(author.PINS), 34)
        self.assertEqual(len(author.source_paths()), 52)
        for function in PROGRAM.values():
            self.assertLessEqual(len(function["blocks"]), 32)
            self.assertLessEqual(max(len(block["instructions"]) for block in function["blocks"].values()), 16)
            self.assertEqual(tuple(kind for _, kind in function["parameters"]),
                             ("readbuf", "mutbuf", "u64", "u64"))
            self.assertEqual(function["effects"], ("read", "write", "trap"))

    def test_02_complete_parent_lineage_and_preserved_helpers(self):
        for proof, parent, current, count in (
            ("hia-whole-inverse.json", "hia-parent.hepta.txt", author.SOURCE, 4),
            ("typed-whole-inverse.json", "typed-parent.py.txt", "tests/linux_bitmap_shift_v1_text.py", 4),
            ("reference-whole-inverse.json", "reference-parent.py.txt", "tests/linux_bitmap_shift_v1_reference.py", 3),
            ("cases-whole-inverse.json", "cases-parent.py.txt", "tests/linux_bitmap_shift_v1_cases.py", 2),
            ("author-whole-inverse.json", "author-parent.py.txt", "tools/author_linux_bitmap_shift_v1.py", 2),
            ("controls-whole-inverse.json", "controls-parent.py.txt", "tests/test_linux_bitmap_shift_v1.py", 8),
            ("abi-whole-inverse.json", "abi-parent.json.txt", author.ABI, 1),
            ("lock-whole-inverse.json", "lock-parent.json.txt", author.LINUX_LOCK, 1),
            ("doc-whole-inverse.json", "doc-parent.md.txt", "docs/native-linux-bitmap-shift-v1.md", 1),
        ):
            self.assertEqual(full_inverse(self, proof, parent, current), count)

        def segment(text, name):
            tree = ast.parse(text)
            node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
            return ast.get_source_segment(text, node)

        for parent_path, current_path, names in (
            ("typed-parent.py.txt", "tests/linux_bitmap_shift_v1_text.py",
             ("require", "annotation", "parameters", "arguments", "checked_value", "run")),
            ("controls-parent.py.txt", "tests/test_linux_bitmap_shift_v1.py",
             ("identity", "snapshot", "replace_once", "scoped_replace", "require_case", "full_inverse")),
            ("author-parent.py.txt", "tools/author_linux_bitmap_shift_v1.py",
             ("require", "identity", "read_pin", "source_paths", "derive_source", "abi_contract", "check", "main")),
            ("reference-parent.py.txt", "tests/linux_bitmap_shift_v1_reference.py",
             ("raw_word", "byte_view")),
            ("cases-parent.py.txt", "tests/linux_bitmap_shift_v1_cases.py", ("patterned",)),
        ):
            old = (FIXTURES / parent_path).read_text(encoding="ascii")
            new = (ROOT / current_path).read_text(encoding="ascii")
            for name in names:
                self.assertEqual(segment(old, name), segment(new, name))

    def test_03_original_corpus_and_raw_carriers(self):
        labels = set()
        for case in cases.selected_cases():
            self.assertNotIn(case["label"], labels)
            labels.add(case["label"])
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 6752)
        self.assertEqual({entry: sum(row["entry"] == entry for row in CORPUS_OBSERVATIONS)
                          for entry in EXPORTS}, {entry: 1688 for entry in EXPORTS})
        self.assertTrue(any(row["raw_shift"] > 0xffffffff for row in CORPUS_OBSERVATIONS))
        self.assertTrue(any(row["raw_nbits"] > 0xffffffff for row in CORPUS_OBSERVATIONS))

    def test_04_independent_literal_goldens_all_alignments(self):
        rows = literal_rows()
        self.assertEqual(len({(row[0], row[1]) for row in rows}), 128)
        for label, entry, captured, initial, shift, count, status, output, required in rows:
            for offset in range(8):
                row = require_case(self, make_case(label, entry, bytes.fromhex(initial), shift, count,
                                                  bytes.fromhex(captured)), GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], status)
                self.assertEqual(row["required_bytes"], required)
                self.assertEqual(row["output_root_after"], (b"\xc7" * (32 + offset) +
                                 bytes.fromhex(output) + b"\x59" * 32).hex())
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_05_all_first_bytes_eight_offsets(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for value in range(256):
                for offset in range(8):
                    captured = bytes((value,)) + b"\x81" * (unit + 2)
                    shift = (value + offset) % width
                    row = require_case(self, make_case("first-byte/%s/%d/%d" % (entry, value, offset),
                                       entry, b"\xa5" * (unit + 3), shift, width - 1, captured),
                                       PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual(row["input_root_before"], row["input_root_after"])
                    self.assertEqual(row["required_bytes"], unit)

    def test_06_both_unsigned_int_low32_aliases(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            captured, initial = cases.patterned(33, 17), b"\xa5" * 33
            for count in (0, 1, width - 1, width, width + 1, 2 * width + 1):
                for shift in (0, 1, width - 1, width, width + 1):
                    base = require_case(self, make_case("alias-base/%s/%d/%d" % (entry, shift, count),
                                        entry, initial, shift, count, captured), PROPERTY_OBSERVATIONS)
                    for high in (1, 0x7fffffff, 0xffffffff):
                        for field in ("shift", "nbits", "both"):
                            raw_shift = shift | (high << 32) if field in ("shift", "both") else shift
                            raw_count = count | (high << 32) if field in ("nbits", "both") else count
                            row = require_case(self, make_case("alias/%s/%d/%d/%d/%s" %
                                               (entry, shift, count, high, field), entry, initial,
                                               raw_shift, raw_count, captured), PROPERTY_OBSERVATIONS)
                            self.assertEqual(row["raw_shift"], raw_shift)
                            self.assertEqual(row["raw_nbits"], raw_count)
                            self.assertEqual((row["return_u64"], row["output_root_after"]),
                                             (base["return_u64"], base["output_root_after"]))

    def test_07_generic_left_tail_and_inline_difference(self):
        saw_inline_difference = saw_shift_ge_nbits_nonzero = False
        for entry, width in zip(EXPORTS[:2], WIDTHS[:2]):
            for index, count in enumerate((1, 31, 33, 63, 65, width - 1)):
                required = ((count + width - 1) // width) * (width // 8)
                for shift in (0, 1, count, width):
                    for value in (0, 128, 255):
                        captured = bytes((value,)) * required + b"\xda" * 3
                        row = require_case(self, make_case("left-tail/%s/%d/%d/%d" %
                                           (entry, index, shift, value), entry, b"\xa5" * (required + 3),
                                           shift, count, captured), PROPERTY_OBSERVATIONS)
                        result = bytes.fromhex(row["output_root_after"])[32:32 + required]
                        raw = int.from_bytes(captured[:required], "little")
                        generic = (raw << shift) % (1 << (8 * required))
                        self.assertEqual(int.from_bytes(result, "little"), generic)
                        if shift >= count and generic:
                            saw_shift_ge_nbits_nonzero = True
                        if count <= width and shift < width:
                            specialized = ((raw << shift) & ((1 << width) - 1)) & ((1 << count) - 1)
                            if generic != specialized:
                                saw_inline_difference = True
        self.assertTrue(saw_inline_difference)
        self.assertTrue(saw_shift_ge_nbits_nonzero)

    def test_08_right_ignores_original_source_tail_bits(self):
        for entry, width in zip(EXPORTS[2:], WIDTHS[2:]):
            for count in (1, 7, width - 1, width, width + 1, 2 * width + 1):
                required = ((count + width - 1) // width) * (width // 8)
                mask = (1 << count) - 1
                base = int.from_bytes(cases.patterned(required, 23), "little") & mask
                dirty = base | (((1 << (required * 8)) - 1) ^ mask)
                for shift in (0, 1, width - 1, width):
                    results = []
                    for index, value in enumerate((base, dirty)):
                        row = require_case(self, make_case("right-tail/%s/%d/%d/%d" %
                                           (entry, count, shift, index), entry, b"\xa5" * (required + 3),
                                           shift, count, value.to_bytes(required, "little") + b"\xef" * 3),
                                           PROPERTY_OBSERVATIONS)
                        results.append(row)
                    self.assertEqual(results[0]["output_root_after"], results[1]["output_root_after"])

    def test_09_off_equal_lim_and_bounded_rejection(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (1, width - 1, width, width + 1, 2 * width + 1):
                words = (count + width - 1) // width
                required = words * (width // 8)
                for shift in ((words - 1) * width, words * width, words * width + width - 1,
                              words * width + width, 0xffffffff):
                    row = require_case(self, make_case("off-domain/%s/%d/%d" % (entry, count, shift),
                                       entry, b"\xa5" * (required + 5), shift, count,
                                       b"\xff" * (required + 5)), PROPERTY_OBSERVATIONS)
                    if shift // width > words:
                        self.assertEqual(row["return_u64"], EINVAL)
                        self.assertEqual(row["input_root_before"], row["input_root_after"])
                        self.assertEqual(row["output_root_before"], row["output_root_after"])
                        self.assertEqual(row["actual_interpreter"]["loads"], [])
                        self.assertEqual(row["actual_interpreter"]["stores"], [])
                    elif shift >= required * 8:
                        self.assertEqual(bytes.fromhex(row["output_root_after"])[32:32 + required],
                                         bytes(required))

    def test_10_zero_capture_caps_and_full_word_extents(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (0, 1, width - 1, width, width + 1, 32768):
                required = ((count + width - 1) // width) * (width // 8)
                lengths = (max(0, required - 1), required, required + 1)
                for ai, output_length in enumerate(lengths):
                    for bi, source_length in enumerate(lengths):
                        row = require_case(self, make_case("extent/%s/%d/%d/%d" %
                                           (entry, count, ai, bi), entry, b"\xa5" * output_length,
                                           1, count, b"\x81" * source_length), PROPERTY_OBSERVATIONS)
                        if count == 0:
                            self.assertEqual(row["return_u64"], 0)
                            self.assertEqual(row["actual_interpreter"]["loads"], [])
                            self.assertEqual(row["actual_interpreter"]["stores"], [])
            for label, initial, captured, shift, count in (
                    ("dst-cap-zero", b"\xa5" * 4097, b"", 0, 0),
                    ("src-cap-zero", b"", b"\xff" * 4097, 0, 0),
                    ("both-cap-zero", b"\xa5" * 4097, b"\xff" * 4097, 0, 0),
                    ("zero-high-count", b"", b"", MASK64, 1 << 32),
                    ("count-overflow", b"", b"", 0, 32769),
                    ("short-before-shift", b"", b"", MASK64, 1)):
                row = require_case(self, make_case(label + "/" + entry, entry, initial,
                                   shift, count, captured), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["actual_interpreter"]["loads"], [])
                self.assertEqual(row["actual_interpreter"]["stores"], [])
                self.assertNotIn(entry + ":shift_bound", row["actual_interpreter"]["block_visits"])

    def test_11_python_refusals_preserve_both_roots(self):
        for entry in EXPORTS:
            for field in (2, 3):
                for index, value in enumerate((False, True, 0.0, 1.0, -1, 1 << 64, "0", None)):
                    output = bytearray(b"\xa5" * 16)
                    captured = b"\x3c" * 16
                    args = [captured, output, 0, 1]
                    args[field] = value
                    with self.assertRaises(ValueError):
                        vm.run(PROGRAM, entry, *args)
                    self.assertEqual(output, b"\xa5" * 16)
                    self.assertEqual(captured, b"\x3c" * 16)
                    REFUSAL_OBSERVATIONS.append({"kind": "python-scalar", "entry": entry,
                                                 "field": field, "label": str(index), "refused": True})
            for kind in ("readonly-output", "strided-output", "strided-source", "typed-source", "aliased-roots"):
                output = bytearray(b"\xa5" * 32)
                source = bytearray(b"\x3c" * 32)
                input_view = memoryview(source).toreadonly()
                output_view = memoryview(output)
                if kind == "readonly-output":
                    output_view = output_view.toreadonly()
                elif kind == "strided-output":
                    output_view = output_view[::2]
                elif kind == "strided-source":
                    input_view = input_view[::2]
                elif kind == "typed-source":
                    input_view = input_view.cast("H")
                else:
                    input_view = memoryview(output).toreadonly()
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, input_view, output_view, 0, 1)
                self.assertEqual(output, b"\xa5" * 32)
                self.assertEqual(source, b"\x3c" * 32)
                REFUSAL_OBSERVATIONS.append({"kind": kind, "entry": entry, "refused": True})
            for flag in (None, 0, 1, "false"):
                output = bytearray(b"\xa5" * 16)
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, b"\x3c" * 16, output, 0, 1, trace=flag)
                self.assertEqual(output, b"\xa5" * 16)
                REFUSAL_OBSERVATIONS.append({"kind": "trace-type", "entry": entry,
                                             "value": flag, "refused": True})

    def test_12_exact_abi_four_exports_and_effects(self):
        abi = author.abi_contract()
        self.assertEqual(abi["schema"], "heptakernel.native-linux-bitmap-shift-v1-abi.v1")
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(abi["source_counts"], {"functions": 4, "blocks": 62, "instructions": 352})
        self.assertEqual(abi["export_count"], 4)
        self.assertEqual(abi["expected_metadata_bytes"], 1312)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["import_count"], 0)
        for row, entry, width in zip(abi["exports"], EXPORTS, WIDTHS):
            self.assertEqual(row["name"], entry)
            self.assertEqual(row["parameter_codes"], [6, 7, 1, 1])
            self.assertEqual(row["parameters"], ["captured:readbuf", "destination:mutbuf",
                                                  "raw_shift:u64", "raw_nbits:u64"])
            self.assertEqual(row["scalar_register_words"], 6)
            self.assertEqual(row["output_argument_index"], 1)
            self.assertEqual(row["effect_mask"], 14)
            self.assertEqual(row["effects"], ["read", "write", "trap"])
            self.assertEqual(row["unsigned_int_bits"], 32)
            self.assertEqual(row["unsigned_long_bits"], width)
            self.assertEqual(row["result_code"], 1)
        self.assertEqual(abi["output"]["failure_return_u64"]["invalid"], str(EINVAL))
        self.assertEqual(abi["source_interpreter_bounds"]["instruction_fuel"], 65536)
        self.assertEqual(abi["source_interpreter_bounds"]["block_fuel"], 8192)
        self.assertEqual(abi["exact_cost"]["maximum_instructions"], 49223)
        self.assertEqual(abi["exact_cost"]["maximum_blocks"], 4108)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertTrue(abi["failure_preserves_entire_output_root"])

    def test_13_all_scoped_mutants_have_wrong_public_result(self):
        self.assertEqual(len(SEMANTIC_MUTANTS), 96)
        self.assertEqual(len({row[0] for row in SEMANTIC_MUTANTS}), 96)
        for label, entry, old, new, initial, shift, count, captured in SEMANTIC_MUTANTS:
            mutated = scoped_replace(SOURCE, entry, old, new)
            program = vm.parse(mutated)
            row = record_case(make_case(label, entry, bytes.fromhex(initial), shift, count,
                                        bytes.fromhex(captured)), program=program)
            self.assertIsNone(row["exception"], label)
            self.assertIs(type(row["return_u64"]), int)
            wrong = (row["return_u64"] != row["expected_return_u64"] or
                     row["output_root_after"] != row["expected_output_root_after"])
            self.assertTrue(wrong, label)
            with self.assertRaises(ValueError, msg=label):
                validate_observation(row)
            MUTANT_OBSERVATIONS.append({"label": label, "entry": entry, "actual": row,
                                        "mutated_source": identity(mutated.encode("ascii")),
                                        "distinguished": True})

    def test_14_parser_refuses_exact_scoped_invalid_sources(self):
        self.assertEqual(len(PARSER_REFUSALS), 48)
        self.assertEqual(len({row[0] for row in PARSER_REFUSALS}), 48)
        for label, entry, old, new in PARSER_REFUSALS:
            mutated = scoped_replace(SOURCE, entry, old, new)
            with self.assertRaises(ValueError, msg=label):
                vm.parse(mutated)
            PARSER_OBSERVATIONS.append({"label": label, "source": identity(mutated.encode("ascii")),
                                        "source_text": mutated, "refused": True})

    def test_15_strict_json_observer_types_and_whole_roots(self):
        for entry in EXPORTS:
            row = record_case(make_case("strict/" + entry, entry, b"\xa5" * 16, 0, 1, b"\xff" * 16))
            baseline = json.loads(json.dumps(row))
            validate_observation(baseline)
            changes = (
                (("raw_shift",), False), (("raw_shift",), 0.0),
                (("raw_nbits",), True), (("raw_nbits",), 1.0),
                (("offset",), False), (("offset",), 0.0),
                (("return_u64",), False), (("return_u64",), 0.0),
                (("expected_return_u64",), False), (("expected_return_u64",), 0.0),
                (("required_bytes",), float(row["required_bytes"])),
                (("actual_interpreter", "return"), False), (("actual_interpreter", "return"), 0.0),
                (("actual_interpreter", "active_frames_max"), True),
                (("actual_interpreter", "instructions"), float(row["actual_interpreter"]["instructions"])),
                (("actual_interpreter", "blocks"), float(row["actual_interpreter"]["blocks"])),
                (("actual_interpreter", "stores"), {}), (("actual_interpreter", "stores"), ""),
                (("actual_interpreter", "loads"), {}), (("actual_interpreter", "loads"), ""),
                (("actual_interpreter", "stores", 0, 0), False),
                (("actual_interpreter", "stores", 0, 0), 0.0),
                (("actual_interpreter", "stores", 0, 1), float(row["actual_interpreter"]["stores"][0][1])),
                (("actual_interpreter", "loads", 0, 1), False),
                (("actual_interpreter", "loads", 0, 1), 0.0),
                (("actual_interpreter", "loads", 0, 2), 255.0),
                (("actual_interpreter", "block_visits", entry + ":start"), True),
                (("captured",), row["captured"].upper()),
                (("input_root_after",), "00" + row["input_root_after"][2:]),
                (("output_root_after",), "00" + row["output_root_after"][2:]),
                (("expected_output_root_after",), "00" + row["expected_output_root_after"][2:]),
            )
            self.assertEqual(len(changes), 31)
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
            empty = json.loads(json.dumps(record_case(make_case("empty-strict/" + entry, entry, b"", 0, 0))))
            validate_observation(empty)
            for container in ({}, ""):
                for field in ("stores", "loads"):
                    changed = copy.deepcopy(empty)
                    changed["actual_interpreter"][field] = container
                    with self.assertRaises(ValueError):
                        validate_observation(changed)
                    REFUSAL_OBSERVATIONS.append({"kind": "observer-empty", "entry": entry,
                                                 "actual": changed, "refused": True})

    def test_16_full_locked_linux_schema_and_branch_semantics(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(set(lock), {"schema", "repository", "commit", "scope", "files",
                                    "definitions", "selected_functions", "exact_source_notes"})
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(lock["selected_functions"],
                         ["__bitmap_shift_left", "__bitmap_shift_right", "bitmap_shift_left", "bitmap_shift_right"])
        self.assertEqual(len(lock["files"]), 23)
        self.assertEqual(len(lock["definitions"]), 16)
        files = {row["upstream_path"]: row for row in lock["files"]}
        self.assertEqual(len(files), 23)
        for definition in lock["definitions"]:
            self.assertEqual(set(definition), {"upstream_path", "first_line", "text",
                                               "bytes", "sha256", "git_blob", "mode"})
            text = (ROOT / files[definition["upstream_path"]]["local_path"]).read_text(encoding="ascii")
            self.assertEqual(text.count(definition["text"]), 1)
            self.assertEqual(text[:text.index(definition["text"])].count("\n") + 1, definition["first_line"])
            self.assertEqual(identity(definition["text"].encode("ascii")),
                             {key: definition[key] for key in ("bytes", "sha256", "git_blob")})
            self.assertEqual(definition["mode"], 0o644)
        for row in lock["files"]:
            self.assertEqual(set(row), {"upstream_path", "local_path", "bytes", "sha256", "git_blob", "mode"})
            self.assertEqual(identity((ROOT / row["local_path"]).read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
            self.assertEqual(row["mode"], 0o644)
        by_line = {(row["upstream_path"], row["first_line"]): row["text"] for row in lock["definitions"]}
        left, right = by_line[("lib/bitmap.c", 138)], by_line[("lib/bitmap.c", 93)]
        inline_left = by_line[("include/linux/bitmap.h", 575)]
        inline_right = by_line[("include/linux/bitmap.h", 565)]
        self.assertNotIn("BITMAP_LAST_WORD_MASK", left)
        self.assertIn("upper = src[k] << rem;", left)
        self.assertIn("memset(dst, 0, off*sizeof(unsigned long));", left)
        self.assertIn("upper &= mask;", right)
        self.assertIn("lower &= mask;", right)
        self.assertIn("memset(&dst[lim - off], 0, off*sizeof(unsigned long));", right)
        self.assertIn("(*src << shift) & BITMAP_LAST_WORD_MASK(nbits)", inline_left)
        self.assertIn("(*src & BITMAP_LAST_WORD_MASK(nbits)) >> shift", inline_right)
        widths = (ROOT / files["include/asm-generic/bitsperlong.h"]["local_path"]).read_text()
        self.assertIn("(nbits) <= BITS_PER_LONG && (nbits) > 0", widths)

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

    def test_18_per_bit_relation_and_composition(self):
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            for count in (1, width - 1, width, width + 1):
                required = ((count + width - 1) // width) * (width // 8)
                for shift in (0, 1, 7, width - 1, width, width + 1):
                    for seed in (0, 51, 255):
                        captured = cases.patterned(required + 3, seed)
                        initial = b"\xa5" * (required + 3)
                        row = require_case(self, make_case("bit-relation/%s/%d/%d/%d" %
                                           (entry, count, shift, seed), entry, initial, shift, count, captured),
                                           PROPERTY_OBSERVATIONS)
                        wanted = bytearray(required)
                        limit = count if operation == "right" else required * 8
                        for output_bit in range(required * 8):
                            source_bit = output_bit + shift if operation == "right" else output_bit - shift
                            if 0 <= source_bit < limit and captured[source_bit // 8] & (1 << (source_bit % 8)):
                                wanted[output_bit // 8] |= 1 << (output_bit % 8)
                        self.assertEqual(bytes.fromhex(row["output_root_after"])[32:32 + required],
                                         bytes(wanted))
            for count in (width, 2 * width):
                required = (count // width) * (width // 8)
                captured, initial = cases.patterned(required + 3, 37), b"\xa5" * (required + 3)
                for first, second in ((0, 0), (1, 1), (7, 8), (width - 1, 1)):
                    a = require_case(self, make_case("compose-a/%s/%d/%d/%d" % (entry, count, first, second),
                                     entry, initial, first, count, captured), PROPERTY_OBSERVATIONS)
                    middle = bytes.fromhex(a["output_root_after"])[32:32 + len(initial)]
                    b = require_case(self, make_case("compose-b/%s/%d/%d/%d" % (entry, count, first, second),
                                     entry, initial, second, count, middle), PROPERTY_OBSERVATIONS)
                    combined = require_case(self, make_case("compose-sum/%s/%d/%d/%d" %
                                            (entry, count, first, second), entry, initial,
                                            first + second, count, captured), PROPERTY_OBSERVATIONS)
                    self.assertEqual(b["output_root_after"], combined["output_root_after"])

    def test_19_original_case_clones_and_full_scalar_arguments(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual(len(first), 6752)
        self.assertEqual(len(second), 6752)
        for left, right in zip(first, second):
            self.assertEqual(set(left), {"label", "entry", "arguments"})
            self.assertEqual(left, right)
            self.assertIs(type(left["arguments"]), tuple)
            self.assertEqual(len(left["arguments"]), 4)
            self.assertIs(type(left["arguments"][0]), bytes)
            self.assertIs(type(left["arguments"][1]), bytearray)
            self.assertIsNot(left["arguments"][1], right["arguments"][1])
            for value in left["arguments"][2:]:
                self.assertIs(type(value), int)
                self.assertTrue(0 <= value <= MASK64)
        left = next(row for row in first if len(row["arguments"][1]) == 8)
        right = next(row for row in second if row["label"] == left["label"])
        before = bytes(right["arguments"][1])
        left["arguments"][1][0] ^= 255
        self.assertEqual(bytes(right["arguments"][1]), before)

    def test_20_exact_cost_bounds_and_preaccess_fuel_refusals(self):
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            maximum_instructions = maximum_blocks = 0
            for count in (0, 1, width, width + 1, 32768):
                required = ((count + width - 1) // width) * (width // 8)
                for shift in (0, 1, 7, width, required * 8 + width - 1):
                    row = require_case(self, make_case("cost/%s/%d/%d" % (entry, count, shift),
                                       entry, b"\xa5" * required, shift, count, b"\x27" * required),
                                       PROPERTY_OBSERVATIONS)
                    actual = row["actual_interpreter"]
                    maximum_instructions = max(maximum_instructions, actual["instructions"])
                    maximum_blocks = max(maximum_blocks, actual["blocks"])
                    self.assertEqual(actual["instructions"], sum(
                        len(PROGRAM[entry]["blocks"][label.split(":", 1)[1]]["instructions"]) * visits
                        for label, visits in actual["block_visits"].items()))
                    if count == 0:
                        self.assertEqual((actual["instructions"], actual["blocks"]), (16, 4))
            self.assertEqual(maximum_instructions, 45112 if operation == "left" else 49223)
            self.assertEqual(maximum_blocks, 4106 if operation == "left" else 4108)
            for kind in ("instruction-fuel", "block-fuel", "checked-shift"):
                destination = bytearray(b"\xa5" * 8)
                before = bytes(destination)
                memory_before = (vm.COUNTERS["loads"], vm.COUNTERS["stores"])
                if kind == "instruction-fuel":
                    with self.assertRaisesRegex(ValueError, "instruction fuel"):
                        vm.run(PROGRAM, entry, b"\x3c" * 8, destination, 0, 1, fuel=1)
                elif kind == "block-fuel":
                    old = vm.BLOCK_FUEL[entry]
                    try:
                        vm.BLOCK_FUEL[entry] = 1
                        with self.assertRaisesRegex(ValueError, "block fuel"):
                            vm.run(PROGRAM, entry, b"\x3c" * 8, destination, 0, 1)
                    finally:
                        vm.BLOCK_FUEL[entry] = old
                    self.assertEqual(vm.BLOCK_FUEL[entry], 8192)
                else:
                    old = 'ex_word_log:u64 = const() {"value":%d}' % (5 if width == 32 else 6)
                    mutated = scoped_replace(SOURCE, entry, old, 'ex_word_log:u64 = const() {"value":64}')
                    program = vm.parse(mutated)
                    with self.assertRaisesRegex(ValueError, "checked shift range"):
                        vm.run(program, entry, b"\x3c" * 8, destination, 0, 1)
                self.assertEqual(bytes(destination), before)
                self.assertEqual((vm.COUNTERS["loads"], vm.COUNTERS["stores"]), memory_before)
                REFUSAL_OBSERVATIONS.append({"kind": kind, "entry": entry,
                                             "initial": before.hex(), "after": bytes(destination).hex(),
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
    author = importlib.import_module("author_linux_bitmap_shift_v1")
    ref = importlib.import_module("linux_bitmap_shift_v1_reference")
    cases = importlib.import_module("linux_bitmap_shift_v1_cases")
    vm = importlib.import_module("linux_bitmap_shift_v1_text")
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
        "schema": "heptakernel.linux-bitmap-shift-v1-source-controls.v1",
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
        "all_first_bytes_exhausted_at_offsets": list(range(8)),
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192,
        "max_captured_bytes": 4096, "max_bits": 32768,
        "raw_scalar_fields": ["raw_shift", "raw_nbits"],
        "generic_safe_offset_rule": "floor(low32(shift)/W) <= ceil(low32(nbits)/W)",
        "small_constant_left_equivalence": False,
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
