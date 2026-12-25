#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure bounded bitmap complement source controls; no compiler, gate or native execution."""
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
EXPORTS = ("native_linux_bitmap_complement32_v1","native_linux_bitmap_complement64_v1",)
WIDTHS = (32, 64)
OPERATIONS = ("complement", "complement")
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_complement_v1"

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
    if type(rows) is not tuple or len(rows) != 96:
        raise ValueError("96 independent literal rows")
    for row in rows:
        if type(row) is not tuple or len(row) != 8:
            raise ValueError("complete literal shape")
        if any(type(row[index]) is not str for index in (0, 1, 2, 3, 6)):
            raise ValueError("literal exact text")
        if any(type(row[index]) is not int or not 0 <= row[index] <= MASK64 for index in (4, 5)):
            raise ValueError("literal exact full-width carriers")
        if row[7] is not None and (type(row[7]) is not int or not 0 <= row[7] <= 4096):
            raise ValueError("optional complete byte extent")
    return rows


def make_case(label, entry, destination, count, captured=b""):
    arguments = (bytes(captured), bytearray(destination), count)
    return {"label": label, "entry": entry, "arguments": arguments}


def record_case(case, *, program=None, offset=0):
    if type(offset) is not int or not 0 <= offset <= 7:
        raise ValueError("exact bounded allocation offset")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    is_copy = entry in EXPORTS
    if type(arguments) is not tuple or len(arguments) != (3 if is_copy else 2):
        raise ValueError("complete typed arguments")
    captured = arguments[0] if is_copy else None
    initial, count = arguments[-2:]
    if type(initial) is not bytearray or (is_copy and type(captured) is not bytes):
        raise TypeError("independent mutable destination and captured immutable source")
    if type(count) is not int or not 0 <= count <= MASK64:
        raise ValueError("exact raw u64 nbits")
    before_output = bytes(initial)
    prefix = 32 + offset
    output_root = bytearray(b"\xc7" * prefix + before_output + b"\x59" * 32)
    output_before = bytes(output_root)
    output_view = memoryview(output_root)[prefix:prefix + len(before_output)]
    input_root = bytearray(b"\xa3" * prefix + captured + b"\x7d" * 32) if is_copy else None
    input_before = bytes(input_root) if is_copy else None
    if is_copy:
        input_view = memoryview(input_root)[prefix:prefix + len(captured)].toreadonly()
        supplied = (input_view, output_view, count)
        expected = ref.expected(entry, captured, before_output, count)
    else:
        supplied = (output_view, count)
        expected = ref.expected(entry, before_output, count)
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry, *supplied, trace=True)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    return {"case": label, "entry": entry, "raw_nbits": count, "offset": offset,
            "captured": captured.hex() if is_copy else None,
            "output_before": before_output.hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected["return"],
            "required_bytes": expected["required_bytes"],
            "input_root_before": input_before.hex() if is_copy else None,
            "input_root_after": bytes(input_root).hex() if is_copy else None,
            "output_root_before": output_before.hex(), "output_root_after": bytes(output_root).hex(),
            "expected_output_root_after": wanted_root.hex(), "actual_interpreter": actual}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "raw_nbits", "offset", "captured", "output_before",
        "return_u64", "exception", "expected_return_u64", "required_bytes",
        "input_root_before", "input_root_after", "output_root_before", "output_root_after",
        "expected_output_root_after", "actual_interpreter"}, "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact label and known entry")
    need(type(row["raw_nbits"]) is int and 0 <= row["raw_nbits"] <= MASK64,
         "raw input carrier is never bool or float")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact allocation offset")
    is_copy = row["entry"] in EXPORTS
    decoded = {}
    for field in ("captured", "output_before", "input_root_before", "input_root_after",
                  "output_root_before", "output_root_after", "expected_output_root_after"):
        if field in ("captured", "input_root_before", "input_root_after") and not is_copy:
            need(row[field] is None, "no invented source buffer")
            decoded[field] = None
            continue
        need(type(row[field]) is str, "exact hex string")
        try:
            decoded[field] = bytes.fromhex(row[field])
        except ValueError as error:
            raise ValueError("complete canonical hex") from error
        need(decoded[field].hex() == row[field], "canonical complete hex")
    args = ((decoded["captured"], decoded["output_before"], row["raw_nbits"]) if is_copy
            else (decoded["output_before"], row["raw_nbits"]))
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
    if is_copy:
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
    need(type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
         type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192, "bounded exact counters")
    visits = actual["block_visits"]
    need(type(visits) is dict and visits, "nonempty block census")
    need(all(type(key) is str and key.startswith(row["entry"] + ":") and
             key.split(":", 1)[1] in PROGRAM[row["entry"]]["blocks"] and
             type(value) is int and value > 0 for key, value in visits.items()), "typed block visits")
    need(sum(visits.values()) == actual["blocks"], "full block census")
    n = expected["required_bytes"] or 0
    stores, loads = actual["stores"], actual["loads"]
    need(type(stores) is list and type(loads) is list, "exact memory-event containers")
    need(len(stores) == n and len(loads) == (n if is_copy else 0), "complete byte-event counts")
    for index, event in enumerate(stores):
        need(type(event) in (tuple, list) and len(event) == 2 and
             all(type(value) is int for value in event), "typed store fields")
        need(event[0] == index and event[1] == expected["output"][index],
             "ascending complete byte stores")
    for index, event in enumerate(loads):
        need(type(event) in (tuple, list) and len(event) == 3 and
             type(event[0]) is str and event[0] == row["entry"] and
             type(event[1]) is int and type(event[2]) is int, "typed load fields")
        need(event[1] == index and event[2] == decoded["captured"][index],
             "ascending complete source loads")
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
    ("32/low32", "native_linux_bitmap_complement32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 4294967297, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/destination-cap-stricter", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "a5", 0, ""),
    ("32/source-cap-stricter", "native_linux_bitmap_complement32_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":0}", "", 0, "03"),
    ("32/bounded-count", "native_linux_bitmap_complement32_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/destination-exact-extent", "native_linux_bitmap_complement32_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "a5a5a5a5", 32, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/source-exact-extent", "native_linux_bitmap_complement32_v1", "se_enough:bool = compare.ge(se_length64,se_required)", "se_enough:bool = compare.gt(se_length64,se_required)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 32, "03142536"),
    ("32/word-rounding", "native_linux_bitmap_complement32_v1", "ex_log_word:u64 = const() {\"value\":5}", "ex_log_word:u64 = const() {\"value\":6}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 33, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/word-bytes", "native_linux_bitmap_complement32_v1", "ex_log_bytes:u64 = const() {\"value\":2}", "ex_log_bytes:u64 = const() {\"value\":3}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/nonempty-skipped", "native_linux_bitmap_complement32_v1", "no_empty:bool = compare.eq(no_nbits,no_zero)", "no_empty:bool = compare.ne(no_nbits,no_zero)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/success-code", "native_linux_bitmap_complement32_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/failure-code", "native_linux_bitmap_complement32_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/loop-last", "native_linux_bitmap_complement32_v1", "co_more:bool = compare.lt(co_next,co_limit)", "co_more:bool = compare.gt(co_next,co_limit)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/source-index", "native_linux_bitmap_complement32_v1", "co_value:u8 = buffer.load(co_source,co_at)", "co_value:u8 = buffer.load(co_source,co_one)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/destination-index", "native_linux_bitmap_complement32_v1", "_ = buffer.store(co_destination,co_at,co_byte)", "_ = buffer.store(co_destination,co_one,co_byte)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/copy-without-complement", "native_linux_bitmap_complement32_v1", "_ = buffer.store(co_destination,co_at,co_byte)", "_ = buffer.store(co_destination,co_at,co_value)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/wrong-invert-mask", "native_linux_bitmap_complement32_v1", "co_mask:u64 = const() {\"value\":255}", "co_mask:u64 = const() {\"value\":254}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/reverse-subtraction", "native_linux_bitmap_complement32_v1", "co_inverse:u64 = int.sub.wrap(co_mask,co_wide)", "co_inverse:u64 = int.sub.wrap(co_wide,co_mask)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/skip-every-other-byte", "native_linux_bitmap_complement32_v1", "in_one:usize = const() {\"value\":1}", "in_one:usize = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/skip-first-byte", "native_linux_bitmap_complement32_v1", "in_zero:usize = const() {\"value\":0}", "in_zero:usize = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/addition-for-subtraction", "native_linux_bitmap_complement32_v1", "co_inverse:u64 = int.sub.wrap(co_mask,co_wide)", "co_inverse:u64 = int.add.wrap(co_mask,co_wide)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/oversize-output-accepted", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":8192}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, ""),
    ("32/oversize-input-accepted", "native_linux_bitmap_complement32_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":8192}", "", 0, "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("32/truncate-complete-tail-word", "native_linux_bitmap_complement32_v1", "ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)", "ex_required:u64 = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("32/lost-high-bit", "native_linux_bitmap_complement32_v1", "co_mask:u64 = const() {\"value\":255}", "co_mask:u64 = const() {\"value\":127}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "000000000000000000000000000000000000000000000000"),
    ("64/low32", "native_linux_bitmap_complement64_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 4294967297, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/destination-cap-stricter", "native_linux_bitmap_complement64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":0}", "a5", 0, ""),
    ("64/source-cap-stricter", "native_linux_bitmap_complement64_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":0}", "", 0, "03"),
    ("64/bounded-count", "native_linux_bitmap_complement64_v1", "bo_limit:u64 = const() {\"value\":32768}", "bo_limit:u64 = const() {\"value\":0}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/destination-exact-extent", "native_linux_bitmap_complement64_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "a5a5a5a5a5a5a5a5", 64, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/source-exact-extent", "native_linux_bitmap_complement64_v1", "se_enough:bool = compare.ge(se_length64,se_required)", "se_enough:bool = compare.gt(se_length64,se_required)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 64, "031425364758697a"),
    ("64/word-rounding", "native_linux_bitmap_complement64_v1", "ex_log_word:u64 = const() {\"value\":6}", "ex_log_word:u64 = const() {\"value\":5}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 65, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/word-bytes", "native_linux_bitmap_complement64_v1", "ex_log_bytes:u64 = const() {\"value\":3}", "ex_log_bytes:u64 = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/nonempty-skipped", "native_linux_bitmap_complement64_v1", "no_empty:bool = compare.eq(no_nbits,no_zero)", "no_empty:bool = compare.ne(no_nbits,no_zero)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/success-code", "native_linux_bitmap_complement64_v1", "success_status:u64 = const() {\"value\":0}", "success_status:u64 = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/failure-code", "native_linux_bitmap_complement64_v1", "invalid_errno:u64 = const() {\"value\":18446744073709551594}", "invalid_errno:u64 = const() {\"value\":18446744073709551582}", "a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/loop-last", "native_linux_bitmap_complement64_v1", "co_more:bool = compare.lt(co_next,co_limit)", "co_more:bool = compare.gt(co_next,co_limit)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/source-index", "native_linux_bitmap_complement64_v1", "co_value:u8 = buffer.load(co_source,co_at)", "co_value:u8 = buffer.load(co_source,co_one)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/destination-index", "native_linux_bitmap_complement64_v1", "_ = buffer.store(co_destination,co_at,co_byte)", "_ = buffer.store(co_destination,co_one,co_byte)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/copy-without-complement", "native_linux_bitmap_complement64_v1", "_ = buffer.store(co_destination,co_at,co_byte)", "_ = buffer.store(co_destination,co_at,co_value)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/wrong-invert-mask", "native_linux_bitmap_complement64_v1", "co_mask:u64 = const() {\"value\":255}", "co_mask:u64 = const() {\"value\":254}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/reverse-subtraction", "native_linux_bitmap_complement64_v1", "co_inverse:u64 = int.sub.wrap(co_mask,co_wide)", "co_inverse:u64 = int.sub.wrap(co_wide,co_mask)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/skip-every-other-byte", "native_linux_bitmap_complement64_v1", "in_one:usize = const() {\"value\":1}", "in_one:usize = const() {\"value\":2}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/skip-first-byte", "native_linux_bitmap_complement64_v1", "in_zero:usize = const() {\"value\":0}", "in_zero:usize = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/addition-for-subtraction", "native_linux_bitmap_complement64_v1", "co_inverse:u64 = int.sub.wrap(co_mask,co_wide)", "co_inverse:u64 = int.add.wrap(co_mask,co_wide)", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/oversize-output-accepted", "native_linux_bitmap_complement64_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":8192}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 0, ""),
    ("64/oversize-input-accepted", "native_linux_bitmap_complement64_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":8192}", "", 0, "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"),
    ("64/truncate-complete-tail-word", "native_linux_bitmap_complement64_v1", "ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)", "ex_required:u64 = const() {\"value\":1}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "031425364758697a8b9cadbecfe0f102132435465768798a"),
    ("64/lost-high-bit", "native_linux_bitmap_complement64_v1", "co_mask:u64 = const() {\"value\":255}", "co_mask:u64 = const() {\"value\":127}", "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 1, "000000000000000000000000000000000000000000000000"),
)

PARSER_REFUSALS = (
    ("profile", None, "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "hia-asm.v1 hepta.hia.program.other.v1 selfhost_elf"),
    ("exports", None, "exports(native_linux_bitmap_complement32_v1,native_linux_bitmap_complement64_v1)", "exports(native_linux_bitmap_complement64_v1)"),
    ("unknown-export", "native_linux_bitmap_complement32_v1", "fn native_linux_bitmap_complement32_v1(", "fn unknown("),
    ("wrong-result-type", "native_linux_bitmap_complement32_v1", " -> (u64) effects(read,write,trap)", " -> (usize) effects(read,write,trap)"),
    ("wrong-effects", "native_linux_bitmap_complement32_v1", "effects(read,write,trap)", "effects(read,write)"),
    ("entry-label", "native_linux_bitmap_complement32_v1", "entry(start)", "entry(missing)"),
    ("missing-end", "native_linux_bitmap_complement32_v1", "\nend\n", "\n"),
    ("blank-line", "native_linux_bitmap_complement32_v1", "block start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n", "block start(captured:readbuf,destination:mutbuf,raw_nbits:u64)\n\n"),
    ("view-type", "native_linux_bitmap_complement32_v1", "fn native_linux_bitmap_complement32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64)", "fn native_linux_bitmap_complement32_v1(captured:mutbuf,destination:mutbuf,raw_nbits:u64)"),
    ("scalar-type", "native_linux_bitmap_complement32_v1", "fn native_linux_bitmap_complement32_v1(captured:readbuf,destination:mutbuf,raw_nbits:u64)", "fn native_linux_bitmap_complement32_v1(captured:readbuf,destination:mutbuf,raw_nbits:usize)"),
    ("constant-bool", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":true}"),
    ("constant-float", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":4096.0}"),
    ("constant-negative", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":-1}"),
    ("constant-overflow", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":18446744073709551616}"),
    ("duplicate-json-key", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":4096,\"value\":4096}"),
    ("unknown-json-field", "native_linux_bitmap_complement32_v1", "st_cap:usize = const() {\"value\":4096}", "st_cap:usize = const() {\"value\":4096,\"extra\":0}"),
    ("unknown-opcode", "native_linux_bitmap_complement32_v1", "compare.le(st_length,st_cap)", "unknown.op(st_length,st_cap)"),
    ("use-before-definition", "native_linux_bitmap_complement32_v1", "compare.le(st_length,st_cap)", "compare.le(st_length,unknown_value)"),
    ("redefined-ssa", "native_linux_bitmap_complement32_v1", "st_cap:usize = const()", "st_length:usize = const()"),
    ("unknown-edge", "native_linux_bitmap_complement32_v1", "branch st_valid capture_source(captured,destination,raw_nbits) invalid()", "branch st_valid absent(captured,destination,raw_nbits) invalid()"),
    ("entry-edge", "native_linux_bitmap_complement32_v1", "branch st_valid capture_source(captured,destination,raw_nbits) invalid()", "branch st_valid start(captured,destination,raw_nbits) invalid()"),
    ("edge-arity", "native_linux_bitmap_complement32_v1", "capture_source(captured,destination,raw_nbits) invalid()", "capture_source(captured,destination) invalid()"),
    ("edge-type", "native_linux_bitmap_complement32_v1", "capture_source(captured,destination,raw_nbits) invalid()", "capture_source(destination,captured,raw_nbits) invalid()"),
    ("branch-type", "native_linux_bitmap_complement32_v1", "branch st_valid capture_source(", "branch st_length capture_source("),
    ("store-index-type", "native_linux_bitmap_complement32_v1", "buffer.store(co_destination,co_at,co_byte)", "buffer.store(co_destination,co_byte,co_byte)"),
    ("store-value-type", "native_linux_bitmap_complement32_v1", "buffer.store(co_destination,co_at,co_byte)", "buffer.store(co_destination,co_at,co_at)"),
    ("return-view", "native_linux_bitmap_complement32_v1", "ret(success_status)", "ret(destination)"),
    ("cast-mode", "native_linux_bitmap_complement32_v1", "ex_length64:u64 = int.cast(ex_length) {\"mode\":\"wrap\"}", "ex_length64:u64 = int.cast(ex_length) {\"mode\":\"checked\"}"),
    ("load-mutbuf", "native_linux_bitmap_complement32_v1", "buffer.load(co_source,co_at)", "buffer.load(co_destination,co_at)"),
    ("load-index-u8", "native_linux_bitmap_complement32_v1", "buffer.load(co_source,co_at)", "buffer.load(co_source,co_value)"),
    ("unreachable", "native_linux_bitmap_complement32_v1", "\nend\n", "\nblock unreachable()\n  ghost:u64 = const() {\"value\":0}\n  ret(ghost)\nend\n"),
    ("after-terminal", "native_linux_bitmap_complement32_v1", "  ret(success_status)\n", "  ret(success_status)\n  extra:u64 = const() {\"value\":0}\n"),
)

class Controls(unittest.TestCase):
    def test_01_complete_hia_scope_and_function_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 2, "blocks": 20, "instructions": 96})
        self.assertTrue(report["function_wide_ssa_unique"])
        self.assertEqual(tuple(PROGRAM), EXPORTS)
        self.assertEqual(tuple(author.EXPORTS), EXPORTS)
        self.assertEqual(len(author.PINS), 34)
        self.assertEqual(len(author.source_paths()), 52)
        for function in PROGRAM.values():
            self.assertLessEqual(len(function["blocks"]), 32)
            self.assertLessEqual(max(len(block["instructions"]) for block in function["blocks"].values()), 16)

    def test_02_complete_parent_lineage_and_preserved_helpers(self):
        for proof, parent, current, count in (
            ("hia-whole-inverse.json", "hia-parent.hepta.txt", author.SOURCE, 7),
            ("typed-whole-inverse.json", "typed-parent.py.txt", "tests/linux_bitmap_complement_v1_text.py", 5),
            ("reference-whole-inverse.json", "reference-parent.py.txt", "tests/linux_bitmap_complement_v1_reference.py", 3),
            ("cases-whole-inverse.json", "cases-parent.py.txt", "tests/linux_bitmap_complement_v1_cases.py", 3),
            ("author-whole-inverse.json", "author-parent.py.txt", "tools/author_linux_bitmap_complement_v1.py", 2),
            ("controls-whole-inverse.json", "controls-parent.py.txt", "tests/test_linux_bitmap_complement_v1.py", 8),
            ("abi-whole-inverse.json", "abi-parent.json.txt", author.ABI, 1),
            ("lock-whole-inverse.json", "lock-parent.json.txt", author.LINUX_LOCK, 1),
            ("doc-whole-inverse.json", "doc-parent.md.txt", "docs/native-linux-bitmap-complement-v1.md", 1),
        ):
            self.assertEqual(full_inverse(self, proof, parent, current), count)

        def segment(text, name):
            tree = ast.parse(text)
            node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
            return ast.get_source_segment(text, node)

        for parent_path, current_path, names in (
            ("typed-parent.py.txt", "tests/linux_bitmap_complement_v1_text.py",
             ("require", "annotation", "parameters", "arguments", "checked_value")),
            ("controls-parent.py.txt", "tests/test_linux_bitmap_complement_v1.py",
             ("identity", "snapshot", "replace_once", "scoped_replace", "require_case", "full_inverse")),
            ("author-parent.py.txt", "tools/author_linux_bitmap_complement_v1.py",
             ("require", "identity", "read_pin", "source_paths", "derive_source", "abi_contract", "check", "main")),
            ("reference-parent.py.txt", "tests/linux_bitmap_complement_v1_reference.py",
             ("raw_word", "byte_view")),
            ("cases-parent.py.txt", "tests/linux_bitmap_complement_v1_cases.py", ("patterned",)),
        ):
            old = (FIXTURES / parent_path).read_text(encoding="ascii")
            new = (ROOT / current_path).read_text(encoding="ascii")
            for name in names:
                self.assertEqual(segment(old, name), segment(new, name))
        old = (FIXTURES / "controls-parent.py.txt").read_text(encoding="ascii")
        new = Path(__file__).read_text(encoding="ascii")
        self.assertEqual(segment(old, "record_case").replace('is_copy = "_copy" in entry',
                         'is_copy = entry in EXPORTS'), segment(new, "record_case"))
        self.assertEqual(segment(old, "validate_observation").replace(
                         'is_copy = "_copy" in row["entry"]', 'is_copy = row["entry"] in EXPORTS'),
                         segment(new, "validate_observation"))

    def test_03_exact_two_export_abi_and_effects(self):
        abi = json.loads((ROOT / author.ABI).read_bytes())
        self.assertEqual(abi["source_counts"], {"functions": 2, "blocks": 20, "instructions": 96})
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(abi["expected_metadata_bytes"], 32 + 320 * len(abi["exports"]))
        self.assertEqual(abi["expected_metadata_bytes"], 672)
        self.assertEqual(abi["export_count"], 2)
        self.assertEqual(tuple(row["name"] for row in abi["exports"]), EXPORTS)
        for row, width in zip(abi["exports"], WIDTHS):
            self.assertEqual(row["parameter_codes"], [6, 7, 1])
            self.assertEqual(row["scalar_register_words"], 5)
            self.assertEqual(row["effect_mask"], 14)
            self.assertEqual(row["effects"], ["read", "write", "trap"])
            self.assertEqual(row["output_argument_index"], 1)
            self.assertEqual(row["unsigned_int_bits"], 32)
            self.assertEqual(row["unsigned_long_bits"], width)
            self.assertEqual(row["result_code"], 1)
            self.assertEqual(row["operation"], "complement")
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["source_interpreter_bounds"]["instruction_fuel"], 65536)
        self.assertEqual(abi["source_interpreter_bounds"]["block_fuel"], 8192)
        self.assertFalse(abi["output"]["in_place"])
        self.assertEqual(abi["exact_cost"]["maximum_instructions"], 36901)
        self.assertEqual(abi["exact_cost"]["maximum_blocks"], 4104)

    def test_04_complete_original_corpus(self):
        rows = list(cases.selected_cases())
        self.assertEqual(len(rows), 1174)
        self.assertEqual(len({row["label"] for row in rows}), 1174)
        self.assertEqual(cases.PLANNED_CASES, 1174)
        for entry in EXPORTS:
            self.assertEqual(sum(row["entry"] == entry for row in rows), 587)
        for row in rows:
            require_case(self, row, CORPUS_OBSERVATIONS)

    def test_05_independent_literals_at_all_eight_offsets(self):
        literals = literal_rows()
        self.assertEqual(len({(row[0], row[1]) for row in literals}), 96)
        self.assertEqual(sum(row[0].startswith("tail/") for row in literals), 40)
        for label, entry, source_hex, initial_hex, raw_count, status, output_hex, extent in literals:
            source, initial = bytes.fromhex(source_hex), bytes.fromhex(initial_hex)
            expected = ref.expected(entry, source, initial, raw_count)
            self.assertIs(type(status), int)
            self.assertEqual(expected, {"return": status, "output": bytes.fromhex(output_hex),
                                        "required_bytes": extent})
            for offset in range(8):
                row = require_case(self, make_case(label, entry, initial, raw_count, source),
                                   GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], status)
                self.assertEqual(row["required_bytes"], extent)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 96 * 8)

    def test_06_exhaustive_first_byte_and_alignment(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for value in range(256):
                initial = bytes((value,)) + b"\xa5" * unit
                source = bytes((255 - value,)) + b"\x3c" * unit
                for offset in range(8):
                    row = require_case(self, make_case("byte/%s/%d/%d" % (entry, value, offset),
                                       entry, initial, 1, source), PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual(bytes.fromhex(row["output_root_after"])[32 + offset + unit], 165)

    def test_07_zero_precedes_rounding_after_both_capture_bounds(self):
        for entry in EXPORTS:
            for count in (0, 1 << 32, 0xffffffff00000000):
                for length in (0, 1, 4096):
                    row = require_case(self, make_case("empty/%s/%d/%d" % (entry, count, length),
                                       entry, b"\x9d" * length, count, b""), PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["return_u64"], 0)
                    self.assertEqual(row["actual_interpreter"]["instructions"], 15)
                    self.assertEqual(row["actual_interpreter"]["blocks"], 4)
                    self.assertEqual(row["actual_interpreter"]["loads"], [])
                    self.assertEqual(row["actual_interpreter"]["stores"], [])
            for source, destination, label in (
                (b"", b"\x6a" * 4097, "oversize-output"),
                (b"\x6a" * 4097, b"", "oversize-source"),
                (b"\x6a" * 4097, b"\x6a" * 4097, "both-oversize"),
            ):
                refused = require_case(self, make_case(label + "/" + entry, entry,
                                       destination, 0, source), PROPERTY_OBSERVATIONS)
                self.assertEqual(refused["return_u64"], EINVAL)
                visits = refused["actual_interpreter"]["block_visits"]
                self.assertNotIn(entry + ":normalize", visits)
                if len(destination) > 4096:
                    self.assertNotIn(entry + ":capture_source", visits)
                self.assertEqual(refused["actual_interpreter"]["loads"], [])
                self.assertEqual(refused["actual_interpreter"]["stores"], [])

    def test_08_complete_word_extent_and_unmasked_tail(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (1, 7, 8, width - 1, width, width + 1, 2 * width - 1):
                required = ((count + width - 1) // width) * (width // 8)
                initial, source = b"\xa5" * (required + 3), b"\x3c" * (required + 3)
                row = require_case(self, make_case("whole-tail/%s/%d" % (entry, count),
                                   entry, initial, count, source), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["required_bytes"], required)
                after = bytes.fromhex(row["output_root_after"])[32:32 + len(initial)]
                self.assertEqual(after[required:], b"\xa5" * 3)
                self.assertEqual(after[:required], b"\xc3" * required)
                refusal = require_case(self, make_case("short-destination/%s/%d" % (entry, count),
                                       entry, initial[:required - 1], count, source), PROPERTY_OBSERVATIONS)
                self.assertEqual(refusal["return_u64"], EINVAL)
                refusal = require_case(self, make_case("short-source/%s/%d" % (entry, count),
                                       entry, initial, count, source[:required - 1]), PROPERTY_OBSERVATIONS)
                self.assertEqual(refusal["return_u64"], EINVAL)
                self.assertEqual(refusal["actual_interpreter"]["loads"], [])
                self.assertEqual(refusal["actual_interpreter"]["stores"], [])

    def test_09_low32_aliases_in_both_word_profiles(self):
        for entry in EXPORTS:
            for count in (0, 1, 31, 32, 33, 64, 65, 32769):
                baseline = ref.expected(entry, b"\x27" * 24, b"\xa5" * 24, count)
                for high in (1, 0x7fffffff, 0xffffffff):
                    raw = (high << 32) | count
                    row = require_case(self, make_case("alias-property/%s/%d/%d" % (entry, high, count),
                                       entry, b"\xa5" * 24, raw, b"\x27" * 24), PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["raw_nbits"], raw)
                    self.assertEqual(row["return_u64"], baseline["return"])
                    self.assertEqual(row["required_bytes"], baseline["required_bytes"])

    def test_10_full_capacity_and_exact_costs(self):
        for entry in EXPORTS:
            row = require_case(self, make_case("full/" + entry, entry,
                               b"\xa5" * 4096, 32768, b"\x17" * 4096), PROPERTY_OBSERVATIONS)
            actual = row["actual_interpreter"]
            self.assertEqual(actual["instructions"], 36901)
            self.assertEqual(actual["blocks"], 4104)
            self.assertEqual(len(actual["stores"]), 4096)
            self.assertEqual(len(actual["loads"]), 4096)
            for count in (32769, 65535, 0xffffffdf, 0xffffffe0, 0xffffffff):
                refused = require_case(self, make_case("range-overflow/%s/%d" % (entry, count),
                                       entry, b"\xa5" * 4096, count, b"\x17" * 4096),
                                       PROPERTY_OBSERVATIONS)
                self.assertEqual(refused["return_u64"], EINVAL)
                self.assertNotIn(entry + ":extent", refused["actual_interpreter"]["block_visits"])
                self.assertEqual(refused["actual_interpreter"]["loads"], [])
                self.assertEqual(refused["actual_interpreter"]["stores"], [])
            for source, destination, label in (
                (b"\x17" * 4096, b"\xa5" * 4095, "output-short"),
                (b"\x17" * 4095, b"\xa5" * 4096, "input-short"),
            ):
                refused = require_case(self, make_case("full/" + label + "/" + entry,
                                       entry, destination, 32768, source), PROPERTY_OBSERVATIONS)
                self.assertEqual(refused["return_u64"], EINVAL)

    def test_11_double_complement_and_full_extent_properties(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (0, 1, width - 1, width, width + 1, 127):
                source = bytes((37 * index + 19) % 256 for index in range(24))
                initial = b"\xa5" * 24
                first = require_case(self, make_case("involution-first/%s/%d" % (entry, count),
                                     entry, initial, count, source), PROPERTY_OBSERVATIONS)
                output = bytes.fromhex(first["output_root_after"])[32:56]
                n = first["required_bytes"]
                for index in range(n):
                    self.assertEqual(source[index] + output[index], 255)
                    self.assertEqual(source[index] & output[index], 0)
                again = require_case(self, make_case("involution-again/%s/%d" % (entry, count),
                                     entry, source, count, output), PROPERTY_OBSERVATIONS)
                self.assertEqual(bytes.fromhex(again["output_root_after"])[32:56], source)

    def test_12_python_scalar_view_and_alias_refusals(self):
        for entry in EXPORTS:
            for invalid in (False, True, 0.0, 1.0, -1, 1 << 64, None, "1"):
                destination = bytearray(b"\xa5" * 8)
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, b"\x3c" * 8, destination, invalid)
                with self.assertRaises(ValueError):
                    ref.expected(entry, b"\x3c" * 8, destination, invalid)
                self.assertEqual(destination, b"\xa5" * 8)
                REFUSAL_OBSERVATIONS.append({"kind": "python-scalar", "entry": entry,
                                             "invalid": repr(invalid), "refused": True})
            root = bytearray(16)
            examples = (
                ("readonly-output", (b"\x3c" * 8, b"\xa5" * 8, 1)),
                ("strided-output", (b"\x3c" * 8, memoryview(root)[::2], 1)),
                ("strided-source", (memoryview(root)[::2], bytearray(8), 1)),
                ("typed-source", (memoryview(root).cast("I"), bytearray(16), 1)),
                ("aliased-source-output", (memoryview(root).toreadonly(), memoryview(root), 0)),
            )
            for label, args in examples:
                before = bytes(root)
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, *args)
                self.assertEqual(bytes(root), before)
                REFUSAL_OBSERVATIONS.append({"kind": label, "entry": entry, "refused": True})
            for flag in (0, 1.0):
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, b"\x3c" * 8, bytearray(8), 1, trace=flag)
                REFUSAL_OBSERVATIONS.append({"kind": "trace-type", "entry": entry,
                                             "invalid": repr(flag), "refused": True})

    def test_13_forty_eight_scoped_semantic_mutants(self):
        self.assertEqual(len(SEMANTIC_MUTANTS), 48)
        self.assertEqual(len({row[0] for row in SEMANTIC_MUTANTS}), 48)
        for label, entry, old, replacement, initial_hex, count, captured_hex in SEMANTIC_MUTANTS:
            mutated = scoped_replace(SOURCE, entry, old, replacement)
            program = vm.parse(mutated)
            case = make_case(label, entry, bytes.fromhex(initial_hex), count, bytes.fromhex(captured_hex))
            row = record_case(case, program=program)
            with self.assertRaises(ValueError, msg=label):
                validate_observation(row)
            expected = (row["expected_return_u64"], row["expected_output_root_after"])
            actual = (row["return_u64"], row["output_root_after"])
            self.assertIsNone(row["exception"], label)
            self.assertNotEqual(actual, expected, label)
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

    def test_15_strict_json_observer_types(self):
        for entry in EXPORTS:
            row = record_case(make_case("strict/" + entry, entry, b"\xa5" * 8, 1, b"\xff" * 8))
            baseline = json.loads(json.dumps(row))
            validate_observation(baseline)
            changes = (
                (("raw_nbits",), True), (("raw_nbits",), 1.0),
                (("offset",), False), (("offset",), 0.0),
                (("return_u64",), False), (("return_u64",), 0.0),
                (("expected_return_u64",), False),
                (("required_bytes",), float(row["required_bytes"])),
                (("actual_interpreter", "return"), False),
                (("actual_interpreter", "active_frames_max"), True),
                (("actual_interpreter", "instructions"), float(row["actual_interpreter"]["instructions"])),
                (("actual_interpreter", "blocks"), float(row["actual_interpreter"]["blocks"])),
                (("actual_interpreter", "stores"), {}), (("actual_interpreter", "stores"), ""),
                (("actual_interpreter", "loads"), {}), (("actual_interpreter", "loads"), ""),
                (("actual_interpreter", "stores", 0, 0), False),
                (("actual_interpreter", "stores", 0, 0), 0.0),
                (("actual_interpreter", "stores", 0, 1), False),
                (("actual_interpreter", "stores", 0, 1), 0.0),
                (("actual_interpreter", "loads", 0, 1), False),
                (("actual_interpreter", "loads", 0, 1), 0.0),
                (("actual_interpreter", "loads", 0, 2), 255.0),
                (("actual_interpreter", "block_visits", entry + ":start"), True),
                (("captured",), row["captured"].upper()),
            )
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
            for container in ({}, ""):
                empty = json.loads(json.dumps(record_case(make_case("empty-strict/" + entry, entry, b"", 0, b""))))
                for field in ("stores", "loads"):
                    changed = copy.deepcopy(empty)
                    changed["actual_interpreter"][field] = container
                    with self.assertRaises(ValueError):
                        validate_observation(changed)
                    REFUSAL_OBSERVATIONS.append({"kind": "observer-empty", "entry": entry,
                                                 "actual": changed, "refused": True})

    def test_16_full_linux_definitions_and_type_sources(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(set(lock), {"schema", "repository", "commit", "scope", "files",
                                    "definitions", "selected_functions", "exact_source_notes"})
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(lock["selected_functions"], ["__bitmap_complement", "bitmap_complement"])
        self.assertEqual(len(lock["files"]), 23)
        self.assertEqual(len(lock["definitions"]), 12)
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
        generic = next(row["text"] for row in lock["definitions"]
                       if row["upstream_path"] == "lib/bitmap.c" and row["first_line"] == 74)
        inline = next(row["text"] for row in lock["definitions"]
                      if row["upstream_path"] == "include/linux/bitmap.h" and row["first_line"] == 393)
        self.assertIn("lim = BITS_TO_LONGS(bits)", generic)
        self.assertIn("dst[k] = ~src[k];", generic)
        self.assertIn("*dst = ~(*src);", inline)
        self.assertNotIn("BITMAP_LAST_WORD_MASK", generic + inline)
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

    def test_18_small_constant_and_runtime_branch_agree(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            initial = b"\xa5" * (unit + 3)
            captured = bytes(range(1, unit + 4))
            for count in (1, width // 2, width):
                row = require_case(self, make_case("small-constant/%s/%d" % (entry, count),
                                   entry, initial, count, captured), PROPERTY_OBSERVATIONS)
                word = int.from_bytes(captured[:unit], "little")
                small_word = (((1 << width) - 1) ^ word).to_bytes(unit, "little")
                expected = small_word + initial[unit:]
                self.assertEqual(bytes.fromhex(row["output_root_after"])[32:32 + len(initial)], expected)
                self.assertEqual(row["required_bytes"], unit)

    def test_19_source_case_clones_and_complete_raw_fields(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual(len(first), 1174)
        self.assertEqual(len(second), 1174)
        for left, right in zip(first, second):
            self.assertEqual(set(left), {"label", "entry", "arguments"})
            self.assertEqual(left, right)
            self.assertIs(type(left["arguments"]), tuple)
            self.assertIs(type(left["arguments"][0]), bytes)
            self.assertIs(type(left["arguments"][1]), bytearray)
            self.assertIsNot(left["arguments"][1], right["arguments"][1])
            self.assertIs(type(left["arguments"][2]), int)
            self.assertTrue(0 <= left["arguments"][2] <= MASK64)
        left = next(row for row in first if len(row["arguments"][1]) == 8)
        right = next(row for row in second if row["label"] == left["label"])
        before = bytes(right["arguments"][1])
        left["arguments"][1][0] ^= 255
        self.assertEqual(bytes(right["arguments"][1]), before)

    def test_20_exact_memory_cost_short_fuel_and_checked_shifts(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (0, 1, width, width + 1):
                row = require_case(self, make_case("cost/%s/%d" % (entry, count),
                                   entry, b"\xa5" * 24, count, b"\x27" * 24), PROPERTY_OBSERVATIONS)
                n, actual = row["required_bytes"], row["actual_interpreter"]
                self.assertEqual(actual["instructions"], 15 if n == 0 else 37 + 9 * n)
                self.assertEqual(actual["blocks"], 4 if n == 0 else n + 8)
            for kind in ("instruction-fuel", "block-fuel", "checked-shift"):
                destination = bytearray(b"\xa5" * 8)
                before = bytes(destination)
                memory_before = (vm.COUNTERS["loads"], vm.COUNTERS["stores"])
                if kind == "instruction-fuel":
                    with self.assertRaisesRegex(ValueError, "instruction fuel"):
                        vm.run(PROGRAM, entry, b"\x3c" * 8, destination, 1, fuel=1)
                elif kind == "block-fuel":
                    old = vm.BLOCK_FUEL[entry]
                    try:
                        vm.BLOCK_FUEL[entry] = 1
                        with self.assertRaisesRegex(ValueError, "block fuel"):
                            vm.run(PROGRAM, entry, b"\x3c" * 8, destination, 1)
                    finally:
                        vm.BLOCK_FUEL[entry] = old
                    self.assertEqual(vm.BLOCK_FUEL[entry], 8192)
                else:
                    old = 'ex_log_word:u64 = const() {"value":%d}' % (5 if width == 32 else 6)
                    mutated = scoped_replace(SOURCE, entry, old, 'ex_log_word:u64 = const() {"value":64}')
                    program = vm.parse(mutated)
                    with self.assertRaisesRegex(ValueError, "checked shift range"):
                        vm.run(program, entry, b"\x3c" * 8, destination, 1)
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
    author = importlib.import_module("author_linux_bitmap_complement_v1")
    ref = importlib.import_module("linux_bitmap_complement_v1_reference")
    cases = importlib.import_module("linux_bitmap_complement_v1_cases")
    vm = importlib.import_module("linux_bitmap_complement_v1_text")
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
        "schema": "heptakernel.linux-bitmap-complement-v1-source-controls.v1",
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
