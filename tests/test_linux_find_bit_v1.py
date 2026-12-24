#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure bounded find-bit source controls; no compiler, gate or native execution."""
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
EXPORTS = ("native_linux_find_next_bit32_v1","native_linux_find_next_zero_bit32_v1","native_linux_find_next_bit64_v1","native_linux_find_next_zero_bit64_v1",)
WIDTHS = (32, 32, 64, 64)
ZERO_SEARCH = (False, True, False, True)
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
INITIAL_OUTPUT = bytes.fromhex("a55ac33c96696996")
FIXTURES = ROOT / "tests/fixtures/linux_find_bit_v1"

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
        if type(row) is not tuple or len(row) != 8:
            raise ValueError("complete literal shape")
        if any(type(row[index]) is not str for index in (0, 1, 2, 5, 7)):
            raise ValueError("literal text fields")
        if any(type(row[index]) is not int or not 0 <= row[index] <= MASK64
               for index in (3, 4, 6)):
            raise ValueError("literal exact full-width carriers")
    return rows


def make_case(label, entry, captured, size, offset, output=INITIAL_OUTPUT):
    return {"label": label, "entry": entry,
            "arguments": (bytes(captured), size, offset, bytearray(output))}


def record_case(case, *, program=None, offset=0):
    if type(offset) is not int or not 0 <= offset <= 7:
        raise ValueError("exact bounded allocation offset")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(arguments) is not tuple or len(arguments) != 4:
        raise ValueError("four supplied arguments")
    captured, size, start, initial = arguments
    if type(captured) is not bytes or type(initial) is not bytearray:
        raise TypeError("exact captured bytes and independent mutable output")
    if any(type(value) is not int or not 0 <= value <= MASK64 for value in (size, start)):
        raise ValueError("exact raw u64 inputs")
    before_output = bytes(initial)
    prefix = 32 + offset
    input_root = bytearray(b"\xa3" * prefix + captured + b"\x7d" * 32)
    output_root = bytearray(b"\xc7" * prefix + before_output + b"\x59" * 32)
    input_before, output_before = bytes(input_root), bytes(output_root)
    input_view = memoryview(input_root)[prefix:prefix + len(captured)].toreadonly()
    output_view = memoryview(output_root)[prefix:prefix + len(before_output)]
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry,
                        input_view, size, start, output_view, trace=True)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    expected = ref.expected(entry, captured, size, start, before_output)
    expected_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    return {"case": label, "entry": entry, "raw_size": size, "raw_offset": start,
            "offset": offset, "captured": captured.hex(), "output_before": before_output.hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected["return"],
            "expected_position": expected["position"],
            "input_root_before": input_before.hex(), "input_root_after": bytes(input_root).hex(),
            "output_root_before": output_before.hex(), "output_root_after": bytes(output_root).hex(),
            "expected_output_root_after": expected_root.hex(), "actual_interpreter": actual}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "raw_size", "raw_offset", "offset", "captured", "output_before",
        "return_u64", "exception", "expected_return_u64", "expected_position",
        "input_root_before", "input_root_after", "output_root_before", "output_root_after",
        "expected_output_root_after", "actual_interpreter"}, "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact case and known entry")
    need(all(type(row[field]) is int and 0 <= row[field] <= MASK64
             for field in ("raw_size", "raw_offset")), "raw input carriers never bool or float")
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
    expected = ref.expected(row["entry"], decoded["captured"], row["raw_size"],
                            row["raw_offset"], decoded["output_before"])
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int,
         "exact result carriers")
    need(row["return_u64"] == row["expected_return_u64"] == expected["return"],
         "independent complete return")
    need(row["expected_position"] is None if expected["position"] is None else
         type(row["expected_position"]) is int and row["expected_position"] == expected["position"],
         "exact optional position")
    prefix = 32 + row["offset"]
    need(decoded["input_root_before"] == b"\xa3" * prefix + decoded["captured"] + b"\x7d" * 32,
         "complete original input allocation")
    need(decoded["output_root_before"] == b"\xc7" * prefix + decoded["output_before"] + b"\x59" * 32,
         "complete original output allocation")
    need(decoded["input_root_after"] == decoded["input_root_before"], "entire input root unchanged")
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    need(decoded["output_root_after"] == wanted_root == decoded["expected_output_root_after"],
         "complete output allocation including both guards")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpretation returned")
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
    need(sum(visits.values()) == actual["blocks"], "full block visit count")
    stores = actual["stores"]
    need(type(stores) is list, "exact store list")
    expected_stores = list(enumerate(expected["output"])) if expected["return"] == 0 else []
    need(len(stores) == len(expected_stores), "eight success stores or zero failure stores")
    for store, wanted in zip(stores, expected_stores):
        need(type(store) is tuple and len(store) == 2 and
             all(type(value) is int for value in store) and store == wanted,
             "exact byte-store indices and values")
    loads = actual["loads"]
    need(type(loads) is list, "exact load list")
    width = WIDTHS[EXPORTS.index(row["entry"])]
    size, start = row["raw_size"] % (1 << width), row["raw_offset"] % (1 << width)
    if expected["return"] != 0 or start >= size:
        expected_indices = []
    else:
        last_word = (expected["position"] if expected["position"] < size else size - 1) // width
        expected_indices = list(range((start // width) * (width // 8),
                                      (last_word + 1) * (width // 8)))
    need(len(loads) == len(expected_indices), "complete captured-word load count")
    for load, index in zip(loads, expected_indices):
        need(type(load) is tuple and len(load) == 3 and type(load[0]) is str and
             load[0] == row["entry"] and type(load[1]) is int and type(load[2]) is int,
             "typed load fields")
        need(load[1] == index and 0 <= index < len(decoded["captured"]) and
             load[2] == decoded["captured"][index], "ascending full-word byte loads")
    if expected["return"]:
        need(decoded["output_root_before"] == decoded["output_root_after"],
             "failure performs no partial publication")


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
    ("bit32/head-mask", "native_linux_find_next_bit32_v1", "in_remainder_mask:u64 = const() {\"value\":31}", "in_remainder_mask:u64 = const() {\"value\":0}", "03000000", 32, 1, "a55ac33c96696996"),
    ("bit32/byte-endian", "native_linux_find_next_bit32_v1", "l0_shift1:u64 = const() {\"value\":8}", "l0_shift1:u64 = const() {\"value\":0}", "00020000", 32, 0, "a55ac33c96696996"),
    ("bit32/zero-word-guard", "native_linux_find_next_bit32_v1", "se_found:bool = compare.ne(se_candidate,se_zero)", "se_found:bool = compare.eq(se_candidate,se_zero)", "0000000001000000", 33, 0, "a55ac33c96696996"),
    ("bit32/advance-bound", "native_linux_find_next_bit32_v1", "ad_end:bool = compare.ge(ad_first_bit,ad_size)", "ad_end:bool = compare.le(ad_first_bit,ad_size)", "0000000001000000", 33, 0, "a55ac33c96696996"),
    ("bit32/tail-clamp", "native_linux_find_next_bit32_v1", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_size)", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_found)", "00000080", 1, 0, "a55ac33c96696996"),
    ("bit32/missing-last-store", "native_linux_find_next_bit32_v1", "  _ = buffer.store(p6_output,p6_index7,p6_byte7)\n", "", "", 0, 0, "a55ac33c96696996"),
    ("bit32/output-shape", "native_linux_find_next_bit32_v1", "st_valid:bool = compare.eq(st_length,st_eight)", "st_valid:bool = compare.ge(st_length,st_eight)", "01000000", 1, 0, "a55ac33c96696996a5"),
    ("bit32/complete-word-extent", "native_linux_find_next_bit32_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "01000000", 1, 0, "a55ac33c96696996"),
    ("bit32/raw-word-normalization", "native_linux_find_next_bit32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "", 4294967297, 4294967297, "a55ac33c96696996"),
    ("bit32/captured-view-cap", "native_linux_find_next_bit32_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":4097}", ("00" * 4097), 0, 0, "a55ac33c96696996"),
    ("zero_bit32/head-mask", "native_linux_find_next_zero_bit32_v1", "in_remainder_mask:u64 = const() {\"value\":31}", "in_remainder_mask:u64 = const() {\"value\":0}", "fcffffff", 32, 1, "a55ac33c96696996"),
    ("zero_bit32/byte-endian", "native_linux_find_next_zero_bit32_v1", "l0_shift1:u64 = const() {\"value\":8}", "l0_shift1:u64 = const() {\"value\":0}", "fffdffff", 32, 0, "a55ac33c96696996"),
    ("zero_bit32/zero-word-guard", "native_linux_find_next_zero_bit32_v1", "se_found:bool = compare.ne(se_candidate,se_zero)", "se_found:bool = compare.eq(se_candidate,se_zero)", "fffffffffeffffff", 33, 0, "a55ac33c96696996"),
    ("zero_bit32/advance-bound", "native_linux_find_next_zero_bit32_v1", "ad_end:bool = compare.ge(ad_first_bit,ad_size)", "ad_end:bool = compare.le(ad_first_bit,ad_size)", "fffffffffeffffff", 33, 0, "a55ac33c96696996"),
    ("zero_bit32/tail-clamp", "native_linux_find_next_zero_bit32_v1", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_size)", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_found)", "ffffff7f", 1, 0, "a55ac33c96696996"),
    ("zero_bit32/missing-last-store", "native_linux_find_next_zero_bit32_v1", "  _ = buffer.store(p6_output,p6_index7,p6_byte7)\n", "", "", 0, 0, "a55ac33c96696996"),
    ("zero_bit32/output-shape", "native_linux_find_next_zero_bit32_v1", "st_valid:bool = compare.eq(st_length,st_eight)", "st_valid:bool = compare.ge(st_length,st_eight)", "feffffff", 1, 0, "a55ac33c96696996a5"),
    ("zero_bit32/complete-word-extent", "native_linux_find_next_zero_bit32_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "feffffff", 1, 0, "a55ac33c96696996"),
    ("zero_bit32/raw-word-normalization", "native_linux_find_next_zero_bit32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551615}", "", 4294967297, 4294967297, "a55ac33c96696996"),
    ("zero_bit32/captured-view-cap", "native_linux_find_next_zero_bit32_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":4097}", ("00" * 4097), 0, 0, "a55ac33c96696996"),
    ("zero_bit32/zero-bit-inversion", "native_linux_find_next_zero_bit32_v1", "se_inverted:u64 = int.sub.wrap(se_all,se_word)", "se_inverted:u64 = bit.and(se_all,se_word)", "fdffffff", 32, 0, "a55ac33c96696996"),
    ("bit64/head-mask", "native_linux_find_next_bit64_v1", "in_remainder_mask:u64 = const() {\"value\":63}", "in_remainder_mask:u64 = const() {\"value\":0}", "0300000000000000", 64, 1, "a55ac33c96696996"),
    ("bit64/byte-endian", "native_linux_find_next_bit64_v1", "l0_shift1:u64 = const() {\"value\":8}", "l0_shift1:u64 = const() {\"value\":0}", "0002000000000000", 64, 0, "a55ac33c96696996"),
    ("bit64/zero-word-guard", "native_linux_find_next_bit64_v1", "se_found:bool = compare.ne(se_candidate,se_zero)", "se_found:bool = compare.eq(se_candidate,se_zero)", "00000000000000000100000000000000", 65, 0, "a55ac33c96696996"),
    ("bit64/advance-bound", "native_linux_find_next_bit64_v1", "ad_end:bool = compare.ge(ad_first_bit,ad_size)", "ad_end:bool = compare.le(ad_first_bit,ad_size)", "00000000000000000100000000000000", 65, 0, "a55ac33c96696996"),
    ("bit64/tail-clamp", "native_linux_find_next_bit64_v1", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_size)", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_found)", "0000000000000080", 1, 0, "a55ac33c96696996"),
    ("bit64/missing-last-store", "native_linux_find_next_bit64_v1", "  _ = buffer.store(p6_output,p6_index7,p6_byte7)\n", "", "", 0, 0, "a55ac33c96696996"),
    ("bit64/output-shape", "native_linux_find_next_bit64_v1", "st_valid:bool = compare.eq(st_length,st_eight)", "st_valid:bool = compare.ge(st_length,st_eight)", "0100000000000000", 1, 0, "a55ac33c96696996a5"),
    ("bit64/complete-word-extent", "native_linux_find_next_bit64_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "0100000000000000", 1, 0, "a55ac33c96696996"),
    ("bit64/raw-word-normalization", "native_linux_find_next_bit64_v1", "no_mask:u64 = const() {\"value\":18446744073709551615}", "no_mask:u64 = const() {\"value\":4294967295}", "", 4294967297, 4294967297, "a55ac33c96696996"),
    ("bit64/captured-view-cap", "native_linux_find_next_bit64_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":4097}", ("00" * 4097), 0, 0, "a55ac33c96696996"),
    ("zero_bit64/head-mask", "native_linux_find_next_zero_bit64_v1", "in_remainder_mask:u64 = const() {\"value\":63}", "in_remainder_mask:u64 = const() {\"value\":0}", "fcffffffffffffff", 64, 1, "a55ac33c96696996"),
    ("zero_bit64/byte-endian", "native_linux_find_next_zero_bit64_v1", "l0_shift1:u64 = const() {\"value\":8}", "l0_shift1:u64 = const() {\"value\":0}", "fffdffffffffffff", 64, 0, "a55ac33c96696996"),
    ("zero_bit64/zero-word-guard", "native_linux_find_next_zero_bit64_v1", "se_found:bool = compare.ne(se_candidate,se_zero)", "se_found:bool = compare.eq(se_candidate,se_zero)", "fffffffffffffffffeffffffffffffff", 65, 0, "a55ac33c96696996"),
    ("zero_bit64/advance-bound", "native_linux_find_next_zero_bit64_v1", "ad_end:bool = compare.ge(ad_first_bit,ad_size)", "ad_end:bool = compare.le(ad_first_bit,ad_size)", "fffffffffffffffffeffffffffffffff", 65, 0, "a55ac33c96696996"),
    ("zero_bit64/tail-clamp", "native_linux_find_next_zero_bit64_v1", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_size)", "branch rs_in_range publish0(rs_output,rs_found) publish0(rs_output,rs_found)", "ffffffffffffff7f", 1, 0, "a55ac33c96696996"),
    ("zero_bit64/missing-last-store", "native_linux_find_next_zero_bit64_v1", "  _ = buffer.store(p6_output,p6_index7,p6_byte7)\n", "", "", 0, 0, "a55ac33c96696996"),
    ("zero_bit64/output-shape", "native_linux_find_next_zero_bit64_v1", "st_valid:bool = compare.eq(st_length,st_eight)", "st_valid:bool = compare.ge(st_length,st_eight)", "feffffffffffffff", 1, 0, "a55ac33c96696996a5"),
    ("zero_bit64/complete-word-extent", "native_linux_find_next_zero_bit64_v1", "ex_enough:bool = compare.ge(ex_length64,ex_required)", "ex_enough:bool = compare.gt(ex_length64,ex_required)", "feffffffffffffff", 1, 0, "a55ac33c96696996"),
    ("zero_bit64/raw-word-normalization", "native_linux_find_next_zero_bit64_v1", "no_mask:u64 = const() {\"value\":18446744073709551615}", "no_mask:u64 = const() {\"value\":4294967295}", "", 4294967297, 4294967297, "a55ac33c96696996"),
    ("zero_bit64/captured-view-cap", "native_linux_find_next_zero_bit64_v1", "cp_cap:usize = const() {\"value\":4096}", "cp_cap:usize = const() {\"value\":4097}", ("00" * 4097), 0, 0, "a55ac33c96696996"),
    ("zero_bit64/zero-bit-inversion", "native_linux_find_next_zero_bit64_v1", "se_inverted:u64 = int.sub.wrap(se_all,se_word)", "se_inverted:u64 = bit.and(se_all,se_word)", "fdffffffffffffff", 64, 0, "a55ac33c96696996"),
)

PARSER_MUTANTS = (
    ("profile", None, "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "hia-asm.v1 hepta.hia.program.disjoint.v2 selfhost_elf"),
    ("export-order", None, "exports(native_linux_find_next_bit32_v1,native_linux_find_next_zero_bit32_v1,native_linux_find_next_bit64_v1,native_linux_find_next_zero_bit64_v1)", "exports(native_linux_find_next_zero_bit64_v1,native_linux_find_next_bit64_v1,native_linux_find_next_zero_bit32_v1,native_linux_find_next_bit32_v1)"),
    ("signature", "native_linux_find_next_bit32_v1", "captured:readbuf,raw_size:u64,raw_offset:u64,output:mutbuf) ->", "captured:mutbuf,raw_size:u64,raw_offset:u64,output:mutbuf) ->"),
    ("effects", "native_linux_find_next_bit32_v1", "effects(read,write,trap)", "effects(read,write)"),
    ("blank-line", "native_linux_find_next_bit32_v1", "\nblock start(", "\n\nblock start("),
    ("block-duplicate", "native_linux_find_next_bit32_v1", "block capture(", "block start("),
    ("function-wide-ssa", "native_linux_find_next_bit32_v1", "cp_length:usize = buffer.len(cp_input)", "st_length:usize = buffer.len(cp_input)"),
    ("branch-type", "native_linux_find_next_bit32_v1", "branch st_valid capture(", "branch st_length capture("),
    ("edge-arity", "native_linux_find_next_bit32_v1", "capture(captured,raw_size,raw_offset,output) invalid()", "capture(captured,raw_size,output) invalid()"),
    ("edge-type", "native_linux_find_next_bit32_v1", "capture(captured,raw_size,raw_offset,output) invalid()", "capture(output,raw_size,raw_offset,captured) invalid()"),
    ("readonly-store", "native_linux_find_next_bit32_v1", "  cp_length:usize = buffer.len(cp_input)", "  bad_index:usize = const() {\"value\":0}\n  bad_byte:u8 = const() {\"value\":1}\n  _ = buffer.store(cp_input,bad_index,bad_byte)\n  cp_length:usize = buffer.len(cp_input)"),
    ("store-index-type", "native_linux_find_next_bit32_v1", "p0_index0:usize = const() {\"value\":0}", "p0_index0:u64 = const() {\"value\":0}"),
    ("byte-range", "native_linux_find_next_bit32_v1", "p0_byte0:u8 = int.cast(p0_part0) {\"mode\":\"wrap\"}", "p0_byte0:u8 = const() {\"value\":256}"),
    ("bool-constant", "native_linux_find_next_bit32_v1", "st_eight:usize = const() {\"value\":8}", "st_eight:usize = const() {\"value\":true}"),
    ("float-constant", "native_linux_find_next_bit32_v1", "st_eight:usize = const() {\"value\":8}", "st_eight:usize = const() {\"value\":8.0}"),
    ("negative-constant", "native_linux_find_next_bit32_v1", "st_eight:usize = const() {\"value\":8}", "st_eight:usize = const() {\"value\":-1}"),
    ("u64-overflow-constant", "native_linux_find_next_bit32_v1", "no_mask:u64 = const() {\"value\":4294967295}", "no_mask:u64 = const() {\"value\":18446744073709551616}"),
    ("unknown-op", "native_linux_find_next_bit32_v1", "se_candidate:u64 = bit.and(se_word,se_mask)", "se_candidate:u64 = bit.xor(se_word,se_mask)"),
    ("nonempty-callgraph", "native_linux_find_next_bit32_v1", "  st_length:usize = buffer.len(output)", "  forbidden_call:u64 = call(captured,raw_size,raw_offset,output) {\"function\":\"native_linux_find_next_bit32_v1\"}\n  st_length:usize = buffer.len(output)"),
    ("duplicate-key", "native_linux_find_next_bit32_v1", "st_eight:usize = const() {\"value\":8}", "st_eight:usize = const() {\"value\":8,\"value\":8}"),
    ("extra-key", "native_linux_find_next_bit32_v1", "st_eight:usize = const() {\"value\":8}", "st_eight:usize = const() {\"value\":8,\"extra\":0}"),
    ("unknown-edge", "native_linux_find_next_bit32_v1", "branch st_valid capture(", "branch st_valid absent("),
    ("entry-back-edge", "native_linux_find_next_bit32_v1", "branch st_valid capture(captured,raw_size,raw_offset,output) invalid()", "branch st_valid start(captured,raw_size,raw_offset,output) invalid()"),
    ("return-type", "native_linux_find_next_bit32_v1", "ret(p6_success)", "ret(p6_byte7)"),
    ("arithmetic-annotation", "native_linux_find_next_bit32_v1", "ad_next:u64 = int.add.wrap(ad_index,ad_one)", "ad_next:u64 = int.add.wrap(ad_index,ad_one) {\"value\":0}"),
    ("load-mutbuf", "native_linux_find_next_bit32_v1", "l0_byte0:u8 = buffer.load(l0_input,l0_at0)", "l0_byte0:u8 = buffer.load(l0_output,l0_at0)"),
    ("shift-type", "native_linux_find_next_bit32_v1", "in_log_word:u64 = const() {\"value\":5}", "in_log_word:usize = const() {\"value\":5}"),
    ("block-unreachable", "native_linux_find_next_bit32_v1", "\nblock invalid()", "\nblock never_reached()\n  never_zero:u64 = const() {\"value\":0}\n  ret(never_zero)\nblock invalid()"),
    ("unterminated-block", "native_linux_find_next_bit32_v1", "  ret(p6_success)\nblock invalid()", "block invalid()"),
    ("missing-end", "native_linux_find_next_bit32_v1", "\nend\n", "\n"),
    ("duplicate-parameter", "native_linux_find_next_bit32_v1", "block capture(cp_input:readbuf,cp_size:u64,cp_offset:u64,cp_output:mutbuf)", "block capture(cp_input:readbuf,cp_size:u64,cp_size:u64,cp_output:mutbuf)"),
    ("annotation-mode", "native_linux_find_next_bit32_v1", "l0_value0:u64 = int.cast(l0_byte0) {\"mode\":\"wrap\"}", "l0_value0:u64 = int.cast(l0_byte0) {\"mode\":\"checked\"}"),
)

class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_and_function_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 4, "blocks": 88, "instructions": 636})
        self.assertEqual(report["pinned_data_files"], 30)
        self.assertTrue(report["function_wide_ssa_unique"])
        self.assertEqual(tuple(PROGRAM), EXPORTS)
        self.assertEqual(tuple(ref.ENTRIES), EXPORTS)
        abi = author.abi_contract()
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual((abi["import_count"], abi["imports"], abi["export_count"]), (0, [], 4))
        self.assertEqual(abi["expected_metadata_bytes"], 32 + 320 * 4)
        self.assertEqual(abi["expected_metadata_bytes"], 1312)
        self.assertEqual(len(abi["exports"]), 4)
        for index, record in enumerate(abi["exports"]):
            self.assertEqual(record["name"], EXPORTS[index])
            self.assertEqual(record["parameter_codes"], [6, 1, 1, 7])
            self.assertEqual((record["result_code"], record["effect_mask"],
                              record["scalar_register_words"], record["metadata_contract"]),
                             (1, 14, 6, 1))
            self.assertEqual((record["unsigned_long_bits"], record["find_zero"]),
                             (WIDTHS[index], ZERO_SEARCH[index]))
            fn = PROGRAM[EXPORTS[index]]
            self.assertEqual(tuple(typ for _, typ in fn["parameters"]),
                             ("readbuf", "u64", "u64", "mutbuf"))
            self.assertEqual(fn["effects"], ("read", "write", "trap"))
            self.assertEqual(len(fn["blocks"]), (21, 21, 23, 23)[index])
            self.assertEqual(sum(len(block["instructions"]) for block in fn["blocks"].values()),
                             (143, 145, 173, 175)[index])
        self.assertEqual(len(author.source_paths()), 41)

    def test_02_complete_parent_inverses_and_original_helpers(self):
        self.assertEqual(full_inverse(self, "typed-whole-inverse.json", "typed-parent.py.txt",
                                     "tests/linux_find_bit_v1_text.py"), 11)
        self.assertEqual(full_inverse(self, "author-whole-inverse.json", "author-parent.py.txt",
                                     "tools/author_linux_find_bit_v1.py"), 4)
        full_inverse(self, "controls-whole-inverse.json", "controls-parent.py.txt",
                     "tests/test_linux_find_bit_v1.py")
        parent = (FIXTURES / "controls-parent.py.txt").read_text(encoding="ascii")
        current = (ROOT / "tests/test_linux_find_bit_v1.py").read_text(encoding="ascii")
        for name in ("identity", "snapshot", "replace_once"):
            old_tree, new_tree = ast.parse(parent), ast.parse(current)
            old = next(node for node in old_tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
            new = next(node for node in new_tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
            self.assertEqual(ast.get_source_segment(parent, old), ast.get_source_segment(current, new))
        parent_vm = (FIXTURES / "typed-parent.py.txt").read_text(encoding="ascii")
        current_vm = (ROOT / "tests/linux_find_bit_v1_text.py").read_text(encoding="ascii")
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            old = next(node for node in ast.parse(parent_vm).body
                       if isinstance(node, ast.FunctionDef) and node.name == name)
            new = next(node for node in ast.parse(current_vm).body
                       if isinstance(node, ast.FunctionDef) and node.name == name)
            self.assertEqual(ast.get_source_segment(parent_vm, old), ast.get_source_segment(current_vm, new))

    def test_03_complete_deterministic_corpus(self):
        labels, per_entry = set(), {entry: 0 for entry in EXPORTS}
        for case in cases.selected_cases():
            self.assertNotIn(case["label"], labels)
            labels.add(case["label"])
            per_entry[case["entry"]] += 1
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(tuple(per_entry.values()), (2845, 2845, 3169, 3169))
        self.assertEqual(len(labels), 12028)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 12028)

    def test_04_independent_literals_all_eight_offsets(self):
        rows = literal_rows()
        self.assertEqual(tuple(sum(row[1] == entry for row in rows) for entry in EXPORTS),
                         (32, 32, 32, 32))
        for label, entry, captured, size, start, initial, status, output in rows:
            oracle = ref.expected(entry, bytes.fromhex(captured), size, start, bytes.fromhex(initial))
            self.assertIs(type(oracle["return"]), int)
            self.assertEqual((oracle["return"], oracle["output"].hex()), (status, output), label)
            for offset in range(8):
                actual = require_case(self, make_case("literal/" + label, entry,
                                      bytes.fromhex(captured), size, start, bytes.fromhex(initial)),
                                      GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(actual["return_u64"], status)
                self.assertEqual(bytes.fromhex(actual["output_root_after"])[32+offset:32+offset+len(bytes.fromhex(initial))],
                                 bytes.fromhex(output))
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_05_complete_first_byte_table_and_alignments(self):
        start_count = len(PROPERTY_OBSERVATIONS)
        for entry, width, zero in zip(EXPORTS, WIDTHS, ZERO_SEARCH):
            for value in range(256):
                captured = bytes((value,)) + bytes((255 if zero else 0,)) * (width // 8 - 1)
                wanted = 0 if zero else 1
                positions = [bit for bit in range(8) if (value // (2 ** bit)) % 2 == wanted]
                result = positions[0] if positions else 8
                for offset in range(8):
                    row = require_case(self, make_case("byte-table/%s/%d" % (entry, value),
                                       entry, captured, 8, 0), PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual(row["expected_position"], result)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start_count, 8192)

    def test_06_each_bit_across_three_words_and_offsets(self):
        start_count = len(PROPERTY_OBSERVATIONS)
        expected_count = 0
        for entry, width, zero in zip(EXPORTS, WIDTHS, ZERO_SEARCH):
            for position in range(2 * width + 3):
                captured = bytearray((255 if zero else 0,) * (3 * (width // 8)))
                captured[position // 8] ^= 1 << (position % 8)
                for start, wanted in ((0, position), (position, position), (position + 1, 2 * width + 3)):
                    row = require_case(self, make_case("one-bit/%s/%d/%d" % (entry, position, start),
                                       entry, captured, 2 * width + 3, start),
                                       PROPERTY_OBSERVATIONS, offset=position % 8)
                    self.assertEqual(row["expected_position"], wanted)
                    expected_count += 1
        self.assertEqual(expected_count, 1188)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start_count, expected_count)

    def test_07_low32_aliases_and_full64_carriers(self):
        for index, entry in enumerate(EXPORTS):
            width, zero = WIDTHS[index], ZERO_SEARCH[index]
            captured = bytes((254 if zero else 1,)) + bytes((255 if zero else 0,)) * (width // 8 - 1)
            for high in (0, 1, 0x80000000, 0xFFFFFFFF):
                raw_size, raw_start = (high << 32) | 1, high << 32
                row = require_case(self, make_case("raw-alias/%s/%d" % (entry, high),
                                   entry, captured, raw_size, raw_start), PROPERTY_OBSERVATIONS)
                self.assertEqual((row["raw_size"], row["raw_offset"]), (raw_size, raw_start))
                if width == 32 or high == 0:
                    self.assertEqual((row["return_u64"], row["expected_position"]), (0, 0))
                else:
                    self.assertEqual(row["return_u64"], EINVAL)
                    self.assertEqual(row["actual_interpreter"]["loads"], [])
            for raw_size in ((1 << 32), (1 << 63), MASK64 - 1, MASK64):
                row = require_case(self, make_case("full-fast/%s/%d" % (entry, raw_size),
                                   entry, b"", raw_size, raw_size), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["expected_position"], raw_size % (1 << width))
                self.assertEqual(row["actual_interpreter"]["loads"], [])

    def test_08_admission_order_and_exact_refusal_steps(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for output_length in (0, 1, 7, 9, 16, 4096):
                row = require_case(self, make_case("shape-first/%s/%d" % (entry, output_length),
                                   entry, bytes(4097), MASK64, 0, bytes((165,)) * output_length),
                                   PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertEqual(row["actual_interpreter"]["instructions"], 6)
                self.assertEqual(row["actual_interpreter"]["loads"], [])
                self.assertEqual(row["actual_interpreter"]["stores"], [])
            for label, captured, size, expected_steps in (
                    ("capture", bytes(4097), 0, 10),
                    ("size-bound", b"", 32769, 18),
                    ("complete-word", bytes(width // 8 - 1), 1, 29)):
                row = require_case(self, make_case(label + "/" + entry, entry, captured, size, 0),
                                   PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertEqual(row["actual_interpreter"]["instructions"], expected_steps)
                self.assertEqual(row["actual_interpreter"]["loads"], [])
                self.assertEqual(row["actual_interpreter"]["stores"], [])

    def test_09_no_load_empty_and_offset_fast_paths(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for size, start in ((0, 0), (0, MASK64), (1, 1), (31, 32),
                                (MASK64 - 1, MASK64), (MASK64, MASK64)):
                for offset in range(8):
                    row = require_case(self, make_case("no-load/%s/%d/%d" % (entry, size, start),
                                       entry, b"", size, start), PROPERTY_OBSERVATIONS, offset=offset)
                    normalized_size, normalized_start = size % (1 << width), start % (1 << width)
                    self.assertGreaterEqual(normalized_start, normalized_size)
                    self.assertEqual(row["expected_position"], normalized_size)
                    self.assertEqual(row["actual_interpreter"]["instructions"], 58)
                    self.assertEqual(row["actual_interpreter"]["loads"], [])
                    self.assertEqual(len(row["actual_interpreter"]["stores"]), 8)

    def test_10_zero_words_partial_tails_and_full_word_access(self):
        for entry, width, zero in zip(EXPORTS, WIDTHS, ZERO_SEARCH):
            unit, fill = width // 8, 255 if zero else 0
            captured = bytearray((fill,) * (3 * unit))
            captured[2 * unit] ^= 1
            row = require_case(self, make_case("skip-two/" + entry, entry, captured, 2 * width + 1, 1),
                               PROPERTY_OBSERVATIONS)
            self.assertEqual(row["expected_position"], 2 * width)
            self.assertEqual([item[1] for item in row["actual_interpreter"]["loads"]], list(range(3 * unit)))
            captured = bytearray((fill,) * unit)
            captured[-1] ^= 128
            row = require_case(self, make_case("tail-clamp/" + entry, entry, captured, width - 1, 0),
                               PROPERTY_OBSERVATIONS)
            self.assertEqual(row["expected_position"], width - 1)
            self.assertEqual([item[1] for item in row["actual_interpreter"]["loads"]], list(range(unit)))
            for length in (unit - 1, unit):
                row = require_case(self, make_case("full-word/%s/%d" % (entry, length),
                                   entry, bytes((fill,)) * length, 1, 0), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL if length < unit else 0)
                self.assertEqual(len(row["actual_interpreter"]["loads"]), 0 if length < unit else unit)

    def test_11_maximum_capture_and_exact_fuel_formulas(self):
        for entry, width, zero in zip(EXPORTS, WIDTHS, ZERO_SEARCH):
            cost = (47 if width == 32 else 77) + (2 if zero else 0)
            word_count = 32768 // width
            empty = bytes((255 if zero else 0,)) * 4096
            miss = require_case(self, make_case("maximum-miss/" + entry, entry, empty, 32768, 0),
                                PROPERTY_OBSERVATIONS)
            self.assertEqual(miss["expected_position"], 32768)
            self.assertEqual(miss["actual_interpreter"]["instructions"], cost * word_count + 77)
            self.assertEqual(miss["actual_interpreter"]["blocks"], (width // 16 + 4) * word_count + 9)
            self.assertEqual(len(miss["actual_interpreter"]["loads"]), 4096)
            captured = bytearray(empty)
            captured[-1] ^= 128
            hit = require_case(self, make_case("maximum-hit/" + entry, entry, captured, 32768, 0),
                               PROPERTY_OBSERVATIONS)
            expected_steps = cost * word_count + 82 + 8 * (width - 1)
            expected_blocks = (width // 16 + 4) * word_count + 11 + 2 * (width - 1)
            self.assertEqual(hit["expected_position"], 32767)
            self.assertEqual(hit["actual_interpreter"]["instructions"], expected_steps)
            self.assertEqual(hit["actual_interpreter"]["blocks"], expected_blocks)
            self.assertLess(expected_steps, 65536)
            self.assertLess(expected_blocks, 8192)
            self.assertEqual(len(hit["actual_interpreter"]["loads"]), 4096)
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, entry, bytes(captured), 32768, 0, bytearray(INITIAL_OUTPUT),
                       fuel=expected_steps - 1)
            REFUSAL_OBSERVATIONS.append({"kind": "fuel", "label": "one-short/" + entry,
                                         "requested": expected_steps - 1, "refused": True})

    def test_12_python_carriers_fuel_and_disjoint_roots(self):
        bad = (
            ("input-str", ("bitmap", 1, 0, bytearray(8)), {}),
            ("input-bool", (False, 1, 0, bytearray(8)), {}),
            ("output-bytes", (bytes(8), 1, 0, bytes(8)), {}),
            ("output-bool", (bytes(8), 1, 0, False), {}),
            ("size-bool", (bytes(8), True, 0, bytearray(8)), {}),
            ("size-float", (bytes(8), 1.0, 0, bytearray(8)), {}),
            ("size-negative", (bytes(8), -1, 0, bytearray(8)), {}),
            ("size-overflow", (bytes(8), 1 << 64, 0, bytearray(8)), {}),
            ("offset-bool", (bytes(8), 1, False, bytearray(8)), {}),
            ("offset-float", (bytes(8), 1, 0.0, bytearray(8)), {}),
            ("offset-negative", (bytes(8), 1, -1, bytearray(8)), {}),
            ("offset-overflow", (bytes(8), 1, 1 << 64, bytearray(8)), {}),
            ("input-stride", (memoryview(bytes(16))[::2], 1, 0, bytearray(8)), {}),
            ("output-stride", (bytes(8), 1, 0, memoryview(bytearray(16))[::2]), {}),
            ("fuel-bool", (bytes(8), 1, 0, bytearray(8)), {"fuel": True}),
            ("fuel-zero", (bytes(8), 1, 0, bytearray(8)), {"fuel": 0}),
            ("fuel-over", (bytes(8), 1, 0, bytearray(8)), {"fuel": 65537}),
            ("trace-int", (bytes(8), 1, 0, bytearray(8)), {"trace": 1}),
            ("missing-argument", (bytes(8), 1, 0), {}),
            ("extra-argument", (bytes(8), 1, 0, bytearray(8), 0), {}),
        )
        start_count = len(REFUSAL_OBSERVATIONS)
        for entry in EXPORTS:
            for label, arguments, kwargs in bad:
                with self.assertRaises((ValueError, TypeError)):
                    vm.run(PROGRAM, entry, *arguments, **kwargs)
                REFUSAL_OBSERVATIONS.append({"kind": "python", "label": entry + "/" + label, "refused": True})
            owner = bytearray(16)
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, entry, memoryview(owner)[:8].toreadonly(), 1, 0, memoryview(owner)[8:])
            REFUSAL_OBSERVATIONS.append({"kind": "python", "label": entry + "/same-owner", "refused": True})
            for size, start in ((True, 0), (1.0, 0), (1, False), (1, 0.0), (-1, 0), (1 << 64, 0)):
                with self.assertRaises(ValueError):
                    ref.expected(entry, bytes(8), size, start, INITIAL_OUTPUT)
                REFUSAL_OBSERVATIONS.append({"kind": "oracle", "label": entry + "/raw-carrier",
                                             "size": size, "start": start, "refused": True})
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - start_count, 108)

    def test_13_scoped_parser_refusals(self):
        self.assertEqual(len(PARSER_MUTANTS), 32)
        for label, entry, old, new in PARSER_MUTANTS:
            mutated = scoped_replace(SOURCE, entry, old, new)
            with self.assertRaises(ValueError):
                vm.parse(mutated)
            PARSER_OBSERVATIONS.append({"label": label, "function": entry,
                                        "source": identity(mutated.encode("ascii")), "refused": True})
        self.assertEqual(len(PARSER_OBSERVATIONS), 32)

    def test_14_actual_text_semantic_mutants(self):
        self.assertEqual(len(SEMANTIC_MUTANTS), 42)
        for label, entry, old, new, captured, size, start, output in SEMANTIC_MUTANTS:
            mutated = scoped_replace(SOURCE, entry, old, new)
            candidate = vm.parse(mutated)
            case = make_case("mutant/" + label, entry, bytes.fromhex(captured), size, start, bytes.fromhex(output))
            baseline = record_case(case)
            validate_observation(baseline)
            actual = record_case(case, program=candidate)
            difference = (actual["exception"] is not None or
                          type(actual["return_u64"]) is not type(baseline["return_u64"]) or
                          actual["return_u64"] != baseline["return_u64"] or
                          actual["input_root_after"] != baseline["input_root_after"] or
                          actual["output_root_after"] != baseline["output_root_after"] or
                          actual["actual_interpreter"]["loads"] != baseline["actual_interpreter"]["loads"] or
                          actual["actual_interpreter"]["stores"] != baseline["actual_interpreter"]["stores"])
            MUTANT_OBSERVATIONS.append({"label": label, "function": entry,
                                        "source": identity(mutated.encode("ascii")),
                                        "baseline": baseline, "actual": actual, "distinguished": difference})
            self.assertTrue(difference, label)
            with self.assertRaises(ValueError):
                validate_observation(actual)
        self.assertEqual(len(MUTANT_OBSERVATIONS), 42)

    def test_15_strict_observer_rejects_json_type_aliases(self):
        changes = (
            ("return-bool", lambda row: row.update(return_u64=False)),
            ("return-float", lambda row: row.update(return_u64=0.0)),
            ("expected-bool", lambda row: row.update(expected_return_u64=False)),
            ("position-bool", lambda row: row.update(expected_position=False)),
            ("size-bool", lambda row: row.update(raw_size=True)),
            ("size-float", lambda row: row.update(raw_size=1.0)),
            ("offset-bool", lambda row: row.update(raw_offset=False)),
            ("offset-float", lambda row: row.update(raw_offset=0.0)),
            ("alignment-bool", lambda row: row.update(offset=False)),
            ("alignment-float", lambda row: row.update(offset=0.0)),
            ("vm-return-bool", lambda row: row["actual_interpreter"].update({"return": False})),
            ("store-index-bool", lambda row: row["actual_interpreter"]["stores"].__setitem__(0, (False, 0))),
            ("store-value-bool", lambda row: row["actual_interpreter"]["stores"].__setitem__(0, (0, False))),
            ("store-value-float", lambda row: row["actual_interpreter"]["stores"].__setitem__(0, (0, 0.0))),
            ("stores-dict", lambda row: row["actual_interpreter"].update(stores={})),
            ("stores-string", lambda row: row["actual_interpreter"].update(stores="")),
            ("load-index-bool", lambda row: row["actual_interpreter"]["loads"].__setitem__(
                0, (row["entry"], False, row["actual_interpreter"]["loads"][0][2]))),
            ("load-value-bool", lambda row: row["actual_interpreter"]["loads"].__setitem__(
                0, (row["entry"], 0, True))),
            ("loads-dict", lambda row: row["actual_interpreter"].update(loads={})),
            ("loads-string", lambda row: row["actual_interpreter"].update(loads="")),
            ("frames-bool", lambda row: row["actual_interpreter"].update(active_frames_max=True)),
            ("instructions-bool", lambda row: row["actual_interpreter"].update(instructions=True)),
            ("blocks-float", lambda row: row["actual_interpreter"].update(blocks=float(row["actual_interpreter"]["blocks"]))),
            ("visits-list", lambda row: row["actual_interpreter"].update(block_visits=[])),
            ("input-guard", lambda row: row.update(input_root_after="00" + row["input_root_after"][2:])),
            ("output-guard", lambda row: row.update(output_root_after="00" + row["output_root_after"][2:])),
            ("truncated-output", lambda row: row.update(output_root_after=row["output_root_after"][:-2])),
            ("extra-key", lambda row: row.update(extra=0)),
        )
        for entry, width, zero in zip(EXPORTS, WIDTHS, ZERO_SEARCH):
            captured = bytes((254 if zero else 1,)) + bytes((255 if zero else 0,)) * (width // 8 - 1)
            baseline = record_case(make_case("strict/" + entry, entry, captured, 1, 0))
            validate_observation(baseline)
            for label, change in changes:
                candidate = copy.deepcopy(baseline)
                change(candidate)
                with self.assertRaises(ValueError):
                    validate_observation(candidate)
                REFUSAL_OBSERVATIONS.append({"kind": "observer", "label": entry + "/" + label,
                                             "actual": candidate, "refused": True})
            empty = record_case(make_case("strict-no-load/" + entry, entry, b"", 0, 0))
            validate_observation(empty)
            for container in ({}, ""):
                candidate = copy.deepcopy(empty)
                candidate["actual_interpreter"]["loads"] = container
                with self.assertRaises(ValueError):
                    validate_observation(candidate)
                REFUSAL_OBSERVATIONS.append({"kind": "observer-empty", "entry": entry,
                                             "actual": candidate, "refused": True})
        self.assertEqual(len(changes), 28)

    def test_16_full_linux_definitions_masks_and_type_profiles(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 24)
        self.assertEqual(len(lock["definitions"]), 10)
        files = {row["upstream_path"]: row for row in lock["files"]}
        for definition in lock["definitions"]:
            text = (ROOT / files[definition["upstream_path"]]["local_path"]).read_text(encoding="ascii")
            self.assertEqual(text.count(definition["text"]), 1)
            self.assertEqual(text[:text.index(definition["text"])].count("\n") + 1, definition["first_line"])
            self.assertEqual(identity(definition["text"].encode("ascii")),
                             {key: definition[key] for key in ("bytes", "sha256", "git_blob")})
        for row in lock["files"]:
            self.assertEqual(identity((ROOT / row["local_path"]).read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
            self.assertEqual(row["mode"], 0o644)
        generic = (ROOT / files["include/asm-generic/bitsperlong.h"]["local_path"]).read_text()
        self.assertIn("(nbits) <= BITS_PER_LONG && (nbits) > 0", generic)
        core = (ROOT / files["lib/find_bit.c"]["local_path"]).read_text()
        self.assertIn("if (unlikely(__start >= sz))", core)
        self.assertIn("FIND_NEXT_BIT(~addr[idx], /* nop */, nbits, start)", core)
        self.assertIn("FIND_NEXT_BIT(addr[idx], /* nop */, nbits, start)", core)

    def test_17_complete_pin_identity_and_mode_refusals(self):
        original = author.PINS[0]
        self.assertEqual(identity(author.read_pin(original)),
                         {key: original[key] for key in ("bytes", "sha256", "git_blob")})
        for field, value in (("bytes", original["bytes"] + 1), ("sha256", "0" * 64),
                             ("git_blob", "0" * 40), ("mode", 0o600)):
            candidate = dict(original)
            candidate[field] = value
            with self.assertRaises(ValueError):
                author.read_pin(candidate)
            REFUSAL_OBSERVATIONS.append({"kind": "pin", "field": field, "refused": True})
        self.assertEqual(author.PINS[0], original)

    def test_18_complement_relation_and_small_header_branch(self):
        for width, set_entry, zero_entry in ((32, EXPORTS[0], EXPORTS[1]),
                                             (64, EXPORTS[2], EXPORTS[3])):
            unit = width // 8
            for size in (1, 7, 8, width - 1, width):
                for value in (0, 1, 85, 128, 170, 254, 255):
                    captured = bytes((value,)) * unit
                    complemented = bytes(255 - value for value in captured)
                    for start in (0, max(0, size - 1), size):
                        left = require_case(self, make_case("complement/set/%d/%d/%d" % (size, value, start),
                                            set_entry, captured, size, start), PROPERTY_OBSERVATIONS)
                        right = require_case(self, make_case("complement/zero/%d/%d/%d" % (size, value, start),
                                             zero_entry, complemented, size, start), PROPERTY_OBSERVATIONS)
                        self.assertEqual(left["expected_position"], right["expected_position"])
                        word = int.from_bytes(captured, "little")
                        if start >= size:
                            header_result = size
                        else:
                            masked = word & (((1 << size) - 1) ^ ((1 << start) - 1))
                            header_result = (masked & -masked).bit_length() - 1 if masked else size
                        self.assertEqual(left["expected_position"], header_result)

    def test_19_source_case_clones_and_raw_fields(self):
        first = list(cases.selected_cases())
        second = list(cases.selected_cases())
        self.assertEqual(len(first), 12028)
        self.assertEqual(len(second), 12028)
        for left, right in zip(first, second):
            self.assertEqual(set(left), {"label", "entry", "arguments"})
            self.assertEqual(left["label"], right["label"])
            self.assertEqual(left["entry"], right["entry"])
            self.assertEqual(left["arguments"], right["arguments"])
            self.assertIs(type(left["arguments"]), tuple)
            self.assertIs(type(left["arguments"][0]), bytes)
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK64 for value in left["arguments"][1:3]))
            self.assertIs(type(left["arguments"][3]), bytearray)
            self.assertIsNot(left["arguments"][3], right["arguments"][3])
        sample = next(row for row in first if len(row["arguments"][3]) == 8)
        again = next(row for row in second if row["label"] == sample["label"])
        original = bytes(again["arguments"][3])
        sample["arguments"][3][0] ^= 255
        self.assertEqual(bytes(again["arguments"][3]), original)

    def test_20_first_result_and_split_search_property(self):
        for entry, width, zero in zip(EXPORTS, WIDTHS, ZERO_SEARCH):
            unit = width // 8
            for value in (0, 1, 3, 85, 128, 170, 254, 255):
                captured = bytes((value,)) * (2 * unit)
                size = 2 * width - 1
                first = require_case(self, make_case("split-first/%s/%d" % (entry, value),
                                     entry, captured, size, 0), PROPERTY_OBSERVATIONS)
                result = first["expected_position"]
                self.assertTrue(type(result) is int and 0 <= result <= size)
                for start in (1, width - 1, width, size):
                    later = require_case(self, make_case("split-later/%s/%d/%d" % (entry, value, start),
                                         entry, captured, size, start), PROPERTY_OBSERVATIONS)
                    self.assertGreaterEqual(later["expected_position"], start)
                    self.assertLessEqual(later["expected_position"], size)
                    if result >= start:
                        self.assertEqual(later["expected_position"], result)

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
    author = importlib.import_module("author_linux_find_bit_v1")
    ref = importlib.import_module("linux_find_bit_v1_reference")
    cases = importlib.import_module("linux_find_bit_v1_cases")
    vm = importlib.import_module("linux_find_bit_v1_text")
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
        "schema": "heptakernel.linux-find_bit-v1-source-controls.v1",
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
        "max_captured_bytes": 4096, "max_search_bits": 32768,
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent per-bit model only",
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
