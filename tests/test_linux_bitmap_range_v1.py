#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure bounded bitmap-range source controls; no compiler, gate or native execution."""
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
EXPORTS = ("native_linux_bitmap_set32_v1","native_linux_bitmap_clear32_v1","native_linux_bitmap_set64_v1","native_linux_bitmap_clear64_v1",)
WIDTHS = (32, 32, 64, 64)
CLEARS = (False, True, False, True)
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_range_v1"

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
    values = [node.value for node in tree.body if isinstance(node, ast.Assign) and
              len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
              node.targets[0].id == "GOLDENS"]
    if len(values) != 1:
        raise ValueError("one GOLDENS literal assignment")
    rows = ast.literal_eval(values[0])
    if type(rows) is not tuple or len(rows) != 128:
        raise ValueError("128 independent literal rows")
    for row in rows:
        if type(row) is not tuple or len(row) != 6:
            raise ValueError("complete six-field literal shape")
        if any(type(row[index]) is not str for index in (0, 1, 5)) or row[0] not in EXPORTS:
            raise ValueError("literal text fields and known entry")
        if any(type(row[index]) is not int or not 0 <= row[index] <= MASK64
               for index in (2, 3, 4)):
            raise ValueError("literal exact full-width carriers")
        for index in (1, 5):
            if bytes.fromhex(row[index]).hex() != row[index]:
                raise ValueError("literal canonical full bytes")
    return rows


def make_case(label, entry, initial, start, count):
    return {"label": label, "entry": entry,
            "arguments": (bytearray(initial), start, count)}


def record_case(case, *, program=None, offset=0, trace=False):
    if type(offset) is not int or not 0 <= offset <= 7 or type(trace) is not bool:
        raise ValueError("exact bounded offset and trace flag")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(arguments) is not tuple or len(arguments) != 3:
        raise ValueError("three supplied arguments")
    initial, start, count = arguments
    if type(initial) is not bytearray:
        raise TypeError("independent exact mutable bitmap")
    if any(type(value) is not int or not 0 <= value <= MASK64 for value in (start, count)):
        raise ValueError("exact raw u64 inputs")
    original = bytes(initial)
    prefix = 32 + offset
    root = bytearray(b"\xc7" * prefix + original + b"\x59" * 32)
    before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(original)]
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry,
                        view, start, count, trace=trace)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    expected = ref.expected(entry, original, start, count)
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    if bytes(initial) != original:
        raise ValueError("case input modified instead of independent root")
    return {"case": label, "entry": entry, "raw_start": start, "raw_count": count,
            "offset": offset, "bitmap_before": original.hex(), "bitmap_after": bytes(view).hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected["return"],
            "output_root_before": before.hex(), "output_root_after": bytes(root).hex(),
            "expected_output_root_after": wanted_root.hex(), "actual_interpreter": actual}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "raw_start", "raw_count", "offset", "bitmap_before", "bitmap_after",
        "return_u64", "exception", "expected_return_u64", "output_root_before",
        "output_root_after", "expected_output_root_after", "actual_interpreter"},
        "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact case and known entry")
    need(all(type(row[field]) is int and 0 <= row[field] <= MASK64
             for field in ("raw_start", "raw_count")), "exact full-width raw inputs")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact allocation offset")
    decoded = {}
    for field in ("bitmap_before", "bitmap_after", "output_root_before", "output_root_after",
                  "expected_output_root_after"):
        need(type(row[field]) is str, "exact hex text")
        try:
            decoded[field] = bytes.fromhex(row[field])
        except ValueError as error:
            raise ValueError("canonical full hex") from error
        need(decoded[field].hex() == row[field], "canonical complete hex")
    expected = ref.expected(row["entry"], decoded["bitmap_before"], row["raw_start"], row["raw_count"])
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int,
         "exact result carriers")
    need(row["return_u64"] == row["expected_return_u64"] == expected["return"],
         "independent complete return")
    prefix = 32 + row["offset"]
    need(decoded["output_root_before"] == b"\xc7" * prefix + decoded["bitmap_before"] + b"\x59" * 32,
         "complete original allocation")
    wanted_root = b"\xc7" * prefix + expected["output"] + b"\x59" * 32
    need(decoded["output_root_after"] == wanted_root == decoded["expected_output_root_after"],
         "complete allocation and both redzones")
    need(decoded["bitmap_after"] == expected["output"], "entire in-place output bytes")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpretation returned")
    base_fields = {"return", "instructions", "blocks", "loads", "stores",
                   "block_visits", "active_frames_max"}
    need(set(actual) in (base_fields, base_fields | {"block_states"}), "complete interpreter schema")
    need(type(actual["return"]) is int and actual["return"] == expected["return"], "typed VM return")
    need(type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1,
         "one call-free frame")
    need(type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
         type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192, "original bounded counters")
    visits = actual["block_visits"]
    need(type(visits) is dict and visits, "nonempty block census")
    need(all(type(key) is str and key.startswith(row["entry"] + ":") and
             key.split(":", 1)[1] in PROGRAM[row["entry"]]["blocks"] and
             type(value) is int and value > 0 for key, value in visits.items()), "exact block visits")
    need(sum(visits.values()) == actual["blocks"], "complete block count")
    initial = decoded["bitmap_before"]
    width, clear = ref.ENTRIES[row["entry"]]
    start, count = row["raw_start"] & MASK32, row["raw_count"] & MASK32
    end = start + count
    if len(initial) > 4096:
        instructions, blocks, load_indices, store_indices = 6, 2, [], []
    elif count == 0:
        instructions, blocks, load_indices, store_indices = 12, 3, [], []
    elif end > 32768:
        instructions, blocks, load_indices, store_indices = 16, 4, [], []
    elif ((end + width - 1) // width) * (width // 8) > len(initial):
        instructions, blocks, load_indices, store_indices = 25, 5, [], []
    else:
        first, last = start // 8, (end - 1) // 8
        nbytes = last - first + 1
        instructions = (49 if clear else 48) if nbytes == 1 else ((50 if clear else 48) + 5 * nbytes)
        blocks = nbytes + 6
        load_indices = [first] if first == last else [first, last]
        store_indices = list(range(first, last + 1))
    need((actual["instructions"], actual["blocks"]) == (instructions, blocks),
         "exact admitted path cost")
    loads, stores = actual["loads"], actual["stores"]
    need(type(loads) is list and type(stores) is list, "exact load and store containers")
    need(len(loads) == len(load_indices) and len(stores) == len(store_indices),
         "endpoint-only loads and complete ascending stores")
    for load, index in zip(loads, load_indices):
        need(type(load) is tuple and len(load) == 3 and type(load[0]) is str and
             load[0] == row["entry"] and type(load[1]) is int and type(load[2]) is int,
             "exact byte-load fields")
        need(load[1] == index and load[2] == initial[index], "endpoint original byte load")
    for store, index in zip(stores, store_indices):
        need(type(store) is tuple and len(store) == 2 and all(type(x) is int for x in store),
             "exact byte-store fields")
        need(store == (index, expected["output"][index]), "complete ascending final byte stores")
    if "block_states" in actual:
        states = actual["block_states"]
        need(type(states) is list and len(states) == actual["blocks"], "complete optional block trace")
        census = {}
        for state in states:
            need(type(state) is dict and set(state) == {"block", "scalars"} and
                 type(state["block"]) is str and state["block"] in visits and
                 type(state["scalars"]) is dict, "exact traced block schema")
            block = PROGRAM[row["entry"]]["blocks"][state["block"].split(":", 1)[1]]
            types = {name: typ for name, typ in block["parameters"] if typ not in ("readbuf", "mutbuf")}
            need(set(state["scalars"]) == set(types), "all original scalar block parameters")
            for name, value in state["scalars"].items():
                need(type(value) is int and 0 <= value <= vm.LIMITS[types[name]], "exact trace scalar type")
            census[state["block"]] = census.get(state["block"], 0) + 1
        need(census == visits, "trace and visits identify every block entry")
    if expected["return"] or count == 0:
        need(decoded["output_root_after"] == decoded["output_root_before"],
             "all refusal and empty paths preserve the whole root")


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

def word_reference(entry, original, raw_start, raw_count):
    width, clear = ref.ENTRIES[entry]
    start, count = raw_start & MASK32, raw_count & MASK32
    if len(original) > 4096:
        return EINVAL, original
    if count == 0:
        return 0, original
    end = start + count
    unit = width // 8
    if end > 32768 or ((end + width - 1) // width) * unit > len(original):
        return EINVAL, original
    answer = bytearray(original)
    word_mask = (1 << width) - 1
    for index in range(start // width, (end - 1) // width + 1):
        base = index * width
        lo, hi = max(start, base) - base, min(end, base + width) - base
        mask = ((1 << hi) - 1) ^ ((1 << lo) - 1)
        begin = index * unit
        word = int.from_bytes(answer[begin:begin + unit], "little")
        changed = word & (word_mask ^ mask) if clear else word | mask
        answer[begin:begin + unit] = changed.to_bytes(unit, "little")
    return 0, bytes(answer)


SEMANTIC_MUTANTS = (
    ("set32/unsigned-int-normalization", "native_linux_bitmap_set32_v1", "unsigned_int_mask:u64 = const() {\"value\":4294967295}", "unsigned_int_mask:u64 = const() {\"value\":18446744073709551615}", "00000000", 4294967296, 1, False),
    ("set32/empty-priority", "native_linux_bitmap_set32_v1", "is_empty:bool = compare.eq(normalized_count,empty_count)", "is_empty:bool = compare.ne(normalized_count,empty_count)", "", 4294967295, 0, False),
    ("set32/maximum-endpoint", "native_linux_bitmap_set32_v1", "range_limit:u64 = const() {\"value\":32768}", "range_limit:u64 = const() {\"value\":32767}", ("00" * 4096), 32767, 1, False),
    ("set32/full-word-padding", "native_linux_bitmap_set32_v1", "word_padding:u64 = const() {\"value\":31}", "word_padding:u64 = const() {\"value\":0}", "00", 0, 1, False),
    ("set32/word-divisor", "native_linux_bitmap_set32_v1", "word_shift:u64 = const() {\"value\":5}", "word_shift:u64 = const() {\"value\":4}", "00000000", 0, 1, False),
    ("set32/word-size", "native_linux_bitmap_set32_v1", "word_bytes:u64 = const() {\"value\":4}", "word_bytes:u64 = const() {\"value\":8}", "00000000", 0, 1, False),
    ("set32/bit-remainder-mask", "native_linux_bitmap_set32_v1", "bit_index_mask:u64 = const() {\"value\":7}", "bit_index_mask:u64 = const() {\"value\":0}", "00000000", 1, 1, False),
    ("set32/head-shift-direction", "native_linux_bitmap_set32_v1", "shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)", "shifted_first_mask:u64 = int.shr.checked(full_byte_mask,first_bit_index)", "00000000", 1, 1, False),
    ("set32/tail-mask", "native_linux_bitmap_set32_v1", "trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)", "trailing_shift:u64 = int.sub.wrap(last_bit_index,last_bit_index)", "00000000", 1, 1, False),
    ("set32/single-byte-operation", "native_linux_bitmap_set32_v1", "single_changed:u64 = bit.or(single_old_word,single_mask)", "single_changed:u64 = bit.and(single_old_word,single_mask)", "00000000", 0, 1, False),
    ("set32/middle-fill", "native_linux_bitmap_set32_v1", "head_fill:u8 = const() {\"value\":255}", "head_fill:u8 = const() {\"value\":0}", "00000000", 0, 24, False),
    ("set32/head-advance", "native_linux_bitmap_set32_v1", "head_one:u64 = const() {\"value\":1}", "head_one:u64 = const() {\"value\":2}", "00000000", 0, 24, False),
    ("set32/middle-advance", "native_linux_bitmap_set32_v1", "middle_next:u64 = int.add.wrap(middle_index,middle_one)", "middle_next:u64 = int.add.wrap(middle_index,middle_index)", "0000000000000000", 0, 40, False),
    ("set32/tail-operation", "native_linux_bitmap_set32_v1", "tail_changed:u64 = bit.or(tail_old_word,tail_mask)", "tail_changed:u64 = bit.and(tail_old_word,tail_mask)", "00000000", 0, 16, False),
    ("set32/checked-shift", "native_linux_bitmap_set32_v1", "word_shift:u64 = const() {\"value\":5}", "word_shift:u64 = const() {\"value\":64}", "00000000", 0, 1, True),
    ("clear32/unsigned-int-normalization", "native_linux_bitmap_clear32_v1", "unsigned_int_mask:u64 = const() {\"value\":4294967295}", "unsigned_int_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffff", 4294967296, 1, False),
    ("clear32/empty-priority", "native_linux_bitmap_clear32_v1", "is_empty:bool = compare.eq(normalized_count,empty_count)", "is_empty:bool = compare.ne(normalized_count,empty_count)", "", 4294967295, 0, False),
    ("clear32/maximum-endpoint", "native_linux_bitmap_clear32_v1", "range_limit:u64 = const() {\"value\":32768}", "range_limit:u64 = const() {\"value\":32767}", ("ff" * 4096), 32767, 1, False),
    ("clear32/full-word-padding", "native_linux_bitmap_clear32_v1", "word_padding:u64 = const() {\"value\":31}", "word_padding:u64 = const() {\"value\":0}", "ff", 0, 1, False),
    ("clear32/word-divisor", "native_linux_bitmap_clear32_v1", "word_shift:u64 = const() {\"value\":5}", "word_shift:u64 = const() {\"value\":4}", "ffffffff", 0, 1, False),
    ("clear32/word-size", "native_linux_bitmap_clear32_v1", "word_bytes:u64 = const() {\"value\":4}", "word_bytes:u64 = const() {\"value\":8}", "ffffffff", 0, 1, False),
    ("clear32/bit-remainder-mask", "native_linux_bitmap_clear32_v1", "bit_index_mask:u64 = const() {\"value\":7}", "bit_index_mask:u64 = const() {\"value\":0}", "ffffffff", 1, 1, False),
    ("clear32/head-shift-direction", "native_linux_bitmap_clear32_v1", "shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)", "shifted_first_mask:u64 = int.shr.checked(full_byte_mask,first_bit_index)", "ffffffff", 1, 1, False),
    ("clear32/tail-mask", "native_linux_bitmap_clear32_v1", "trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)", "trailing_shift:u64 = int.sub.wrap(last_bit_index,last_bit_index)", "ffffffff", 1, 1, False),
    ("clear32/single-byte-operation", "native_linux_bitmap_clear32_v1", "single_changed:u64 = bit.and(single_old_word,single_inverse)", "single_changed:u64 = bit.or(single_old_word,single_inverse)", "ffffffff", 0, 1, False),
    ("clear32/middle-fill", "native_linux_bitmap_clear32_v1", "head_fill:u8 = const() {\"value\":0}", "head_fill:u8 = const() {\"value\":255}", "ffffffff", 0, 24, False),
    ("clear32/head-advance", "native_linux_bitmap_clear32_v1", "head_one:u64 = const() {\"value\":1}", "head_one:u64 = const() {\"value\":2}", "ffffffff", 0, 24, False),
    ("clear32/middle-advance", "native_linux_bitmap_clear32_v1", "middle_next:u64 = int.add.wrap(middle_index,middle_one)", "middle_next:u64 = int.add.wrap(middle_index,middle_index)", "ffffffffffffffff", 0, 40, False),
    ("clear32/tail-operation", "native_linux_bitmap_clear32_v1", "tail_changed:u64 = bit.and(tail_old_word,tail_inverse)", "tail_changed:u64 = bit.or(tail_old_word,tail_inverse)", "ffffffff", 0, 16, False),
    ("clear32/checked-shift", "native_linux_bitmap_clear32_v1", "word_shift:u64 = const() {\"value\":5}", "word_shift:u64 = const() {\"value\":64}", "ffffffff", 0, 1, True),
    ("set64/unsigned-int-normalization", "native_linux_bitmap_set64_v1", "unsigned_int_mask:u64 = const() {\"value\":4294967295}", "unsigned_int_mask:u64 = const() {\"value\":18446744073709551615}", "0000000000000000", 4294967296, 1, False),
    ("set64/empty-priority", "native_linux_bitmap_set64_v1", "is_empty:bool = compare.eq(normalized_count,empty_count)", "is_empty:bool = compare.ne(normalized_count,empty_count)", "", 4294967295, 0, False),
    ("set64/maximum-endpoint", "native_linux_bitmap_set64_v1", "range_limit:u64 = const() {\"value\":32768}", "range_limit:u64 = const() {\"value\":32767}", ("00" * 4096), 32767, 1, False),
    ("set64/full-word-padding", "native_linux_bitmap_set64_v1", "word_padding:u64 = const() {\"value\":63}", "word_padding:u64 = const() {\"value\":0}", "00", 0, 1, False),
    ("set64/word-divisor", "native_linux_bitmap_set64_v1", "word_shift:u64 = const() {\"value\":6}", "word_shift:u64 = const() {\"value\":5}", "0000000000000000", 0, 1, False),
    ("set64/word-size", "native_linux_bitmap_set64_v1", "word_bytes:u64 = const() {\"value\":8}", "word_bytes:u64 = const() {\"value\":16}", "0000000000000000", 0, 1, False),
    ("set64/bit-remainder-mask", "native_linux_bitmap_set64_v1", "bit_index_mask:u64 = const() {\"value\":7}", "bit_index_mask:u64 = const() {\"value\":0}", "0000000000000000", 1, 1, False),
    ("set64/head-shift-direction", "native_linux_bitmap_set64_v1", "shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)", "shifted_first_mask:u64 = int.shr.checked(full_byte_mask,first_bit_index)", "0000000000000000", 1, 1, False),
    ("set64/tail-mask", "native_linux_bitmap_set64_v1", "trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)", "trailing_shift:u64 = int.sub.wrap(last_bit_index,last_bit_index)", "0000000000000000", 1, 1, False),
    ("set64/single-byte-operation", "native_linux_bitmap_set64_v1", "single_changed:u64 = bit.or(single_old_word,single_mask)", "single_changed:u64 = bit.and(single_old_word,single_mask)", "0000000000000000", 0, 1, False),
    ("set64/middle-fill", "native_linux_bitmap_set64_v1", "head_fill:u8 = const() {\"value\":255}", "head_fill:u8 = const() {\"value\":0}", "0000000000000000", 0, 24, False),
    ("set64/head-advance", "native_linux_bitmap_set64_v1", "head_one:u64 = const() {\"value\":1}", "head_one:u64 = const() {\"value\":2}", "0000000000000000", 0, 24, False),
    ("set64/middle-advance", "native_linux_bitmap_set64_v1", "middle_next:u64 = int.add.wrap(middle_index,middle_one)", "middle_next:u64 = int.add.wrap(middle_index,middle_index)", "00000000000000000000000000000000", 0, 40, False),
    ("set64/tail-operation", "native_linux_bitmap_set64_v1", "tail_changed:u64 = bit.or(tail_old_word,tail_mask)", "tail_changed:u64 = bit.and(tail_old_word,tail_mask)", "0000000000000000", 0, 16, False),
    ("set64/checked-shift", "native_linux_bitmap_set64_v1", "word_shift:u64 = const() {\"value\":6}", "word_shift:u64 = const() {\"value\":64}", "0000000000000000", 0, 1, True),
    ("clear64/unsigned-int-normalization", "native_linux_bitmap_clear64_v1", "unsigned_int_mask:u64 = const() {\"value\":4294967295}", "unsigned_int_mask:u64 = const() {\"value\":18446744073709551615}", "ffffffffffffffff", 4294967296, 1, False),
    ("clear64/empty-priority", "native_linux_bitmap_clear64_v1", "is_empty:bool = compare.eq(normalized_count,empty_count)", "is_empty:bool = compare.ne(normalized_count,empty_count)", "", 4294967295, 0, False),
    ("clear64/maximum-endpoint", "native_linux_bitmap_clear64_v1", "range_limit:u64 = const() {\"value\":32768}", "range_limit:u64 = const() {\"value\":32767}", ("ff" * 4096), 32767, 1, False),
    ("clear64/full-word-padding", "native_linux_bitmap_clear64_v1", "word_padding:u64 = const() {\"value\":63}", "word_padding:u64 = const() {\"value\":0}", "ff", 0, 1, False),
    ("clear64/word-divisor", "native_linux_bitmap_clear64_v1", "word_shift:u64 = const() {\"value\":6}", "word_shift:u64 = const() {\"value\":5}", "ffffffffffffffff", 0, 1, False),
    ("clear64/word-size", "native_linux_bitmap_clear64_v1", "word_bytes:u64 = const() {\"value\":8}", "word_bytes:u64 = const() {\"value\":16}", "ffffffffffffffff", 0, 1, False),
    ("clear64/bit-remainder-mask", "native_linux_bitmap_clear64_v1", "bit_index_mask:u64 = const() {\"value\":7}", "bit_index_mask:u64 = const() {\"value\":0}", "ffffffffffffffff", 1, 1, False),
    ("clear64/head-shift-direction", "native_linux_bitmap_clear64_v1", "shifted_first_mask:u64 = int.shl.checked(full_byte_mask,first_bit_index)", "shifted_first_mask:u64 = int.shr.checked(full_byte_mask,first_bit_index)", "ffffffffffffffff", 1, 1, False),
    ("clear64/tail-mask", "native_linux_bitmap_clear64_v1", "trailing_shift:u64 = int.sub.wrap(bit_index_mask,last_bit_index)", "trailing_shift:u64 = int.sub.wrap(last_bit_index,last_bit_index)", "ffffffffffffffff", 1, 1, False),
    ("clear64/single-byte-operation", "native_linux_bitmap_clear64_v1", "single_changed:u64 = bit.and(single_old_word,single_inverse)", "single_changed:u64 = bit.or(single_old_word,single_inverse)", "ffffffffffffffff", 0, 1, False),
    ("clear64/middle-fill", "native_linux_bitmap_clear64_v1", "head_fill:u8 = const() {\"value\":0}", "head_fill:u8 = const() {\"value\":255}", "ffffffffffffffff", 0, 24, False),
    ("clear64/head-advance", "native_linux_bitmap_clear64_v1", "head_one:u64 = const() {\"value\":1}", "head_one:u64 = const() {\"value\":2}", "ffffffffffffffff", 0, 24, False),
    ("clear64/middle-advance", "native_linux_bitmap_clear64_v1", "middle_next:u64 = int.add.wrap(middle_index,middle_one)", "middle_next:u64 = int.add.wrap(middle_index,middle_index)", "ffffffffffffffffffffffffffffffff", 0, 40, False),
    ("clear64/tail-operation", "native_linux_bitmap_clear64_v1", "tail_changed:u64 = bit.and(tail_old_word,tail_inverse)", "tail_changed:u64 = bit.or(tail_old_word,tail_inverse)", "ffffffffffffffff", 0, 16, False),
    ("clear64/checked-shift", "native_linux_bitmap_clear64_v1", "word_shift:u64 = const() {\"value\":6}", "word_shift:u64 = const() {\"value\":64}", "ffffffffffffffff", 0, 1, True),
)

PARSER_MUTANTS = (
    ("set32/read-only-signature", "native_linux_bitmap_set32_v1", "fn native_linux_bitmap_set32_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64)", "fn native_linux_bitmap_set32_v1(bitmap:readbuf,raw_start:u64,raw_count:u64)"),
    ("set32/function-wide-SSA", "native_linux_bitmap_set32_v1", "single_offset:usize = int.cast(single_index)", "single_index:usize = int.cast(single_index)"),
    ("set32/branch-type", "native_linux_bitmap_set32_v1", "branch is_empty success()", "branch normalized_count success()"),
    ("set32/load-index-type", "native_linux_bitmap_set32_v1", "buffer.load(single_map,single_offset)", "buffer.load(single_map,single_index)"),
    ("set32/store-value-type", "native_linux_bitmap_set32_v1", "buffer.store(single_map,single_offset,single_new_byte)", "buffer.store(single_map,single_offset,single_changed)"),
    ("set32/edge-u8-type", "native_linux_bitmap_set32_v1", "middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one)", "middle_write(head_map,head_next,head_last,head_tail_mask,head_one,head_one)"),
    ("set32/u8-range", "native_linux_bitmap_set32_v1", "head_fill:u8 = const() {\"value\":255}", "head_fill:u8 = const() {\"value\":256}"),
    ("set32/bit-view-type", "native_linux_bitmap_set32_v1", "single_mask:u64 = bit.and(single_front,single_back)", "single_mask:u64 = bit.and(single_front,single_map)"),
    ("clear32/read-only-signature", "native_linux_bitmap_clear32_v1", "fn native_linux_bitmap_clear32_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64)", "fn native_linux_bitmap_clear32_v1(bitmap:readbuf,raw_start:u64,raw_count:u64)"),
    ("clear32/function-wide-SSA", "native_linux_bitmap_clear32_v1", "single_offset:usize = int.cast(single_index)", "single_index:usize = int.cast(single_index)"),
    ("clear32/branch-type", "native_linux_bitmap_clear32_v1", "branch is_empty success()", "branch normalized_count success()"),
    ("clear32/load-index-type", "native_linux_bitmap_clear32_v1", "buffer.load(single_map,single_offset)", "buffer.load(single_map,single_index)"),
    ("clear32/store-value-type", "native_linux_bitmap_clear32_v1", "buffer.store(single_map,single_offset,single_new_byte)", "buffer.store(single_map,single_offset,single_changed)"),
    ("clear32/edge-u8-type", "native_linux_bitmap_clear32_v1", "middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one)", "middle_write(head_map,head_next,head_last,head_tail_mask,head_one,head_one)"),
    ("clear32/u8-range", "native_linux_bitmap_clear32_v1", "head_fill:u8 = const() {\"value\":0}", "head_fill:u8 = const() {\"value\":256}"),
    ("clear32/bit-view-type", "native_linux_bitmap_clear32_v1", "single_mask:u64 = bit.and(single_front,single_back)", "single_mask:u64 = bit.and(single_front,single_map)"),
    ("set64/read-only-signature", "native_linux_bitmap_set64_v1", "fn native_linux_bitmap_set64_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64)", "fn native_linux_bitmap_set64_v1(bitmap:readbuf,raw_start:u64,raw_count:u64)"),
    ("set64/function-wide-SSA", "native_linux_bitmap_set64_v1", "single_offset:usize = int.cast(single_index)", "single_index:usize = int.cast(single_index)"),
    ("set64/branch-type", "native_linux_bitmap_set64_v1", "branch is_empty success()", "branch normalized_count success()"),
    ("set64/load-index-type", "native_linux_bitmap_set64_v1", "buffer.load(single_map,single_offset)", "buffer.load(single_map,single_index)"),
    ("set64/store-value-type", "native_linux_bitmap_set64_v1", "buffer.store(single_map,single_offset,single_new_byte)", "buffer.store(single_map,single_offset,single_changed)"),
    ("set64/edge-u8-type", "native_linux_bitmap_set64_v1", "middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one)", "middle_write(head_map,head_next,head_last,head_tail_mask,head_one,head_one)"),
    ("set64/u8-range", "native_linux_bitmap_set64_v1", "head_fill:u8 = const() {\"value\":255}", "head_fill:u8 = const() {\"value\":256}"),
    ("set64/bit-view-type", "native_linux_bitmap_set64_v1", "single_mask:u64 = bit.and(single_front,single_back)", "single_mask:u64 = bit.and(single_front,single_map)"),
    ("clear64/read-only-signature", "native_linux_bitmap_clear64_v1", "fn native_linux_bitmap_clear64_v1(bitmap:mutbuf,raw_start:u64,raw_count:u64)", "fn native_linux_bitmap_clear64_v1(bitmap:readbuf,raw_start:u64,raw_count:u64)"),
    ("clear64/function-wide-SSA", "native_linux_bitmap_clear64_v1", "single_offset:usize = int.cast(single_index)", "single_index:usize = int.cast(single_index)"),
    ("clear64/branch-type", "native_linux_bitmap_clear64_v1", "branch is_empty success()", "branch normalized_count success()"),
    ("clear64/load-index-type", "native_linux_bitmap_clear64_v1", "buffer.load(single_map,single_offset)", "buffer.load(single_map,single_index)"),
    ("clear64/store-value-type", "native_linux_bitmap_clear64_v1", "buffer.store(single_map,single_offset,single_new_byte)", "buffer.store(single_map,single_offset,single_changed)"),
    ("clear64/edge-u8-type", "native_linux_bitmap_clear64_v1", "middle_write(head_map,head_next,head_last,head_tail_mask,head_fill,head_one)", "middle_write(head_map,head_next,head_last,head_tail_mask,head_one,head_one)"),
    ("clear64/u8-range", "native_linux_bitmap_clear64_v1", "head_fill:u8 = const() {\"value\":0}", "head_fill:u8 = const() {\"value\":256}"),
    ("clear64/bit-view-type", "native_linux_bitmap_clear64_v1", "single_mask:u64 = bit.and(single_front,single_back)", "single_mask:u64 = bit.and(single_front,single_map)"),
    ("global/profile", None, "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "hia-asm.v1 hepta.hia.program.invalid.v1 selfhost_elf"),
    ("global/export-order", None, "exports(native_linux_bitmap_set32_v1,native_linux_bitmap_clear32_v1,native_linux_bitmap_set64_v1,native_linux_bitmap_clear64_v1)", "exports(native_linux_bitmap_clear32_v1,native_linux_bitmap_set32_v1,native_linux_bitmap_set64_v1,native_linux_bitmap_clear64_v1)"),
    ("global/bool-constant", "native_linux_bitmap_set32_v1", "capture_limit:usize = const() {\"value\":4096}", "capture_limit:usize = const() {\"value\":true}"),
    ("global/duplicate-annotation", "native_linux_bitmap_set32_v1", "capture_limit:usize = const() {\"value\":4096}", "capture_limit:usize = const() {\"value\":4096,\"value\":4096}"),
    ("global/missing-final-LF", "native_linux_bitmap_clear64_v1", "\nend\n", "\nend"),
    ("global/unknown-opcode", "native_linux_bitmap_set32_v1", "capture_size:usize = buffer.len(bitmap)", "capture_size:usize = memory.allocate(bitmap)"),
    ("global/unknown-edge", "native_linux_bitmap_set32_v1", "  jump success()\nblock head_write", "  jump unknown()\nblock head_write"),
    ("global/instruction-cap", "native_linux_bitmap_set32_v1", "  branch one_byte_only single_write(", "  extra_a:u64 = const() {\"value\":1}\n  extra_b:u64 = const() {\"value\":2}\n  branch one_byte_only single_write("),
)

class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_and_function_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 4, "blocks": 44, "instructions": 298})
        self.assertEqual(report["pinned_data_files"], 32)
        self.assertTrue(report["function_wide_ssa_unique"])
        self.assertEqual(tuple(PROGRAM), EXPORTS)
        self.assertEqual(tuple(ref.ENTRIES), EXPORTS)
        self.assertEqual(cases.ENTRIES, tuple(zip(EXPORTS, WIDTHS, CLEARS)))
        abi = author.abi_contract()
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual((abi["import_count"], abi["imports"], abi["export_count"]), (0, [], 4))
        self.assertEqual(abi["expected_metadata_bytes"], 32 + 320 * 4)
        self.assertEqual(len(abi["exports"]), 4)
        self.assertTrue(abi["failure_preserves_entire_output_root"])
        for index, record in enumerate(abi["exports"]):
            self.assertEqual(record["name"], EXPORTS[index])
            self.assertEqual(record["parameter_codes"], [7, 1, 1])
            self.assertEqual((record["result_code"], record["effect_mask"],
                              record["scalar_register_words"], record["metadata_contract"]),
                             (1, 14, 4, 1))
            self.assertEqual((record["unsigned_long_bits"], record["unsigned_int_bits"], record["clear"]),
                             (WIDTHS[index], 32, CLEARS[index]))
            function = PROGRAM[EXPORTS[index]]
            self.assertEqual(tuple(typ for _, typ in function["parameters"]), ("mutbuf", "u64", "u64"))
            self.assertEqual(function["effects"], ("read", "write", "trap"))
            self.assertEqual(len(function["blocks"]), 11)
            self.assertEqual(sum(len(block["instructions"]) for block in function["blocks"].values()),
                             76 if CLEARS[index] else 73)
        self.assertEqual(len(author.source_paths()), 43)
        self.assertEqual(vm.INSTRUCTION_FUEL, dict.fromkeys(EXPORTS, 65536))
        self.assertEqual(vm.BLOCK_FUEL, dict.fromkeys(EXPORTS, 8192))

    def test_02_complete_parent_inverses_and_original_helpers(self):
        self.assertEqual(full_inverse(self, "typed-whole-inverse.json", "typed-parent.py.txt",
                                     "tests/linux_bitmap_range_v1_text.py"), 8)
        self.assertEqual(full_inverse(self, "author-whole-inverse.json", "author-parent.py.txt",
                                     "tools/author_linux_bitmap_range_v1.py"), 7)
        full_inverse(self, "controls-whole-inverse.json", "controls-parent.py.txt",
                     "tests/test_linux_bitmap_range_v1.py")
        parent = (FIXTURES / "controls-parent.py.txt").read_text(encoding="ascii")
        current = (ROOT / "tests/test_linux_bitmap_range_v1.py").read_text(encoding="ascii")
        for name in ("identity", "snapshot", "replace_once", "scoped_replace", "require_case", "full_inverse"):
            old = next(node for node in ast.parse(parent).body
                       if isinstance(node, ast.FunctionDef) and node.name == name)
            new = next(node for node in ast.parse(current).body
                       if isinstance(node, ast.FunctionDef) and node.name == name)
            self.assertEqual(ast.get_source_segment(parent, old), ast.get_source_segment(current, new))
        parent_vm = (FIXTURES / "typed-parent.py.txt").read_text(encoding="ascii")
        current_vm = (ROOT / "tests/linux_bitmap_range_v1_text.py").read_text(encoding="ascii")
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            old = next(node for node in ast.parse(parent_vm).body
                       if isinstance(node, ast.FunctionDef) and node.name == name)
            new = next(node for node in ast.parse(current_vm).body
                       if isinstance(node, ast.FunctionDef) and node.name == name)
            self.assertEqual(ast.get_source_segment(parent_vm, old), ast.get_source_segment(current_vm, new))

    def test_03_complete_deterministic_corpus(self):
        labels, counts = set(), dict.fromkeys(EXPORTS, 0)
        for case in cases.selected_cases():
            self.assertNotIn(case["label"], labels)
            labels.add(case["label"])
            counts[case["entry"]] += 1
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(tuple(counts.values()), (4075, 4075, 4075, 4075))
        self.assertEqual(len(labels), 16300)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 16300)

    def test_04_independent_goldens_at_eight_offsets(self):
        rows = literal_rows()
        self.assertEqual(tuple(sum(row[0] == entry for row in rows) for entry in EXPORTS),
                         (32, 32, 32, 32))
        for index, (entry, initial, start, count, status, output) in enumerate(rows):
            expected = ref.expected(entry, bytes.fromhex(initial), start, count)
            self.assertEqual((expected["return"], expected["output"].hex()), (status, output))
            self.assertIs(type(expected["return"]), int)
            for offset in range(8):
                actual = require_case(self, make_case("literal/%d" % index, entry,
                                      bytes.fromhex(initial), start, count),
                                      GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual((actual["return_u64"], actual["bitmap_after"]), (status, output))
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_05_every_first_byte_and_bit_position(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width, clear in zip(EXPORTS, WIDTHS, CLEARS):
            for octet in range(256):
                initial = bytes((octet,)) + bytes([90]) * (width // 8 - 1)
                for bit in range(8):
                    row = require_case(self, make_case("byte/%s/%d/%d" % (entry, octet, bit),
                                       entry, initial, bit, 1), PROPERTY_OBSERVATIONS, offset=bit)
                    digit = (octet // (2 ** bit)) % 2
                    expected = octet + ((0 if clear else 1) - digit) * (2 ** bit)
                    self.assertEqual(bytes.fromhex(row["bitmap_after"]), bytes((expected,)) + initial[1:])
                    self.assertEqual(len(row["actual_interpreter"]["loads"]), 1)
                    self.assertEqual(len(row["actual_interpreter"]["stores"]), 1)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 8192)

    def test_06_first_last_partial_words_and_redzones(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width, clear in zip(EXPORTS, WIDTHS, CLEARS):
            initial = bytes((index * 73 + 149) & 255 for index in range(width // 2))
            for start in (0, 7, width - 1, width, width + 1):
                for count in (0, 1, 7, 8, width, width + 1):
                    for offset in range(8):
                        row = require_case(self, make_case("edges/%s/%d/%d" % (entry, start, count),
                                           entry, initial, start, count), PROPERTY_OBSERVATIONS, offset=offset)
                        actual = bytes.fromhex(row["bitmap_after"])
                        for bit in range(len(initial) * 8):
                            observed = (actual[bit // 8] >> (bit % 8)) & 1
                            wanted = (0 if clear else 1) if start <= bit < start + count else (
                                (initial[bit // 8] >> (bit % 8)) & 1)
                            self.assertEqual(observed, wanted)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 960)

    def test_07_unsigned_int_aliases_in_both_word_profiles(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width, clear in zip(EXPORTS, WIDTHS, CLEARS):
            initial = bytes((index * 29 + 165) & 255 for index in range(width // 2 + 1))
            for start in (0, 1, width - 1, width, MASK32):
                for count in (0, 1, width, MASK32):
                    baseline = ref.expected(entry, initial, start, count)
                    for high_start in cases.HIGH_WORDS:
                        for high_count in cases.HIGH_WORDS:
                            raw_start, raw_count = high_start | start, high_count | count
                            row = require_case(self, make_case("alias/%s/%d/%d/%d/%d" %
                                               (entry, start, count, high_start, high_count),
                                               entry, initial, raw_start, raw_count), PROPERTY_OBSERVATIONS)
                            self.assertEqual((row["raw_start"], row["raw_count"]), (raw_start, raw_count))
                            self.assertEqual((row["return_u64"], row["bitmap_after"]),
                                             (baseline["return"], baseline["output"].hex()))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 1280)

    def test_08_wide_endpoints_do_not_wrap_u32(self):
        before = len(PROPERTY_OBSERVATIONS)
        pairs = ((MASK32, 1), (MASK32, 2), (MASK32, 32768), (MASK32, MASK32),
                 (32768, 1), (1, 32768), (32767, 2), (1 << 31, 1 << 31))
        self.assertEqual((MASK32 + 1) & MASK32, 0)
        for entry in EXPORTS:
            initial = bytes([165]) * 4096
            for start, count in pairs:
                self.assertGreater(start + count, 32768)
                for offset in range(8):
                    row = require_case(self, make_case("wide-end/%s/%d/%d" % (entry, start, count),
                                       entry, initial, start, count), PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual(row["return_u64"], EINVAL)
                    self.assertEqual(row["output_root_before"], row["output_root_after"])
                    self.assertEqual((row["actual_interpreter"]["loads"],
                                      row["actual_interpreter"]["stores"]), ([], []))
                    self.assertEqual(row["actual_interpreter"]["instructions"], 16)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 256)

    def test_09_zero_length_and_capture_admission_order(self):
        before = len(PROPERTY_OBSERVATIONS)
        starts = (0, 1, 32767, 32768, MASK32, MASK64, 1 << 32, 1 << 63)
        for entry, width, clear in zip(EXPORTS, WIDTHS, CLEARS):
            for length in (0, 1, width // 8 - 1, width // 8, 4096, 4097):
                initial = bytes([90]) * length
                for start in starts:
                    for count in cases.HIGH_WORDS:
                        row = require_case(self, make_case("empty/%s/%d/%d/%d" % (entry, length, start, count),
                                           entry, initial, start, count), PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["return_u64"], EINVAL if length > 4096 else 0)
                        self.assertEqual(row["output_root_before"], row["output_root_after"])
                        self.assertEqual((row["actual_interpreter"]["loads"],
                                          row["actual_interpreter"]["stores"]), ([], []))
                        self.assertEqual((row["actual_interpreter"]["instructions"],
                                          row["actual_interpreter"]["blocks"]),
                                         (6, 2) if length > 4096 else (12, 3))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 768)

    def test_10_complete_word_extent_and_actual_block_trace(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width, clear in zip(EXPORTS, WIDTHS, CLEARS):
            for end in cases.ENDS:
                needed = ((end + width - 1) // width) * (width // 8)
                for length in (needed - 1, needed, needed + 1):
                    initial = bytes((index * 37 + 195) & 255 for index in range(length))
                    row = require_case(self, make_case("extent/%s/%d/%d" % (entry, end, length),
                                       entry, initial, end - 1, 1), PROPERTY_OBSERVATIONS, offset=end % 8)
                    self.assertEqual(row["return_u64"], 0 if needed <= length <= 4096 else EINVAL)
            for start, count in ((0, 1), (1, 9), (7, 18), (0, 32)):
                row = record_case(make_case("trace/%s/%d/%d" % (entry, start, count),
                                  entry, bytes([165]) * (width // 4), start, count), trace=True)
                PROPERTY_OBSERVATIONS.append(row)
                validate_observation(row)
                first, last = start // 8, (start + count - 1) // 8
                sequence = ["start", "normalize", "check_end", "extent", "masks"]
                sequence += (["single_write"] if first == last else
                             ["head_write"] + ["middle_write"] * (last - first - 1) + ["tail_write"])
                sequence += ["success"]
                states = row["actual_interpreter"]["block_states"]
                self.assertEqual([state["block"] for state in states],
                                 [entry + ":" + block for block in sequence])
                middle = [state["scalars"] for state in states if state["block"].endswith(":middle_write")]
                self.assertEqual([item["middle_index"] for item in middle], list(range(first + 1, last)))
                for item in middle:
                    self.assertEqual((item["middle_last"], item["middle_one"], item["middle_fill"]),
                                     (last, 1, 0 if clear else 255))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 304)

    def test_11_maximum_capture_stays_within_original_fuel(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, clear in zip(EXPORTS, CLEARS):
            for fill in (0, 85, 255):
                initial = bytes([fill]) * 4096
                for start, count in ((0, 32768), (1, 32767), (32767, 1), (32768, 0)):
                    row = require_case(self, make_case("maximum/%s/%d/%d/%d" % (entry, fill, start, count),
                                       entry, initial, start, count), PROPERTY_OBSERVATIONS, offset=7)
                    actual = row["actual_interpreter"]
                    self.assertLessEqual(actual["instructions"], 20530)
                    self.assertLessEqual(actual["blocks"], 4102)
                    if start == 0 and count == 32768:
                        self.assertEqual(actual["instructions"], 20530 if clear else 20528)
                        self.assertEqual(actual["blocks"], 4102)
                        self.assertEqual(len(actual["loads"]), 2)
                        self.assertEqual(len(actual["stores"]), 4096)
                        self.assertEqual(bytes.fromhex(row["bitmap_after"]), bytes([0 if clear else 255]) * 4096)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 48)

    def test_12_exact_python_carriers_and_admitted_fuel_failures(self):
        invalid_scalars = (True, False, 0.0, 1.0, -1, 1 << 64, "0", None)
        for entry, width in zip(EXPORTS, WIDTHS):
            for position in (1, 2):
                for value in invalid_scalars:
                    root = bytearray([165]) * (width // 8)
                    original, census = bytes(root), dict(vm.COUNTERS)
                    args = [root, 0, 1]
                    args[position] = value
                    with self.assertRaises(ValueError):
                        vm.run(PROGRAM, entry, *args)
                    self.assertEqual(bytes(root), original)
                    self.assertEqual(vm.COUNTERS, census)
                    with self.assertRaises(ValueError):
                        ref.expected(entry, root, args[1], args[2])
                    REFUSAL_OBSERVATIONS.append({"kind": "python-scalar", "entry": entry,
                        "position": position, "value": value, "refused": True})
            roots = (bytes(width // 8), memoryview(bytes(width // 8)),
                     memoryview(bytearray(16))[::2], memoryview(bytearray(8)).cast("H"))
            for index, root in enumerate(roots):
                original, census = bytes(root), dict(vm.COUNTERS)
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, root, 0, 1)
                self.assertEqual(bytes(root), original)
                self.assertEqual(vm.COUNTERS, census)
                REFUSAL_OBSERVATIONS.append({"kind": "python-view", "entry": entry,
                    "variant": index, "refused": True})
            for fuel in (True, False, 0, -1, 65537, 1.0):
                root = bytearray(width // 8)
                census = dict(vm.COUNTERS)
                with self.assertRaises(ValueError):
                    vm.run(PROGRAM, entry, root, 0, 0, fuel=fuel)
                self.assertEqual(vm.COUNTERS, census)
                self.assertEqual(bytes(root), bytes(width // 8))
                REFUSAL_OBSERVATIONS.append({"kind": "python-fuel", "entry": entry,
                    "value": fuel, "refused_before_admission": True})
            root = bytearray([90]) * (width // 8)
            original, census = bytes(root), dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "transitive instruction fuel"):
                vm.run(PROGRAM, entry, root, MASK64, 0, fuel=11)
            self.assertEqual(bytes(root), original)
            self.assertEqual(vm.COUNTERS["calls"] - census["calls"], 1)
            self.assertEqual(vm.COUNTERS["returns"] - census["returns"], 0)
            self.assertEqual(vm.COUNTERS["loads"] - census["loads"], 0)
            self.assertEqual(vm.COUNTERS["stores"] - census["stores"], 0)
            REFUSAL_OBSERVATIONS.append({"kind": "admitted-fuel", "entry": entry,
                "requested_fuel": 11, "before": census, "after": dict(vm.COUNTERS),
                "entire_bitmap_unchanged": True})

    def test_13_independent_word_equations_against_per_bit_model(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width, clear in zip(EXPORTS, WIDTHS, CLEARS):
            for fill in (0, 1, 85, 128, 170, 255):
                initial = bytes([fill]) * (3 * (width // 8) + 1)
                for start in (0, 1, 7, width - 1, width, width + 1):
                    for count in (0, 1, 7, 8, width - 1, width, width + 1):
                        status, output = word_reference(entry, initial, start, count)
                        oracle = ref.expected(entry, initial, start, count)
                        self.assertEqual((status, output), (oracle["return"], oracle["output"]))
                        row = require_case(self, make_case("word-model/%s/%d/%d/%d" %
                                           (entry, fill, start, count), entry, initial, start, count),
                                           PROPERTY_OBSERVATIONS)
                        self.assertEqual((row["return_u64"], row["bitmap_after"]), (status, output.hex()))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 1008)

    def test_14_actual_hia_semantic_mutants_and_checked_shifts(self):
        self.assertEqual(len(SEMANTIC_MUTANTS), 60)
        self.assertEqual(sum(row[-1] for row in SEMANTIC_MUTANTS), 4)
        for label, entry, old, new, initial, start, count, raises in SEMANTIC_MUTANTS:
            mutated = scoped_replace(SOURCE, entry, old, new)
            candidate = vm.parse(mutated)
            case = make_case("mutant/" + label, entry, bytes.fromhex(initial), start, count)
            baseline = record_case(case)
            validate_observation(baseline)
            before = dict(vm.COUNTERS)
            actual = record_case(case, program=candidate)
            if raises:
                self.assertIsNone(actual["return_u64"])
                self.assertIs(type(actual["exception"]), dict)
                self.assertEqual(actual["exception"]["type"], "ValueError")
                self.assertIn("checked shift range", actual["exception"]["message"])
                self.assertEqual(actual["output_root_before"], actual["output_root_after"])
                self.assertEqual(vm.COUNTERS["calls"] - before["calls"], 1)
                self.assertEqual(vm.COUNTERS["returns"] - before["returns"], 0)
                self.assertEqual(vm.COUNTERS["loads"] - before["loads"], 0)
                self.assertEqual(vm.COUNTERS["stores"] - before["stores"], 0)
            else:
                self.assertIsNone(actual["exception"], label)
                self.assertIs(type(actual["return_u64"]), int)
            different = (actual["exception"] is not None or
                         (type(actual["return_u64"]), actual["return_u64"], actual["output_root_after"]) !=
                         (type(baseline["return_u64"]), baseline["return_u64"], baseline["output_root_after"]))
            self.assertTrue(different, label)
            with self.assertRaises(ValueError):
                validate_observation(actual)
            MUTANT_OBSERVATIONS.append({"label": label, "function": entry,
                "source": identity(mutated.encode("ascii")), "baseline": baseline,
                "actual": actual, "expected_checked_shift": raises, "distinguished": different})
        self.assertEqual(len(MUTANT_OBSERVATIONS), 60)

    def test_15_parser_rejects_invalid_types_edges_and_full_source(self):
        self.assertEqual(len(PARSER_MUTANTS), 40)
        for label, entry, old, new in PARSER_MUTANTS:
            mutated = scoped_replace(SOURCE, entry, old, new)
            before = dict(vm.COUNTERS)
            with self.assertRaises(ValueError) as error:
                vm.parse(mutated)
            self.assertEqual(vm.COUNTERS["parses"], before["parses"] + 1)
            self.assertEqual(vm.COUNTERS["calls"], before["calls"])
            PARSER_OBSERVATIONS.append({"label": label, "function": entry,
                "source": identity(mutated.encode("ascii")), "exception": str(error.exception), "refused": True})
        self.assertEqual(len(PARSER_OBSERVATIONS), 40)

    def test_16_idempotence_split_union_and_complement(self):
        before = len(PROPERTY_OBSERVATIONS)
        for ei, (entry, width, clear) in enumerate(zip(EXPORTS, WIDTHS, CLEARS)):
            other = EXPORTS[ei ^ 1]
            for fill in (0, 85, 170, 255):
                initial = bytes([fill]) * (3 * (width // 8) + 1)
                for start, count in ((0, 0), (0, 1), (1, 7), (7, 9),
                                     (width - 1, 3), (width, width), (1, 2 * width - 1)):
                    label = "algebra/%s/%d/%d/%d" % (entry, fill, start, count)
                    first = require_case(self, make_case(label + "/first", entry, initial, start, count),
                                         PROPERTY_OBSERVATIONS)
                    output = bytes.fromhex(first["bitmap_after"])
                    repeated = require_case(self, make_case(label + "/repeat", entry, output, start, count),
                                            PROPERTY_OBSERVATIONS)
                    self.assertEqual(repeated["bitmap_after"], first["bitmap_after"])
                    left = count // 2
                    part = require_case(self, make_case(label + "/left", entry, initial, start, left),
                                        PROPERTY_OBSERVATIONS)
                    union = require_case(self, make_case(label + "/right", entry,
                                         bytes.fromhex(part["bitmap_after"]), start + left, count - left),
                                         PROPERTY_OBSERVATIONS)
                    self.assertEqual(union["bitmap_after"], first["bitmap_after"])
                    dual = require_case(self, make_case(label + "/dual", other,
                                        bytes(255 - value for value in initial), start, count),
                                        PROPERTY_OBSERVATIONS)
                    self.assertEqual(bytes.fromhex(dual["bitmap_after"]),
                                     bytes(255 - value for value in output))
                a = (1, 5)
                b = (width + 1, 7)
                ab_first = require_case(self, make_case("commute/a", entry, initial, *a), PROPERTY_OBSERVATIONS)
                ab = require_case(self, make_case("commute/ab", entry,
                                  bytes.fromhex(ab_first["bitmap_after"]), *b), PROPERTY_OBSERVATIONS)
                ba_first = require_case(self, make_case("commute/b", entry, initial, *b), PROPERTY_OBSERVATIONS)
                ba = require_case(self, make_case("commute/ba", entry,
                                  bytes.fromhex(ba_first["bitmap_after"]), *a), PROPERTY_OBSERVATIONS)
                self.assertEqual(ab["bitmap_after"], ba["bitmap_after"])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 624)

    def test_17_strict_observer_rejects_type_and_container_aliases(self):
        changes = (
            ("return-bool", lambda row: row.update(return_u64=False)),
            ("return-float", lambda row: row.update(return_u64=0.0)),
            ("expected-bool", lambda row: row.update(expected_return_u64=False)),
            ("expected-float", lambda row: row.update(expected_return_u64=0.0)),
            ("start-bool", lambda row: row.update(raw_start=False)),
            ("start-float", lambda row: row.update(raw_start=0.0)),
            ("count-bool", lambda row: row.update(raw_count=True)),
            ("count-float", lambda row: row.update(raw_count=1.0)),
            ("offset-bool", lambda row: row.update(offset=False)),
            ("offset-float", lambda row: row.update(offset=0.0)),
            ("vm-return-bool", lambda row: row["actual_interpreter"].update({"return": False})),
            ("vm-return-float", lambda row: row["actual_interpreter"].update({"return": 0.0})),
            ("frames-bool", lambda row: row["actual_interpreter"].update(active_frames_max=True)),
            ("instruction-float", lambda row: row["actual_interpreter"].update(
                instructions=float(row["actual_interpreter"]["instructions"]))),
            ("blocks-float", lambda row: row["actual_interpreter"].update(
                blocks=float(row["actual_interpreter"]["blocks"]))),
            ("visits-list", lambda row: row["actual_interpreter"].update(block_visits=[])),
            ("visits-bool", lambda row: row["actual_interpreter"]["block_visits"].update(
                {row["entry"] + ":start": True})),
            ("store-index-bool", lambda row: row["actual_interpreter"]["stores"].__setitem__(
                0, (False, row["actual_interpreter"]["stores"][0][1]))),
            ("store-index-float", lambda row: row["actual_interpreter"]["stores"].__setitem__(
                0, (0.0, row["actual_interpreter"]["stores"][0][1]))),
            ("store-value-float", lambda row: row["actual_interpreter"]["stores"].__setitem__(
                0, (0, float(row["actual_interpreter"]["stores"][0][1])))),
            ("store-value-bool", lambda row: row["actual_interpreter"]["stores"].__setitem__(0, (0, True))),
            ("store-row-list", lambda row: row["actual_interpreter"]["stores"].__setitem__(
                0, list(row["actual_interpreter"]["stores"][0]))),
            ("stores-dict", lambda row: row["actual_interpreter"].update(stores={})),
            ("stores-string", lambda row: row["actual_interpreter"].update(stores="")),
            ("load-index-bool", lambda row: row["actual_interpreter"]["loads"].__setitem__(
                0, (row["entry"], False, row["actual_interpreter"]["loads"][0][2]))),
            ("load-index-float", lambda row: row["actual_interpreter"]["loads"].__setitem__(
                0, (row["entry"], 0.0, row["actual_interpreter"]["loads"][0][2]))),
            ("load-value-float", lambda row: row["actual_interpreter"]["loads"].__setitem__(
                0, (row["entry"], 0, float(row["actual_interpreter"]["loads"][0][2])))),
            ("load-row-list", lambda row: row["actual_interpreter"]["loads"].__setitem__(
                0, list(row["actual_interpreter"]["loads"][0]))),
            ("loads-dict", lambda row: row["actual_interpreter"].update(loads={})),
            ("loads-string", lambda row: row["actual_interpreter"].update(loads="")),
            ("bitmap-hex-type", lambda row: row.update(bitmap_before=0)),
            ("bitmap-hex-space", lambda row: row.update(bitmap_before=row["bitmap_before"] + " ")),
            ("root-hex-uppercase", lambda row: row.update(output_root_before=row["output_root_before"].upper())),
            ("root-guard", lambda row: row.update(output_root_after="00" + row["output_root_after"][2:])),
            ("root-truncated", lambda row: row.update(output_root_after=row["output_root_after"][:-2])),
            ("extra-key", lambda row: row.update(extra=0)),
            ("exception", lambda row: row.update(exception={"type": "ValueError", "message": "fabricated"})),
            ("trace-dict", lambda row: row["actual_interpreter"].update(block_states={})),
            ("trace-extra-key", lambda row: row["actual_interpreter"]["block_states"][0].update(extra=0)),
            ("trace-raw-bool", lambda row: row["actual_interpreter"]["block_states"][0]["scalars"].update(
                raw_start=False)),
        )
        self.assertEqual(len(changes), 40)
        before = len(REFUSAL_OBSERVATIONS)
        for entry, width, clear in zip(EXPORTS, WIDTHS, CLEARS):
            baseline = record_case(make_case("strict/" + entry, entry,
                                   bytes([255 if clear else 0]) * (width // 8), 0, 1), trace=True)
            validate_observation(baseline)
            for label, change in changes:
                candidate = copy.deepcopy(baseline)
                change(candidate)
                with self.assertRaises(ValueError):
                    validate_observation(candidate)
                REFUSAL_OBSERVATIONS.append({"kind": "observer", "label": entry + "/" + label,
                                             "actual": candidate, "refused": True})
            empty = record_case(make_case("strict-empty/" + entry, entry, b"", MASK64, 0))
            validate_observation(empty)
            for field in ("loads", "stores"):
                for container in ({}, ""):
                    candidate = copy.deepcopy(empty)
                    candidate["actual_interpreter"][field] = container
                    with self.assertRaises(ValueError):
                        validate_observation(candidate)
                    REFUSAL_OBSERVATIONS.append({"kind": "observer-empty", "field": field,
                                                 "actual": candidate, "refused": True})
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - before, 176)

    def test_18_complete_pin_identity_and_mode_refusals(self):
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
        self.assertEqual(identity(author.read_pin(original)),
                         {key: original[key] for key in ("bytes", "sha256", "git_blob")})

    def test_19_case_cloning_retains_every_raw_word_and_byte(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual((len(first), len(second)), (16300, 16300))
        for left, right in zip(first, second):
            self.assertEqual(set(left), {"label", "entry", "arguments"})
            self.assertEqual((left["label"], left["entry"]), (right["label"], right["entry"]))
            self.assertEqual(left["arguments"], right["arguments"])
            self.assertIs(type(left["arguments"]), tuple)
            self.assertEqual(len(left["arguments"]), 3)
            self.assertIs(type(left["arguments"][0]), bytearray)
            self.assertIsNot(left["arguments"][0], right["arguments"][0])
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK64
                                for value in left["arguments"][1:]))
            cloned = cases.cloned_arguments(left)
            self.assertEqual(cloned, left["arguments"])
            self.assertIsNot(cloned[0], left["arguments"][0])
        sample = next(row for row in first if row["arguments"][0])
        again = next(row for row in second if row["label"] == sample["label"])
        original = bytes(again["arguments"][0])
        sample["arguments"][0][0] ^= 255
        self.assertEqual(bytes(again["arguments"][0]), original)

    def test_20_locked_linux_contract_and_actual_path_census(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(lock["linux"]["commit"], lock["commit"])
        self.assertEqual((len(lock["files"]), len(lock["definitions"])), (26, 13))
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
        core = (ROOT / files["lib/bitmap.c"]["local_path"]).read_text(encoding="ascii")
        header = (ROOT / files["include/linux/bitmap.h"]["local_path"]).read_text(encoding="ascii")
        self.assertIn("void __bitmap_set(unsigned long *map, unsigned int start, int len)", core)
        self.assertIn("void __bitmap_clear(unsigned long *map, unsigned int start, int len)", core)
        self.assertIn("void bitmap_set(unsigned long *map, unsigned int start, unsigned int nbits)", header)
        self.assertIn("void bitmap_clear(unsigned long *map, unsigned int start, unsigned int nbits)", header)
        document = (ROOT / "docs/native-linux-bitmap-range-v1.md").read_text(encoding="ascii")
        self.assertIn("65,536 instructions and 8,192 block entries", document)
        self.assertIn("No atomicity", document)
        for entry in EXPORTS:
            visited = set()
            for row in CORPUS_OBSERVATIONS:
                if row["entry"] == entry:
                    visited.update(key.split(":", 1)[1] for key in row["actual_interpreter"]["block_visits"])
            self.assertEqual(visited, set(PROGRAM[entry]["blocks"]))
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], 8)
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 288)
        self.assertEqual(len(PROPERTY_OBSERVATIONS), 13440)
        self.assertEqual(vm.COUNTERS["parses"], 101)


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
    author = importlib.import_module("author_linux_bitmap_range_v1")
    ref = importlib.import_module("linux_bitmap_range_v1_reference")
    cases = importlib.import_module("linux_bitmap_range_v1_cases")
    vm = importlib.import_module("linux_bitmap_range_v1_text")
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
        "schema": "heptakernel.linux-bitmap-range-v1-source-controls.v1",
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
        "first_byte_patterns": 256, "single_bit_positions": list(range(8)),
        "single_bit_alignment_rule": "allocation offset equals bit index; not a separate cross product",
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192,
        "optimized_maximum": {"set_instructions": 20528, "clear_instructions": 20530, "blocks": 4102},
        "admitted_expected_exceptions": {"fuel": 4, "checked_shift_mutants": 4},
        "max_captured_bytes": 4096, "max_interval_end": 32768,
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent per-bit/word models only",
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
