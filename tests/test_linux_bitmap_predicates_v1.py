#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure readonly bitmap predicate source controls; no compiler or native execution."""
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
EXPORTS = ("native_linux_bitmap_empty32_v1","native_linux_bitmap_full32_v1","native_linux_bitmap_equal32_v1","native_linux_bitmap_intersects32_v1","native_linux_bitmap_subset32_v1","native_linux_bitmap_weight32_v1","native_linux_bitmap_empty64_v1","native_linux_bitmap_full64_v1","native_linux_bitmap_equal64_v1","native_linux_bitmap_intersects64_v1","native_linux_bitmap_subset64_v1","native_linux_bitmap_weight64_v1",)
WIDTHS = (32,32,32,32,32,32,64,64,64,64,64,64,)
OPERATIONS = ("empty","full","equal","intersects","subset","weight","empty","full","equal","intersects","subset","weight",)
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_predicates_v1"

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
    if type(rows) is not tuple or len(rows) != 192:
        raise ValueError("192 independent literal rows")
    for row in rows:
        if type(row) is not tuple or len(row) != 7:
            raise ValueError("complete seven-field literal shape")
        entry, raw, count, right, result, required, label = row
        if any(type(value) is not str for value in (entry, raw, label)) or entry not in EXPORTS:
            raise ValueError("literal exact text fields")
        if bytes.fromhex(raw).hex() != raw:
            raise ValueError("literal canonical full capture")
        if any(type(value) is not int or not 0 <= value <= MASK64 for value in (count, result)):
            raise ValueError("literal exact u64 words")
        if is_paired(entry):
            if type(right) is not int or not 0 <= right <= MASK64:
                raise ValueError("literal paired full-u64 right")
        elif right is not None:
            raise ValueError("unary literal has no right")
        if required is not None and (type(required) is not int or not 0 <= required <= 4096):
            raise ValueError("literal complete-word extent")
    return rows


def is_paired(entry):
    return ref.ENTRIES[entry][1] in ("equal", "intersects", "subset")


def make_case(label, entry, initial, count, right=None):
    arguments = (bytearray(initial), count) if right is None else (bytearray(initial), count, right)
    return {"label": label, "entry": entry, "arguments": arguments}


def record_case(case, *, program=None, offset=0, trace=False):
    if type(offset) is not int or not 0 <= offset <= 7 or type(trace) is not bool:
        raise ValueError("exact bounded offset and trace flag")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    paired = is_paired(entry)
    if type(arguments) is not tuple or len(arguments) != (3 if paired else 2):
        raise ValueError("complete unary or paired argument tuple")
    if type(arguments[0]) is not bytearray:
        raise TypeError("independent exact captured byte allocation")
    if any(type(value) is not int or not 0 <= value <= MASK64 for value in arguments[1:]):
        raise ValueError("exact raw u64 inputs")
    original, count = bytes(arguments[0]), arguments[1]
    right = arguments[2] if paired else None
    prefix = 32 + offset
    root = bytearray(b"\xc7" * prefix + original + b"\x59" * 32)
    before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(original)].toreadonly()
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry,
                        view, *arguments[1:], trace=trace)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    expected = ref.expected(entry, original, count, right)
    if bytes(arguments[0]) != original:
        raise ValueError("case bytes changed outside the independent guarded capture")
    return {"case": label, "entry": entry, "raw_count": count, "raw_right": right,
            "offset": offset, "capture_before": original.hex(), "capture_after": bytes(view).hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected["return"],
            "capture_root_before": before.hex(), "capture_root_after": bytes(root).hex(),
            "actual_interpreter": actual}


def expected_path(entry, original, raw_count, raw_right, result):
    width, operation = ref.ENTRIES[entry]
    paired, count = is_paired(entry), raw_count & MASK32
    visited = {"start": 1}
    if len(original) > (8192 if paired else 4096):
        visited["invalid"] = 1
        return 6, visited, []
    visited["normalize"] = 1
    if count == 0:
        visited["return_one" if operation in ("empty", "full", "equal", "subset") else "return_zero"] = 1
        return 11, visited, []
    if paired:
        visited["bound"] = 1
        if count > 32768:
            visited["invalid"] = 1
            return 14, visited, []
    visited["extent"] = 1
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(original):
        visited["invalid"] = 1
        return (23 if paired else 20), visited, []
    if paired:
        visited["right_offset"] = 1
        if raw_right > len(original):
            visited["invalid"] = 1
            return 25, visited, []
        visited["right_extent"] = 1
        if required > len(original) - raw_right:
            visited["invalid"] = 1
            return 28, visited, []
    visited["initialize"] = 1
    if operation == "weight":
        chunks = (count + 31) // 32
        visited["constants"] = 1
        for label in ("work_low", "work_high", "popcount", "accumulate"):
            visited[label] = chunks
        visited["mask_last"] = visited["finish"] = 1
        return 46 + 45 * chunks, visited, list(range(4 * chunks))
    full, remainder = divmod(count, 8)
    if full:
        visited["work"] = full
    visited["tail"] = 1
    if remainder:
        visited["partial"] = 1
    visited["finish"] = visited["return_one" if result else "return_zero"] = 1
    base, whole, partial = {
        "empty": (36, 6, 8), "full": (37, 7, 9), "equal": (45, 10, 13),
        "intersects": (45, 10, 12), "subset": (45, 11, 13)}[operation]
    load_indices = []
    for index in range(full + int(bool(remainder))):
        load_indices.append(index)
        if paired:
            load_indices.append(raw_right + index)
    return base + whole * full + partial * int(bool(remainder)), visited, load_indices


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "raw_count", "raw_right", "offset", "capture_before", "capture_after",
        "return_u64", "exception", "expected_return_u64", "capture_root_before",
        "capture_root_after", "actual_interpreter"}, "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact case and known entry")
    need(type(row["raw_count"]) is int and 0 <= row["raw_count"] <= MASK64, "exact count carrier")
    if is_paired(row["entry"]):
        need(type(row["raw_right"]) is int and 0 <= row["raw_right"] <= MASK64, "exact full-u64 right")
    else:
        need(row["raw_right"] is None, "unary has no right offset")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact allocation offset")
    decoded = {}
    for field in ("capture_before", "capture_after", "capture_root_before", "capture_root_after"):
        need(type(row[field]) is str, "exact hex text")
        try:
            decoded[field] = bytes.fromhex(row[field])
        except ValueError as error:
            raise ValueError("canonical full hex") from error
        need(decoded[field].hex() == row[field], "canonical complete hex")
    initial = decoded["capture_before"]
    expected = ref.expected(row["entry"], initial, row["raw_count"], row["raw_right"])
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int,
         "exact result carriers")
    need(row["return_u64"] == row["expected_return_u64"] == expected["return"],
         "independent complete scalar result")
    prefix = 32 + row["offset"]
    need(decoded["capture_root_before"] == b"\xc7" * prefix + initial + b"\x59" * 32,
         "complete original allocation")
    need(decoded["capture_root_after"] == decoded["capture_root_before"] and
         decoded["capture_after"] == initial, "all original input bytes and both redzones unchanged")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpretation returned")
    fields = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max"}
    need(set(actual) in (fields, fields | {"block_states"}), "complete interpreter schema")
    need(type(actual["return"]) is int and actual["return"] == expected["return"], "typed VM result")
    need(type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1,
         "one call-free frame")
    need(type(actual["instructions"]) is int and 0 < actual["instructions"] <= 65536 and
         type(actual["blocks"]) is int and 0 < actual["blocks"] <= 8192, "original fuel limits")
    instructions, short_visits, indices = expected_path(
        row["entry"], initial, row["raw_count"], row["raw_right"], expected["return"])
    visits = actual["block_visits"]
    need(type(visits) is dict and all(type(k) is str and type(v) is int and v > 0
                                    for k, v in visits.items()), "exact block census types")
    need(visits == {row["entry"] + ":" + key: value for key, value in short_visits.items()},
         "all actual original block visits")
    need(actual["blocks"] == sum(short_visits.values()) and actual["instructions"] == instructions,
         "exact original path cost")
    need(type(actual["loads"]) is list and type(actual["stores"]) is list and
         actual["stores"] == [], "readonly loads and exactly empty store list")
    need(len(actual["loads"]) == len(indices), "complete byte-load census")
    for event, index in zip(actual["loads"], indices):
        need(type(event) is tuple and len(event) == 3 and type(event[0]) is str and
             type(event[1]) is int and type(event[2]) is int, "exact byte-load fields")
        need(event == (row["entry"], index, initial[index]), "full original byte-load order and value")
    if "block_states" in actual:
        states = actual["block_states"]
        need(type(states) is list and len(states) == actual["blocks"], "complete optional scalar trace")
        census = {}
        for state in states:
            need(type(state) is dict and set(state) == {"block", "scalars"} and
                 type(state["block"]) is str and state["block"] in visits and
                 type(state["scalars"]) is dict, "exact block-entry schema")
            block = PROGRAM[row["entry"]]["blocks"][state["block"].split(":", 1)[1]]
            types = {name: typ for name, typ in block["parameters"] if typ != "readbuf"}
            need(set(state["scalars"]) == set(types), "all original scalar block parameters")
            for name, value in state["scalars"].items():
                need(type(value) is int and 0 <= value <= vm.LIMITS[types[name]], "strict scalar trace word")
            census[state["block"]] = census.get(state["block"], 0) + 1
        need(census == visits, "complete trace census")
        first = states[0]
        need(first["block"] == row["entry"] + ":start" and
             first["scalars"]["raw_nbits"] == row["raw_count"], "original raw count in trace")
        if is_paired(row["entry"]):
            need(first["scalars"]["raw_right_offset"] == row["raw_right"], "original raw right in trace")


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


def bit_reference(entry, original, raw_count, raw_right=None):
    width, operation = ref.ENTRIES[entry]
    paired, count = is_paired(entry), raw_count % (1 << 32)
    if len(original) > (8192 if paired else 4096):
        return EINVAL
    if count == 0:
        return int(operation in ("empty", "full", "equal", "subset"))
    required = ((count - 1) // width + 1) * (width // 8)
    if count > 32768 or required > len(original):
        return EINVAL
    if paired and (raw_right > len(original) or required > len(original) - raw_right):
        return EINVAL
    ones = mismatches = overlap = missing = 0
    for bit in range(count):
        left = (original[bit // 8] // (2 ** (bit % 8))) % 2
        ones += left
        if paired:
            right = (original[raw_right + bit // 8] // (2 ** (bit % 8))) % 2
            mismatches += int(left != right)
            overlap += int(left == right == 1)
            missing += int(left == 1 and right == 0)
    return {"empty": int(ones == 0), "full": int(ones == count),
            "equal": int(mismatches == 0), "intersects": int(overlap > 0),
            "subset": int(missing == 0), "weight": ones}[operation]


def semantic_mutations():
    for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
        unit, paired = width // 8, is_paired(entry)
        cap = 8192 if paired else 4096
        zero_result = int(operation in ("empty", "full", "equal", "subset"))
        right = 0 if paired else None
        yield (entry + "/cap", entry,
               'st_cap:usize = const() {"value":%d}' % cap,
               'st_cap:usize = const() {"value":%d}' % (cap + 1),
               make_case("mutant-cap", entry, bytes(cap + 1), 0, right), zero_result)
        yield (entry + "/count-low32", entry,
               'no_mask:u64 = const() {"value":4294967295}',
               'no_mask:u64 = const() {"value":18446744073709551615}',
               make_case("mutant-count-low32", entry, bytes(unit), 1 << 32, right), EINVAL)
        yield (entry + "/exact-extent", entry,
               "ex_enough:bool = compare.le(ex_required,ex_length64)",
               "ex_enough:bool = compare.lt(ex_required,ex_length64)",
               make_case("mutant-exact-extent", entry, b"\x01" + bytes(unit - 1), 1, right), EINVAL)
        if zero_result:
            old, new, wrong = 'r1_value:u64 = const() {"value":1}', 'r1_value:u64 = const() {"value":0}', 0
        else:
            old, new, wrong = 'r0_value:u64 = const() {"value":0}', 'r0_value:u64 = const() {"value":2}', 2
        yield (entry + "/zero-identity", entry, old, new,
               make_case("mutant-zero", entry, b"", 0, MASK64 if paired else None), wrong)
        if operation == "empty":
            old, new, original, wrong = ("wo_accum:u64 = bit.or(wo_acc,wo_left)",
                "wo_accum:u64 = bit.and(wo_acc,wo_left)", b"\x01" + bytes(unit - 1), 1)
        elif operation == "full":
            old, new, original, wrong = ("wo_difference:u64 = int.sub.wrap(wo_ff,wo_left)",
                "wo_difference:u64 = int.add.wrap(wo_ff,wo_left)", b"\xff" * unit, 0)
        elif operation == "equal":
            old, new, original, wrong = ("wo_difference:u64 = int.sub.wrap(wo_left,wo_right_value)",
                "wo_difference:u64 = int.add.wrap(wo_left,wo_right_value)",
                (b"\x01" + bytes(unit - 1)) * 2, 0)
        elif operation == "intersects":
            old, new, original, wrong = ("wo_both:u64 = bit.and(wo_left,wo_right_value)",
                "wo_both:u64 = bit.or(wo_left,wo_right_value)",
                b"\x01" + bytes(2 * unit - 1), 1)
        elif operation == "subset":
            old, new, original, wrong = ("wo_difference:u64 = int.sub.wrap(wo_left,wo_both)",
                "wo_difference:u64 = int.add.wrap(wo_left,wo_both)",
                (b"\x01" + bytes(unit - 1)) * 2, 0)
        else:
            old, new, original, wrong = ('co_m1:u64 = const() {"value":1431655765}',
                'co_m1:u64 = const() {"value":0}', b"\x03" + bytes(unit - 1), 3)
        yield (entry + "/whole-byte-equation", entry, old, new,
               make_case("mutant-equation", entry, original, 8, unit if paired else None), wrong)
        if operation == "weight":
            old, new = ("ma_masked:u64 = bit.and(ma_value,ma_last_mask)",
                        "ma_masked:u64 = bit.or(ma_value,ma_last_mask)")
            original, wrong = bytes(unit), 1
        else:
            old, new = ("pa_mask:u64 = int.sub.wrap(pa_upper,pa_one)",
                        "pa_mask:u64 = int.add.wrap(pa_upper,pa_one)")
            if operation == "full":
                original, wrong = b"\x01" + bytes(unit - 1), 0
            elif operation == "intersects":
                original, wrong = (b"\x02" + bytes(unit - 1)) * 2, 1
            else:
                original, wrong = b"\x02" + bytes((2 * unit if paired else unit) - 1), 0
        yield (entry + "/logical-tail-mask", entry, old, new,
               make_case("mutant-tail", entry, original, 1, unit if paired else None), wrong)
        if paired:
            yield (entry + "/full-right-position", entry,
                   'in_right_at:usize = int.cast(in_right) {"mode":"wrap"}',
                   'in_right_at:usize = int.cast(in_count) {"mode":"wrap"}',
                   make_case("mutant-right", entry, (b"\x01" + bytes(unit - 1)) * 2, 1, unit), 0)


def parser_mutations():
    entry = EXPORTS[0]
    header = "fn " + entry + "(data:readbuf,raw_nbits:u64) -> (u64) effects(read,trap) entry(start)"
    changes = (
        ("missing-lf", None, SOURCE, SOURCE[:-1]),
        ("empty", None, SOURCE, ""),
        ("over-source-budget", None, SOURCE, SOURCE + " " * 65536),
        ("profile", None, "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
         "hia-asm.v1 hepta.hia.program.v8 selfhost_elf"),
        ("export-order", None, "exports(" + ",".join(EXPORTS) + ")",
         "exports(" + ",".join(reversed(EXPORTS)) + ")"),
        ("unknown-function", entry, header, header.replace(entry, "unknown_predicate")),
        ("return-type", entry, "-> (u64)", "-> (bool)"),
        ("effects", entry, "effects(read,trap)", "effects(read)"),
        ("entry-label", entry, "entry(start)", "entry(no_start)"),
        ("unknown-type", entry, "no_count:u64 =", "no_count:u32 ="),
        ("negative-constant", entry, 'no_zero:u64 = const() {"value":0}',
         'no_zero:u64 = const() {"value":-1}'),
        ("boolean-constant", entry, 'no_zero:u64 = const() {"value":0}',
         'no_zero:u64 = const() {"value":false}'),
        ("float-constant", entry, 'no_zero:u64 = const() {"value":0}',
         'no_zero:u64 = const() {"value":0.0}'),
        ("wide-constant", entry, 'no_zero:u64 = const() {"value":0}',
         'no_zero:u64 = const() {"value":18446744073709551616}'),
        ("duplicate-annotation", entry, 'no_zero:u64 = const() {"value":0}',
         'no_zero:u64 = const() {"value":0,"value":0}'),
        ("extra-annotation", entry, 'no_zero:u64 = const() {"value":0}',
         'no_zero:u64 = const() {"value":0,"extra":0}'),
        ("unknown-opcode", entry, "bit.or(wo_acc,wo_left)", "bit.xor(wo_acc,wo_left)"),
        ("shift-type", entry, "int.shr.checked(ex_rounded,ex_log_word)",
         "int.shr.checked(ex_rounded,ex_length)"),
        ("comparison-type", entry, "ex_enough:bool = compare.le",
         "ex_enough:u64 = compare.le"),
        ("cast-type", entry, "wo_left:u64 = int.cast", "wo_left:bool = int.cast"),
        ("load-view-type", entry, "buffer.load(wo_data,wo_at)", "buffer.load(wo_full,wo_at)"),
        ("load-offset-type", entry, "buffer.load(wo_data,wo_at)", "buffer.load(wo_data,wo_rem)"),
        ("unknown-ssa", entry, "bit.or(wo_acc,wo_left)", "bit.or(wo_acc,undefined_word)"),
        ("global-ssa-result", entry, "ex_padding:u64 = const()", "no_mask:u64 = const()"),
        ("duplicate-block-param", entry, "wo_at:usize,wo_full:usize", "wo_full:usize,wo_full:usize"),
        ("duplicate-function-param", entry, header,
         header.replace("raw_nbits:u64", "data:u64")),
        ("nonlocal-ssa", entry, "int.add.wrap(ex_count,ex_padding)",
         "int.add.wrap(no_count,ex_padding)"),
        ("branch-condition", entry, "branch ex_enough ", "branch ex_required "),
        ("unknown-edge", entry, "finish(ta_acc)", "unknown_finish(ta_acc)"),
        ("edge-to-entry", entry, "finish(ta_acc)", "start(ta_acc)"),
        ("edge-arity", entry, "finish(ta_acc)", "finish()"),
        ("edge-type", entry, "extent(no_data,no_count,no_length)", "extent(no_data,no_length,no_count)"),
        ("duplicate-block", entry, "block finish(fi_acc:u64)", "block start(fi_acc:u64)"),
        ("terminal-missing", entry, "ret(r0_value)", 'r0_extra:u64 = const() {"value":0}'),
        ("callgraph", entry, 'pa_left:u64 = int.cast(pa_left8) {"mode":"wrap"}',
         'pa_left:u64 = call(pa_data,pa_rem) {"function":"' + entry + '"}'),
        ("readonly-store", entry, "wo_accum:u64 = bit.or(wo_acc,wo_left)",
         "_ = buffer.store(wo_data,wo_at,wo_left8)"),
    )
    return changes


def file_identity(path):
    before = path.stat()
    sha256, sha1, total = hashlib.sha256(), hashlib.sha1(), 0
    sha1.update(b"blob " + str(before.st_size).encode("ascii") + b"\0")
    with path.open("rb") as source:
        while True:
            block = source.read(1024 * 1024)
            if not block:
                break
            sha256.update(block)
            sha1.update(block)
            total += len(block)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (
            after.st_size, after.st_mtime_ns, after.st_ino) or total != before.st_size:
        raise ValueError("unchanged complete streamed observation bytes")
    return {"bytes": total, "sha256": sha256.hexdigest(), "git_blob": sha1.hexdigest()}


class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_and_function_ssa(self):
        checked = author.check()
        self.assertEqual(checked["status"], "PASS")
        self.assertEqual(checked["counts"], {"functions": 12, "blocks": 154, "instructions": 844})
        self.assertEqual(checked["pinned_data_files"], 43)
        self.assertEqual(len(author.source_paths()), 57)
        contract = author.abi_contract()
        self.assertEqual(contract["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual((contract["export_count"], contract["import_count"],
                          contract["expected_metadata_bytes"]), (12, 0, 3872))
        self.assertEqual(contract["output"]["mutable_roots"], 0)
        self.assertEqual(contract["output"]["rootspan_bytes"], 0)
        self.assertEqual(tuple(PROGRAM), EXPORTS)
        self.assertEqual((len(SOURCE), len(SOURCE.splitlines())), (53433, 1024))
        for row, entry in zip(contract["exports"], EXPORTS):
            self.assertEqual(row["name"], entry)
            self.assertEqual(row["parameter_codes"], [6, 1, 1] if is_paired(entry) else [6, 1])
            self.assertEqual(row["scalar_register_words"], 4 if is_paired(entry) else 3)
            self.assertEqual((row["result_code"], row["effect_mask"]), (1, 10))
            self.assertEqual((vm.INSTRUCTION_FUEL[entry], vm.BLOCK_FUEL[entry]), (65536, 8192))
            names = set()
            for block in PROGRAM[entry]["blocks"].values():
                self.assertLessEqual(len(block["parameters"]), 16)
                self.assertLessEqual(sum(2 if typ in ("readbuf", "mutbuf") else 1
                                         for _, typ in block["parameters"]), 16)
                for name, _ in block["parameters"]:
                    self.assertNotIn(name, names)
                    names.add(name)
                for instruction in block["instructions"]:
                    if instruction[0] == "jump":
                        self.assertLessEqual(len(instruction[1][1]), 16)
                    elif instruction[0] == "branch":
                        for _, arguments in instruction[2]:
                            self.assertLessEqual(len(arguments), 16)
                    if instruction[0] == "assign":
                        self.assertNotIn(instruction[1], names)
                        names.add(instruction[1])
        self.assertNotIn("buffer.store", SOURCE)
        self.assertNotIn(" = call(", SOURCE)

        # These are author admission checks, with no interpreter call or parse.
        header = next(line for line in SOURCE.splitlines() if line.startswith("block work_low("))
        for extra, message in ((3, "fixed compiler block parameter limit"),
                               (2, "candidate physical block-word limit")):
            invalid = header[:-1] + "".join(",extra%d:u64" % index for index in range(extra)) + ")"
            with self.assertRaisesRegex(ValueError, message):
                author.lexical_counts(SOURCE.replace(header, invalid, 1).encode("ascii"))
        edge = next(line for line in SOURCE.splitlines() if line.startswith("  jump work_low("))
        invalid_edge = edge[:-1] + ",co_acc,co_acc,co_acc)"
        with self.assertRaisesRegex(ValueError, "fixed compiler edge argument limit"):
            author.lexical_counts(SOURCE.replace(edge, invalid_edge, 1).encode("ascii"))

    def test_02_complete_parent_inverses_and_original_helpers(self):
        for proof, parent, current, count in (
                ("hia-whole-inverse.json", "linux_bitmap_binary_v1.hepta.txt", author.SOURCE, 1),
                ("typed-text-whole-inverse.json", "linux_bitmap_binary_v1_text.py.txt",
                 "tests/linux_bitmap_predicates_v1_text.py", 6),
                ("reference-whole-inverse.json", "linux_bitmap_binary_v1_reference.py.txt",
                 "tests/linux_bitmap_predicates_v1_reference.py", 2),
                ("author-whole-inverse.json", "author-parent.py.txt",
                 "tools/author_linux_bitmap_predicates_v1.py", 3),
                ("controls-whole-inverse.json", "controls-parent.py.txt",
                 "tests/test_linux_bitmap_predicates_v1.py", 1)):
            self.assertEqual(full_inverse(self, proof, parent, current), count)
        def definitions(text):
            return {node.name: ast.get_source_segment(text, node)
                    for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)}
        old = definitions((FIXTURES / "controls-parent.py.txt").read_text(encoding="ascii"))
        new = definitions(Path(__file__).read_text(encoding="ascii"))
        for name in ("identity", "snapshot", "replace_once", "scoped_replace", "require_case", "full_inverse"):
            self.assertEqual(old[name], new[name])
        old_vm = definitions((FIXTURES / "linux_bitmap_binary_v1_text.py.txt").read_text(encoding="ascii"))
        new_vm = definitions((ROOT / "tests/linux_bitmap_predicates_v1_text.py").read_text(encoding="ascii"))
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(old_vm[name], new_vm[name])
        old_ref = definitions((FIXTURES / "linux_bitmap_binary_v1_reference.py.txt").read_text(encoding="ascii"))
        new_ref = definitions((ROOT / "tests/linux_bitmap_predicates_v1_reference.py").read_text(encoding="ascii"))
        for name in ("raw_word", "byte_view"):
            self.assertEqual(old_ref[name], new_ref[name])

    def test_03_complete_deterministic_corpus(self):
        names = set()
        counts = {entry: 0 for entry in EXPORTS}
        for case in cases.selected_cases():
            self.assertNotIn(case["label"], names)
            names.add(case["label"])
            counts[case["entry"]] += 1
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 11316)
        self.assertEqual(counts, {entry: 1021 if is_paired(entry) else 865 for entry in EXPORTS})

    def test_04_independent_literal_vectors_at_eight_offsets(self):
        rows = literal_rows()
        self.assertEqual(len({entry + "/" + label for entry, _, _, _, _, _, label in rows}), 192)
        for entry, raw, count, right, result, required, label in rows:
            data = bytes.fromhex(raw)
            expected = ref.expected(entry, data, count, right)
            self.assertEqual((expected["return"], expected["required_bytes"]), (result, required))
            self.assertEqual(bit_reference(entry, data, count, right), result)
            for offset in range(8):
                row = require_case(self, make_case("literal/" + label, entry, data, count, right),
                                   GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], result)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1536)

    def test_05_each_byte_pattern_and_partial_bit_count(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for octet in range(256):
                left = bytes([octet]) + bytes(unit - 1)
                data = left + bytes([octet ^ 0xA5]) + bytes(unit - 1) if is_paired(entry) else left
                right = unit if is_paired(entry) else None
                for count in range(1, 8):
                    row = require_case(self, make_case("byte/%d/%d" % (octet, count),
                                       entry, data, count, right), PROPERTY_OBSERVATIONS, offset=count - 1)
                    self.assertEqual(row["return_u64"], bit_reference(entry, data, count, right))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 21504)

    def test_06_ignored_tail_and_complete_capture_suffix(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for count in (1, 7, 8, 9, width - 1, width, width + 1, 2 * width - 1):
                left = bytes((i * 29 + 0xA5) & 255 for i in range(3 * unit))
                right_bytes = bytes((i * 53 + 0x5A) & 255 for i in range(3 * unit))
                right = len(left) + 2 if is_paired(entry) else None
                data = left + b"\x39\xc6" + right_bytes if is_paired(entry) else left
                changed = bytearray(data)
                for offset in ((0, right) if is_paired(entry) else (0,)):
                    for bit in range(count, len(left) * 8):
                        changed[offset + bit // 8] ^= 1 << (bit % 8)
                a = require_case(self, make_case("tail/base", entry, data, count, right), PROPERTY_OBSERVATIONS)
                b = require_case(self, make_case("tail/changed", entry, changed, count, right), PROPERTY_OBSERVATIONS)
                self.assertEqual(a["return_u64"], b["return_u64"])
                self.assertEqual(a["return_u64"], bit_reference(entry, data, count, right))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 192)

    def test_07_low32_count_aliases_in_both_word_profiles(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            left = b"\x95" * (2 * unit)
            data, right = (left + left, len(left)) if is_paired(entry) else (left, None)
            for low in (0, 1, width - 1, width, width + 1, 32768, 32769, MASK32):
                first = None
                for high in (0, 1 << 32, 1 << 63, MASK64 ^ MASK32):
                    row = require_case(self, make_case("alias/%d/%d" % (low, high),
                                       entry, data, high | low, right), PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["raw_count"], high | low)
                    if first is None:
                        first = row["return_u64"]
                    self.assertEqual(row["return_u64"], first)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 384)

    def test_08_full_u64_right_offset_and_overlapping_readonly_slices(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            if not is_paired(entry):
                continue
            unit = width // 8
            data = bytes((i * 71 + 0xD3) & 255 for i in range(4 * unit))
            for right in (0, 1, unit - 1, unit, 2 * unit, 3 * unit, 3 * unit + 1,
                          1 << 32, (1 << 32) + unit, MASK64):
                for count in (0, 1, width, width + 1):
                    row = require_case(self, make_case("right/%d/%d" % (right, count),
                                       entry, data, count, right), PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["raw_right"], right)
                    self.assertEqual(row["return_u64"], bit_reference(entry, data, count, right))
                    if count and right >= 1 << 32:
                        self.assertEqual(row["return_u64"], EINVAL)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 240)

    def test_09_caps_precede_zero_count_and_zero_never_loads(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            paired, unit = is_paired(entry), width // 8
            lengths = (0, 1, unit - 1, unit, 4096, 4097) + ((8192, 8193) if paired else ())
            for length in lengths:
                for count in (0, 1 << 32, 1 << 63, MASK64 ^ MASK32):
                    for right in ((0, MASK64) if paired else (None,)):
                        row = require_case(self, make_case("zero/%d/%d/%s" % (length, count, right),
                                           entry, bytes([90]) * length, count, right), PROPERTY_OBSERVATIONS)
                        expected = EINVAL if length > (8192 if paired else 4096) else int(
                            operation in ("empty", "full", "equal", "subset"))
                        self.assertEqual(row["return_u64"], expected)
                        self.assertEqual(row["actual_interpreter"]["loads"], [])
                        self.assertEqual(row["actual_interpreter"]["stores"], [])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 528)

    def test_10_complete_scalar_block_traces_and_loop_invariants(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width, operation in zip(EXPORTS, WIDTHS, OPERATIONS):
            unit, paired = width // 8, is_paired(entry)
            for count in (1, 7, 8, 9, width, width + 1, 2 * width + 1):
                left = bytes((i * 29 + 0xA5) & 255 for i in range(3 * unit))
                data, right = (left + b"\x63" + left[::-1], len(left) + 1) if paired else (left, None)
                row = record_case(make_case("trace/%d" % count, entry, data, (1 << 63) | count, right),
                                  trace=True)
                PROPERTY_OBSERVATIONS.append(row)
                validate_observation(row)
                for state in row["actual_interpreter"]["block_states"]:
                    label = state["block"].split(":", 1)[1]
                    scalars = state["scalars"]
                    if label == "extent":
                        self.assertEqual(scalars["ex_count"], count)
                    if label == "work":
                        at = scalars["wo_at"]
                        self.assertTrue(0 <= at < count // 8)
                        accumulator = 0
                        for index in range(at):
                            left_byte = data[index]
                            right_byte = data[right + index] if paired else 0
                            value = {"empty": left_byte, "full": 255 - left_byte,
                                     "equal": (left_byte - right_byte) & MASK64,
                                     "intersects": left_byte & right_byte,
                                     "subset": left_byte & (255 - right_byte)}[operation]
                            accumulator |= value
                        self.assertEqual(scalars["wo_acc"], accumulator)
                        self.assertEqual(scalars["wo_full"], count // 8)
                        self.assertEqual(scalars["wo_rem"], count % 8)
                        if paired:
                            self.assertEqual(scalars["wo_right"], right)
                    elif label == "tail":
                        self.assertEqual((scalars["ta_at"], scalars["ta_rem"]), divmod(count, 8))
                    elif label == "work_low":
                        at = scalars["wl_at"]
                        self.assertEqual(at % 4, 0)
                        self.assertTrue(0 <= at <= scalars["wl_last_at"])
                        self.assertEqual(scalars["wl_acc"], int.from_bytes(data[:at], "little").bit_count())
                        self.assertEqual(scalars["wl_last_at"], ((count - 1) // 32) * 4)
                    elif label == "popcount":
                        at = scalars["pc_at"]
                        word = int.from_bytes(data[at:at + 4], "little")
                        if at == scalars["pc_last_at"]:
                            word &= (1 << ((count - 1) % 32 + 1)) - 1
                        self.assertEqual(scalars["pc_value"], word)
                        self.assertEqual(scalars["pc_acc"], int.from_bytes(data[:at], "little").bit_count())
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 84)

    def test_11_exact_maximum_costs_fit_original_fuel(self):
        before = len(PROPERTY_OBSERVATIONS)
        maxima = {"empty": (24614, 4103), "full": (28711, 4103),
                  "equal": (41008, 4106), "intersects": (41007, 4106),
                  "subset": (45103, 4106), "weight": (46126, 4103)}
        for entry, operation in zip(EXPORTS, OPERATIONS):
            data, right = ((b"\xa5" * 4096 + b"\x5a" * 4096), 4096) if is_paired(entry) else (
                b"\xa5" * 4096, None)
            for count in (32761, 32768):
                row = require_case(self, make_case("maximum/%d" % count, entry, data, count, right),
                                   PROPERTY_OBSERVATIONS, offset=7)
                actual = row["actual_interpreter"]
                if count == 32761:
                    self.assertEqual((actual["instructions"], actual["blocks"]), maxima[operation])
                self.assertLessEqual(actual["instructions"], 65536)
                self.assertLessEqual(actual["blocks"], 8192)
                self.assertEqual(actual["stores"], [])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 24)

    def test_12_exact_python_carriers_and_admitted_fuel_refusals(self):
        before = len(REFUSAL_OBSERVATIONS)
        admitted_before = (vm.COUNTERS["calls"], vm.COUNTERS["returns"])
        for entry, width in zip(EXPORTS, WIDTHS):
            args = [bytes(width // 8), 1] + ([0] if is_paired(entry) else [])
            for index in range(1, len(args)):
                for bad in (False, True, 0.0, 1.0, -1, 1 << 64):
                    changed = list(args)
                    changed[index] = bad
                    with self.assertRaises(ValueError) as error:
                        vm.run(PROGRAM, entry, *changed)
                    REFUSAL_OBSERVATIONS.append({"kind": "python", "entry": entry,
                        "field": index, "value": bad, "message": str(error.exception), "refused": True})
            for bad in (None, False, "not-bytes", []):
                with self.assertRaises(ValueError) as error:
                    vm.run(PROGRAM, entry, bad, *args[1:])
                REFUSAL_OBSERVATIONS.append({"kind": "buffer-shape", "entry": entry,
                    "type": type(bad).__name__, "message": str(error.exception), "refused": True})
            for changed in (args[:-1], args + [0]):
                with self.assertRaises(ValueError) as error:
                    vm.run(PROGRAM, entry, *changed)
                REFUSAL_OBSERVATIONS.append({"kind": "arity", "entry": entry,
                    "length": len(changed), "message": str(error.exception), "refused": True})
            for bad in (True, 0, 65537, 1.0):
                with self.assertRaises(ValueError) as error:
                    vm.run(PROGRAM, entry, *args, fuel=bad)
                REFUSAL_OBSERVATIONS.append({"kind": "fuel-shape", "entry": entry,
                    "value": bad, "message": str(error.exception), "refused": True})
            for bad in (0, 1, 0.0, None):
                with self.assertRaises(ValueError) as error:
                    vm.run(PROGRAM, entry, *args, trace=bad)
                REFUSAL_OBSERVATIONS.append({"kind": "trace-shape", "entry": entry,
                    "value": bad, "message": str(error.exception), "refused": True})
        self.assertEqual((vm.COUNTERS["calls"], vm.COUNTERS["returns"]), admitted_before)
        for entry, width in zip(EXPORTS, WIDTHS):
            capture = bytearray([165] * (width // 8))
            args = [memoryview(capture).toreadonly(), 1] + ([0] if is_paired(entry) else [])
            original = bytes(capture)
            with self.assertRaisesRegex(ValueError, "transitive instruction fuel"):
                vm.run(PROGRAM, entry, *args, fuel=1)
            self.assertEqual(bytes(capture), original)
            REFUSAL_OBSERVATIONS.append({"kind": "fuel", "fuel_kind": "instruction",
                "entry": entry, "refused": True, "capture_before": original.hex(),
                "capture_after": bytes(capture).hex()})
            old_limit = vm.BLOCK_FUEL[entry]
            try:
                vm.BLOCK_FUEL[entry] = 1
                with self.assertRaisesRegex(ValueError, "transitive block fuel"):
                    vm.run(PROGRAM, entry, *args)
            finally:
                vm.BLOCK_FUEL[entry] = old_limit
            self.assertEqual(bytes(capture), original)
            self.assertEqual(vm.BLOCK_FUEL[entry], 8192)
            REFUSAL_OBSERVATIONS.append({"kind": "fuel", "fuel_kind": "block",
                "entry": entry, "refused": True, "capture_before": original.hex(),
                "capture_after": bytes(capture).hex()})
        self.assertEqual(vm.COUNTERS["calls"] - admitted_before[0], 24)
        self.assertEqual(vm.COUNTERS["returns"], admitted_before[1])
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - before, 300)

    def test_13_independent_per_bit_equations(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for index in range(64):
                left = bytes((index * 47 + offset * 31) & 255 for offset in range(3 * unit))
                right_bytes = bytes((index * 29 + offset * 71) & 255 for offset in range(3 * unit))
                data, right = (left + b"\x3c" + right_bytes, len(left) + 1) if is_paired(entry) else (left, None)
                count = ((index % 4) << 32) | ((index * 5) % (2 * width + 2))
                row = require_case(self, make_case("bit-equation/%d" % index, entry, data, count, right),
                                   PROPERTY_OBSERVATIONS, offset=index % 8)
                self.assertEqual(row["return_u64"], bit_reference(entry, data, count, right))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 768)

    def test_14_real_hia_numeric_mutants_and_checked_shifts(self):
        rows = list(semantic_mutations())
        self.assertEqual(len(rows), 78)
        self.assertEqual(len({row[0] for row in rows}), 78)
        for label, entry, old, new, case, wrong in rows:
            text = scoped_replace(SOURCE, entry, old, new)
            self.assertNotEqual(text, SOURCE)
            program = vm.parse(text)
            row = record_case(case, program=program)
            MUTANT_OBSERVATIONS.append({"kind": "numeric", "label": label, "entry": entry,
                "old": old, "new": new, "source_identity": identity(text.encode("ascii")),
                "predicted_mutant_result": wrong, "observation": row})
            self.assertIsNone(row["exception"])
            self.assertIs(type(row["return_u64"]), int)
            self.assertEqual(row["return_u64"], wrong)
            self.assertNotEqual(row["return_u64"], row["expected_return_u64"])
            self.assertEqual(row["capture_root_before"], row["capture_root_after"])
            with self.assertRaises(ValueError):
                validate_observation(row)
        for entry, width in zip(EXPORTS, WIDTHS):
            old = 'ex_log_word:u64 = const() {"value":%d}' % (5 if width == 32 else 6)
            new = 'ex_log_word:u64 = const() {"value":64}'
            text = scoped_replace(SOURCE, entry, old, new)
            program = vm.parse(text)
            case = make_case("checked-shift", entry, bytes(width // 8), 1, 0 if is_paired(entry) else None)
            row = record_case(case, program=program)
            MUTANT_OBSERVATIONS.append({"kind": "checked-shift", "entry": entry,
                "old": old, "new": new, "source_identity": identity(text.encode("ascii")),
                "observation": row})
            self.assertIsNone(row["return_u64"])
            self.assertEqual(row["exception"], {"type": "ValueError", "message": "checked shift range"})
            self.assertEqual(row["capture_root_before"], row["capture_root_after"])
        self.assertEqual(len(MUTANT_OBSERVATIONS), 90)

    def test_15_parser_rejects_invalid_types_edges_and_full_source(self):
        changes = parser_mutations()
        self.assertEqual(len(changes), 36)
        for label, entry, old, new in changes:
            candidate = scoped_replace(SOURCE, entry, old, new)
            self.assertNotEqual(candidate, SOURCE)
            with self.assertRaises(ValueError) as error:
                vm.parse(candidate)
            PARSER_OBSERVATIONS.append({"label": label, "entry": entry,
                "source_identity": identity(candidate.encode("ascii")),
                "message": str(error.exception), "refused": True})
        self.assertEqual(len(PARSER_OBSERVATIONS), 36)

    def test_16_boolean_relations_symmetry_and_weight_complements(self):
        before = len(PROPERTY_OBSERVATIONS)
        for width in (32, 64):
            unit = width // 8
            names = {operation: "native_linux_bitmap_%s%d_v1" % (operation, width)
                     for operation in ("empty", "full", "equal", "intersects", "subset", "weight")}
            for index in range(32):
                count = (index * 7) % (2 * width + 2)
                left = bytes((index * 41 + offset * 17) & 255 for offset in range(3 * unit))
                right_bytes = bytes((index * 11 + offset * 59) & 255 for offset in range(3 * unit))
                pair, reverse = left + right_bytes, right_bytes + left
                results = {}
                for operation, entry in names.items():
                    row = require_case(self, make_case("relation/%d/%s" % (index, operation),
                        entry, pair if is_paired(entry) else left, count,
                        len(left) if is_paired(entry) else None), PROPERTY_OBSERVATIONS)
                    results[operation] = row["return_u64"]
                swapped = {}
                for operation in ("equal", "intersects", "subset"):
                    row = require_case(self, make_case("reverse/%d/%s" % (index, operation),
                        names[operation], reverse, count, len(left)), PROPERTY_OBSERVATIONS)
                    swapped[operation] = row["return_u64"]
                complement = bytes(255 - value for value in left)
                opposite = {}
                for operation in ("empty", "full", "weight"):
                    row = require_case(self, make_case("complement/%d/%s" % (index, operation),
                        names[operation], complement, count), PROPERTY_OBSERVATIONS)
                    opposite[operation] = row["return_u64"]
                self.assertEqual(results["empty"], int(results["weight"] == 0))
                self.assertEqual(results["full"], int(results["weight"] == count))
                self.assertEqual(results["weight"] + opposite["weight"], count)
                self.assertEqual(results["empty"], opposite["full"])
                self.assertEqual(results["full"], opposite["empty"])
                self.assertEqual(results["equal"], swapped["equal"])
                self.assertEqual(results["intersects"], swapped["intersects"])
                self.assertEqual(results["equal"], int(results["subset"] == swapped["subset"] == 1))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 768)

    def test_17_strict_observer_rejects_numeric_and_empty_container_aliases(self):
        changes = (
            ("return-bool", lambda r: r.update(return_u64=bool(r["return_u64"]))),
            ("return-float", lambda r: r.update(return_u64=float(r["return_u64"]))),
            ("expected-bool", lambda r: r.update(expected_return_u64=bool(r["expected_return_u64"]))),
            ("expected-float", lambda r: r.update(expected_return_u64=float(r["expected_return_u64"]))),
            ("count-bool", lambda r: r.update(raw_count=True)),
            ("count-float", lambda r: r.update(raw_count=1.0)),
            ("offset-bool", lambda r: r.update(offset=False)),
            ("offset-float", lambda r: r.update(offset=0.0)),
            ("vm-return-bool", lambda r: r["actual_interpreter"].update({"return": bool(r["return_u64"])})),
            ("vm-return-float", lambda r: r["actual_interpreter"].update({"return": float(r["return_u64"])})),
            ("frames-bool", lambda r: r["actual_interpreter"].update(active_frames_max=True)),
            ("instructions-float", lambda r: r["actual_interpreter"].update(
                instructions=float(r["actual_interpreter"]["instructions"]))),
            ("blocks-float", lambda r: r["actual_interpreter"].update(
                blocks=float(r["actual_interpreter"]["blocks"]))),
            ("visits-bool", lambda r: r["actual_interpreter"]["block_visits"].update(
                {r["entry"] + ":start": True})),
            ("visits-list", lambda r: r["actual_interpreter"].update(block_visits=[])),
            ("load-index-bool", lambda r: r["actual_interpreter"]["loads"].__setitem__(
                0, (r["entry"], False, r["actual_interpreter"]["loads"][0][2]))),
            ("load-index-float", lambda r: r["actual_interpreter"]["loads"].__setitem__(
                0, (r["entry"], 0.0, r["actual_interpreter"]["loads"][0][2]))),
            ("load-value-float", lambda r: r["actual_interpreter"]["loads"].__setitem__(
                0, (r["entry"], 0, float(r["actual_interpreter"]["loads"][0][2])))),
            ("load-row-list", lambda r: r["actual_interpreter"]["loads"].__setitem__(
                0, list(r["actual_interpreter"]["loads"][0]))),
            ("loads-dict", lambda r: r["actual_interpreter"].update(loads={})),
            ("loads-str", lambda r: r["actual_interpreter"].update(loads="")),
            ("stores-dict", lambda r: r["actual_interpreter"].update(stores={})),
            ("stores-str", lambda r: r["actual_interpreter"].update(stores="")),
            ("capture-hex-space", lambda r: r.update(capture_before=r["capture_before"] + " ")),
            ("root-hex-uppercase", lambda r: r.update(capture_root_before=r["capture_root_before"].upper())),
            ("root-guard", lambda r: r.update(capture_root_after="00" + r["capture_root_after"][2:])),
            ("root-truncated", lambda r: r.update(capture_root_after=r["capture_root_after"][:-2])),
            ("extra-key", lambda r: r.update(extra=0)),
            ("exception", lambda r: r.update(exception={"type": "ValueError", "message": "fabricated"})),
            ("trace-dict", lambda r: r["actual_interpreter"].update(block_states={})),
            ("trace-extra-scalar", lambda r: r["actual_interpreter"]["block_states"][0]["scalars"].update(extra=0)),
            ("trace-count-bool", lambda r: r["actual_interpreter"]["block_states"][0]["scalars"].update(raw_nbits=True)),
        )
        self.assertEqual(len(changes), 32)
        before = len(REFUSAL_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            baseline = record_case(make_case("strict/" + entry, entry, b"\xa5" * (width // 8),
                1, 0 if is_paired(entry) else None), trace=True)
            validate_observation(baseline)
            for label, change in changes:
                candidate = copy.deepcopy(baseline)
                change(candidate)
                with self.assertRaises(ValueError):
                    validate_observation(candidate)
                REFUSAL_OBSERVATIONS.append({"kind": "observer", "label": entry + "/" + label,
                                             "actual": candidate, "refused": True})
            for wrong in ((False, 0.0) if is_paired(entry) else (0, False)):
                candidate = copy.deepcopy(baseline)
                candidate["raw_right"] = wrong
                with self.assertRaises(ValueError):
                    validate_observation(candidate)
                REFUSAL_OBSERVATIONS.append({"kind": "observer-right", "actual": candidate, "refused": True})
            empty = record_case(make_case("strict-empty/" + entry, entry, b"", 0,
                                          MASK64 if is_paired(entry) else None))
            validate_observation(empty)
            for field in ("loads", "stores"):
                for value in ({}, "", ()):
                    candidate = copy.deepcopy(empty)
                    candidate["actual_interpreter"][field] = value
                    with self.assertRaises(ValueError):
                        validate_observation(candidate)
                    REFUSAL_OBSERVATIONS.append({"kind": "observer-empty", "field": field,
                                                 "actual": candidate, "refused": True})
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - before, 480)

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

    def test_19_full_case_clone_preserves_raw_carriers_and_captures(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual((len(first), len(second)), (11316, 11316))
        for left, right in zip(first, second):
            self.assertEqual(set(left), {"label", "entry", "arguments"})
            self.assertEqual((left["label"], left["entry"]), (right["label"], right["entry"]))
            self.assertEqual(left["arguments"], right["arguments"])
            self.assertIs(type(left["arguments"]), tuple)
            self.assertEqual(len(left["arguments"]), 3 if is_paired(left["entry"]) else 2)
            self.assertIs(type(left["arguments"][0]), bytearray)
            self.assertIsNot(left["arguments"][0], right["arguments"][0])
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK64
                                for value in left["arguments"][1:]))
            cloned = cases.cloned_arguments(left)
            self.assertEqual(cloned, left["arguments"])
            self.assertIsNot(cloned[0], left["arguments"][0])
        sample = next(row for row in first if row["arguments"][0])
        independent = next(row for row in second if row["label"] == sample["label"])
        original = bytes(independent["arguments"][0])
        sample["arguments"][0][0] ^= 255
        self.assertEqual(bytes(independent["arguments"][0]), original)

    def test_20_locked_linux_contract_and_actual_path_census(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual((len(lock["files"]), len(lock["definitions"])), (36, 34))
        files = {row["upstream_path"]: row for row in lock["files"]}
        for definition in lock["definitions"]:
            text = (ROOT / files[definition["upstream_path"]]["local_path"]).read_text(encoding="ascii")
            self.assertEqual(text.count(definition["text"]), 1)
            lines = text.splitlines()
            self.assertEqual("\n".join(lines[definition["start_line"] - 1:definition["end_line"]]),
                             definition["text"])
            self.assertEqual(identity(definition["text"].encode("ascii")),
                             {key: definition[key] for key in ("bytes", "sha256", "git_blob")})
        for row in lock["files"]:
            self.assertEqual(identity((ROOT / row["local_path"]).read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
            self.assertEqual(row["mode"], 0o644)
        definition_map = {row["name"]: row["text"] for row in lock["definitions"]}
        self.assertIn("(nbits) > 0", definition_map["small_const_nbits"])
        self.assertIn("find_first_bit(src, nbits) == nbits", definition_map["bitmap_empty"])
        self.assertIn("find_first_zero_bit(src, nbits) == nbits", definition_map["bitmap_full"])
        self.assertIn("w += hweight_long", definition_map["BITMAP_WEIGHT"])
        self.assertIn("CONFIG_ARCH_HAS_FAST_MULTIPLIER", definition_map["__sw_hweight32"])
        self.assertIn("BITS_PER_LONG == 32", definition_map["__sw_hweight64"])
        document = (ROOT / "docs/native-linux-bitmap-predicates-v1.md").read_text(encoding="ascii")
        self.assertIn("65536-instruction / 8192-block", document)
        self.assertIn("no mutable view", document)
        for entry in EXPORTS:
            visited = set()
            for row in CORPUS_OBSERVATIONS:
                if row["entry"] == entry:
                    visited.update(key.split(":", 1)[1] for key in row["actual_interpreter"]["block_visits"])
            self.assertEqual(visited, set(PROGRAM[entry]["blocks"]))
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)
        self.assertEqual(vm.COUNTERS["stores"], 0)
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], 36)
        self.assertEqual((vm.COUNTERS["calls"], vm.COUNTERS["returns"]), (37482, 37446))
        self.assertEqual(vm.COUNTERS["parses"], 127)
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 784)
        self.assertEqual(len(PROPERTY_OBSERVATIONS), 24492)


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
    author = importlib.import_module("author_linux_bitmap_predicates_v1")
    ref = importlib.import_module("linux_bitmap_predicates_v1_reference")
    cases = importlib.import_module("linux_bitmap_predicates_v1_cases")
    vm = importlib.import_module("linux_bitmap_predicates_v1_text")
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
        streams[name] = {"path": str(path), "rows": len(rows), **file_identity(path)}
    after = snapshot(paths)
    report = {
        "schema": "heptakernel.linux-bitmap-predicates-v1-source-controls.v1",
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
        "first_byte_patterns": 256, "partial_bit_counts": list(range(1, 8)),
        "partial_bit_alignment_rule": "allocation offset equals count minus one; not an additional cross product",
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192,
        "static_maximum": {
            "empty": {"instructions": 24614, "blocks": 4103},
            "full": {"instructions": 28711, "blocks": 4103},
            "equal": {"instructions": 41008, "blocks": 4106},
            "intersects": {"instructions": 41007, "blocks": 4106},
            "subset": {"instructions": 45103, "blocks": 4106},
            "weight": {"instructions": 46126, "blocks": 4103}},
        "admitted_expected_exceptions": {"instruction_fuel": 12, "block_fuel": 12,
                                          "checked_shift_mutants": 12},
        "max_unary_capture_bytes": 4096, "max_paired_capture_bytes": 8192,
        "max_logical_bitmap_bits": 32768, "mutable_roots": 0,
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent integer/per-bit models only",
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
