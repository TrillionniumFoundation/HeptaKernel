#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure readonly WeightAnd source controls; no compiler or native execution."""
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
MATHEMATICAL_COUNTERS = {"byte_pairs": 0, "positive_cost_domain": 0}
EXPORTS = ("native_linux_bitmap_weight_and32_v1", "native_linux_bitmap_weight_and64_v1")
WIDTHS = (32, 64)
OPERATIONS = ("weight_and", "weight_and")
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_weight_and_v1"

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


def literal_rows():
    obj = cases.frozen_corpus()
    ids = set(obj["literal_ids"])
    rows = []
    for item in obj["rows"]:
        if item["id"] not in ids:
            continue
        entry, raw = item["entry"], item["data_hex"]
        count, right, result = (int(item[key]) for key in
                                ("raw_nbits", "raw_right_offset", "expected_return"))
        width = ref.ENTRIES[entry][0]
        n = count & MASK32
        required = None if result == EINVAL else ((n + width - 1) // width) * (width // 8)
        rows.append((entry, raw, count, right, result, required, item["id"]))
    if len(rows) != 44:
        raise ValueError("all 44 frozen manual literal rows")
    return tuple(rows)


def is_paired(entry):
    return ref.ENTRIES[entry][1] == "weight_and"


def expected_path(entry, original, raw_count, raw_right, result):
    width, operation = ref.ENTRIES[entry]
    count = raw_count & MASK32
    visited = {"start": 1}
    if len(original) > 8192:
        visited["invalid"] = 1
        return 6, visited, []
    visited["normalize"] = 1
    if count == 0:
        visited["return_zero"] = 1
        return 11, visited, []
    visited["bound"] = 1
    if count > 32768:
        visited["invalid"] = 1
        return 14, visited, []
    visited["extent"] = 1
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(original):
        visited["invalid"] = 1
        return 23, visited, []
    visited["right_offset"] = 1
    if raw_right > len(original):
        visited["invalid"] = 1
        return 25, visited, []
    visited["right_extent"] = 1
    if required > len(original) - raw_right:
        visited["invalid"] = 1
        return 28, visited, []
    visited["initialize"] = visited["constants"] = 1
    chunks = (count + 31) // 32
    for label in ("load0", "load1", "load2", "load3"):
        visited[label] = chunks
    if chunks > 1:
        visited["popcount"] = visited["accumulate"] = chunks - 1
    visited["mask_last"] = visited["popcount_last"] = visited["accumulate_last"] = 1
    indices = [index for left in range(4 * chunks) for index in (left, raw_right + left)]
    return 51 + 63 * chunks, visited, indices


def full_inverse(test, proof, parent, candidate):
    test.assertIs(type(parent), str)
    test.assertIs(type(candidate), str)
    current = parent
    for edit in proof["edits"]:
        test.assertIs(type(edit["position"]), int)
        position = edit["position"]
        test.assertEqual(len(current[:position].encode("ascii")), edit["byte_position"])
        if "state_before" in edit:
            test.assertEqual(identity(current.encode("ascii")),
                             {key: edit["state_before"][key] for key in ("bytes", "sha256", "git_blob")})
        test.assertEqual(current[position:position + len(edit["old"])], edit["old"])
        current = current[:position] + edit["new"] + current[position + len(edit["old"]):]
        if "state_after" in edit:
            test.assertEqual(identity(current.encode("ascii")),
                             {key: edit["state_after"][key] for key in ("bytes", "sha256", "git_blob")})
    test.assertEqual(current, candidate)
    for edit in reversed(proof["edits"]):
        position = edit["position"]
        test.assertEqual(current[position:position + len(edit["new"])], edit["new"])
        current = current[:position] + edit["old"] + current[position + len(edit["new"]):]
    test.assertEqual(current, parent)
    for value, key in ((parent, "parent_identity"), (candidate, "candidate_identity")):
        test.assertEqual(identity(value.encode("ascii")),
                         {field: proof[key][field] for field in ("bytes", "sha256", "git_blob")})
    return len(proof["edits"])


def bit_reference(entry, original, raw_count, raw_right=None):
    width, operation = ref.ENTRIES[entry]
    count = raw_count % (1 << 32)
    if len(original) > 8192:
        return EINVAL
    if count == 0:
        return 0
    required = ((count - 1) // width + 1) * (width // 8)
    if count > 32768 or required > len(original):
        return EINVAL
    if raw_right > len(original) or raw_right + required > len(original):
        return EINVAL
    total = 0
    for bit in range(count):
        left = (original[bit // 8] // (2 ** (bit % 8))) % 2
        right = (original[raw_right + bit // 8] // (2 ** (bit % 8))) % 2
        total += int(left == right == 1)
    return total


def semantic_mutations():
    for entry, width in zip(EXPORTS, WIDTHS):
        unit = width // 8
        yield (entry + "/capture-cap", entry,
               'st_cap:usize = const() {"value":8192}',
               'st_cap:usize = const() {"value":8193}',
               make_case("mutant/cap", entry, bytes(8193), 0, MASK64), 0)
        yield (entry + "/count-low32", entry,
               'no_mask:u64 = const() {"value":4294967295}',
               'no_mask:u64 = const() {"value":18446744073709551615}',
               make_case("mutant/count", entry, b"\xff" * unit, (1 << 32) | 1, 0), EINVAL)
        yield (entry + "/count-cap", entry,
               'bo_limit:u64 = const() {"value":32768}',
               'bo_limit:u64 = const() {"value":32767}',
               make_case("mutant/count-cap", entry, b"\xff" * 4096, 32768, 0), EINVAL)
        yield (entry + "/full-right-order", entry,
               "ro_valid:bool = compare.le(ro_right,ro_length64)",
               "ro_valid:bool = compare.ge(ro_right,ro_length64)",
               make_case("mutant/right", entry, b"\xff" * unit, 1, 0), EINVAL)
        yield (entry + "/intersection", entry,
               "l0_word:u64 = bit.and(l0_left64,l0_right64)",
               "l0_word:u64 = bit.or(l0_left64,l0_right64)",
               make_case("mutant/and", entry, b"\xa5" * unit + b"\x5a" * unit, 8, unit), 8)
        yield (entry + "/tail-mask", entry,
               "ma_masked:u64 = bit.and(ma_value,ma_last_mask)",
               "ma_masked:u64 = bit.or(ma_value,ma_last_mask)",
               make_case("mutant/tail", entry, b"\x80" + bytes(unit - 1), 1, 0), 2)
        yield (entry + "/swar-mask", entry,
               'co_m1:u64 = const() {"value":1431655765}',
               'co_m1:u64 = const() {"value":0}',
               make_case("mutant/swar", entry, b"\xff" * unit, 32, 0), 48)
        yield (entry + "/last-count", entry,
               "al_weight:u64 = bit.and(al_value,al_mf)",
               'al_weight:u64 = const() {"value":0}',
               make_case("mutant/count-not-bool", entry, b"\xff" * unit, 8, 0), 0)


def parser_mutations():
    entry = EXPORTS[0]
    header = "fn " + entry + "(data:readbuf,raw_nbits:u64,raw_right_offset:u64) -> (u64) effects(read,trap) entry(start)"
    changes = (
        ("missing-lf", None, SOURCE, SOURCE[:-1]),
        ("empty", None, SOURCE, ""),
        ("over-source-budget", None, SOURCE, SOURCE + " " * 65536),
        ("profile", None, "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
         "hia-asm.v1 hepta.hia.program.v8 selfhost_elf"),
        ("export-order", None, "exports(" + ",".join(EXPORTS) + ")",
         "exports(" + ",".join(reversed(EXPORTS)) + ")"),
        ("unknown-function", entry, header, header.replace(entry, "unknown_weight_and")),
        ("return-type", entry, "-> (u64)", "-> (bool)"),
        ("effects", entry, "effects(read,trap)", "effects(read)"),
        ("entry-label", entry, "entry(start)", "entry(no_start)"),
        ("unknown-type", entry, "no_count:u64 =", "no_count:u32 ="),
        ("negative-constant", entry, 'no_zero:u64 = const() {"value":0}', 'no_zero:u64 = const() {"value":-1}'),
        ("boolean-constant", entry, 'no_zero:u64 = const() {"value":0}', 'no_zero:u64 = const() {"value":false}'),
        ("float-constant", entry, 'no_zero:u64 = const() {"value":0}', 'no_zero:u64 = const() {"value":0.0}'),
        ("wide-constant", entry, 'no_zero:u64 = const() {"value":0}', 'no_zero:u64 = const() {"value":18446744073709551616}'),
        ("duplicate-annotation", entry, 'no_zero:u64 = const() {"value":0}', 'no_zero:u64 = const() {"value":0,"value":0}'),
        ("extra-annotation", entry, 'no_zero:u64 = const() {"value":0}', 'no_zero:u64 = const() {"value":0,"extra":0}'),
        ("unknown-opcode", entry, "bit.and(l0_left64,l0_right64)", "bit.xor(l0_left64,l0_right64)"),
        ("shift-type", entry, "int.shr.checked(ex_rounded,ex_log_word)", "int.shr.checked(ex_rounded,ex_length)"),
        ("comparison-type", entry, "ex_enough:bool = compare.le", "ex_enough:u64 = compare.le"),
        ("cast-type", entry, "l0_left64:u64 = int.cast", "l0_left64:bool = int.cast"),
        ("load-view-type", entry, "buffer.load(l0_data,l0_at)", "buffer.load(l0_last_at,l0_at)"),
        ("load-offset-type", entry, "buffer.load(l0_data,l0_at)", "buffer.load(l0_data,l0_acc)"),
        ("unknown-ssa", entry, "bit.and(l0_left64,l0_right64)", "bit.and(l0_left64,undefined_word)"),
        ("global-ssa-result", entry, "ex_padding:u64 = const()", "no_mask:u64 = const()"),
        ("duplicate-block-param", entry, "l0_at:usize,l0_last_at:usize", "l0_last_at:usize,l0_last_at:usize"),
        ("duplicate-function-param", entry, header, header.replace("raw_nbits:u64", "data:u64")),
        ("nonlocal-ssa", entry, "int.add.wrap(ex_count,ex_padding)", "int.add.wrap(no_count,ex_padding)"),
        ("branch-condition", entry, "branch ex_enough ", "branch ex_required "),
        ("unknown-edge", entry, "jump accumulate_last(pl_acc,pl_v5)", "jump unknown_finish(pl_acc,pl_v5)"),
        ("edge-to-entry", entry, "jump accumulate_last(pl_acc,pl_v5)", "jump start(pl_acc,pl_v5)"),
        ("edge-arity", entry, "jump accumulate_last(pl_acc,pl_v5)", "jump accumulate_last()"),
        ("edge-type", entry, "extent(bo_data,bo_count,bo_right,bo_length)", "extent(bo_data,bo_length,bo_right,bo_count)"),
        ("duplicate-block", entry, "block return_zero()", "block start()"),
        ("terminal-missing", entry, "ret(r0_value)", 'r0_extra:u64 = const() {"value":0}'),
        ("callgraph", entry, 'l0_left64:u64 = int.cast(l0_left) {"mode":"wrap"}',
         'l0_left64:u64 = call(l0_data,l0_acc,l0_m1) {"function":"' + entry + '"}'),
        ("readonly-store", entry, "l0_word:u64 = bit.and(l0_left64,l0_right64)",
         "_ = buffer.store(l0_data,l0_at,l0_left)"),
    )
    return changes


class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_and_function_ssa(self):
        result = author.check()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"], {"functions": 2, "blocks": 38, "instructions": 278})
        self.assertEqual((len(author.PINS), len(author.source_paths())), (60, 63))
        self.assertEqual(tuple(PROGRAM), EXPORTS)
        abi = json.loads((ROOT / author.ABI).read_bytes())
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(abi["input"]["capture_max_bytes"], 8192)
        self.assertEqual(abi["input"]["max_nbits"], 32768)
        self.assertTrue(abi["input"]["right_source_slice_may_overlap_left"])
        for entry in EXPORTS:
            self.assertEqual(vm.SIGNATURES[entry], (("readbuf", "u64", "u64"), ("read", "trap")))
            self.assertEqual((vm.INSTRUCTION_FUEL[entry], vm.BLOCK_FUEL[entry]), (65536, 8192))
            function = PROGRAM[entry]
            self.assertEqual(len(function["blocks"]), 19)
            self.assertEqual(sum(len(block["instructions"]) for block in function["blocks"].values()), 139)
            names = set()
            for block in function["blocks"].values():
                self.assertLessEqual(len(block["parameters"]), 16)
                self.assertLessEqual(sum(2 if typ == "readbuf" else 1 for _, typ in block["parameters"]), 16)
                self.assertLessEqual(len(block["instructions"]), 16)
                for name, _ in block["parameters"]:
                    self.assertNotIn(name, names)
                    names.add(name)
                for instruction in block["instructions"]:
                    if instruction[0] == "assign":
                        self.assertNotIn(instruction[1], names)
                        names.add(instruction[1])
                        self.assertNotEqual(instruction[3], "call")

    def test_02_complete_parent_inverses_and_original_helpers(self):
        hia = json.loads((FIXTURES / "hia-whole-inverse.json").read_bytes())
        parent = (FIXTURES / "parent-predicates.hepta.txt").read_text(encoding="ascii")
        self.assertEqual(full_inverse(self, hia, parent, SOURCE), 13)
        for kind, source in (("abi", author.ABI), ("linux-lock", author.LINUX_LOCK)):
            proof = json.loads((FIXTURES / (kind + "-whole-inverse.json")).read_bytes())
            fields = {"edits": [proof["whole_text_edit"]],
                      "parent_identity": proof["parent_identity"],
                      "candidate_identity": proof["candidate_identity"]}
            full_inverse(self, fields, proof["original_complete_text"],
                         (ROOT / source).read_text(encoding="ascii"))
            self.assertEqual(proof["candidate_complete_text"], (ROOT / source).read_text(encoding="ascii"))
        proof = json.loads((FIXTURES / "source-qualification-whole-inverse.json").read_bytes())
        self.assertEqual(proof["schema"], "heptakernel.bitmap-weight-and-source63-python-whole-inverse.v1")
        self.assertEqual(len(proof["transforms"]), 5)
        for item in proof["transforms"]:
            candidate = (ROOT / item["path"]).read_text(encoding="ascii")
            full_inverse(self, item, item["parent_complete_text"], candidate)
            for kept in item["preserved_regions"]:
                self.assertEqual(item["parent_complete_text"][kept["parent_position"]:
                                 kept["parent_position"] + len(kept["text"])], kept["text"])
                self.assertEqual(candidate[kept["candidate_position"]:
                                 kept["candidate_position"] + len(kept["text"])], kept["text"])
                self.assertEqual(identity(kept["text"].encode("ascii")),
                                 {key: kept["identity"][key] for key in ("bytes", "sha256", "git_blob")})
        self.assertEqual(set(item["role"] for item in proof["transforms"]),
                         {"typed", "reference", "cases", "author", "controls"})

    def test_03_complete_deterministic_corpus(self):
        obj = cases.frozen_corpus()
        corpus = list(cases.selected_cases())
        self.assertEqual((len(corpus), len(obj["rows"])), (220, 220))
        for ordinal, (case, frozen) in enumerate(zip(corpus, obj["rows"])):
            self.assertEqual(case["label"], "%06d/" % ordinal + frozen["label"])
            self.assertEqual(case["entry"], frozen["entry"])
            self.assertEqual(bytes(case["arguments"][0]).hex(), frozen["data_hex"])
            self.assertEqual(str(case["arguments"][1]), frozen["raw_nbits"])
            self.assertEqual(str(case["arguments"][2]), frozen["raw_right_offset"])
            row = require_case(self, case, CORPUS_OBSERVATIONS)
            self.assertEqual(row["return_u64"], int(frozen["expected_return"]))
        self.assertEqual(len(CORPUS_OBSERVATIONS), 220)
        self.assertEqual([sum(row["entry"] == entry for row in CORPUS_OBSERVATIONS)
                          for entry in EXPORTS], [110, 110])

    def test_04_independent_literal_vectors_at_eight_offsets(self):
        rows = literal_rows()
        self.assertEqual(len(rows), 44)
        for entry, raw, count, right, result, required, label in rows:
            for offset in range(8):
                case = make_case(label, entry, bytes.fromhex(raw), count, right)
                row = require_case(self, case, GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], result)
                self.assertEqual(ref.expected(entry, bytes.fromhex(raw), count, right)["required_bytes"], required)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 352)

    def test_05_each_byte_pattern_and_partial_bit_count(self):
        before = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for octet in range(256):
                initial = bytes([octet]) + b"\xe7" * (unit - 1)
                initial += bytes([octet ^ 0xA5]) + b"\x5c" * (unit - 1)
                for count in range(1, 9):
                    case = make_case("each-byte/%s/%d/%d" % (entry, octet, count),
                                     entry, initial, count, unit)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS, offset=count - 1)
                    expected = sum(((octet >> bit) & 1) * (((octet ^ 0xA5) >> bit) & 1)
                                   for bit in range(count))
                    self.assertEqual(row["return_u64"], expected)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - before, 4096)

    def test_06_ignored_tail_and_complete_capture_suffix(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (1, 7, 8, 9, 31, 32, 33, 63, 64, 65, 127):
                required = ((count + width - 1) // width) * (width // 8)
                data = bytearray((index * 37 + 165) & 255 for index in range(2 * required))
                baseline = require_case(self, make_case("tail-base", entry, data, count, required),
                                        PROPERTY_OBSERVATIONS)
                changed = bytearray(data)
                for bit in range(count, required * 8):
                    changed[bit // 8] ^= 1 << (bit % 8)
                    changed[required + bit // 8] ^= 1 << (bit % 8)
                changed.extend(b"\x9a" * 17)
                row = require_case(self, make_case("tail-and-suffix", entry, changed, count, required),
                                   PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], baseline["return_u64"])
                self.assertTrue(all(event[1] < 2 * required for event in row["actual_interpreter"]["loads"]))

    def test_07_low32_count_aliases_in_both_word_profiles(self):
        highs = (0, 1 << 32, 1 << 63, MASK64 ^ MASK32)
        for entry in EXPORTS:
            data = b"\xa5" * 4096 + b"\xff" * 4096
            for count in (0, 1, 31, 32, 33, 63, 64, 65, 32768, 32769, MASK32):
                answers = []
                for high in highs:
                    row = require_case(self, make_case("low32/%d/%d" % (count, high),
                                       entry, data, high | count, 4096), PROPERTY_OBSERVATIONS)
                    answers.append(row["return_u64"])
                    self.assertEqual(row["raw_count"], high | count)
                self.assertEqual(answers, [answers[0]] * len(highs))

    def test_08_full_u64_right_offset_and_overlapping_readonly_slices(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            data = bytes((index * 53 + 165) & 255 for index in range(3 * unit))
            for count in (0, 1, width, width + 1):
                for right in (0, 1, unit - 1, unit, 2 * unit, len(data), len(data) + 1, 1 << 32, MASK64):
                    row = require_case(self, make_case("overlap/%d/%d" % (count, right),
                                       entry, data, count, right), PROPERTY_OBSERVATIONS, offset=right % 8)
                    self.assertEqual(row["raw_right"], right)
                    if count and right > len(data):
                        self.assertEqual(row["return_u64"], EINVAL)
                    if not count:
                        self.assertEqual(row["return_u64"], 0)
                        self.assertEqual(row["actual_interpreter"]["loads"], [])

    def test_09_caps_precede_zero_count_and_zero_never_loads(self):
        for entry in EXPORTS:
            for length in (0, 1, 3, 4, 7, 8, 4096, 4097, 8192, 8193):
                for count in (0, 1 << 32):
                    for right in (0, MASK64):
                        row = require_case(self, make_case("zero-cap/%d/%d/%d" % (length, count, right),
                                           entry, b"\xff" * length, count, right), PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["return_u64"], EINVAL if length > 8192 else 0)
                        self.assertEqual(row["actual_interpreter"]["loads"], [])
                        self.assertEqual(row["actual_interpreter"]["instructions"], 6 if length > 8192 else 11)
            for length, count, right, instructions in (
                    (8193, MASK64, MASK64, 6), (0, 32769, MASK64, 14),
                    (0, 1, MASK64, 23), (8, 1, MASK64, 25), (8, 1, 8, 28)):
                row = require_case(self, make_case("refusal-order", entry, bytes(length), count, right),
                                   PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertEqual(row["actual_interpreter"]["instructions"], instructions)
                self.assertEqual(row["actual_interpreter"]["loads"], [])

    def test_10_complete_scalar_block_traces_and_loop_invariants(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (1, 31, 32, 33, 65, 129):
                required = ((count + width - 1) // width) * (width // 8)
                for right in (0, 1, width // 8):
                    data = bytes((index * 29 + 150) & 255 for index in range(required + right + 5))
                    row = record_case(make_case("scalar-trace", entry, data, count, right), trace=True)
                    PROPERTY_OBSERVATIONS.append(row)
                    validate_observation(row)
                    chunks = (count + 31) // 32
                    last_at = 4 * (chunks - 1)
                    last_mask = (1 << (count - 32 * (chunks - 1))) - 1
                    for state in row["actual_interpreter"]["block_states"]:
                        label = state["block"].split(":", 1)[1]
                        values = state["scalars"]
                        if label == "load0":
                            at = values["l0_at"]
                            self.assertEqual(at % 4, 0)
                            self.assertLessEqual(at, last_at)
                            self.assertEqual((values["l0_right"], values["l0_last_at"],
                                              values["l0_last_mask"]), (right, last_at, last_mask))
                            self.assertEqual(values["l0_acc"], sum((data[index] & data[right + index]).bit_count()
                                                                 for index in range(at)))
                        if label in ("popcount", "popcount_last"):
                            prefix = "pc_" if label == "popcount" else "pl_"
                            at = values[prefix + "at"]
                            expected = sum((data[at + index] & data[right + at + index]) << (8 * index)
                                           for index in range(4))
                            if label == "popcount_last":
                                expected &= last_mask
                            self.assertEqual(values[prefix + "value"], expected)
                    self.assertEqual(row["actual_interpreter"]["blocks"], 9 + 6 * chunks)

    def test_11_exact_maximum_costs_fit_original_fuel(self):
        for entry in EXPORTS:
            for count in range(1, 32769):
                chunks = (count + 31) // 32
                self.assertLessEqual(51 + 63 * chunks, 65536)
                self.assertLessEqual(9 + 6 * chunks, 8192)
                MATHEMATICAL_COUNTERS["positive_cost_domain"] += 1
        for entry in EXPORTS:
            for count in (32761, 32767, 32768):
                for fill in (0, 255, 165):
                    row = require_case(self, make_case("maximum-cost/%d/%d" % (count, fill),
                                       entry, bytes([fill]) * 8192, count, 4096), PROPERTY_OBSERVATIONS)
                    actual = row["actual_interpreter"]
                    self.assertEqual((actual["instructions"], actual["blocks"], len(actual["loads"])),
                                     (64563, 6153, 8192))
                    self.assertLessEqual(actual["instructions"], 65536)
                    self.assertLessEqual(actual["blocks"], 8192)
                    self.assertEqual(actual["stores"], [])
                    if fill == 255:
                        self.assertEqual(row["return_u64"], count)
                        self.assertGreater(row["return_u64"], 1)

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
        self.assertEqual(vm.COUNTERS["calls"] - admitted_before[0], 4)
        self.assertEqual(vm.COUNTERS["returns"], admitted_before[1])
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - before, 56)

    def test_13_independent_per_bit_equations(self):
        before = MATHEMATICAL_COUNTERS["byte_pairs"]
        for left in range(256):
            for right in range(256):
                expected = sum(((left >> bit) & 1) * ((right >> bit) & 1) for bit in range(8))
                self.assertEqual((left & right).bit_count(), expected)
                MATHEMATICAL_COUNTERS["byte_pairs"] += 1
        self.assertEqual(MATHEMATICAL_COUNTERS["byte_pairs"] - before, 65536)
        for frozen in cases.frozen_corpus()["rows"]:
            data = bytes.fromhex(frozen["data_hex"])
            count, right = int(frozen["raw_nbits"]), int(frozen["raw_right_offset"])
            expected = int(frozen["expected_return"])
            self.assertEqual(bit_reference(frozen["entry"], data, count, right), expected)
            self.assertEqual(ref.expected(frozen["entry"], data, count, right)["return"], expected)

    def test_14_real_hia_numeric_mutants_and_checked_shifts(self):
        rows = list(semantic_mutations())
        self.assertEqual(len(rows), 16)
        self.assertEqual(len({row[0] for row in rows}), 16)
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
            case = make_case("checked-shift", entry, bytes(width // 8), 1, 0)
            row = record_case(case, program=program)
            MUTANT_OBSERVATIONS.append({"kind": "checked-shift", "entry": entry,
                "old": old, "new": new, "source_identity": identity(text.encode("ascii")),
                "observation": row})
            self.assertIsNone(row["return_u64"])
            self.assertEqual(row["exception"], {"type": "ValueError", "message": "checked shift range"})
            self.assertEqual(row["capture_root_before"], row["capture_root_after"])
        self.assertEqual(len(MUTANT_OBSERVATIONS), 18)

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

    def test_16_count_symmetry_bounds_and_intersection_complements(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for count in (0, 1, 7, 8, 31, 32, 33, 64, 65, 127):
                required = max(width // 8, ((count + width - 1) // width) * (width // 8))
                left = bytes((index * 31 + 165) & 255 for index in range(required))
                right = bytes((index * 53 + 90) & 255 for index in range(required))
                other = bytes(value ^ 255 for value in right)
                rows = []
                for label, data in (("ab", left + right), ("ba", right + left),
                                    ("aa", left + left), ("a-not-b", left + other)):
                    rows.append(require_case(self, make_case("count-relation/" + label,
                                entry, data, count, required), PROPERTY_OBSERVATIONS)["return_u64"])
                self.assertEqual(rows[0], rows[1])
                self.assertEqual(rows[0] + rows[3], rows[2])
                self.assertTrue(all(0 <= value <= count for value in rows))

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
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - before, 80)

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

    def test_19_full_case_clone_and_strict_corpus_json(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual((len(first), len(second)), (220, 220))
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
        independent = next(row for row in second if row["label"] == sample["label"])
        original = bytes(independent["arguments"][0])
        sample["arguments"][0][0] ^= 255
        self.assertEqual(bytes(independent["arguments"][0]), original)
        frozen = cases.frozen_corpus()
        changes = (
            ("missing-field", lambda x: x.pop("schema")),
            ("extra-field", lambda x: x.update(extra=0)),
            ("count-bool", lambda x: x.update(case_count=True)),
            ("missing-rows", lambda x: x.update(rows=[])),
            ("changed-ordinal", lambda x: x["rows"][0].update(id="000001/wrong")),
            ("raw-number", lambda x: x["rows"][0].update(raw_nbits=0)),
            ("raw-bool", lambda x: x["rows"][0].update(raw_nbits=False)),
            ("raw-float", lambda x: x["rows"][0].update(raw_nbits=0.0)),
            ("raw-negative", lambda x: x["rows"][0].update(raw_nbits="-1")),
            ("raw-plus", lambda x: x["rows"][0].update(raw_nbits="+0")),
            ("raw-leading-zero", lambda x: x["rows"][0].update(raw_nbits="00")),
            ("raw-wide", lambda x: x["rows"][0].update(raw_nbits="18446744073709551616")),
            ("right-number", lambda x: x["rows"][0].update(raw_right_offset=0)),
            ("right-bool", lambda x: x["rows"][0].update(raw_right_offset=False)),
            ("right-negative", lambda x: x["rows"][0].update(raw_right_offset="-1")),
            ("odd-hex", lambda x: x["rows"][0].update(data_hex="f")),
            ("upper-hex", lambda x: x["rows"][0].update(data_hex="FF")),
            ("space-hex", lambda x: x["rows"][0].update(data_hex="ff ")),
            ("literal-order", lambda x: x["literal_ids"].reverse()),
        )
        before = len(REFUSAL_OBSERVATIONS)
        for label, change in changes:
            candidate = copy.deepcopy(frozen)
            change(candidate)
            raw = json.dumps(candidate, sort_keys=True, separators=(",", ":"))
            with self.assertRaises(ValueError) as error:
                cases.parse_corpus(raw)
            REFUSAL_OBSERVATIONS.append({"kind": "corpus-json", "label": label,
                "original_input": raw, "message": str(error.exception), "refused": True})
        raw = '{"case_count":220,' + json.dumps(frozen, sort_keys=True, separators=(",", ":"))[1:]
        with self.assertRaises(ValueError) as error:
            cases.parse_corpus(raw)
        REFUSAL_OBSERVATIONS.append({"kind": "corpus-json", "label": "duplicate-key",
            "original_input": raw, "message": str(error.exception), "refused": True})
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - before, 20)

    def test_20_locked_linux_contract_and_actual_path_census(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual((len(lock["files"]), len(lock["definitions"])), (36, 16))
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
        definitions = {row["name"]: row["text"] for row in lock["definitions"]}
        self.assertIn("(nbits) > 0", definitions["small_const_nbits"])
        self.assertIn("w += hweight_long", definitions["BITMAP_WEIGHT"])
        self.assertIn("bitmap1[idx] & bitmap2[idx]", definitions["__bitmap_weight_and"])
        self.assertIn("unsigned int bits", definitions["__bitmap_weight_and"])
        self.assertIn("CONFIG_ARCH_HAS_FAST_MULTIPLIER", definitions["__sw_hweight32"])
        self.assertIn("BITS_PER_LONG == 32", definitions["__sw_hweight64"])
        for entry in EXPORTS:
            visited = set()
            for row in CORPUS_OBSERVATIONS:
                if row["entry"] == entry:
                    visited.update(key.split(":", 1)[1] for key in row["actual_interpreter"]["block_visits"])
            self.assertEqual(visited, set(PROGRAM[entry]["blocks"]))
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)
        self.assertEqual(vm.COUNTERS["stores"], 0)
        expected_calls = (len(CORPUS_OBSERVATIONS) + len(GOLDEN_OBSERVATIONS) +
                          len(PROPERTY_OBSERVATIONS) + len(MUTANT_OBSERVATIONS) + 4 * len(EXPORTS))
        self.assertEqual(vm.COUNTERS["calls"], expected_calls)
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], 3 * len(EXPORTS))
        self.assertEqual(vm.COUNTERS["parses"], 1 + len(MUTANT_OBSERVATIONS) + len(PARSER_OBSERVATIONS))
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 160)
        self.assertEqual(len(PROPERTY_OBSERVATIONS), 4524)
        self.assertEqual(MATHEMATICAL_COUNTERS, {"byte_pairs": 65536, "positive_cost_domain": 65536})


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
    author = importlib.import_module("author_linux_bitmap_weight_and_v1")
    ref = importlib.import_module("linux_bitmap_weight_and_v1_reference")
    cases = importlib.import_module("linux_bitmap_weight_and_v1_cases")
    vm = importlib.import_module("linux_bitmap_weight_and_v1_text")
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
        "schema": "heptakernel.linux-bitmap-weight-and-v1-source-controls.v1",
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
        "static_maximum": {"weight_and": {"instructions": 64563, "blocks": 6153}},
        "mathematical_counters": dict(MATHEMATICAL_COUNTERS),
        "admitted_expected_exceptions": {"instruction_fuel": 2, "block_fuel": 2,
                                          "checked_shift_mutants": 2},
        "max_logical_bitmap_bytes": 4096, "max_paired_capture_bytes": 8192,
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
