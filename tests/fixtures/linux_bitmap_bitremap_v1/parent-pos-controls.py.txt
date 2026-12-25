#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded bitmap_pos_to_ord source controls; no compiler, native loader or guest execution."""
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
EXPORTS = ("native_linux_bitmap_pos_to_ord32_v1", "native_linux_bitmap_pos_to_ord64_v1")
WIDTHS = (32, 64)
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
NOT_SET = MASK64
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_pos_to_ord_v1"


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
        raise ValueError("128 independent complete readonly literal rows")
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
                raise ValueError("literal canonical whole capture")
        if row[1] != row[5]:
            raise ValueError("all literal captures remain unchanged")
    return rows


def make_case(label, entry, initial, raw_pos, raw_nbits):
    return {"label": label, "entry": entry, "arguments": (bytes(initial), raw_pos, raw_nbits)}


def bit_reference(entry, original, raw_pos, raw_nbits):
    if type(entry) is not str or entry not in EXPORTS or type(original) is not bytes:
        raise ValueError("independent bit reference carriers")
    if any(type(value) is not int or not 0 <= value <= MASK64 for value in (raw_pos, raw_nbits)):
        raise ValueError("complete raw scalar words")
    width = WIDTHS[EXPORTS.index(entry)]
    pos, nbits = raw_pos & MASK32, raw_nbits & MASK32
    if len(original) > 4096 or nbits > 32768:
        return EINVAL, original
    if pos >= nbits:
        return NOT_SET, original
    if (pos // width + 1) * (width // 8) > len(original):
        return EINVAL, original
    if not ((original[pos // 8] >> (pos % 8)) & 1):
        return NOT_SET, original
    return sum((original[bit // 8] >> (bit % 8)) & 1 for bit in range(pos)), original


def exact_cost(facts, original):
    if not facts["admitted"]:
        instructions, blocks = {"capture-cap": (6, 2), "nbits-cap": (12, 3),
                                "target-word-extent": (23, 5)}[facts["reason"]]
        return {"instructions": instructions, "blocks": blocks, "loads": 0, "stores": 0}
    if facts["path"] == "pos-outside":
        return {"instructions": 14, "blocks": 4, "loads": 0, "stores": 0}
    unit, pos = facts["word_bytes"], facts["pos"]
    if not ((original[pos // 8] >> (pos % 8)) & 1):
        return {"instructions": 35 + 10 * unit, "blocks": 7 + unit,
                "loads": unit, "stores": 0}
    if pos == 0:
        return {"instructions": 38 + 10 * unit, "blocks": 8 + unit,
                "loads": unit, "stores": 0}
    k = (pos + 31) // 32
    return {"instructions": 64 + 10 * unit + 45 * k, "blocks": 11 + unit + 4 * k,
            "loads": unit + 4 * k, "stores": 0}


def expected_accesses(entry, original, raw_pos, raw_nbits):
    facts = ref.layout(entry, len(original), raw_pos, raw_nbits)
    if not facts["admitted"] or facts["path"] == "pos-outside":
        return []
    pos, unit = facts["pos"], facts["word_bytes"]
    begin = facts["target_word_begin"]
    loads = [(entry, at, original[at]) for at in range(begin, begin + unit)]
    if pos and ((original[pos // 8] >> (pos % 8)) & 1):
        loads.extend((entry, at, original[at]) for at in range(4 * ((pos + 31) // 32)))
    return loads


def record_case(case, *, program=None, offset=0, trace=False, fuel=None):
    if type(offset) is not int or not 0 <= offset <= 7 or type(trace) is not bool:
        raise ValueError("exact bounded offset and trace flag")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(arguments) is not tuple or len(arguments) != 3:
        raise ValueError("three supplied arguments, four physical words")
    initial, raw_pos, raw_nbits = arguments
    if type(initial) is not bytes:
        raise TypeError("complete immutable case capture")
    if any(type(value) is not int or not 0 <= value <= MASK64 for value in (raw_pos, raw_nbits)):
        raise ValueError("exact raw u64 inputs")
    original = bytes(initial)
    prefix = 32 + offset
    root = bytearray(b"\xc7" * prefix + original + b"\x59" * 32)
    before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(original)].toreadonly()
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry, view,
                        raw_pos, raw_nbits, trace=trace, fuel=fuel)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    expected_return, expected_capture = ref.expected(entry, original, raw_pos, raw_nbits)
    wanted_root = b"\xc7" * prefix + expected_capture + b"\x59" * 32
    if initial != original:
        raise ValueError("original case bytes changed")
    return {"case": label, "entry": entry, "raw_pos": raw_pos, "raw_nbits": raw_nbits,
            "offset": offset, "input_before": original.hex(), "input_after": bytes(view).hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected_return,
            "input_root_before": before.hex(), "input_root_after": bytes(root).hex(),
            "expected_input_root_after": wanted_root.hex(), "actual_interpreter": actual}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "raw_pos", "raw_nbits", "offset", "input_before", "input_after",
        "return_u64", "exception", "expected_return_u64", "input_root_before",
        "input_root_after", "expected_input_root_after", "actual_interpreter"},
        "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact case and known entry")
    fields = ("raw_pos", "raw_nbits")
    need(all(type(row[field]) is int and 0 <= row[field] <= MASK64 for field in fields),
         "both exact original raw words")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact allocation offset")
    decoded = {}
    for field in ("input_before", "input_after", "input_root_before", "input_root_after",
                  "expected_input_root_after"):
        need(type(row[field]) is str, "exact hex text")
        try:
            decoded[field] = bytes.fromhex(row[field])
        except ValueError as error:
            raise ValueError("canonical full hex") from error
        need(decoded[field].hex() == row[field], "canonical complete hex")
    raw = tuple(row[field] for field in fields)
    original = decoded["input_before"]
    expected_return, expected_capture = ref.expected(row["entry"], original, *raw)
    need((expected_return, expected_capture) == bit_reference(row["entry"], original, *raw),
         "independent whole-integer and per-bit equations")
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int and
         row["return_u64"] == row["expected_return_u64"] == expected_return, "exact complete return")
    prefix = 32 + row["offset"]
    wanted = b"\xc7" * prefix + original + b"\x59" * 32
    need(decoded["input_root_before"] == wanted, "complete original allocation")
    need(decoded["input_root_after"] == wanted == decoded["expected_input_root_after"] and
         decoded["input_after"] == original == expected_capture,
         "whole readonly capture and both external guards")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpretation returned")
    fields_actual = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max"}
    need(set(actual) in (fields_actual, fields_actual | {"block_states"}), "complete interpreter schema")
    need(type(actual["return"]) is int and actual["return"] == expected_return and
         type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1,
         "typed return and one call-free frame")
    facts = ref.layout(row["entry"], len(original), *raw)
    cost = exact_cost(facts, original)
    need(all(type(actual[field]) is int and actual[field] == cost[field]
             for field in ("instructions", "blocks")), "exact complete path costs")
    need(actual["instructions"] <= 65536 and actual["blocks"] <= 8192, "unchanged execution fuel")
    visits = actual["block_visits"]
    need(type(visits) is dict and visits and all(
        type(key) is str and key.startswith(row["entry"] + ":") and
        key.split(":", 1)[1] in PROGRAM[row["entry"]]["blocks"] and type(value) is int and value > 0
        for key, value in visits.items()), "exact complete block census")
    need(sum(visits.values()) == actual["blocks"], "complete block visit count")
    loads, stores = actual["loads"], actual["stores"]
    need(type(loads) is list and type(stores) is list and len(loads) == cost["loads"] and
         stores == [] and cost["stores"] == 0, "complete readonly access lists")
    need(all(type(value) is tuple and len(value) == 3 and type(value[0]) is str and
             value[0] == row["entry"] and type(value[1]) is int and type(value[2]) is int
             for value in loads), "exact original load carriers")
    need(loads == expected_accesses(row["entry"], original, *raw),
         "complete target word first; prefix only after a set target bit")
    if "block_states" in actual:
        states = actual["block_states"]
        need(type(states) is list and len(states) == actual["blocks"], "complete optional block states")
        census = {}
        for state in states:
            need(type(state) is dict and set(state) == {"block", "scalars"} and
                 type(state["block"]) is str and state["block"] in visits and
                 type(state["scalars"]) is dict, "exact traced block schema")
            block = PROGRAM[row["entry"]]["blocks"][state["block"].split(":", 1)[1]]
            types = {name: typ for name, typ in block["parameters"] if typ not in ("readbuf", "mutbuf")}
            need(set(state["scalars"]) == set(types) and all(
                type(value) is int and 0 <= value <= vm.LIMITS[types[name]]
                for name, value in state["scalars"].items()), "all exact typed scalar trace values")
            census[state["block"]] = census.get(state["block"], 0) + 1
        need(census == visits, "block states preserve every visit")
    if not facts["admitted"] or facts["path"] == "pos-outside":
        need(not loads, "refusal or pos-outside precedes every byte read")
    elif expected_return == NOT_SET:
        need(len(loads) == facts["word_bytes"], "clear target reads only its full word")


def require_case(test, case, destination, *, offset=0, trace=False):
    row = record_case(case, offset=offset, trace=trace)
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
        test.assertTrue(0 <= position <= len(current))
        test.assertEqual(current[position:position + len(edit["old"])], edit["old"])
        if edit["old"]:
            test.assertEqual(current.count(edit["old"]), edit.get("count", 1))
        current = current[:position] + edit["new"] + current[position + len(edit["old"]):]
    candidate = (ROOT / current_path).read_text(encoding="ascii")
    test.assertEqual(current, candidate)
    for edit in reversed(proof["edits"]):
        position = edit["position"]
        test.assertEqual(current[position:position + len(edit["new"])], edit["new"])
        current = current[:position] + edit["old"] + current[position + len(edit["new"]):]
    test.assertEqual(current, parent)
    for text, key in ((parent, "parent_identity"), (candidate, "candidate_identity")):
        test.assertEqual(identity(text.encode("ascii")),
                         {name: proof[key][name] for name in ("bytes", "sha256", "git_blob")})
    return len(proof["edits"])


def mutant_case(row):
    raw = []
    for field in ("raw_pos", "raw_nbits"):
        value = row[field]
        if type(value) is not str or not value.isascii() or not value.isdigit():
            raise ValueError("canonical raw decimal string")
        number = int(value)
        if str(number) != value or not 0 <= number <= MASK64:
            raise ValueError("complete raw-u64 witness")
        raw.append(number)
    if bytes.fromhex(row["initial_hex"]).hex() != row["initial_hex"]:
        raise ValueError("canonical whole capture witness")
    return make_case(row["label"], row["entry"], bytes.fromhex(row["initial_hex"]), *raw)


class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_and_compiler_bounds(self):
        result = author.check()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"], {"functions": 2, "blocks": 38, "instructions": 250})
        self.assertEqual(len(author.PINS), 50)
        self.assertEqual(len(author.source_paths()), 61)
        contract = author.abi_contract()
        self.assertEqual(contract["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(contract["expected_metadata_bytes"], 672)
        self.assertEqual(tuple(item["name"] for item in contract["exports"]), EXPORTS)
        for item in contract["exports"]:
            self.assertEqual(item["parameter_codes"], [6, 1, 1])
            self.assertEqual(item["scalar_register_words"], 4)
            self.assertEqual(item["effect_mask"], 10)
            self.assertIsNone(item["output_argument_index"])
        shape = author.compiler_shape(SOURCE.encode("ascii"))
        self.assertEqual((shape["maximum_typed_parameters"], shape["maximum_physical_parameters"]), (15, 16))
        self.assertEqual(shape["maximum_block_instructions"], 16)
        self.assertEqual(shape["maximum_blocks_per_function"], 19)
        for function in PROGRAM.values():
            self.assertEqual(len(function["blocks"]), 19)
            self.assertEqual(function["effects"], ("read", "trap"))
        self.assertEqual(vm.INSTRUCTION_FUEL, {entry: 65536 for entry in EXPORTS})
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})

    def test_02_complete_parent_inverses_and_preserved_helpers(self):
        self.assertEqual(full_inverse(self, "hia-whole-inverse.json", "parent-predicates.hepta.txt",
                                      author.SOURCE), 1)
        self.assertEqual(full_inverse(self, "typed-whole-inverse.json", "parent-cut-typed.py.txt",
                                      "tests/linux_bitmap_pos_to_ord_v1_text.py"), 7)
        self.assertEqual(full_inverse(self, "reference-whole-inverse.json", "parent-cut-reference.py.txt",
                                      "tests/linux_bitmap_pos_to_ord_v1_reference.py"), 1)
        self.assertEqual(full_inverse(self, "cases-whole-inverse.json", "parent-cut-cases.py.txt",
                                      "tests/linux_bitmap_pos_to_ord_v1_cases.py"), 1)
        self.assertEqual(full_inverse(self, "author-whole-inverse.json", "parent-cut-author.py.txt",
                                      "tools/author_linux_bitmap_pos_to_ord_v1.py"), 7)
        self.assertEqual(full_inverse(self, "controls-whole-inverse.json", "parent-cut-controls.py.txt",
                                      "tests/test_linux_bitmap_pos_to_ord_v1.py"), 1)
        def functions(text):
            tree = ast.parse(text)
            return {node.name: ast.get_source_segment(text, node) for node in tree.body
                    if isinstance(node, ast.FunctionDef)}
        old_vm = (FIXTURES / "parent-cut-typed.py.txt").read_text(encoding="ascii")
        new_vm = (ROOT / "tests/linux_bitmap_pos_to_ord_v1_text.py").read_text(encoding="ascii")
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(functions(old_vm)[name], functions(new_vm)[name])
        anchor = "    limit = INSTRUCTION_FUEL[entry]"
        self.assertEqual(old_vm.split(anchor, 1)[1], new_vm.split(anchor, 1)[1])
        old_author = (FIXTURES / "parent-cut-author.py.txt").read_text(encoding="ascii")
        new_author = (ROOT / "tools/author_linux_bitmap_pos_to_ord_v1.py").read_text(encoding="ascii")
        for name in ("require", "identity", "verify_pin", "read_pin", "source_paths", "derive_source",
                     "abi_contract", "annotation", "parameters", "arguments", "main"):
            self.assertEqual(functions(old_author)[name], functions(new_author)[name])
        old_controls = (FIXTURES / "parent-cut-controls.py.txt").read_text(encoding="ascii")
        new_controls = Path(__file__).read_text(encoding="ascii")
        for name in ("identity", "snapshot", "replace_once", "scoped_replace",
                     "full_inverse", "streamed_identity"):
            self.assertEqual(functions(old_controls)[name], functions(new_controls)[name])

    def test_03_complete_deterministic_readonly_corpus(self):
        counts = {entry: 0 for entry in EXPORTS}
        for case in cases.selected_cases():
            row = require_case(self, case, CORPUS_OBSERVATIONS)
            counts[row["entry"]] += 1
            self.assertEqual((row["raw_pos"], row["raw_nbits"]), case["arguments"][1:])
            self.assertEqual(row["input_before"], case["arguments"][0].hex())
        self.assertEqual(len(CORPUS_OBSERVATIONS), cases.PLANNED_CASES)
        self.assertEqual(cases.PLANNED_CASES, 5316)
        self.assertEqual(counts, {entry: 2658 for entry in EXPORTS})

    def test_04_independent_literal_captures_at_eight_offsets(self):
        for index, (entry, before, pos, nbits, expected_return, after) in enumerate(literal_rows()):
            self.assertEqual(ref.expected(entry, bytes.fromhex(before), pos, nbits),
                             (expected_return, bytes.fromhex(after)))
            for offset in range(8):
                case = make_case("literal/%d" % index, entry, bytes.fromhex(before), pos, nbits)
                row = require_case(self, case, GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual((row["return_u64"], row["input_after"]), (expected_return, after))
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_05_pos_outside_and_zero_nbits_do_not_read_memory(self):
        for entry in EXPORTS:
            for nbits in (0, 1, 32, 32768):
                for pos in (nbits, MASK32):
                    for length in (0, 4096):
                        case = cases.make_case(entry, "no-read/%d/%d/%d" % (nbits, pos, length),
                                               length, pos, nbits, fill=255)
                        row = require_case(self, case, PROPERTY_OBSERVATIONS)
                        self.assertEqual(row["return_u64"], NOT_SET)
                        self.assertEqual(row["actual_interpreter"]["loads"], [])
                        self.assertEqual((row["actual_interpreter"]["instructions"],
                                          row["actual_interpreter"]["blocks"]), (14, 4))
                        self.assertNotEqual(row["return_u64"], EINVAL)

    def test_06_clear_target_reads_only_its_complete_profile_word(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for pos in (0, 1, width - 1, width, width + 1, 127, 32767):
                required = (pos // width + 1) * (width // 8)
                original = bytearray(b"\xff" * required)
                original[pos // 8] &= ~(1 << (pos % 8))
                case = make_case("clear-target/%d" % pos, entry, original, pos, 32768)
                row = require_case(self, case, PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], NOT_SET)
                loads = row["actual_interpreter"]["loads"]
                self.assertEqual([item[1] for item in loads],
                                 list(range(required - width // 8, required)))
                self.assertEqual(len(loads), width // 8)
                self.assertNotIn(entry + ":initialize", row["actual_interpreter"]["block_visits"])

    def test_07_rank_excludes_target_and_all_higher_bits(self):
        for entry in EXPORTS:
            for pos in (0, 1, 7, 8, 31, 32, 63, 64, 127):
                integers = (1 << pos, (1 << (pos + 1)) - 1, (1 << 128) - 1)
                for index, integer in enumerate(integers):
                    case = make_case("strict-prefix/%d/%d" % (pos, index), entry,
                                     integer.to_bytes(16, "little"), pos, 128)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["return_u64"], 0 if index == 0 else pos)

    def test_08_both_raw_u64_carriers_are_preserved_and_normalized_low32(self):
        for entry in EXPORTS:
            for pos in (0, 1, 31, 32, 63, 64, 127):
                for high in (0, 1 << 32, 1 << 63, 0xffffffff00000000):
                    case = make_case("raw-alias/%d/%d" % (pos, high), entry, b"\xff" * 16,
                                     high | pos, high | 128)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["return_u64"], pos)
                    self.assertEqual((row["raw_pos"], row["raw_nbits"]), (high | pos, high | 128))

    def test_09_admission_order_full_word_extent_and_distinct_errno(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            arguments = ((4097, 0, 0, "capture-cap"), (4097, 0, 32769, "capture-cap"),
                         (0, 0, 32769, "nbits-cap"), (0, 0, 1, "target-word-extent"),
                         (unit - 1, 0, 1, "target-word-extent"),
                         (unit, width, width + 1, "target-word-extent"),
                         (unit, width, width, None), (0, 1, 1, None))
            for index, (length, pos, nbits, reason) in enumerate(arguments):
                case = cases.make_case(entry, "admission/%d" % index, length, pos, nbits, fill=255)
                row = require_case(self, case, PROPERTY_OBSERVATIONS)
                self.assertEqual(ref.layout(entry, length, pos, nbits)["reason"], reason)
                self.assertEqual(row["return_u64"], EINVAL if reason is not None else NOT_SET)
                self.assertEqual(row["actual_interpreter"]["loads"], [])
                self.assertEqual(row["input_root_before"], row["input_root_after"])
            self.assertEqual(ref.expected(entry, b"\xff" * unit, 1, 32768)[0], 1)

    def test_10_all_offsets_complete_guards_and_readonly_alias_carriers(self):
        for entry in EXPORTS:
            owner = bytearray(cases.patterned(17, 85))
            aliases = (memoryview(owner)[:16].toreadonly(), memoryview(owner)[1:].toreadonly())
            self.assertIs(aliases[0].obj, aliases[1].obj)
            for view in aliases:
                self.assertIs(vm.checked_value(view, "readbuf"), view)
            before = bytes(owner)
            for alias_index, view in enumerate(aliases):
                for offset in range(8):
                    case = make_case("readonly-alias/%d/%d" % (alias_index, offset), entry,
                                     bytes(view), 31, 128)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual(row["input_root_before"], row["input_root_after"])
                    self.assertEqual(row["actual_interpreter"]["stores"], [])
            self.assertEqual(bytes(owner), before)

    def test_11_maximum_paths_preserve_physical_caps_and_exact_cost(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            case = make_case("maximum-rank-path", entry, b"\xff" * 4096, 32767, 32768)
            row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
            actual, unit = row["actual_interpreter"], width // 8
            self.assertEqual(row["return_u64"], 32767)
            self.assertEqual((actual["instructions"], actual["blocks"], len(actual["loads"])),
                             (64 + 10 * unit + 45 * 1024, 11 + unit + 4 * 1024, unit + 4096))
            self.assertEqual(actual["block_visits"][entry + ":target_loop"], unit)
            self.assertEqual(actual["block_visits"][entry + ":work_low"], 1024)
            self.assertEqual(actual["block_visits"][entry + ":mask_last"], 1)
            states = [state["scalars"] for state in actual["block_states"]
                      if state["block"] == entry + ":work_low"]
            self.assertEqual([state["wl_at"] for state in states], list(range(0, 4096, 4)))
            self.assertEqual([state["wl_acc"] for state in states], list(range(0, 32768, 32)))
            self.assertLessEqual(actual["instructions"], 65536)
            self.assertLessEqual(actual["blocks"], 8192)

    def test_12_swar_lanes_and_last_mask_keep_the_strict_prefix(self):
        for entry in EXPORTS:
            for pos in (1, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127):
                for fill in (0x55, 0xaa):
                    original = bytearray(bytes((fill,)) * 16)
                    original[pos // 8] |= 1 << (pos % 8)
                    case = make_case("swar-lane/%d/%d" % (pos, fill), entry, original, pos, 128)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["return_u64"], sum((original[bit // 8] >> (bit % 8)) & 1
                                                             for bit in range(pos)))
                    self.assertEqual(row["actual_interpreter"]["block_visits"][entry + ":mask_last"], 1)

    def test_13_exact_input_types_and_four_recorded_fuel_exceptions(self):
        for entry in EXPORTS:
            good = (b"\xff" * 8, 5, 8)
            for index in (1, 2):
                for bad in (-1, MASK64 + 1, True, 1.0, None, "1"):
                    args = list(good)
                    args[index] = bad
                    before = dict(vm.COUNTERS)
                    with self.assertRaises((TypeError, ValueError)) as caught:
                        vm.run(PROGRAM, entry, *args)
                    self.assertEqual(vm.COUNTERS, before)
                    REFUSAL_OBSERVATIONS.append({"kind": "raw-carrier", "entry": entry, "index": index,
                                                 "value": bad, "error": str(caught.exception),
                                                 "counts_before": before, "counts_after": dict(vm.COUNTERS)})
            for bad in (None, "00", [0], memoryview(b"\x00" * 8)[::2],
                        memoryview(bytearray(8)).cast("H")):
                before = dict(vm.COUNTERS)
                with self.assertRaises((TypeError, ValueError)) as caught:
                    vm.run(PROGRAM, entry, bad, *good[1:])
                self.assertEqual(vm.COUNTERS, before)
                REFUSAL_OBSERVATIONS.append({"kind": "readonly-carrier", "entry": entry,
                                             "python_type": type(bad).__name__, "error": str(caught.exception)})
            for fuel in (False, 0, 65537, 1.5):
                before = dict(vm.COUNTERS)
                with self.assertRaises(ValueError) as caught:
                    vm.run(PROGRAM, entry, *good, fuel=fuel)
                self.assertEqual(vm.COUNTERS, before)
                REFUSAL_OBSERVATIONS.append({"kind": "fuel-admission", "entry": entry,
                                             "value": fuel, "error": str(caught.exception)})
            case = make_case("first-instruction-fuel", entry, *good)
            before = dict(vm.COUNTERS)
            row = record_case(case, fuel=1)
            after = dict(vm.COUNTERS)
            self.assertEqual(row["exception"]["type"], "ValueError")
            self.assertIn("transitive instruction fuel", row["exception"]["message"])
            self.assertEqual((after["instructions"] - before["instructions"],
                              after["blocks"] - before["blocks"]), (2, 1))
            self.assertEqual(after["calls"] - before["calls"], 1)
            self.assertEqual(after["returns"], before["returns"])
            self.assertEqual(row["input_root_before"], row["input_root_after"])
            REFUSAL_OBSERVATIONS.append({"kind": "actual-fuel-exception", "fuel_kind": "instruction",
                                         "counts_before": before, "counts_after": after, "observation": row})
            before = dict(vm.COUNTERS)
            old_limit = vm.BLOCK_FUEL[entry]
            try:
                vm.BLOCK_FUEL[entry] = 0
                row = record_case(make_case("first-block-fuel", entry, *good))
            finally:
                vm.BLOCK_FUEL[entry] = old_limit
            after = dict(vm.COUNTERS)
            self.assertEqual(row["exception"]["type"], "ValueError")
            self.assertIn("transitive block fuel", row["exception"]["message"])
            self.assertEqual((after["instructions"] - before["instructions"],
                              after["blocks"] - before["blocks"]), (0, 1))
            self.assertEqual(after["calls"] - before["calls"], 1)
            self.assertEqual(after["returns"], before["returns"])
            self.assertEqual(row["input_root_before"], row["input_root_after"])
            REFUSAL_OBSERVATIONS.append({"kind": "actual-fuel-exception", "fuel_kind": "block",
                                         "counts_before": before, "counts_after": after, "observation": row})
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})

    def test_14_thirty_two_value_mutants_and_two_checked_shifts(self):
        data = json.loads((FIXTURES / "semantic-mutants.json").read_bytes())
        rows = data["mutants"]
        self.assertEqual(len(rows), 34)
        trapped = 0
        for item in rows:
            self.assertIs(type(item["expected_checked_shift_exception"]), bool)
            mutated = scoped_replace(SOURCE, item["entry"], item["old"], item["new"])
            program = vm.parse(mutated)
            case = mutant_case(item)
            before = dict(vm.COUNTERS)
            row = record_case(case, program=program)
            after = dict(vm.COUNTERS)
            self.assertEqual(row["input_root_before"], row["input_root_after"])
            if item["expected_checked_shift_exception"]:
                trapped += 1
                self.assertEqual(row["exception"]["type"], "ValueError")
                self.assertIn("checked shift range", row["exception"]["message"])
                self.assertEqual(after["calls"] - before["calls"], 1)
                self.assertEqual(after["returns"], before["returns"])
                self.assertEqual((after["instructions"] - before["instructions"],
                                  after["blocks"] - before["blocks"],
                                  after["loads"] - before["loads"]), (14, 4, 0))
            else:
                self.assertIsNone(row["exception"])
                self.assertNotEqual(row["return_u64"], row["expected_return_u64"])
                with self.assertRaises(ValueError):
                    validate_observation(row)
            MUTANT_OBSERVATIONS.append({"label": item["label"], "mutation": item,
                                        "mutated_source": identity(mutated.encode("ascii")),
                                        "counts_before": before, "counts_after": after, "observation": row})
        self.assertEqual(trapped, 2)

    def test_15_thirty_two_typed_parser_refusals(self):
        data = json.loads((FIXTURES / "parser-refusals.json").read_bytes())
        self.assertEqual(len(data["mutants"]), 32)
        for item in data["mutants"]:
            changed = scoped_replace(SOURCE, item["entry"], item["old"], item["new"])
            before = dict(vm.COUNTERS)
            with self.assertRaises((TypeError, ValueError)) as caught:
                vm.parse(changed)
            self.assertEqual(vm.COUNTERS["calls"], before["calls"])
            if item["label"].endswith(("/physical-17-typed-16", "/typed-17")):
                with self.assertRaises(ValueError):
                    author.compiler_shape(changed.encode("ascii"))
            PARSER_OBSERVATIONS.append({"label": item["label"], "mutation": item,
                                        "mutated_source": identity(changed.encode("ascii")),
                                        "exception": {"type": type(caught.exception).__name__,
                                                      "message": str(caught.exception)},
                                        "counts_before": before, "counts_after": dict(vm.COUNTERS)})
        self.assertEqual(len(PARSER_OBSERVATIONS), 32)

    def test_16_single_bit_basis_and_independent_integer_equations(self):
        for entry in EXPORTS:
            for pos in range(64):
                for index, integer in enumerate((1 << pos, (1 << (pos + 1)) - 1)):
                    original = integer.to_bytes(16, "little")
                    case = make_case("single-bit/%d/%d" % (pos, index), entry, original, pos, 128)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS, offset=pos % 8)
                    self.assertEqual(row["return_u64"], pos if index else 0)
                    self.assertEqual((row["return_u64"], bytes.fromhex(row["input_after"])),
                                     bit_reference(entry, original, pos, 128))

    def test_17_strict_observer_rejects_full_root_and_type_drift(self):
        def field(name, value):
            return lambda row: row.__setitem__(name, value)
        for entry in EXPORTS:
            base = make_case("observer-baseline", entry, b"\xff" * 16, 5, 8)
            original = require_case(self, base, PROPERTY_OBSERVATIONS, trace=True)
            changes = [("case-bool", field("case", False)),
                       ("entry-unknown", field("entry", "native_linux_bitmap_pos_to_ord128_v1")),
                       ("offset-bool", field("offset", False)), ("offset-float", field("offset", 0.0)),
                       ("return-bool", field("return_u64", False)),
                       ("return-float", field("return_u64", float(original["return_u64"]))),
                       ("expected-return-bool", field("expected_return_u64", False)),
                       ("input-uppercase", field("input_before", original["input_before"].upper())),
                       ("input-nonhex", field("input_before", "zz")),
                       ("input-truncated", field("input_after", original["input_after"][:-2])),
                       ("root-truncated", field("input_root_after", original["input_root_after"][:-2])),
                       ("root-wrong-byte", field("input_root_after", "00" + original["input_root_after"][2:])),
                       ("exception-empty", field("exception", {})),
                       ("vm-list", field("actual_interpreter", [])),
                       ("vm-empty-dict", field("actual_interpreter", {})),
                       ("vm-bool-instructions", lambda row: row["actual_interpreter"].__setitem__("instructions", True)),
                       ("vm-float-blocks", lambda row: row["actual_interpreter"].__setitem__("blocks", float(row["actual_interpreter"]["blocks"]))),
                       ("load-bool-index", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (entry, False, row["actual_interpreter"]["loads"][0][2]))),
                       ("load-float-index", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (entry, 0.0, row["actual_interpreter"]["loads"][0][2]))),
                       ("loads-empty-dict", lambda row: row["actual_interpreter"].__setitem__("loads", {})),
                       ("stores-empty-string", lambda row: row["actual_interpreter"].__setitem__("stores", "")),
                       ("trace-empty-dict", lambda row: row["actual_interpreter"].__setitem__("block_states", {})),
                       ("frame-bool", lambda row: row["actual_interpreter"].__setitem__("active_frames_max", True)),
                       ("extra-field", field("unexpected", 0))]
            for name in ("raw_pos", "raw_nbits"):
                changes.extend(((name + "/bool", field(name, True)),
                                (name + "/float", field(name, float(original[name]))),
                                (name + "/negative", field(name, -1)),
                                (name + "/wide", field(name, MASK64 + 1))))
            self.assertEqual(len(changes), 32)
            for label, mutate in changes:
                changed = copy.deepcopy(original)
                mutate(changed)
                with self.assertRaises(ValueError) as caught:
                    validate_observation(changed)
                REFUSAL_OBSERVATIONS.append({"kind": "strict-observer", "label": label,
                                             "entry": entry, "observation": changed,
                                             "exception": {"type": type(caught.exception).__name__,
                                                           "message": str(caught.exception)}})

    def test_18_pin_whole_identity_mode_and_metadata_refusals(self):
        for pin in author.PINS:
            data = (ROOT / pin["path"]).read_bytes()
            self.assertEqual(author.verify_pin(pin, data, pin["mode"]), data)
            changed = (bytes((data[0] ^ 1,)) + data[1:]) if data else b"x"
            bad_rows = ((pin, changed, pin["mode"], "bytes"),
                        (pin, data, pin["mode"] ^ 0o111, "mode"),
                        (pin, data, True, "boolean-mode"),
                        ({**pin, "bytes": True}, data, pin["mode"], "boolean-size"))
            for row, content, mode, kind in bad_rows:
                with self.assertRaises(ValueError) as caught:
                    author.verify_pin(row, content, mode)
                REFUSAL_OBSERVATIONS.append({"kind": "pin-refusal", "path": pin["path"],
                                             "mutation": kind, "content_identity": identity(content),
                                             "error": str(caught.exception)})
        self.assertEqual(author.check()["status"], "PASS")

    def test_19_corpus_retains_raw_words_labels_and_duplicates(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual(len(first), 5316)
        self.assertEqual(len(second), 5316)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 5316)
        for a, b, row in zip(first, second, CORPUS_OBSERVATIONS):
            self.assertEqual(a, b)
            self.assertIsNot(a, b)
            self.assertIs(type(a["arguments"][0]), bytes)
            self.assertEqual((row["case"], row["entry"], row["input_before"]),
                             (a["label"], a["entry"], a["arguments"][0].hex()))
            self.assertEqual((row["raw_pos"], row["raw_nbits"]), a["arguments"][1:])
        for entry in EXPORTS:
            label = entry + "/intentional-identical-duplicate"
            self.assertEqual(sum(case["label"] == label for case in first), 4)
            self.assertEqual(sum(row["case"] == label for row in CORPUS_OBSERVATIONS), 4)
        one = next(case for case in first if case["arguments"][0])
        original = one["arguments"][0]
        with self.assertRaises(TypeError):
            original[0] = 0

    def test_20_locked_linux_short_circuits_and_complete_counter_census(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(set(lock), {"schema", "repository", "commit", "selected_functions",
                                    "scope", "files", "definitions", "exact_source_notes"})
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 31)
        self.assertEqual(len(lock["definitions"]), 29)
        selected = next(row["text"] for row in lock["definitions"]
                        if row["text"].startswith("static int bitmap_pos_to_ord("))
        self.assertIn("const unsigned long *buf, unsigned int pos, unsigned int nbits", selected)
        self.assertIn("if (pos >= nbits || !test_bit(pos, buf))", selected)
        self.assertIn("return -1;", selected)
        self.assertIn("return bitmap_weight(buf, pos);", selected)
        self.assertLess(selected.index("pos >= nbits"), selected.index("test_bit(pos, buf)"))
        self.assertLess(selected.index("return -1;"), selected.index("bitmap_weight(buf, pos)"))
        self.assertEqual((NOT_SET, EINVAL), (18446744073709551615, 18446744073709551594))
        self.assertEqual([len(rows) for rows in (CORPUS_OBSERVATIONS, GOLDEN_OBSERVATIONS,
                          PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS, PARSER_OBSERVATIONS,
                          REFUSAL_OBSERVATIONS)], [5316, 1024, 508, 34, 32, 310])
        self.assertEqual(sum(row["kind"] == "actual-fuel-exception" for row in REFUSAL_OBSERVATIONS), 4)
        returned = CORPUS_OBSERVATIONS + GOLDEN_OBSERVATIONS + PROPERTY_OBSERVATIONS
        returned += [row["observation"] for row in MUTANT_OBSERVATIONS
                     if row["observation"]["exception"] is None]
        self.assertEqual(len(returned), 6880)
        self.assertEqual(vm.COUNTERS["calls"], 6886)
        self.assertEqual(vm.COUNTERS["returns"], 6880)
        self.assertEqual(vm.COUNTERS["parses"], 67)
        self.assertEqual(vm.COUNTERS["instructions"],
                         sum(row["actual_interpreter"]["instructions"] for row in returned) + 32)
        self.assertEqual(vm.COUNTERS["blocks"],
                         sum(row["actual_interpreter"]["blocks"] for row in returned) + 12)
        self.assertEqual(vm.COUNTERS["loads"],
                         sum(len(row["actual_interpreter"]["loads"]) for row in returned))
        self.assertEqual(vm.COUNTERS["stores"], 0)
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)
        self.assertEqual(set(vm.COUNTERS), {"parses", "calls", "returns", "instructions",
                                          "blocks", "internal_calls", "loads", "stores"})
        self.assertEqual(vm.INSTRUCTION_FUEL, {entry: 65536 for entry in EXPORTS})
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})


def streamed_identity(path):
    size = path.stat().st_size
    sha256 = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0")
    total = lines = 0
    with path.open("rb") as source:
        while True:
            block = source.read(1 << 20)
            if not block:
                break
            total += len(block)
            lines += block.count(b"\n")
            sha256.update(block)
            git.update(block)
    if total != size:
        raise ValueError("complete written evidence bytes")
    return {"bytes": size, "sha256": sha256.hexdigest(), "git_blob": git.hexdigest(), "lf_count": lines}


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
    author = importlib.import_module("author_linux_bitmap_pos_to_ord_v1")
    ref = importlib.import_module("linux_bitmap_pos_to_ord_v1_reference")
    cases = importlib.import_module("linux_bitmap_pos_to_ord_v1_cases")
    vm = importlib.import_module("linux_bitmap_pos_to_ord_v1_text")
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
        measured = streamed_identity(path)
        if measured["lf_count"] != len(rows):
            raise ValueError("one original JSONL record per retained observation")
        streams[name] = {"path": str(path), "rows": len(rows), **measured}
    after = snapshot(paths)
    report = {
        "schema": "heptakernel.linux-bitmap-pos-to-ord-v1-source-controls.v1",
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
        "alias_contract": "One complete readonly capture; readonly aliases to a stable owner are admissible and all original bytes remain unchanged.",
        "zero_nbits_contract": "After capture/count admission, pos>=nbits returns sign-extended -1 without memory reads.",
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192,
        "optimized_maximum": {"instructions": 46224, "blocks": 4115, "loads": 4104, "stores": 0},
        "admitted_expected_exceptions": {"fuel": 4, "checked_shift_mutants": 2},
        "max_captured_bytes": 4096, "max_bitmap_bits": 32768,
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent integer/bit models only",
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
