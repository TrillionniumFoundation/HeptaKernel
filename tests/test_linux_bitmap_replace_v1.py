#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded bitmap_replace source controls; no compiler, native loader or guest execution."""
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
EXPORTS = ("native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1")
WIDTHS = (32, 64)
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_replace_v1"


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
        raise ValueError("128 independent full-arena literal rows")
    for row in rows:
        if type(row) is not tuple or len(row) != 9:
            raise ValueError("complete nine-field literal shape")
        if any(type(row[index]) is not str for index in (0, 1, 2, 8)) or row[0] not in EXPORTS:
            raise ValueError("literal text fields and known entry")
        if any(type(row[index]) is not int or not 0 <= row[index] <= MASK64
               for index in (3, 4, 5, 6)):
            raise ValueError("literal exact full-width carriers")
        if row[7] is not None and (type(row[7]) is not int or not 0 <= row[7] <= 4096):
            raise ValueError("literal optional admitted extent")
        for index in (2, 8):
            if bytes.fromhex(row[index]).hex() != row[index]:
                raise ValueError("literal canonical whole arena")
    return rows


def make_case(label, entry, initial, packed_dst_old, packed_new_mask, nbits):
    return {"label": label, "entry": entry,
            "arguments": (bytearray(initial), packed_dst_old, packed_new_mask, nbits)}


def bit_reference(entry, original, packed_dst_old, packed_new_mask, raw_nbits):
    facts = ref.layout(entry, len(original), packed_dst_old, packed_new_mask, raw_nbits)
    if not facts["admitted"]:
        return EINVAL, original
    result = bytearray(original)
    unit, required = facts["word_bytes"], facts["required_bytes"]
    dst, old, new, mask = (facts[name + "_offset"] for name in ("destination", "old", "new", "mask"))
    for relative in range(0, required, unit):
        selected = []
        for bit in range(unit * 8):
            choose_new = (result[mask + relative + bit // 8] >> (bit % 8)) & 1
            incoming = (new if choose_new else old) + relative + bit // 8
            selected.append((result[incoming] >> (bit % 8)) & 1)
        for byte in range(unit):
            result[dst + relative + byte] = sum(selected[8 * byte + bit] << bit for bit in range(8))
    return 0, bytes(result)


def exact_cost(facts):
    if not facts["admitted"]:
        reason = facts["reason"]
        if reason == "arena-cap":
            instructions, blocks = 6, 2
        elif reason == "nbits-cap":
            instructions, blocks = 14, 4
        else:
            name, kind = reason.rsplit("-", 1)
            index = ("destination", "old", "new", "mask").index(name)
            instructions = (31 if kind == "offset" else 34) + 5 * index
            blocks = (7 if kind == "offset" else 8) + 2 * index
        return {"instructions": instructions, "blocks": blocks, "loads": 0, "stores": 0}
    if facts["nbits"] == 0:
        return {"instructions": 11, "blocks": 3, "loads": 0, "stores": 0}
    words = facts["required_bytes"] // facts["word_bytes"]
    return {"instructions": 57 + (54 if facts["word_bits"] == 32 else 107) * words,
            "blocks": 15 + (5 if facts["word_bits"] == 32 else 10) * words,
            "loads": 3 * facts["required_bytes"], "stores": facts["required_bytes"]}


def expected_accesses(entry, original, packed_dst_old, packed_new_mask, raw_nbits):
    facts = ref.layout(entry, len(original), packed_dst_old, packed_new_mask, raw_nbits)
    if not facts["admitted"]:
        return [], [], []
    result = bytearray(original)
    unit, required = facts["word_bytes"], facts["required_bytes"]
    dst, old, new, mask = (facts[name + "_offset"] for name in ("destination", "old", "new", "mask"))
    loads, stores, events = [], [], []
    for relative in range(0, required, unit):
        selected = []
        for byte in range(unit):
            positions = (old + relative + byte, new + relative + byte, mask + relative + byte)
            values = tuple(result[position] for position in positions)
            for position, value in zip(positions, values):
                loads.append((entry, position, value))
                events.append(("load", position, value))
            old_byte, new_byte, mask_byte = values
            selected.append(sum((((new_byte if mask_byte & (1 << bit) else old_byte) >> bit) & 1) << bit
                                for bit in range(8)))
        for byte, value in enumerate(selected):
            position = dst + relative + byte
            result[position] = value
            stores.append((position, value))
            events.append(("store", position, value))
    return loads, stores, events


def wrong_snapshot(entry, original, packed_dst_old, packed_new_mask, raw_nbits, *, byte_at_a_time):
    facts = ref.layout(entry, len(original), packed_dst_old, packed_new_mask, raw_nbits)
    if not facts["admitted"]:
        return original
    output = bytearray(original)
    dst, old, new, mask = (facts[name + "_offset"] for name in ("destination", "old", "new", "mask"))
    for relative in range(facts["required_bytes"]):
        source = output if byte_at_a_time else original
        old_byte, new_byte, mask_byte = (source[position + relative] for position in (old, new, mask))
        output[dst + relative] = old_byte ^ ((old_byte ^ new_byte) & mask_byte)
    return bytes(output)


def record_case(case, *, program=None, offset=0, trace=False, fuel=None):
    if type(offset) is not int or not 0 <= offset <= 7 or type(trace) is not bool:
        raise ValueError("exact bounded offset and trace flag")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(arguments) is not tuple or len(arguments) != 4:
        raise ValueError("four supplied arguments, five physical words")
    initial, packed_dst_old, packed_new_mask, nbits = arguments
    if type(initial) is not bytearray:
        raise TypeError("independent exact mutable arena")
    if any(type(value) is not int or not 0 <= value <= MASK64
           for value in (packed_dst_old, packed_new_mask, nbits)):
        raise ValueError("exact raw u64 inputs")
    original = bytes(initial)
    prefix = 32 + offset
    root = bytearray(b"\xc7" * prefix + original + b"\x59" * 32)
    before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(original)]
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry, view,
                        packed_dst_old, packed_new_mask, nbits, trace=trace, fuel=fuel)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    expected_return, expected_arena = ref.expected(entry, original, packed_dst_old, packed_new_mask, nbits)
    wanted_root = b"\xc7" * prefix + expected_arena + b"\x59" * 32
    if bytes(initial) != original:
        raise ValueError("case input modified instead of independent root")
    return {"case": label, "entry": entry, "packed_dst_old": packed_dst_old,
            "packed_new_mask": packed_new_mask, "raw_nbits": nbits, "offset": offset,
            "arena_before": original.hex(), "arena_after": bytes(view).hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected_return,
            "output_root_before": before.hex(), "output_root_after": bytes(root).hex(),
            "expected_output_root_after": wanted_root.hex(), "actual_interpreter": actual}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "packed_dst_old", "packed_new_mask", "raw_nbits", "offset",
        "arena_before", "arena_after", "return_u64", "exception", "expected_return_u64",
        "output_root_before", "output_root_after", "expected_output_root_after", "actual_interpreter"},
        "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact case and known entry")
    fields = ("packed_dst_old", "packed_new_mask", "raw_nbits")
    need(all(type(row[field]) is int and 0 <= row[field] <= MASK64 for field in fields),
         "all three exact original raw words")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact allocation offset")
    decoded = {}
    for field in ("arena_before", "arena_after", "output_root_before", "output_root_after",
                  "expected_output_root_after"):
        need(type(row[field]) is str, "exact hex text")
        try:
            decoded[field] = bytes.fromhex(row[field])
        except ValueError as error:
            raise ValueError("canonical full hex") from error
        need(decoded[field].hex() == row[field], "canonical complete hex")
    raw = tuple(row[field] for field in fields)
    expected_return, expected_arena = ref.expected(row["entry"], decoded["arena_before"], *raw)
    bit_status, bit_arena = bit_reference(row["entry"], decoded["arena_before"], *raw)
    need((expected_return, expected_arena) == (bit_status, bit_arena),
         "independent whole-integer and bit-selection equations")
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int and
         row["return_u64"] == row["expected_return_u64"] == expected_return, "exact complete return")
    prefix = 32 + row["offset"]
    need(decoded["output_root_before"] == b"\xc7" * prefix + decoded["arena_before"] + b"\x59" * 32,
         "complete original allocation")
    wanted = b"\xc7" * prefix + expected_arena + b"\x59" * 32
    need(decoded["output_root_after"] == wanted == decoded["expected_output_root_after"] and
         decoded["arena_after"] == expected_arena, "whole arena and both external guards")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpretation returned")
    fields_actual = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max", "memory_events"}
    need(set(actual) in (fields_actual, fields_actual | {"block_states"}), "complete interpreter schema")
    need(type(actual["return"]) is int and actual["return"] == expected_return and
         type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1,
         "typed return and one call-free frame")
    facts = ref.layout(row["entry"], len(decoded["arena_before"]), *raw)
    cost = exact_cost(facts)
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
    need(type(loads) is list and type(stores) is list and
         len(loads) == cost["loads"] and len(stores) == cost["stores"], "complete access lists")
    need(all(type(value) is tuple and len(value) == 3 and type(value[0]) is str and
             value[0] == row["entry"] and type(value[1]) is int and type(value[2]) is int
             for value in loads), "exact original load carriers")
    need(all(type(value) is tuple and len(value) == 2 and
             all(type(item) is int for item in value) for value in stores), "exact original store carriers")
    wanted_loads, wanted_stores, wanted_events = expected_accesses(row["entry"], decoded["arena_before"], *raw)
    need(loads == wanted_loads and stores == wanted_stores,
         "complete current-word reads before stores, with later-word feedback")
    events = actual["memory_events"]
    need(type(events) is list and len(events) == cost["loads"] + cost["stores"] and all(
        type(event) is tuple and len(event) == 3 and type(event[0]) is str and
        event[0] in ("load", "store") and type(event[1]) is int and type(event[2]) is int
        for event in events), "exact complete chronological memory events")
    need(events == wanted_events, "all reads of each complete word precede its first store")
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
    if expected_return:
        need(not loads and not stores and not events and decoded["output_root_before"] == decoded["output_root_after"],
             "refusal before any byte access and unchanged entire allocation")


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
    for field in ("packed_dst_old", "packed_new_mask", "raw_nbits"):
        value = row[field]
        if type(value) is not str or not value.isascii() or not value.isdigit():
            raise ValueError("canonical raw decimal string")
        number = int(value)
        if str(number) != value or not 0 <= number <= MASK64:
            raise ValueError("complete raw-u64 witness")
        raw.append(number)
    if bytes.fromhex(row["initial_hex"]).hex() != row["initial_hex"]:
        raise ValueError("canonical whole arena witness")
    return make_case(row["label"], row["entry"], bytes.fromhex(row["initial_hex"]), *raw)


class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_and_compiler_bounds(self):
        result = author.check()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"], {"functions": 2, "blocks": 47, "instructions": 279})
        contract = author.abi_contract()
        self.assertEqual(contract["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(contract["expected_metadata_bytes"], 672)
        self.assertEqual(tuple(item["name"] for item in contract["exports"]), EXPORTS)
        for item in contract["exports"]:
            self.assertEqual(item["parameter_codes"], [7, 1, 1, 1])
            self.assertEqual(item["scalar_register_words"], 5)
            self.assertEqual(item["effect_mask"], 14)
            self.assertEqual(item["output_argument_index"], 0)
        shape = author.compiler_shape(SOURCE.encode("ascii"))
        self.assertEqual((shape["maximum_typed_parameters"], shape["maximum_physical_parameters"]), (15, 16))
        self.assertEqual(shape["maximum_block_instructions"], 11)
        self.assertEqual(shape["maximum_blocks_per_function"], 26)
        self.assertEqual([len(PROGRAM[entry]["blocks"]) for entry in EXPORTS], [21, 26])
        for function in PROGRAM.values():
            self.assertEqual(function["effects"], ("read", "write", "trap"))
        self.assertEqual(vm.INSTRUCTION_FUEL, {entry: 65536 for entry in EXPORTS})
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})
        opcodes = (FIXTURES / "pinned-hia-opcodes.py.txt").read_text(encoding="utf-8")
        self.assertIn('for s in ("i", "u") for n in (8, 16, 32, 64)', opcodes)
        self.assertIn('for operator in ("and", "or", "xor"):', opcodes)
        self.assertIn('OpcodeSpec("bit." + operator, ("integer", "=0"), ("=0",)', opcodes)
        self.assertIn('"bit.not"', opcodes)
        shape_data = json.loads((FIXTURES / "static-shape-cost.json").read_bytes())
        self.assertEqual([row["entry"] for row in shape_data["functions"]], list(EXPORTS))
        self.assertEqual([row["max_instructions"] for row in shape_data["functions"]], [55353, 54841])
        self.assertEqual([row["max_blocks"] for row in shape_data["functions"]], [5135, 5135])

    def test_02_complete_parent_inverses_and_preserved_helpers(self):
        self.assertEqual(full_inverse(self, "hia-whole-inverse.json", "parent-cut.hepta.txt", author.SOURCE), 1)
        self.assertEqual(full_inverse(self, "typed-whole-inverse.json", "parent-cut-typed.py.txt",
                                      "tests/linux_bitmap_replace_v1_text.py"), 11)
        full_inverse(self, "author-whole-inverse.json", "parent-cut-author.py.txt",
                     "tools/author_linux_bitmap_replace_v1.py")
        full_inverse(self, "controls-whole-inverse.json", "parent-cut-controls.py.txt",
                     "tests/test_linux_bitmap_replace_v1.py")
        def functions(text):
            tree = ast.parse(text)
            return {node.name: ast.get_source_segment(text, node) for node in tree.body
                    if isinstance(node, ast.FunctionDef)}
        old_vm = functions((FIXTURES / "parent-cut-typed.py.txt").read_text(encoding="ascii"))
        new_vm = functions((ROOT / "tests/linux_bitmap_replace_v1_text.py").read_text(encoding="ascii"))
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(old_vm[name], new_vm[name])
        old_author = functions((FIXTURES / "parent-cut-author.py.txt").read_text(encoding="ascii"))
        new_author = functions((ROOT / "tools/author_linux_bitmap_replace_v1.py").read_text(encoding="ascii"))
        for name in ("require", "identity", "verify_pin", "read_pin", "source_paths", "derive_source",
                     "abi_contract", "annotation", "parameters", "arguments", "main"):
            self.assertEqual(old_author[name], new_author[name])
        old_controls = functions((FIXTURES / "parent-cut-controls.py.txt").read_text(encoding="ascii"))
        new_controls = functions(Path(__file__).read_text(encoding="ascii"))
        for name in ("identity", "snapshot", "replace_once", "scoped_replace", "require_case",
                     "full_inverse", "streamed_identity"):
            self.assertEqual(old_controls[name], new_controls[name])

    def test_03_complete_deterministic_full_arena_corpus(self):
        counts = {entry: 0 for entry in EXPORTS}
        for case in cases.selected_cases():
            row = require_case(self, case, CORPUS_OBSERVATIONS)
            counts[row["entry"]] += 1
            self.assertEqual((row["packed_dst_old"], row["packed_new_mask"], row["raw_nbits"]),
                             case["arguments"][1:])
            self.assertEqual(row["arena_before"], bytes(case["arguments"][0]).hex())
        self.assertEqual(len(CORPUS_OBSERVATIONS), cases.PLANNED_CASES)
        self.assertEqual(cases.PLANNED_CASES, 3328)
        self.assertEqual(counts, {entry: 1664 for entry in EXPORTS})
        self.assertEqual(len({row["case"] for row in CORPUS_OBSERVATIONS}), 3328)

    def test_04_all_literal_nine_fields_and_eight_offsets(self):
        rows = literal_rows()
        self.assertEqual(len({(row[0], row[1]) for row in rows}), 128)
        self.assertEqual(sum(row[6] == 0 for row in rows), 108)
        self.assertEqual(sum(row[6] == EINVAL for row in rows), 20)
        for entry, label, before_hex, dst_old, new_mask, nbits, status, extent, after_hex in rows:
            before, after = bytes.fromhex(before_hex), bytes.fromhex(after_hex)
            self.assertEqual(ref.expected(entry, before, dst_old, new_mask, nbits), (status, after))
            self.assertEqual(bit_reference(entry, before, dst_old, new_mask, nbits), (status, after))
            facts = ref.layout(entry, len(before), dst_old, new_mask, nbits)
            self.assertEqual(extent, facts["required_bytes"] if facts["admitted"] else None)
            for offset in range(8):
                row = require_case(self, make_case("literal/" + label, entry, before, dst_old, new_mask, nbits),
                                   GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual((row["return_u64"], row["arena_after"]), (status, after_hex))
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_05_complete_word_rhs_precedes_first_overlapping_store(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            chosen = None
            for seed in range(1, 33):
                before = cases.patterned(64, seed)
                for dst, old, new, mask in ((17, 16, 32, 48), (15, 16, 32, 16),
                                             (17, 32, 16, 48), (17, 32, 48, 16)):
                    raw = (ref.pack_offsets(dst, old), ref.pack_offsets(new, mask), 1)
                    good = bit_reference(entry, before, *raw)[1]
                    bad = wrong_snapshot(entry, before, *raw, byte_at_a_time=True)
                    if good != bad:
                        chosen = before, raw, good, bad
                        break
                if chosen is not None:
                    break
            self.assertIsNotNone(chosen)
            before, raw, good, bad = chosen
            for offset in range(8):
                row = require_case(self, make_case("whole-word-rhs", entry, before, *raw),
                                   PROPERTY_OBSERVATIONS, offset=offset, trace=True)
                self.assertEqual(bytes.fromhex(row["arena_after"]), good)
                self.assertNotEqual(bytes.fromhex(row["arena_after"]), bad)
                events = row["actual_interpreter"]["memory_events"]
                self.assertEqual([event[0] for event in events], ["load"] * (3 * unit) + ["store"] * unit)

    def test_06_later_words_read_prior_word_writes(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            chosen = None
            for seed in range(1, 33):
                before = cases.patterned(96, seed)
                for dst, old, new, mask in ((16 + unit, 16, 48, 72), (16 + unit, 48, 16, 72),
                                             (16 + unit, 48, 72, 16)):
                    raw = (ref.pack_offsets(dst, old), ref.pack_offsets(new, mask), width + 1)
                    good = bit_reference(entry, before, *raw)[1]
                    bad = wrong_snapshot(entry, before, *raw, byte_at_a_time=False)
                    if good != bad:
                        chosen = before, raw, good, bad
                        break
                if chosen is not None:
                    break
            self.assertIsNotNone(chosen)
            before, raw, good, bad = chosen
            for offset in range(8):
                row = require_case(self, make_case("later-word-feedback", entry, before, *raw),
                                   PROPERTY_OBSERVATIONS, offset=offset)
                self.assertEqual(bytes.fromhex(row["arena_after"]), good)
                self.assertNotEqual(bytes.fromhex(row["arena_after"]), bad)

    def test_07_zero_ignores_offsets_but_not_complete_arena_cap(self):
        configurations = ((0, MASK64, MASK64, 0), (1, MASK64, MASK64, 1 << 32),
                          (16384, MASK64, MASK64, MASK32 << 32), (16385, 0, 0, 0),
                          (16385, MASK64, MASK64, MASK32 << 32), (3, 0, 0, 0))
        for entry in EXPORTS:
            for index, (length, dst_old, new_mask, count) in enumerate(configurations):
                original = cases.patterned(length, 29)
                for offset in range(8):
                    row = require_case(self, make_case("zero-order/%d" % index, entry, original,
                                       dst_old, new_mask, count), PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual(row["return_u64"], EINVAL if length > 16384 else 0)
                    self.assertEqual(row["arena_before"], row["arena_after"])
                    self.assertEqual(row["output_root_before"], row["output_root_after"])
                    self.assertEqual(row["actual_interpreter"]["memory_events"], [])

    def test_08_all_four_complete_prefixes_checked_before_any_access(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for index, name in enumerate(("destination", "old", "new", "mask")):
                for kind, bad_offset, suffix in (("offset", MASK32, "-offset"),
                                                  ("short", 65 - unit, "-prefix"),
                                                  ("one-past", 64, "-prefix")):
                    offsets = [0, 0, 0, 0]
                    offsets[index] = bad_offset
                    raw = (ref.pack_offsets(*offsets[:2]), ref.pack_offsets(*offsets[2:]), 1)
                    facts = ref.layout(entry, 64, *raw)
                    self.assertEqual(facts["reason"], name + suffix)
                    for offset in range(8):
                        row = require_case(self, make_case("preflight/" + name + "/" + kind, entry,
                                           cases.patterned(64, 73), *raw),
                                           PROPERTY_OBSERVATIONS, offset=offset)
                        self.assertEqual(row["return_u64"], EINVAL)
                        self.assertEqual(row["output_root_before"], row["output_root_after"])
                        self.assertEqual(row["actual_interpreter"]["memory_events"], [])
            # Every prefix is valid but partial aliases are intentionally allowed.
            raw = (ref.pack_offsets(1, 0), ref.pack_offsets(2, 3), width + 1)
            row = require_case(self, make_case("all-prefixes-overlap", entry, cases.patterned(32, 91), *raw),
                               PROPERTY_OBSERVATIONS)
            self.assertEqual(row["return_u64"], 0)

    def test_09_count_low32_and_both_packed_offset_halves(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            initial = cases.patterned(128, 109)
            dst_old, new_mask = ref.pack_offsets(3, 17), ref.pack_offsets(39, 71)
            for count in (0, 1, width - 1, width, width + 1, 32768, 32769, MASK32):
                expected = ref.expected(entry, initial, dst_old, new_mask, count)
                for high in (0, 1, 0x7fffffff, MASK32):
                    raw_count = count | (high << 32)
                    row = require_case(self, make_case("count-alias/%d/%d" % (count, high), entry,
                                       initial, dst_old, new_mask, raw_count), PROPERTY_OBSERVATIONS)
                    self.assertEqual((row["return_u64"], bytes.fromhex(row["arena_after"])), expected)
                    self.assertEqual(row["raw_nbits"], raw_count)
            for index in range(4):
                offsets = [3, 17, 39, 71]
                offsets[index] = MASK32
                raw = (ref.pack_offsets(*offsets[:2]), ref.pack_offsets(*offsets[2:]), 1)
                row = require_case(self, make_case("packed-half/%d" % index, entry, initial, *raw),
                                   PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertEqual((row["packed_dst_old"], row["packed_new_mask"]), raw[:2])

    def test_10_exact_block_trace_and_word_barrier(self):
        prefix = ["start", "count", "bit_cap", "decode", "layout", "dst_offset", "dst_extent",
                  "old_offset", "old_extent", "new_offset", "new_extent", "mask_offset", "mask_extent", "setup"]
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for count in (0, 1, width, width + 1, 2 * width - 1):
                raw = (ref.pack_offsets(1, 0), ref.pack_offsets(32, 64), count)
                row = require_case(self, make_case("trace/%d" % count, entry, cases.patterned(128, 41), *raw),
                                   PROPERTY_OBSERVATIONS, offset=3, trace=True)
                actual = row["actual_interpreter"]
                words = (count + width - 1) // width
                loop = ["read%d" % index for index in range(unit)] + (["write0"] if width == 32 else ["write0", "write4"])
                wanted = (prefix + loop * words + ["success"]) if count else ["start", "count", "success"]
                self.assertEqual([state["block"].split(":", 1)[1] for state in actual["block_states"]], wanted)
                read0 = [state["scalars"] for state in actual["block_states"] if state["block"].endswith(":read0")]
                for index, state in enumerate(read0):
                    self.assertEqual(tuple(state[name] for name in ("read0_d", "read0_o", "read0_n", "read0_m")),
                                     (1 + index * unit, index * unit, 32 + index * unit, 64 + index * unit))
                    self.assertEqual((state["read0_end"], state["read0_one"]), (1 + words * unit, 1))
                events = actual["memory_events"]
                for index in range(words):
                    word = events[index * 4 * unit:(index + 1) * 4 * unit]
                    self.assertEqual([event[0] for event in word], ["load"] * (3 * unit) + ["store"] * unit)

    def test_11_full_32768_bit_extents_and_exact_original_fuel(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for label, length, offsets in (
                    ("disjoint", 16384, (0, 4096, 8192, 12288)),
                    ("feedback", 4097, (1, 0, 1, 0)),
                    ("all-alias", 4096, (0, 0, 0, 0))):
                raw = (ref.pack_offsets(*offsets[:2]), ref.pack_offsets(*offsets[2:]), 32768)
                for offset in (0, 7):
                    row = require_case(self, make_case("maximum/" + label, entry, cases.patterned(length, 131), *raw),
                                       PROPERTY_OBSERVATIONS, offset=offset)
                    actual = row["actual_interpreter"]
                    self.assertEqual(actual["instructions"], 55353 if width == 32 else 54841)
                    self.assertEqual(actual["blocks"], 5135)
                    self.assertEqual((len(actual["loads"]), len(actual["stores"])), (12288, 4096))
                    self.assertLess(actual["instructions"], 65536)
                    self.assertLess(actual["blocks"], 8192)
                    self.assertEqual(row["return_u64"], 0)

    def test_12_bit_selection_truth_table_and_dirty_word_tail(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for position in range(width):
                for old_bit in (0, 1):
                    for new_bit in (0, 1):
                        for mask_bit in (0, 1):
                            initial = bytearray(4 * unit)
                            for base, bit in ((unit, old_bit), (2 * unit, new_bit), (3 * unit, mask_bit)):
                                initial[base + position // 8] = bit << (position % 8)
                            raw = (ref.pack_offsets(0, unit), ref.pack_offsets(2 * unit, 3 * unit), 1)
                            row = require_case(self, make_case("truth/%d/%d%d%d" % (position, old_bit, new_bit, mask_bit),
                                               entry, initial, *raw), PROPERTY_OBSERVATIONS)
                            destination = bytes.fromhex(row["arena_after"])[:unit]
                            expected = new_bit if mask_bit else old_bit
                            self.assertEqual(int.from_bytes(destination, "little"), expected << position)
                            # Positions above logical nbits=1 are deliberately retained.
                            self.assertEqual(destination[position // 8] >> (position % 8) & 1, expected)

    def test_13_strict_carriers_and_four_controlled_fuel_nonreturns(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            raw = (ref.pack_offsets(0, 24), ref.pack_offsets(48, 72), width + 1)
            before_counts = dict(vm.COUNTERS)
            for index in range(3):
                for value in (True, False, 1.0, -1, 1 << 64, "1", None):
                    arguments = [bytearray(128), *raw]
                    arguments[index + 1] = value
                    before = bytes(arguments[0])
                    with self.assertRaises(ValueError) as caught:
                        vm.run(PROGRAM, entry, *arguments)
                    self.assertEqual(bytes(arguments[0]), before)
                    REFUSAL_OBSERVATIONS.append({"kind": "typed-carrier-refusal", "entry": entry,
                        "argument_index": index + 1, "value_type": type(value).__name__, "value": repr(value),
                        "error": str(caught.exception)})
            for root in (bytes(128), [0] * 128, memoryview(bytes(128)), 128):
                with self.assertRaises(ValueError) as caught:
                    vm.run(PROGRAM, entry, root, *raw)
                REFUSAL_OBSERVATIONS.append({"kind": "typed-root-refusal", "entry": entry,
                                            "value_type": type(root).__name__, "error": str(caught.exception)})
            self.assertEqual(vm.COUNTERS, before_counts)
            case = make_case("controlled-fuel", entry, cases.patterned(128, 61), *raw)
            row = record_case(case, fuel=1)
            self.assertEqual(row["exception"]["type"], "ValueError")
            self.assertIn("instruction fuel", row["exception"]["message"])
            self.assertEqual(row["output_root_before"], row["output_root_after"])
            REFUSAL_OBSERVATIONS.append({"kind": "actual-fuel-exception", "limit": "instructions", "observation": row})
            old_limit = vm.BLOCK_FUEL[entry]
            try:
                vm.BLOCK_FUEL[entry] = 1
                row = record_case(case)
                self.assertEqual(row["exception"]["type"], "ValueError")
                self.assertIn("block fuel", row["exception"]["message"])
                self.assertEqual(row["output_root_before"], row["output_root_after"])
                REFUSAL_OBSERVATIONS.append({"kind": "actual-fuel-exception", "limit": "blocks", "observation": row})
            finally:
                vm.BLOCK_FUEL[entry] = old_limit

    def test_14_all_semantic_mutants_have_distinguishing_full_arena_witnesses(self):
        document = json.loads((FIXTURES / "semantic-mutants.json").read_bytes())
        plans = document["observations"]
        self.assertEqual((len(plans), document["normal_return_mismatches"], document["checked_shift_nonreturns"]),
                         (50, 48, 2))
        self.assertEqual(len({(plan["entry"], plan["label"]) for plan in plans}), 50)
        for plan in plans:
            program = vm.parse(scoped_replace(SOURCE, plan["entry"], plan["old"], plan["new"]))
            row = record_case(mutant_case(plan), program=program)
            if plan["expected_exception"]:
                self.assertEqual(row["exception"]["type"], "ValueError")
                self.assertIn("checked shift range", row["exception"]["message"])
                self.assertEqual(row["output_root_before"], row["output_root_after"])
            else:
                self.assertIsNone(row["exception"])
                self.assertIs(type(row["return_u64"]), int)
                self.assertEqual((row["return_u64"], row["arena_after"]),
                                 (int(plan["mutant_status"]), plan["mutant_after_hex"]))
                self.assertEqual((row["expected_return_u64"], row["expected_output_root_after"]),
                    (int(plan["original_status"]),
                     (b"\xc7" * 32 + bytes.fromhex(plan["original_after_hex"]) + b"\x59" * 32).hex()))
                self.assertNotEqual((row["return_u64"], row["arena_after"]),
                                    (int(plan["original_status"]), plan["original_after_hex"]))
                actual_root = bytes.fromhex(row["output_root_after"])
                self.assertEqual((actual_root[:32], actual_root[-32:]), (b"\xc7" * 32, b"\x59" * 32))
                with self.assertRaises(ValueError):
                    validate_observation(row)
            MUTANT_OBSERVATIONS.append({"label": plan["label"], "entry": plan["entry"],
                                         "expected_exception": plan["expected_exception"], "observation": row})
        self.assertEqual(sum(row["expected_exception"] for row in MUTANT_OBSERVATIONS), 2)

    def test_15_all_malformed_typed_sources_are_rejected(self):
        plans = json.loads((FIXTURES / "parser-refusals.json").read_bytes())["rows"]
        self.assertEqual(len(plans), 32)
        calls = vm.COUNTERS["calls"]
        for plan in plans:
            source = scoped_replace(SOURCE, plan["entry"], plan["old"], plan["new"])
            with self.assertRaises(ValueError) as caught:
                vm.parse(source)
            self.assertIn(plan["expected_message"], str(caught.exception))
            PARSER_OBSERVATIONS.append({"label": plan["label"], "entry": plan["entry"],
                "source_identity": identity(source.encode("ascii")), "error": str(caught.exception)})
        self.assertEqual(vm.COUNTERS["calls"], calls)
        self.assertEqual(len(PARSER_OBSERVATIONS), 32)

    def test_16_all_byte_masks_select_complete_words(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for mask_value in range(256):
                original = bytearray(cases.patterned(96, 17))
                original[72:72 + 2 * unit] = bytes((mask_value,)) * (2 * unit)
                raw = (ref.pack_offsets(0, 24), ref.pack_offsets(48, 72), width + 1)
                row = require_case(self, make_case("all-byte-masks/%d" % mask_value, entry, original, *raw),
                                   PROPERTY_OBSERVATIONS)
                expected = bytes(original[24 + index] ^ ((original[24 + index] ^ original[48 + index]) & mask_value)
                                 for index in range(2 * unit))
                self.assertEqual(bytes.fromhex(row["arena_after"])[:2 * unit], expected)
                self.assertEqual(bytes.fromhex(row["arena_after"])[2 * unit:], bytes(original[2 * unit:]))

    def test_17_strict_observer_rejects_bool_float_and_incomplete_roots_events(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            raw = (ref.pack_offsets(1, 0), ref.pack_offsets(32, 64), width + 1)
            original = require_case(self, make_case("observer-baseline", entry, cases.patterned(128, 3), *raw),
                                    PROPERTY_OBSERVATIONS, trace=True)
            mutations = []
            for field in ("packed_dst_old", "packed_new_mask", "raw_nbits", "offset", "return_u64", "expected_return_u64"):
                mutations.extend(((field + "/bool", (field,), False),
                                  (field + "/float", (field,), float(original[field]))))
            for field in ("arena_before", "arena_after", "output_root_before", "output_root_after",
                          "expected_output_root_after"):
                mutations.extend(((field + "/truncated", (field,), original[field][:-2]),
                                  (field + "/whitespace", (field,), original[field] + " ")))
            mutations.extend((
                ("unknown-entry", ("entry",), "unknown"),
                ("nontext-case", ("case",), 1),
                ("exception", ("exception",), {}),
                ("instructions-bool", ("actual_interpreter", "instructions"), True),
                ("blocks-float", ("actual_interpreter", "blocks"), float(original["actual_interpreter"]["blocks"])),
                ("return-bool", ("actual_interpreter", "return"), False),
                ("frames-bool", ("actual_interpreter", "active_frames_max"), True),
                ("loads-dict", ("actual_interpreter", "loads"), {}),
                ("stores-tuple", ("actual_interpreter", "stores"), tuple(original["actual_interpreter"]["stores"])),
                ("events-dict", ("actual_interpreter", "memory_events"), {}),
                ("events-missing", ("actual_interpreter", "memory_events"), original["actual_interpreter"]["memory_events"][:-1]),
                ("states-dict", ("actual_interpreter", "block_states"), {}),
                ("visits-bool", ("actual_interpreter", "block_visits", entry + ":start"), True),
            ))
            for kind, path, value in mutations:
                changed = copy.deepcopy(original)
                target = changed
                for field in path[:-1]:
                    target = target[field]
                target[path[-1]] = value
                with self.assertRaises(ValueError) as caught:
                    validate_observation(changed)
                REFUSAL_OBSERVATIONS.append({"kind": "observer-refusal", "entry": entry,
                                            "mutation": kind, "error": str(caught.exception)})
            for field, index in (("loads", 1), ("stores", 0), ("memory_events", 1)):
                for value in (False, 0.0):
                    changed = copy.deepcopy(original)
                    event = list(changed["actual_interpreter"][field][0])
                    event[index] = value
                    changed["actual_interpreter"][field][0] = tuple(event)
                    with self.assertRaises(ValueError) as caught:
                        validate_observation(changed)
                    REFUSAL_OBSERVATIONS.append({"kind": "observer-event-refusal", "entry": entry,
                        "field": field, "value_type": type(value).__name__, "error": str(caught.exception)})
            for container in ({}, "", [], tuple()):
                with self.assertRaises(ValueError) as caught:
                    validate_observation(container)
                REFUSAL_OBSERVATIONS.append({"kind": "observer-container-refusal", "entry": entry,
                    "value_type": type(container).__name__, "error": str(caught.exception)})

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

    def test_19_corpus_cloning_preserves_raw_words_order_and_unique_labels(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual((len(first), len(second), len(CORPUS_OBSERVATIONS)), (3328, 3328, 3328))
        self.assertEqual(len({case["label"] for case in first}), 3328)
        for a, b, row in zip(first, second, CORPUS_OBSERVATIONS):
            self.assertEqual(a, b)
            self.assertIsNot(a["arguments"][0], b["arguments"][0])
            self.assertEqual((row["case"], row["entry"], row["arena_before"]),
                             (a["label"], a["entry"], bytes(a["arguments"][0]).hex()))
            self.assertEqual((row["packed_dst_old"], row["packed_new_mask"], row["raw_nbits"]),
                             a["arguments"][1:])
        one = next(case for case in first if case["arguments"][0])
        other = second[first.index(one)]
        original = bytes(other["arguments"][0])
        one["arguments"][0][0] ^= 1
        self.assertEqual(bytes(other["arguments"][0]), original)

    def test_20_locked_linux_word_semantics_and_original_counters(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(set(lock), {"schema", "repository", "commit", "selected_functions",
                                    "scope", "files", "definitions", "exact_source_notes"})
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual((len(lock["files"]), len(lock["definitions"])), (23, 12))
        generic = next(row["text"] for row in lock["definitions"]
                       if row["upstream_path"] == "lib/bitmap.c")
        inline = next(row["text"] for row in lock["definitions"] if "void bitmap_replace(" in row["text"])
        small = next(row["text"] for row in lock["definitions"] if row["text"].startswith("#define small_const_nbits"))
        self.assertIn("BITS_TO_LONGS(nbits)", generic)
        self.assertIn("dst[k] = (old[k] & ~mask[k]) | (new[k] & mask[k]);", generic)
        self.assertIn("*dst = (*old & ~(*mask)) | (*new & *mask);", inline)
        self.assertIn("(nbits) > 0", small)
        self.assertNotIn("BITMAP_LAST_WORD_MASK", generic + inline)
        self.assertEqual([len(rows) for rows in (CORPUS_OBSERVATIONS, GOLDEN_OBSERVATIONS,
                                               PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS, PARSER_OBSERVATIONS)],
                         [3328, 1024, 1698, 50, 32])
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 144 + 4 * len(author.PINS))
        self.assertEqual(sum(row["kind"] == "actual-fuel-exception" for row in REFUSAL_OBSERVATIONS), 4)
        self.assertEqual((vm.COUNTERS["parses"], vm.COUNTERS["calls"], vm.COUNTERS["returns"]), (83, 6104, 6098))
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], 6)
        returned = [row["actual_interpreter"] for rows in
                    (CORPUS_OBSERVATIONS, GOLDEN_OBSERVATIONS, PROPERTY_OBSERVATIONS) for row in rows]
        returned += [row["observation"]["actual_interpreter"] for row in MUTANT_OBSERVATIONS
                     if not row["expected_exception"]]
        self.assertEqual(len(returned), 6098)
        # The instruction-fuel failure counts its rejected instruction; the block-fuel failure
        # counts its rejected block. Each shift failure occurs at decode's fourth instruction.
        self.assertEqual(vm.COUNTERS["instructions"], sum(row["instructions"] for row in returned) + 44)
        self.assertEqual(vm.COUNTERS["blocks"], sum(row["blocks"] for row in returned) + 14)
        self.assertEqual(vm.COUNTERS["loads"], sum(len(row["loads"]) for row in returned))
        self.assertEqual(vm.COUNTERS["stores"], sum(len(row["stores"]) for row in returned))
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)
        self.assertEqual(set(vm.COUNTERS), {"parses", "calls", "returns", "instructions",
                                          "blocks", "internal_calls", "loads", "stores"})
        for entry in EXPORTS:
            visited = {name.split(":", 1)[1] for row in CORPUS_OBSERVATIONS if row["entry"] == entry
                       for name in row["actual_interpreter"]["block_visits"]}
            self.assertEqual(visited, set(PROGRAM[entry]["blocks"]))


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
    author = importlib.import_module("author_linux_bitmap_replace_v1")
    ref = importlib.import_module("linux_bitmap_replace_v1_reference")
    cases = importlib.import_module("linux_bitmap_replace_v1_cases")
    vm = importlib.import_module("linux_bitmap_replace_v1_text")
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
        "schema": "heptakernel.linux-bitmap-replace-v1-source-controls.v1",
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
        "alias_contract": "One complete mutable arena; four independent complete prefixes may overlap. Every full word is read before its stores; later words see earlier writes.",
        "zero_nbits_contract": "After the complete arena cap, zero low32 count succeeds without offset checks or memory access.",
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192,
        "optimized_maximum": {"instructions": 55353, "blocks": 5135, "loads": 12288, "stores": 4096},
        "admitted_expected_exceptions": {"fuel": 4, "checked_shift_mutants": 2},
        "max_captured_bytes": 16384, "max_logical_prefix_bytes": 4096, "max_bitmap_bits": 32768,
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
