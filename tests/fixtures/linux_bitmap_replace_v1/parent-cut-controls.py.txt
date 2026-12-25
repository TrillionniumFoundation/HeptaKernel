#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded bitmap_cut source controls; no compiler, native loader or guest execution."""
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
EXPORTS = ("native_linux_bitmap_cut32_v1", "native_linux_bitmap_cut64_v1")
WIDTHS = (32, 64)
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_cut_v1"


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
        if type(row) is not tuple or len(row) != 8:
            raise ValueError("complete eight-field literal shape")
        if any(type(row[index]) is not str for index in (0, 1, 7)) or row[0] not in EXPORTS:
            raise ValueError("literal text fields and known entry")
        if any(type(row[index]) is not int or not 0 <= row[index] <= MASK64
               for index in (2, 3, 4, 5, 6)):
            raise ValueError("literal exact full-width carriers")
        for index in (1, 7):
            if bytes.fromhex(row[index]).hex() != row[index]:
                raise ValueError("literal canonical whole arena")
    return rows


def make_case(label, entry, initial, packed, first, cut, nbits):
    return {"label": label, "entry": entry,
            "arguments": (bytearray(initial), packed, first, cut, nbits)}


def bit_reference(entry, original, packed, raw_first, raw_cut, raw_nbits):
    facts = ref.layout(entry, len(original), packed, raw_first, raw_cut, raw_nbits)
    if not facts["admitted"]:
        return EINVAL, original, original, original
    src, dst, n = facts["source_offset"], facts["destination_offset"], facts["required_bytes"]
    first_byte, rem, cut = facts["first_word_byte"], facts["first_remainder"], facts["cut"]
    copied = bytearray(original)
    copied[dst:dst + n] = original[src:src + n]
    shifted = bytearray(copied)
    for bit in range(first_byte * 8, n * 8):
        incoming = bit + cut
        value = ((original[src + incoming // 8] >> (incoming % 8)) & 1
                 if incoming < n * 8 else 0)
        at, mask = dst + bit // 8, 1 << (bit % 8)
        shifted[at] = shifted[at] | mask if value else shifted[at] & (255 ^ mask)
    result = bytearray(shifted)
    for bit in range(rem):
        value = (original[src + first_byte + bit // 8] >> (bit % 8)) & 1
        at, mask = dst + first_byte + bit // 8, 1 << (bit % 8)
        result[at] = result[at] | mask if value else result[at] & (255 ^ mask)
    return 0, bytes(result), bytes(copied), bytes(shifted)


def exact_cost(facts):
    if not facts["admitted"]:
        instructions, blocks = {
            "arena-cap": (6, 2), "nbits-cap": (17, 3), "source-offset": (19, 4),
            "destination-offset": (21, 5), "source-prefix": (36, 6),
            "destination-prefix": (38, 7), "destination-first-word": (40, 8),
            "source-keep-word": (45, 10),
        }[facts["reason"]]
        return {"instructions": instructions, "blocks": blocks, "loads": 0, "stores": 0}
    unit, n, first_byte = facts["word_bytes"], facts["required_bytes"], facts["first_word_byte"]
    rem, cut = facts["first_remainder"], facts["cut"]
    instructions = 41 + (15 + 10 * unit if rem else 0) + 4
    blocks = 9 + (3 + unit if rem else 0)
    loads, stores = unit if rem else 0, 0
    if n:
        groups, tail = divmod(n, 3)
        backward = facts["destination_offset"] > facts["source_offset"]
        instructions += 15 + 2 + (7 if backward else 3) + 14 * groups + 3 + 8 * tail + 2
        blocks += 1 + 1 + 1 + groups + 1 + tail + 1
        loads += n
        stores += n
        suffix = n - first_byte
        if suffix > 0:
            instructions += 3
            blocks += 1
            if cut:
                instructions += 6
                blocks += 1
                if cut >= 8 * suffix:
                    instructions += 3 + 4 * suffix
                    blocks += 1 + suffix
                    stores += suffix
                else:
                    off, count = cut // 8, suffix - cut // 8
                    instructions += 14 + 11 * (count - 1) + 7 + 4 * off
                    blocks += 1 + count - 1 + 1 + off
                    loads += count
                    stores += suffix
    instructions += 13 + 16 * unit
    blocks += 3 + 2 * unit
    loads += unit
    stores += unit
    return {"instructions": instructions, "blocks": blocks, "loads": loads, "stores": stores}


def expected_accesses(entry, original, packed, first, cut, nbits):
    facts = ref.layout(entry, len(original), packed, first, cut, nbits)
    status, result, copied, shifted = bit_reference(entry, original, packed, first, cut, nbits)
    if status:
        return [], []
    src, dst = facts["source_offset"], facts["destination_offset"]
    n, start, unit = facts["required_bytes"], facts["first_word_byte"], facts["word_bytes"]
    loads, stores = [], []
    if facts["first_remainder"]:
        loads.extend((entry, src + start + index, original[src + start + index])
                     for index in range(unit))
    order = range(n) if dst <= src else range(n - 1, -1, -1)
    loads.extend((entry, src + index, original[src + index]) for index in order)
    order = range(n) if dst <= src else range(n - 1, -1, -1)
    stores.extend((dst + index, original[src + index]) for index in order)
    suffix = n - start
    if suffix > 0 and facts["cut"]:
        if facts["cut"] < 8 * suffix:
            loads.extend((entry, dst + index, copied[dst + index])
                         for index in range(start + facts["cut"] // 8, n))
        stores.extend((dst + index, shifted[dst + index]) for index in range(start, n))
    loads.extend((entry, dst + start + index, shifted[dst + start + index])
                 for index in range(unit))
    stores.extend((dst + start + index, result[dst + start + index]) for index in range(unit))
    return loads, stores


def record_case(case, *, program=None, offset=0, trace=False, fuel=None):
    if type(offset) is not int or not 0 <= offset <= 7 or type(trace) is not bool:
        raise ValueError("exact bounded offset and trace flag")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete source case")
    label, entry, arguments = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(arguments) is not tuple or len(arguments) != 5:
        raise ValueError("five supplied arguments, six physical words")
    initial, packed, first, cut, nbits = arguments
    if type(initial) is not bytearray:
        raise TypeError("independent exact mutable arena")
    if any(type(value) is not int or not 0 <= value <= MASK64
           for value in (packed, first, cut, nbits)):
        raise ValueError("exact raw u64 inputs")
    original = bytes(initial)
    prefix = 32 + offset
    root = bytearray(b"\xc7" * prefix + original + b"\x59" * 32)
    before = bytes(root)
    view = memoryview(root)[prefix:prefix + len(original)]
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry, view,
                        packed, first, cut, nbits, trace=trace, fuel=fuel)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    expected_return, expected_arena = ref.expected(entry, original, packed, first, cut, nbits)
    wanted_root = b"\xc7" * prefix + expected_arena + b"\x59" * 32
    if bytes(initial) != original:
        raise ValueError("case input modified instead of independent root")
    return {"case": label, "entry": entry, "packed_offsets": packed,
            "raw_first": first, "raw_cut": cut, "raw_nbits": nbits, "offset": offset,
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
        "case", "entry", "packed_offsets", "raw_first", "raw_cut", "raw_nbits", "offset",
        "arena_before", "arena_after", "return_u64", "exception", "expected_return_u64",
        "output_root_before", "output_root_after", "expected_output_root_after", "actual_interpreter"},
        "exact observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact case and known entry")
    fields = ("packed_offsets", "raw_first", "raw_cut", "raw_nbits")
    need(all(type(row[field]) is int and 0 <= row[field] <= MASK64 for field in fields),
         "all four exact original raw words")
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
    bit_status, bit_arena, _, _ = bit_reference(row["entry"], decoded["arena_before"], *raw)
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
    fields_actual = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max"}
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
    wanted_loads, wanted_stores = expected_accesses(row["entry"], decoded["arena_before"], *raw)
    need(loads == wanted_loads and stores == wanted_stores,
         "keep-before-copy, directional memmove, full suffix and final word access order")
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
        need(not loads and not stores and decoded["output_root_before"] == decoded["output_root_after"],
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
    for field in ("packed_offsets", "raw_first", "raw_cut", "raw_nbits"):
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
        self.assertEqual(result["counts"], {"functions": 2, "blocks": 74, "instructions": 456})
        contract = author.abi_contract()
        self.assertEqual(contract["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(contract["expected_metadata_bytes"], 672)
        self.assertEqual(tuple(item["name"] for item in contract["exports"]), EXPORTS)
        for item in contract["exports"]:
            self.assertEqual(item["parameter_codes"], [7, 1, 1, 1, 1])
            self.assertEqual(item["scalar_register_words"], 6)
            self.assertEqual(item["effect_mask"], 14)
            self.assertEqual(item["output_argument_index"], 0)
        shape = author.compiler_shape(SOURCE.encode("ascii"))
        self.assertEqual((shape["maximum_typed_parameters"], shape["maximum_physical_parameters"]), (11, 12))
        self.assertEqual(shape["maximum_block_instructions"], 15)
        self.assertEqual(shape["maximum_blocks_per_function"], 37)
        self.assertLessEqual(shape["maximum_physical_parameters"], 16)
        for function in PROGRAM.values():
            self.assertEqual(len(function["blocks"]), 37)
            self.assertEqual(function["effects"], ("read", "write", "trap"))
        self.assertEqual(vm.INSTRUCTION_FUEL, {entry: 65536 for entry in EXPORTS})
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})

    def test_02_complete_parent_inverses_and_preserved_helpers(self):
        self.assertEqual(full_inverse(self, "hia-whole-inverse.json", "parent-shift.hepta.txt",
                                      author.SOURCE), 1)
        self.assertEqual(full_inverse(self, "typed-whole-inverse.json", "parent-range-typed.py.txt",
                                      "tests/linux_bitmap_cut_v1_text.py"), 7)
        full_inverse(self, "author-whole-inverse.json", "parent-range-author.py.txt",
                     "tools/author_linux_bitmap_cut_v1.py")
        full_inverse(self, "controls-whole-inverse.json", "parent-range-controls.py.txt",
                     "tests/test_linux_bitmap_cut_v1.py")
        def functions(text):
            tree = ast.parse(text)
            return {node.name: ast.get_source_segment(text, node) for node in tree.body
                    if isinstance(node, ast.FunctionDef)}
        old_vm = (FIXTURES / "parent-range-typed.py.txt").read_text(encoding="ascii")
        new_vm = (ROOT / "tests/linux_bitmap_cut_v1_text.py").read_text(encoding="ascii")
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(functions(old_vm)[name], functions(new_vm)[name])
        anchor = "    limit = INSTRUCTION_FUEL[entry]"
        self.assertEqual(old_vm.split(anchor, 1)[1], new_vm.split(anchor, 1)[1])
        old_author = (FIXTURES / "parent-range-author.py.txt").read_text(encoding="ascii")
        new_author = (ROOT / "tools/author_linux_bitmap_cut_v1.py").read_text(encoding="ascii")
        for name in ("require", "identity", "source_paths", "derive_source", "abi_contract", "main"):
            self.assertEqual(functions(old_author)[name], functions(new_author)[name])
        old_controls = (FIXTURES / "parent-range-controls.py.txt").read_text(encoding="ascii")
        new_controls = Path(__file__).read_text(encoding="ascii")
        for name in ("identity", "snapshot", "replace_once", "scoped_replace"):
            self.assertEqual(functions(old_controls)[name], functions(new_controls)[name])

    def test_03_complete_deterministic_full_arena_corpus(self):
        counts = {entry: 0 for entry in EXPORTS}
        for case in cases.selected_cases():
            row = require_case(self, case, CORPUS_OBSERVATIONS)
            counts[row["entry"]] += 1
            self.assertEqual((row["packed_offsets"], row["raw_first"], row["raw_cut"], row["raw_nbits"]),
                             case["arguments"][1:])
            self.assertEqual(row["arena_before"], bytes(case["arguments"][0]).hex())
        self.assertEqual(len(CORPUS_OBSERVATIONS), cases.PLANNED_CASES)
        self.assertEqual(cases.PLANNED_CASES, 4544)
        self.assertEqual(counts, {entry: 2272 for entry in EXPORTS})

    def test_04_independent_literal_arenas_at_eight_offsets(self):
        for index, (entry, before, packed, first, cut, nbits, expected_return, after) in enumerate(literal_rows()):
            self.assertEqual(ref.expected(entry, bytes.fromhex(before), packed, first, cut, nbits),
                             (expected_return, bytes.fromhex(after)))
            for offset in range(8):
                case = make_case("literal/%d" % index, entry, bytes.fromhex(before),
                                 packed, first, cut, nbits)
                row = require_case(self, case, GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual((row["return_u64"], row["arena_after"]), (expected_return, after))
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_05_partial_complete_and_disjoint_alias_directions(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for displacement in (-17, -9, -1, 0, 1, 9, 17):
                for first in (0, 1, width - 1, width + 1):
                    for cut in (0, 1, width, MASK32):
                        case = cases.make_case(entry, "alias-proof/%d/%d/%d" %
                                               (displacement, first, cut),
                                               80, 24, 24 + displacement, first, cut, 2 * width + 1, 133)
                        require_case(self, case, PROPERTY_OBSERVATIONS, offset=(abs(displacement) % 8))

    def test_06_original_keep_precedes_overlapping_memmove(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            for source_offset, destination_offset in ((16, 15), (15, 16), (16, 16)):
                initial = bytearray(64)
                initial[source_offset] = 1
                initial[source_offset + 1] = 0xfe
                case = make_case("keep-before-memmove", entry, initial,
                                 ref.pack_offsets(source_offset, destination_offset), 1, 1, width + 1)
                row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
                output = bytes.fromhex(row["arena_after"])
                self.assertEqual(output[destination_offset] & 1, 1)
                actual = row["actual_interpreter"]
                unit = width // 8
                self.assertEqual([item[1] for item in actual["loads"][:unit]],
                                 list(range(source_offset, source_offset + unit)))
                self.assertEqual(actual["block_visits"][entry + ":keep_read"], unit)

    def test_07_zero_nbits_and_first_outside_copied_prefix(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for cut in (0, 1, MASK32):
                case = cases.make_case(entry, "empty-first-word", unit, unit, 0, 0, cut, 0, 179)
                row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
                self.assertEqual(row["return_u64"], 0)
                self.assertEqual(row["arena_after"], row["arena_before"])
                self.assertEqual(len(row["actual_interpreter"]["loads"]), unit)
                self.assertEqual(len(row["actual_interpreter"]["stores"]), unit)
                initial = bytearray(64)
                first_byte = 2 * unit
                initial[first_byte] = 1
                initial[3 + first_byte] = 0
                beyond = make_case("first-beyond-prefix-with-extra-word", entry, initial,
                                   ref.pack_offsets(0, 3), 2 * width + 1, cut, 1)
                after = require_case(self, beyond, PROPERTY_OBSERVATIONS)
                self.assertEqual(bytes.fromhex(after["arena_after"])[3 + first_byte] & 1, 1)
                self.assertGreaterEqual(first_byte, unit)
            missing = cases.make_case(entry, "empty-still-needs-destination-word", unit - 1,
                                      0, 0, 0, 0, 0)
            row = require_case(self, missing, PROPERTY_OBSERVATIONS)
            self.assertEqual(row["return_u64"], EINVAL)
            self.assertEqual(row["actual_interpreter"]["loads"], [])
            self.assertEqual(row["actual_interpreter"]["stores"], [])

    def test_08_three_low32_carriers_and_reversible_offset_word(self):
        for source_offset in (0, 1, 8192, MASK32):
            for destination_offset in (0, 1, 8192, MASK32):
                packed = ref.pack_offsets(source_offset, destination_offset)
                self.assertEqual(ref.unpack_offsets(packed), (source_offset, destination_offset))
        for entry, width in zip(EXPORTS, WIDTHS):
            for first, cut, nbits in ((0, 0, 0), (1, 1, 1), (width - 1, 7, width + 1),
                                      (width + 1, width, 2 * width - 1), (0, MASK32, width),
                                      (2 * width + 1, 1, 1)):
                base = cases.make_case(entry, "alias-baseline", 72, 3, 11, first, cut, nbits, 37)
                baseline = require_case(self, base, PROPERTY_OBSERVATIONS)
                for high in (1, 0x7fffffff, MASK32):
                    for fields in range(1, 8):
                        words = [first, cut, nbits]
                        for index in range(3):
                            if fields & (1 << index):
                                words[index] |= high << 32
                        alias = cases.make_case(entry, "paired-raw-alias/%d/%d" % (high, fields),
                                                72, 3, 11, *words, seed=37)
                        row = require_case(self, alias, PROPERTY_OBSERVATIONS)
                        self.assertEqual((row["return_u64"], row["arena_after"]),
                                         (baseline["return_u64"], baseline["arena_after"]))
                        self.assertEqual((row["raw_first"], row["raw_cut"], row["raw_nbits"]), tuple(words))

    def test_09_all_eight_refusal_priorities_before_access(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            rows = (
                ("arena-cap", 8193, MASK32, MASK32, MASK32, MASK32, MASK32),
                ("nbits-cap", 8192, MASK32, MASK32, 0, 0, 32769),
                ("source-offset", 8, 9, 9, 0, 0, 0),
                ("destination-offset", 8, 0, 9, 0, 0, 0),
                ("source-prefix", unit - 1, 0, 0, 0, 0, 1),
                ("destination-prefix", 2 * unit, 0, unit + 1, 0, 0, 1),
                ("destination-first-word", 2 * unit, 0, 0, 2 * width, 0, 1),
                ("source-keep-word", 3 * unit, 2 * unit, 0, width + 1, 0, 0),
            )
            for reason, length, src, dst, first, cut, nbits in rows:
                case = cases.make_case(entry, reason, length, src, dst, first, cut, nbits)
                facts = ref.layout(entry, length, *case["arguments"][1:])
                self.assertEqual(facts["reason"], reason)
                row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertEqual(row["output_root_before"], row["output_root_after"])
                self.assertEqual(row["actual_interpreter"]["loads"], [])
                self.assertEqual(row["actual_interpreter"]["stores"], [])

    def test_10_padded_tail_is_shifted_without_logical_tail_mask(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for nbits in (1, width - 1, width + 1):
                required = ((nbits + width - 1) // width) * unit
                for cut in (0, 1, 8, width, MASK32):
                    case = cases.make_case(entry, "whole-padded-tail", 2 * required + 5,
                                           0, required + 1, 0, cut, nbits, fill=255)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    actual = bytes.fromhex(row["arena_after"])[required + 1:2 * required + 1]
                    value = ((1 << (required * 8)) - 1) >> cut
                    self.assertEqual(actual, value.to_bytes(required, "little"))
                    if nbits == 1 and cut == 1:
                        self.assertGreater(int.from_bytes(actual, "little") >> nbits, 0)

    def test_11_maximum_real_overlap_within_original_fuel(self):
        maxima = {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0}
        for entry, width in zip(EXPORTS, WIDTHS):
            for src, dst, length in ((0, 1, 4097), (1, 0, 4097), (0, 4096, 8192), (4096, 0, 8192)):
                for first, cut in ((0, 0), (1, 1), (width - 1, 7), (0, MASK32)):
                    case = cases.make_case(entry, "maximum-capture/%d/%d/%d/%d" % (src, dst, first, cut),
                                           length, src, dst, first, cut, 32768, 91)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    actual = row["actual_interpreter"]
                    for field in ("instructions", "blocks"):
                        maxima[field] = max(maxima[field], actual[field])
                    maxima["loads"] = max(maxima["loads"], len(actual["loads"]))
                    maxima["stores"] = max(maxima["stores"], len(actual["stores"]))
        self.assertEqual(maxima, {"instructions": 64503, "blocks": 5509, "loads": 8208, "stores": 8200})
        self.assertEqual(author.abi_contract()["exact_cost"]["maxima"], maxima)

    def test_12_three_byte_copy_groups_tails_and_wrapped_stop(self):
        for n in range(4097):
            self.assertEqual((n * 2863311531) >> 33, n // 3)
            self.assertLess(n * 2863311531, 1 << 64)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for words in range(1, 7):
                n = words * unit
                for src, dst in ((0, 1), (1, 0), (0, 0)):
                    case = cases.make_case(entry, "copy-group-tail/%d/%d/%d" % (n, src, dst),
                                           n + 1, src, dst, 0, 0, words * width, 71)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
                    actual = row["actual_interpreter"]
                    if src == 0 and dst == 1 and n % 3 == 0:
                        states = [state["scalars"] for state in actual["block_states"]
                                  if state["block"] == entry + ":backward_tail_check"]
                        self.assertEqual(len(states), 1)
                        self.assertEqual(states[0]["backward_tail_check_sc"], MASK64)
                        self.assertEqual(states[0]["backward_tail_check_tail"], 0)
                        self.assertNotIn(entry + ":backward_tail", actual["block_visits"])
                        self.assertTrue(all(0 <= item[1] < n + 1 for item in actual["loads"]))

    def test_13_exact_input_types_and_four_recorded_fuel_exceptions(self):
        for entry, width in zip(EXPORTS, WIDTHS):
            good = (bytearray(24), ref.pack_offsets(0, 1), 1, 1, width + 1)
            for index in range(1, 5):
                for bad in (True, False, 1.0, None, -1, MASK64 + 1, "0"):
                    args = list(good)
                    args[index] = bad
                    before = dict(vm.COUNTERS)
                    with self.assertRaises((TypeError, ValueError)) as caught:
                        vm.run(PROGRAM, entry, *args)
                    self.assertEqual(vm.COUNTERS, before)
                    REFUSAL_OBSERVATIONS.append({"kind": "raw-carrier", "entry": entry, "index": index,
                                                 "value": bad, "error": str(caught.exception),
                                                 "counts_before": before, "counts_after": dict(vm.COUNTERS)})
            for bad in (bytes(24), memoryview(bytes(24)), memoryview(bytearray(48))[::2]):
                before = dict(vm.COUNTERS)
                with self.assertRaises((TypeError, ValueError)) as caught:
                    vm.run(PROGRAM, entry, bad, *good[1:])
                self.assertEqual(vm.COUNTERS, before)
                REFUSAL_OBSERVATIONS.append({"kind": "arena-carrier", "entry": entry,
                                             "python_type": type(bad).__name__, "error": str(caught.exception)})
            for fuel in (False, 0, 65537, 1.5):
                before = dict(vm.COUNTERS)
                with self.assertRaises(ValueError) as caught:
                    vm.run(PROGRAM, entry, *good, fuel=fuel)
                self.assertEqual(vm.COUNTERS, before)
                REFUSAL_OBSERVATIONS.append({"kind": "fuel-admission", "entry": entry,
                                             "value": fuel, "error": str(caught.exception)})
            facts = ref.layout(entry, len(good[0]), *good[1:])
            for limit in (1, exact_cost(facts)["instructions"] - 1):
                case = make_case("one-short-or-first-instruction-fuel", entry, bytes(good[0]), *good[1:])
                before = dict(vm.COUNTERS)
                row = record_case(case, fuel=limit)
                after = dict(vm.COUNTERS)
                self.assertEqual(row["exception"]["type"], "ValueError")
                self.assertIn("transitive instruction fuel", row["exception"]["message"])
                self.assertEqual(after["calls"] - before["calls"], 1)
                self.assertEqual(after["returns"], before["returns"])
                self.assertEqual(bytes.fromhex(row["output_root_after"])[:32], b"\xc7" * 32)
                self.assertEqual(bytes.fromhex(row["output_root_after"])[-32:], b"\x59" * 32)
                REFUSAL_OBSERVATIONS.append({"kind": "actual-fuel-exception", "limit": limit,
                                             "counts_before": before, "counts_after": after,
                                             "observation": row})

    def test_14_twenty_eight_value_mutants_and_two_checked_shifts(self):
        data = json.loads((FIXTURES / "semantic-mutants.json").read_bytes())
        rows = data["mutants"]
        self.assertEqual(len(rows), 30)
        trapped = 0
        for item in rows:
            self.assertIs(type(item["expected_checked_shift_exception"]), bool)
            mutated = scoped_replace(SOURCE, item["entry"], item["old"], item["new"])
            program = vm.parse(mutated)
            case = mutant_case(item)
            before = dict(vm.COUNTERS)
            row = record_case(case, program=program)
            after = dict(vm.COUNTERS)
            if item["expected_checked_shift_exception"]:
                trapped += 1
                self.assertEqual(row["exception"]["type"], "ValueError")
                self.assertIn("checked shift range", row["exception"]["message"])
                self.assertEqual(after["calls"] - before["calls"], 1)
                self.assertEqual(after["returns"], before["returns"])
            else:
                self.assertIsNone(row["exception"])
                self.assertNotEqual((row["return_u64"], row["output_root_after"]),
                                    (row["expected_return_u64"], row["expected_output_root_after"]))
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
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for bit in range(2 * width):
                initial = bytearray(4 * unit + 4)
                initial[bit // 8] = 1 << (bit % 8)
                first, cut = bit % width, (bit * 7 + 1) % (2 * width + 1)
                case = make_case("single-bit/%d" % bit, entry, initial,
                                 ref.pack_offsets(0, 2 * unit + 1), first, cut, width + 1)
                row = require_case(self, case, PROPERTY_OBSERVATIONS, offset=bit % 8)
                status, result, _, _ = bit_reference(entry, bytes(initial), *case["arguments"][1:])
                self.assertEqual((row["return_u64"], row["arena_after"]), (status, result.hex()))

    def test_17_strict_observer_rejects_full_root_and_type_drift(self):
        def field(name, value):
            return lambda row: row.__setitem__(name, value)
        for entry, width in zip(EXPORTS, WIDTHS):
            base = cases.make_case(entry, "observer-baseline", 32, 0, 1, 1, 1, width + 1)
            original = require_case(self, base, PROPERTY_OBSERVATIONS, trace=True)
            changes = [("case-bool", field("case", False)),
                       ("entry-unknown", field("entry", "native_linux_bitmap_cut128_v1")),
                       ("offset-bool", field("offset", False)), ("offset-float", field("offset", 0.0)),
                       ("return-bool", field("return_u64", False)),
                       ("return-float", field("return_u64", 0.0)),
                       ("expected-return-bool", field("expected_return_u64", False)),
                       ("arena-uppercase", field("arena_before", original["arena_before"].upper())),
                       ("arena-nonhex", field("arena_before", "zz")),
                       ("arena-truncated", field("arena_after", original["arena_after"][:-2])),
                       ("root-truncated", field("output_root_after", original["output_root_after"][:-2])),
                       ("root-wrong-byte", field("output_root_after", "00" + original["output_root_after"][2:])),
                       ("exception-empty", field("exception", {})),
                       ("vm-list", field("actual_interpreter", [])),
                       ("vm-empty-dict", field("actual_interpreter", {})),
                       ("vm-bool-instructions", lambda row: row["actual_interpreter"].__setitem__("instructions", True)),
                       ("vm-float-blocks", lambda row: row["actual_interpreter"].__setitem__("blocks", float(row["actual_interpreter"]["blocks"]))),
                       ("load-bool-index", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (entry, False, row["actual_interpreter"]["loads"][0][2]))),
                       ("load-float-index", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (entry, 0.0, row["actual_interpreter"]["loads"][0][2]))),
                       ("store-bool-index", lambda row: row["actual_interpreter"]["stores"].__setitem__(0, (True, row["actual_interpreter"]["stores"][0][1]))),
                       ("store-float-index", lambda row: row["actual_interpreter"]["stores"].__setitem__(0, (1.0, row["actual_interpreter"]["stores"][0][1]))),
                       ("loads-empty-dict", lambda row: row["actual_interpreter"].__setitem__("loads", {})),
                       ("stores-empty-string", lambda row: row["actual_interpreter"].__setitem__("stores", "")),
                       ("trace-empty-dict", lambda row: row["actual_interpreter"].__setitem__("block_states", {})),
                       ("frame-bool", lambda row: row["actual_interpreter"].__setitem__("active_frames_max", True)),
                       ("extra-field", field("unexpected", 0))]
            for name in ("packed_offsets", "raw_first", "raw_cut", "raw_nbits"):
                changes.extend(((name + "/bool", field(name, True)),
                                (name + "/float", field(name, float(original[name])))))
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

    def test_19_corpus_cloning_retains_raw_words_labels_and_duplicates(self):
        first, second = list(cases.selected_cases()), list(cases.selected_cases())
        self.assertEqual(len(first), 4544)
        self.assertEqual(len(second), 4544)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 4544)
        for a, b, row in zip(first, second, CORPUS_OBSERVATIONS):
            self.assertEqual(a, b)
            self.assertIsNot(a["arguments"][0], b["arguments"][0])
            self.assertEqual((row["case"], row["entry"], row["arena_before"]),
                             (a["label"], a["entry"], bytes(a["arguments"][0]).hex()))
            self.assertEqual((row["packed_offsets"], row["raw_first"], row["raw_cut"], row["raw_nbits"]),
                             a["arguments"][1:])
        for entry in EXPORTS:
            label = entry + "/intentional-identical-duplicate"
            self.assertEqual(sum(case["label"] == label for case in first), 4)
            self.assertEqual(sum(row["case"] == label for row in CORPUS_OBSERVATIONS), 4)
        one = next(case for case in first if case["arguments"][0])
        other = second[first.index(one)]
        original = bytes(other["arguments"][0])
        one["arguments"][0][0] ^= 1
        self.assertEqual(bytes(other["arguments"][0]), original)

    def test_20_locked_linux_access_order_and_unmodified_counter_census(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(set(lock), {"schema", "repository", "commit", "selected_functions",
                                    "scope", "files", "definitions", "exact_source_notes"})
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 23)
        self.assertEqual(len(lock["definitions"]), 12)
        selected = next(row["text"] for row in lock["definitions"]
                        if row["text"].startswith("void bitmap_cut("))
        self.assertLess(selected.index("keep = src["), selected.index("memmove("))
        self.assertLess(selected.index("memmove("), selected.index("while (cut--)"))
        self.assertLess(selected.index("while (cut--)"), selected.index("dst[first / BITS_PER_LONG] &="))
        self.assertNotIn("BITMAP_LAST_WORD_MASK", selected)
        self.assertIn("partially or entirely", lock["definitions"][0]["text"])
        self.assertEqual(len(CORPUS_OBSERVATIONS), 4544)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)
        self.assertEqual(len(MUTANT_OBSERVATIONS), 30)
        self.assertEqual(len(PARSER_OBSERVATIONS), 32)
        self.assertEqual(sum(row["kind"] == "actual-fuel-exception" for row in REFUSAL_OBSERVATIONS), 4)
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], 6)
        self.assertEqual(vm.COUNTERS["internal_calls"], 0)
        self.assertGreater(vm.COUNTERS["loads"], 0)
        self.assertGreater(vm.COUNTERS["stores"], 0)
        self.assertEqual(set(vm.COUNTERS), {"parses", "calls", "returns", "instructions",
                                          "blocks", "internal_calls", "loads", "stores"})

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
    author = importlib.import_module("author_linux_bitmap_cut_v1")
    ref = importlib.import_module("linux_bitmap_cut_v1_reference")
    cases = importlib.import_module("linux_bitmap_cut_v1_cases")
    vm = importlib.import_module("linux_bitmap_cut_v1_text")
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
        "schema": "heptakernel.linux-bitmap-cut-v1-source-controls.v1",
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
        "alias_contract": "One complete mutable arena; true source/destination overlap is preserved.",
        "zero_nbits_contract": "Conditional source keep and unconditional destination first-word merge remain active.",
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192,
        "optimized_maximum": {"instructions": 64503, "blocks": 5509, "loads": 8208, "stores": 8200},
        "admitted_expected_exceptions": {"fuel": 4, "checked_shift_mutants": 2},
        "max_captured_bytes": 8192, "max_bitmap_bits": 32768,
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
