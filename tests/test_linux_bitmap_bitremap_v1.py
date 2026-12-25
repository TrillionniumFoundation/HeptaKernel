#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded bitmap_bitremap source controls; no compiler, native loader or guest execution."""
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
EXPORTS = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
WIDTHS = (32, 64)
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
FIXTURES = ROOT / "tests/fixtures/linux_bitmap_bitremap_v1"


EXPECTED_PIN_COUNT = 54
EXPECTED_SOURCE_COUNT = 65
OBSERVER_REFUSALS_PER_ENTRY = 75
EXPECTED_INVERSES = json.loads(r'''{"hia":1,"typed":13,"reference":1,"cases":1,"abi":1,"linux-lock":1,"author":5,"controls":1}''')
BLOCK_COSTS = json.loads(r'''{
  "native_linux_bitmap_bitremap32_v1": {
    "start": 3
  },
  "native_linux_bitmap_bitremap64_v1": {
    "start": 3
  },
  "bitmap_bitremap_count": {
    "start": 5,
    "bounds": 5,
    "initialize": 14,
    "fast0": 15,
    "fast1": 15,
    "fast2": 15,
    "fast3": 15,
    "fast4": 15,
    "fast5": 15,
    "fast6": 15,
    "fast7": 16,
    "remainder_gate": 2,
    "remainder": 9,
    "tail_gate": 3,
    "tail": 11,
    "finish": 1,
    "empty": 2
  },
  "bitmap_bitremap_pack": {
    "start": 16,
    "finish": 4
  },
  "bitmap_bitremap_rank": {
    "start": 2,
    "extent": 11,
    "initialize": 10,
    "target": 8,
    "test": 6,
    "prefix": 4,
    "not_set": 2,
    "invalid": 2
  },
  "bitmap_bitremap_select": {
    "start": 4,
    "group": 6,
    "extent": 5,
    "initialize": 6,
    "byte": 7,
    "advance": 4,
    "partial_guard": 5,
    "partial_bits": 5,
    "partial": 11,
    "bit_initialize": 4,
    "bit_loop": 3,
    "bit_rank": 2,
    "bit_decrement": 2,
    "bit_advance": 3,
    "position": 5,
    "invalid": 2
  },
  "bitmap_bitremap_engine": {
    "start": 4,
    "new_cap": 4,
    "normalize": 6,
    "zero_check": 3,
    "new_extent": 11,
    "summaries0": 5,
    "summaries1": 5,
    "summaries2": 5,
    "summaries3": 5,
    "weight0": 9,
    "weight1": 10,
    "rank": 4,
    "identity_test": 3,
    "weight_test": 3,
    "ordinal": 2,
    "locate0": 6,
    "locate1": 6,
    "locate2": 6,
    "locate3": 6,
    "locate4": 6,
    "locate5": 6,
    "locate6": 6,
    "locate7": 6,
    "selected": 2,
    "identity": 3,
    "negative": 3,
    "positive": 1,
    "invalid": 2
  }
}''')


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
    assignments = [node.value for node in tree.body if isinstance(node, ast.Assign) and
                   len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and
                   node.targets[0].id == "GOLDENS"]
    if len(assignments) != 1:
        raise ValueError("one complete GOLDENS assignment")
    rows = ast.literal_eval(assignments[0])
    if type(rows) is not tuple or len(rows) != 128:
        raise ValueError("128 complete two-root literal rows")
    names = set()
    for row in rows:
        if type(row) is not tuple or len(row) != 11:
            raise ValueError("eleven-field literal shape")
        if any(type(row[i]) is not str for i in (0, 1, 2, 3)) or row[0] not in EXPORTS:
            raise ValueError("exact literal names and complete captures")
        if (row[0], row[1]) in names:
            raise ValueError("unique entry/literal label")
        names.add((row[0], row[1]))
        if any(type(row[i]) is not int or not 0 <= row[i] <= MASK64 for i in (4, 5, 6)):
            raise ValueError("all literal original scalar words")
        if type(row[7]) is not bool or (row[8] is not None and type(row[8]) is not str):
            raise ValueError("separate admitted identity and errno")
        if any(type(row[i]) is not int or not 0 <= row[i] <= (1 << 29) for i in (9, 10)):
            raise ValueError("complete profile word extents")
        for i in (2, 3):
            if bytes.fromhex(row[i]).hex() != row[i]:
                raise ValueError("canonical complete literal hex")
    return rows


def make_case(label, entry, old, new, raw_oldbit, raw_bits):
    return {"label": label, "entry": entry,
            "arguments": (bytes(old), bytes(new), raw_oldbit, raw_bits)}


def bit_reference(entry, old, new, raw_oldbit, raw_bits):
    if type(entry) is not str or entry not in EXPORTS or type(old) is not bytes or type(new) is not bytes:
        raise ValueError("independent complete readonly captures")
    if any(type(x) is not int or not 0 <= x <= MASK64 for x in (raw_oldbit, raw_bits)):
        raise ValueError("exact original two raw words")
    width = WIDTHS[EXPORTS.index(entry)]
    pos, count = raw_oldbit & MASK32, raw_bits & MASK32
    signed_pos = pos if pos < (1 << 31) else pos - (1 << 32)
    identity_value = signed_pos & MASK64
    if len(old) > 4096 or len(new) > 4096 or count > 32768:
        return EINVAL, old, new
    if ((count + width - 1) // width) * (width // 8) > len(new):
        return EINVAL, old, new
    # The weight precedes the old-position decision, also for w == 0.
    new_positions = [bit for bit in range(count) if (new[bit // 8] >> (bit % 8)) & 1]
    if pos >= count:
        return identity_value, old, new
    if ((pos // width) + 1) * (width // 8) > len(old):
        return EINVAL, old, new
    if not ((old[pos // 8] >> (pos % 8)) & 1):
        return identity_value, old, new
    rank = sum((old[bit // 8] >> (bit % 8)) & 1 for bit in range(pos))
    if not new_positions:
        return identity_value, old, new
    return new_positions[rank % len(new_positions)], old, new


def expected_plan(entry, old, new, raw_oldbit, raw_bits):
    """Closed-form phase visits and access order, independent of VM execution."""
    facts = ref.details(entry, old, new, raw_oldbit, raw_bits)
    width, pos, count = facts["word_bits"], facts["oldbit_low32"], facts["bits_low32"]
    unit = width // 8
    visits, loads = {}, []
    internal_calls, frames = 1, 2
    engine, counter = "bitmap_bitremap_engine", "bitmap_bitremap_count"
    ranker, packer, selector = "bitmap_bitremap_rank", "bitmap_bitremap_pack", "bitmap_bitremap_select"
    def visit(function, block, number=1):
        if number:
            key = function + ":" + block
            visits[key] = visits.get(key, 0) + number
    def finish():
        instructions = sum(number * BLOCK_COSTS[function][block]
                           for key, number in visits.items()
                           for function, block in (key.split(":", 1),))
        return {"instructions": instructions, "blocks": sum(visits.values()),
                "loads": loads, "stores": [], "block_visits": visits,
                "internal_calls": internal_calls, "active_frames_max": frames}
    def identity_path():
        visit(engine, "identity")
        visit(engine, "negative" if pos >= (1 << 31) else "positive")
        return finish()
    def count_phase(root, begin, ceiling, bits):
        visit(counter, "start")
        visit(counter, "bounds")
        stop = min(bits, ceiling * 8)
        if begin * 8 >= stop:
            visit(counter, "empty")
            return
        visit(counter, "initialize")
        whole, tail = stop // 8, stop % 8
        chunks, remaining = divmod(whole - begin, 16)
        for index in range(8):
            visit(counter, "fast" + str(index), chunks)
        visit(counter, "remainder_gate")
        visit(counter, "remainder", remaining)
        visit(counter, "tail_gate")
        visit(counter, "tail" if tail else "finish")
        data = old if root == 0 else new
        loads.extend((counter, root, at, data[at]) for at in range(begin, (stop + 7) // 8))
    visit(entry, "start")
    visit(engine, "start")
    if len(old) > 4096:
        visit(engine, "invalid")
        return finish()
    visit(engine, "new_cap")
    if len(new) > 4096:
        visit(engine, "invalid")
        return finish()
    visit(engine, "normalize")
    if count > 32768:
        visit(engine, "invalid")
        return finish()
    visit(engine, "zero_check")
    if count == 0:
        return identity_path()
    visit(engine, "new_extent")
    if ((count + width - 1) // width) * unit > len(new):
        visit(engine, "invalid")
        return finish()
    frames = 4
    for index in range(4):
        visit(engine, "summaries" + str(index))
    for pack in range(8):
        internal_calls += 1
        visit(packer, "start")
        visit(packer, "finish")
        for group in range(4):
            internal_calls += 1
            count_phase(1, pack * 512 + group * 128, pack * 512 + (group + 1) * 128, count)
    visit(engine, "weight0")
    visit(engine, "weight1")
    visit(engine, "rank")
    internal_calls += 1
    visit(ranker, "start")
    if pos >= count:
        visit(ranker, "not_set")
        visit(engine, "identity_test")
        return identity_path()
    visit(ranker, "extent")
    if ((pos // width) + 1) * unit > len(old):
        visit(ranker, "invalid")
        visit(engine, "invalid")
        return finish()
    visit(ranker, "initialize")
    visit(ranker, "target", unit)
    visit(ranker, "test")
    first = (pos // width) * unit
    loads.extend((ranker, 0, at, old[at]) for at in range(first, first + unit))
    if not ((old[pos // 8] >> (pos % 8)) & 1):
        visit(ranker, "not_set")
        visit(engine, "identity_test")
        return identity_path()
    visit(ranker, "prefix")
    internal_calls += 1
    count_phase(0, 0, 4096, pos)
    visit(engine, "identity_test")
    visit(engine, "weight_test")
    if facts["weight_new"] == 0:
        return identity_path()
    selected = facts["selected_bit"]
    if type(selected) is not int or not 0 <= selected < count:
        raise ValueError("stable weight guarantees a present ordinal")
    visit(engine, "ordinal")
    at, bit = divmod(selected, 8)
    chunk, group, begin = at // 512, (at // 128) % 4, (at // 128) * 128
    for index in range(chunk + 1):
        visit(engine, "locate" + str(index))
    visit(engine, "selected")
    internal_calls += 1
    visit(selector, "start")
    visit(selector, "group", group + 1)
    visit(selector, "extent")
    visit(selector, "initialize")
    prior, partial = at - begin, at == count // 8
    visit(selector, "byte", prior + (0 if partial else 1))
    visit(selector, "advance", prior)
    if partial:
        for block in ("partial_guard", "partial_bits", "partial"):
            visit(selector, block)
    loads.extend((selector, 1, index, new[index]) for index in range(begin, at + 1))
    visit(selector, "bit_initialize")
    lower_set = sum((new[at] >> lower) & 1 for lower in range(bit))
    visit(selector, "bit_loop", bit + 1)
    visit(selector, "bit_rank", lower_set + 1)
    visit(selector, "bit_decrement", lower_set)
    visit(selector, "bit_advance", bit)
    visit(selector, "position")
    return finish()


def record_case(case, *, program=None, offset=0, trace=False, fuel=None, alias=False, ordinal=None):
    if type(offset) is not int or not 0 <= offset <= 7 or type(trace) is not bool or type(alias) is not bool:
        raise ValueError("exact offset and trace/alias flags")
    if ordinal is not None and (type(ordinal) is not int or ordinal < 0):
        raise ValueError("original corpus ordinal")
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("complete original source case")
    label, entry, args = case["label"], case["entry"], case["arguments"]
    if type(label) is not str or type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known case label and entry")
    if type(args) is not tuple or len(args) != 4:
        raise ValueError("two readonly captures and two raw words")
    old, new, raw_oldbit, raw_bits = args
    if type(old) is not bytes or type(new) is not bytes:
        raise TypeError("complete immutable case captures")
    if any(type(x) is not int or not 0 <= x <= MASK64 for x in (raw_oldbit, raw_bits)):
        raise ValueError("exact original raw u64 carriers")
    if alias and old != new:
        raise ValueError("identical stable readonly alias captures")
    prefix = 32 + offset
    old_root = bytearray(b"\xc7" * prefix + old + b"\x59" * 32)
    new_root = old_root if alias else bytearray(b"\xc7" * prefix + new + b"\x59" * 32)
    before_old, before_new = bytes(old_root), bytes(new_root)
    old_view = memoryview(old_root)[prefix:prefix + len(old)].toreadonly()
    new_view = memoryview(new_root)[prefix:prefix + len(new)].toreadonly()
    counts_before = dict(vm.COUNTERS)
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, entry,
                        old_view, new_view, raw_oldbit, raw_bits, trace=trace, fuel=fuel)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    delta = {key: vm.COUNTERS[key] - counts_before[key] for key in counts_before}
    wanted = ref.details(entry, old, new, raw_oldbit, raw_bits)
    return {"case": label, "entry": entry, "case_ordinal": ordinal, "offset": offset,
            "readonly_alias": alias, "raw_oldbit": raw_oldbit, "raw_bits": raw_bits,
            "old_before": old.hex(), "new_before": new.hex(),
            "old_after": bytes(old_view).hex(), "new_after": bytes(new_view).hex(),
            "old_root_before": before_old.hex(), "new_root_before": before_new.hex(),
            "old_root_after": bytes(old_root).hex(), "new_root_after": bytes(new_root).hex(),
            "expected_old_root_after": (b"\xc7" * prefix + wanted["old_after"] + b"\x59" * 32).hex(),
            "expected_new_root_after": (b"\xc7" * prefix + wanted["new_after"] + b"\x59" * 32).hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "expected_return_u64": wanted["return"], "expected_admitted": wanted["admitted"],
            "expected_reason": wanted["reason"], "exception": exception,
            "actual_interpreter": actual, "counter_delta": delta}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict and set(row) == {
        "case", "entry", "case_ordinal", "offset", "readonly_alias", "raw_oldbit", "raw_bits",
        "old_before", "new_before", "old_after", "new_after",
        "old_root_before", "new_root_before", "old_root_after", "new_root_after",
        "expected_old_root_after", "expected_new_root_after", "return_u64",
        "expected_return_u64", "expected_admitted", "expected_reason",
        "exception", "actual_interpreter", "counter_delta"}, "exact two-root observation schema")
    need(type(row["case"]) is str and type(row["entry"]) is str and row["entry"] in EXPORTS,
         "exact case text and known export")
    need(row["case_ordinal"] is None or
         (type(row["case_ordinal"]) is int and row["case_ordinal"] >= 0), "exact original ordinal")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7 and
         type(row["readonly_alias"]) is bool, "exact offset and readonly alias flag")
    need(all(type(row[key]) is int and 0 <= row[key] <= MASK64
             for key in ("raw_oldbit", "raw_bits")), "both complete raw u64 carriers")
    decoded = {}
    for key in ("old_before", "new_before", "old_after", "new_after",
                "old_root_before", "new_root_before", "old_root_after", "new_root_after",
                "expected_old_root_after", "expected_new_root_after"):
        need(type(row[key]) is str, "exact full hex text")
        try:
            decoded[key] = bytes.fromhex(row[key])
        except ValueError as error:
            raise ValueError("canonical full root hex") from error
        need(decoded[key].hex() == row[key], "canonical lower-case complete hex")
    old, new = decoded["old_before"], decoded["new_before"]
    raw = row["raw_oldbit"], row["raw_bits"]
    expected = ref.details(row["entry"], old, new, *raw)
    need((expected["return"], expected["old_after"], expected["new_after"]) ==
         bit_reference(row["entry"], old, new, *raw), "whole-integer and independent per-bit result")
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int and
         row["return_u64"] == row["expected_return_u64"] == expected["return"], "exact return word")
    need(type(row["expected_admitted"]) is bool and row["expected_admitted"] is expected["admitted"] and
         (row["expected_reason"] is None or type(row["expected_reason"]) is str) and
         row["expected_reason"] == expected["reason"], "admitted identity distinguished from equal errno")
    prefix = 32 + row["offset"]
    for name, data in (("old", old), ("new", new)):
        wanted = b"\xc7" * prefix + data + b"\x59" * 32
        need(decoded[name + "_root_before"] == wanted == decoded[name + "_root_after"] ==
             decoded["expected_" + name + "_root_after"] and decoded[name + "_after"] == data ==
             expected[name + "_after"], "both whole readonly roots and every guard byte")
    need(not row["readonly_alias"] or old == new, "identical full readonly alias values")
    actual, delta = row["actual_interpreter"], row["counter_delta"]
    need(row["exception"] is None and type(actual) is dict, "original interpreter returned")
    actual_keys = {"return", "instructions", "blocks", "loads", "stores", "block_visits", "active_frames_max"}
    need(set(actual) in (actual_keys, actual_keys | {"block_states"}), "complete interpreter payload")
    plan = expected_plan(row["entry"], old, new, *raw)
    need(type(actual["return"]) is int and actual["return"] == expected["return"], "typed interpreter return")
    need(all(type(actual[key]) is int and actual[key] == plan[key]
             for key in ("instructions", "blocks", "active_frames_max")), "exact transitive cost and frames")
    need(actual["instructions"] <= 65536 and actual["blocks"] <= 8192, "unchanged shared budgets")
    visits = actual["block_visits"]
    need(type(visits) is dict and visits and all(type(key) is str and type(value) is int and value > 0
         for key, value in visits.items()) and visits == plan["block_visits"], "complete exact phase visits")
    need(sum(visits.values()) == actual["blocks"], "every block visit counted")
    need(type(actual["loads"]) is list and type(actual["stores"]) is list and actual["stores"] == [],
         "strict complete readonly access containers")
    need(all(type(item) is tuple and len(item) == 4 and type(item[0]) is str and
             all(type(value) is int for value in item[1:]) and item[1] in (0, 1) and
             0 <= item[2] < len((old, new)[item[1]]) and 0 <= item[3] <= 255
             for item in actual["loads"]), "exact function/root/offset/value load carriers")
    need(actual["loads"] == plan["loads"], "weight-new before old-target/rank before nth rescan")
    delta_keys = {"parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"}
    need(type(delta) is dict and set(delta) == delta_keys and
         all(type(value) is int and value >= 0 for value in delta.values()), "complete exact original counter delta")
    wanted_delta = {"parses": 0, "calls": 1, "returns": 1,
                    "instructions": plan["instructions"], "blocks": plan["blocks"],
                    "internal_calls": plan["internal_calls"], "loads": len(plan["loads"]), "stores": 0}
    need(delta == wanted_delta, "per-call original counters agree with all evidence")
    if "block_states" in actual:
        states = actual["block_states"]
        need(type(states) is list and len(states) == actual["blocks"], "complete optional trace")
        census = {}
        for state in states:
            need(type(state) is dict and set(state) == {"block", "scalars"} and
                 type(state["block"]) is str and state["block"] in visits and
                 type(state["scalars"]) is dict, "exact block state shape")
            function, label = state["block"].split(":", 1)
            block = PROGRAM[function]["blocks"][label]
            types = {name: typ for name, typ in block["parameters"] if typ not in ("readbuf", "mutbuf")}
            need(set(state["scalars"]) == set(types) and all(
                type(value) is int and 0 <= value <= vm.LIMITS[types[name]]
                for name, value in state["scalars"].items()), "all typed original scalar trace carriers")
            census[state["block"]] = census.get(state["block"], 0) + 1
        need(census == visits and states[0]["block"] == row["entry"] + ":start", "complete trace census and entry")


def require_case(test, case, destination, *, offset=0, trace=False, alias=False, ordinal=None):
    row = record_case(case, offset=offset, trace=trace, alias=alias, ordinal=ordinal)
    destination.append(row)
    validate_observation(row)
    test.assertIs(type(row["return_u64"]), int)
    return row


def full_inverse(test, proof_name, parent_name, current_path):
    proof = json.loads((FIXTURES / proof_name).read_bytes())
    parent = (FIXTURES / parent_name).read_text(encoding="ascii")
    current = parent
    test.assertIs(type(proof["edits"]), list)
    test.assertTrue(proof["edits"])
    for edit in proof["edits"]:
        test.assertIs(type(edit), dict)
        test.assertIn(set(edit), ({"label", "position", "old", "new"},
                                 {"label", "position", "old", "new", "count"}))
        test.assertIs(type(edit["label"]), str)
        test.assertIs(type(edit["position"]), int)
        test.assertIs(type(edit["old"]), str)
        test.assertIs(type(edit["new"]), str)
        position = edit["position"]
        test.assertTrue(0 <= position <= len(current))
        test.assertEqual(current[position:position + len(edit["old"])], edit["old"])
        if edit["old"]:
            count = edit.get("count", 1)
            test.assertIs(type(count), int)
            test.assertGreater(count, 0)
            test.assertEqual(current.count(edit["old"]), count)
        current = current[:position] + edit["new"] + current[position + len(edit["old"]):]
    candidate = (ROOT / current_path).read_text(encoding="ascii")
    test.assertEqual(current, candidate)
    for edit in reversed(proof["edits"]):
        position = edit["position"]
        test.assertEqual(current[position:position + len(edit["new"])], edit["new"])
        current = current[:position] + edit["old"] + current[position + len(edit["new"]):]
    test.assertEqual(current, parent)
    variants = [pair for pair in (("parent", "child"), ("parent", "candidate"),
                                   ("parent_identity", "candidate_identity"))
                if all(key in proof for key in pair)]
    test.assertEqual(len(variants), 1)
    keys = variants[0]
    for text, key in zip((parent, candidate), keys):
        test.assertEqual(identity(text.encode("ascii")),
                         {name: proof[key][name] for name in ("bytes", "sha256", "git_blob")})
        if "mode" in proof[key]:
            test.assertEqual(proof[key]["mode"], 0o644)
    return len(proof["edits"])


def mutant_case(row):
    words = []
    for key in ("raw_oldbit", "raw_bits"):
        text = row[key]
        if type(text) is not str or not text.isascii() or not text.isdigit():
            raise ValueError("canonical original decimal carrier")
        value = int(text)
        if str(value) != text or not 0 <= value <= MASK64:
            raise ValueError("complete raw u64 witness")
        words.append(value)
    captures = []
    for key in ("old_hex", "new_hex"):
        value = bytes.fromhex(row[key])
        if value.hex() != row[key]:
            raise ValueError("complete canonical witness capture")
        captures.append(value)
    return make_case(row["label"], row["entry"], *captures, *words)


class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_graph_and_compiler_caps(self):
        result = author.check()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"], {"functions": 7, "blocks": 73, "instructions": 456})
        self.assertEqual((len(author.PINS), len(author.source_paths())), (EXPECTED_PIN_COUNT, EXPECTED_SOURCE_COUNT))
        contract = author.abi_contract()
        self.assertEqual(contract["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(contract["expected_metadata_bytes"], 672)
        self.assertEqual(tuple(item["name"] for item in contract["exports"]), EXPORTS)
        for item in contract["exports"]:
            self.assertEqual(item["parameter_codes"], [6, 6, 1, 1])
            self.assertEqual(item["scalar_register_words"], 6)
            self.assertEqual(item["effect_mask"], 10)
            self.assertIsNone(item["output_argument_index"])
        shape = author.compiler_shape(SOURCE.encode("ascii"))
        self.assertEqual((shape["maximum_typed_parameters"], shape["maximum_physical_parameters"]), (14, 16))
        self.assertEqual((shape["maximum_block_instructions"], shape["maximum_blocks_per_function"]), (16, 28))
        self.assertEqual(set(PROGRAM), set(BLOCK_COSTS))
        for name, function in PROGRAM.items():
            self.assertEqual(function["effects"], ("read", "trap"))
            self.assertEqual({label: len(block["lines"]) for label, block in function["blocks"].items()},
                             BLOCK_COSTS[name])
        self.assertEqual(vm.INSTRUCTION_FUEL, {entry: 65536 for entry in EXPORTS})
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})

    def test_02_complete_parent_inverses_and_preserved_io_helpers(self):
        paths = {
            "hia": ("parent-pos.hepta.txt", author.SOURCE),
            "typed": ("parent-pos-typed.py.txt", "tests/linux_bitmap_bitremap_v1_text.py"),
            "reference": ("parent-pos-reference.py.txt", "tests/linux_bitmap_bitremap_v1_reference.py"),
            "cases": ("parent-pos-cases.py.txt", "tests/linux_bitmap_bitremap_v1_cases.py"),
            "abi": ("parent-pos-abi.json.txt", author.ABI),
            "linux-lock": ("parent-pos-lock.json.txt", author.LINUX_LOCK),
            "author": ("parent-pos-author.py.txt", "tools/author_linux_bitmap_bitremap_v1.py"),
            "controls": ("parent-pos-controls.py.txt", "tests/test_linux_bitmap_bitremap_v1.py"),
        }
        self.assertEqual(set(paths), set(EXPECTED_INVERSES))
        for name, (parent, current) in paths.items():
            self.assertEqual(full_inverse(self, name + "-whole-inverse.json", parent, current),
                             EXPECTED_INVERSES[name])
        def functions(text):
            return {node.name: ast.get_source_segment(text, node) for node in ast.parse(text).body
                    if isinstance(node, ast.FunctionDef)}
        old_vm = (FIXTURES / "parent-pos-typed.py.txt").read_text(encoding="ascii")
        new_vm = (ROOT / "tests/linux_bitmap_bitremap_v1_text.py").read_text(encoding="ascii")
        for name in ("require", "annotation", "parameters", "arguments", "checked_value"):
            self.assertEqual(functions(old_vm)[name], functions(new_vm)[name])
        old_author = (FIXTURES / "parent-pos-author.py.txt").read_text(encoding="ascii")
        new_author = (ROOT / "tools/author_linux_bitmap_bitremap_v1.py").read_text(encoding="ascii")
        for name in ("require", "identity", "verify_pin", "read_pin", "source_paths", "derive_source",
                     "abi_contract", "annotation", "parameters", "arguments", "main"):
            self.assertEqual(functions(old_author)[name], functions(new_author)[name])
        old_controls = (FIXTURES / "parent-pos-controls.py.txt").read_text(encoding="ascii")
        new_controls = Path(__file__).read_text(encoding="ascii")
        for name in ("identity", "snapshot", "replace_once", "scoped_replace", "streamed_identity"):
            self.assertEqual(functions(old_controls)[name], functions(new_controls)[name])

    def test_03_complete_original_corpus_including_duplicate_ordinals(self):
        for ordinal, case in enumerate(cases.selected_cases()):
            require_case(self, case, CORPUS_OBSERVATIONS, ordinal=ordinal)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 4554)
        self.assertEqual([sum(row["entry"] == entry for row in CORPUS_OBSERVATIONS)
                          for entry in EXPORTS], [2277, 2277])
        self.assertEqual([row["case_ordinal"] for row in CORPUS_OBSERVATIONS], list(range(4554)))
        self.assertEqual(sum(row["counter_delta"]["instructions"] for row in CORPUS_OBSERVATIONS), 6531909)
        self.assertEqual(sum(row["counter_delta"]["blocks"] for row in CORPUS_OBSERVATIONS), 721351)
        self.assertEqual(sum(row["counter_delta"]["loads"] for row in CORPUS_OBSERVATIONS), 600864)
        self.assertEqual(sum(row["counter_delta"]["internal_calls"] for row in CORPUS_OBSERVATIONS), 110720)

    def test_04_all_literal_fields_and_eight_complete_guard_offsets(self):
        for item in literal_rows():
            entry, label, old_hex, new_hex, pos, count, value, admitted, reason, new_extent, old_extent = item
            old, new = bytes.fromhex(old_hex), bytes.fromhex(new_hex)
            facts = ref.details(entry, old, new, pos, count)
            self.assertEqual((facts["return"], facts["admitted"], facts["reason"],
                              facts["new_required_bytes"], facts["old_target_required_bytes"]),
                             (value, admitted, reason, new_extent, old_extent))
            for offset in range(8):
                row = require_case(self, make_case(label, entry, old, new, pos, count),
                                   GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], value)
                self.assertIs(row["expected_admitted"], admitted)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_05_zero_count_and_signed_identity_are_read_free(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry in EXPORTS:
            for pos in (0, 1, 31, 2147483647, 2147483648, 4294967274, 4294967295, MASK64):
                for old, new in ((b"", b""), (b"\xff" * 8, b"\x00" * 8)):
                    row = require_case(self, make_case("zero/%d/%d" % (pos, len(old)),
                                       entry, old, new, pos, 0), PROPERTY_OBSERVATIONS)
                    low = pos & MASK32
                    self.assertEqual(row["return_u64"], (low if low < (1 << 31) else low - (1 << 32)) & MASK64)
                    self.assertTrue(row["expected_admitted"])
                    self.assertIsNone(row["expected_reason"])
                    self.assertEqual(row["actual_interpreter"]["loads"], [])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 32)

    def test_06_complete_new_weight_precedes_old_even_when_zero(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            examples = (
                ("negative", b"", b"\xff" * unit, MASK32, 1),
                ("zero-weight-short-old", b"", b"\x00" * unit, 0, 1),
                ("zero-weight-set-old", b"\xff" * 8, b"\x00" * 8, 5, 8),
                ("clear-old-target", b"\x00" * 8, b"\xff" * 8, 5, 8),
                ("mapped", b"\xff" * 8, b"\xff" * 8, 5, 8),
            )
            for label, old, new, pos, count in examples:
                row = require_case(self, make_case("phase/" + label, entry, old, new, pos, count),
                                   PROPERTY_OBSERVATIONS, trace=True)
                accesses = row["actual_interpreter"]["loads"]
                new_phase = [item for item in accesses if item[0] == "bitmap_bitremap_count" and item[1] == 1]
                self.assertEqual(new_phase, [("bitmap_bitremap_count", 1, i, new[i])
                                             for i in range((count + 7) // 8)])
                self.assertEqual(accesses[:len(new_phase)], new_phase)
                if label == "zero-weight-short-old":
                    self.assertEqual(row["expected_reason"], "old-target-extent")
                    self.assertEqual(accesses, new_phase)
                if label == "zero-weight-set-old":
                    self.assertEqual(row["return_u64"], pos)
                    prefix = [item for item in accesses if item[0] == "bitmap_bitremap_count" and item[1] == 0]
                    self.assertEqual(prefix, [("bitmap_bitremap_count", 0, 0, 255)])
                    names = [item["block"] for item in row["actual_interpreter"]["block_states"]]
                    self.assertLess(names.index("bitmap_bitremap_rank:prefix"),
                                    names.index("bitmap_bitremap_engine:weight_test"))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 10)

    def test_07_old_full_target_extent_and_prefix_exclusion(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for pos in (0, 7, 8, 31, 32, 63):
                count = pos + 1
                extent = ((pos // width) + 1) * unit
                new = b"\xff" * (((count + width - 1) // width) * unit)
                for length in (extent - 1, extent, extent + 1):
                    old = b"\xff" * length
                    row = require_case(self, make_case("old-extent/%d/%d" % (pos, length),
                                       entry, old, new, pos, count), PROPERTY_OBSERVATIONS)
                    if length < extent:
                        self.assertEqual(row["expected_reason"], "old-target-extent")
                        self.assertFalse(any(item[1] == 0 for item in row["actual_interpreter"]["loads"]))
                    else:
                        self.assertEqual(row["return_u64"], pos)
                        facts = ref.details(entry, old, new, pos, count)
                        self.assertEqual(facts["rank_old"], pos)
                        prefix = [item[2] for item in row["actual_interpreter"]["loads"]
                                  if item[0] == "bitmap_bitremap_count" and item[1] == 0]
                        self.assertEqual(prefix, list(range((pos + 7) // 8)))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 36)

    def test_08_both_full_raw_words_and_signed_low32_aliases(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry in EXPORTS:
            for pos in (5, MASK32 - 21, MASK32, 1 << 31):
                for high in (0, 1 << 32, 1 << 63, 0xffffffff00000000):
                    raw_pos, raw_count = high | pos, high | 8
                    row = require_case(self, make_case("raw-alias/%d/%d" % (pos, high),
                                       entry, b"\xff" * 8, b"\xff" * 8, raw_pos, raw_count),
                                       PROPERTY_OBSERVATIONS)
                    self.assertEqual((row["raw_oldbit"], row["raw_bits"]), (raw_pos, raw_count))
                    self.assertEqual(row["return_u64"],
                                     (pos if pos < (1 << 31) else pos - (1 << 32)) & MASK64)
            for count in (32769, 1 << 31, MASK32):
                for high in (0, 1 << 63):
                    row = require_case(self, make_case("signed-count/%d/%d" % (count, high),
                                       entry, b"\xff" * 8, b"\xff" * 8, 0, high | count),
                                       PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["expected_reason"], "bits-domain")
                    self.assertEqual(row["actual_interpreter"]["loads"], [])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 44)

    def test_09_caps_zero_extent_order_and_equal_errno_identity(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            examples = (
                (b"\x00" * 4097, b"", 0, 0, "old-capture-cap"),
                (b"", b"\x00" * 4097, 0, 0, "new-capture-cap"),
                (b"\x00" * 4097, b"\x00" * 4097, 0, MASK32, "old-capture-cap"),
                (b"", b"\x00" * 4097, 0, MASK32, "new-capture-cap"),
                (b"", b"", 0, MASK32, "bits-domain"),
                (b"", b"", MASK32, 1, "new-extent"),
                (b"\xff" * unit, b"\xff" * (unit - 1), 0, 1, "new-extent"),
                (b"\xff" * (unit - 1), b"\xff" * unit, 0, 1, "old-target-extent"),
                (b"", b"\xff" * unit, MASK32 - 21, 1, None),
            )
            for index, (old, new, pos, count, reason) in enumerate(examples):
                row = require_case(self, make_case("admission/%d" % index, entry, old, new, pos, count),
                                   PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], EINVAL)
                self.assertEqual(row["expected_reason"], reason)
                self.assertIs(row["expected_admitted"], reason is None)
                if reason not in ("old-target-extent", None):
                    self.assertEqual(row["actual_interpreter"]["loads"], [])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 18)

    def test_10_eight_offsets_and_identical_readonly_owner_aliases(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry in EXPORTS:
            shared = b"\xff" * 16
            for offset in range(8):
                for alias in (False, True):
                    row = require_case(self, make_case("readonly-alias/%d/%d" % (offset, alias),
                                       entry, shared, shared, 8, 128), PROPERTY_OBSERVATIONS,
                                       offset=offset, alias=alias, trace=offset == 7)
                    self.assertEqual(row["return_u64"], 8)
                    self.assertEqual(row["readonly_alias"], alias)
                    for name in ("old", "new"):
                        self.assertEqual(row[name + "_root_before"], row[name + "_root_after"])
                        self.assertEqual(len(bytes.fromhex(row[name + "_root_before"])), 64 + offset + 16)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 32)

    def test_11_separate_attaining_instruction_block_and_load_witnesses(self):
        proof = json.loads((FIXTURES / "static-cost-proof.json").read_bytes())
        self.assertEqual(proof["source"]["git_blob"], author.abi_contract()["source_identity"]["git_blob"])
        self.assertEqual(len(proof["attaining_metric_witnesses"]), 6)
        for witness in proof["attaining_metric_witnesses"]:
            entry = EXPORTS[WIDTHS.index(witness["word_bits"])]
            old = (((1 << witness["selected_bit"]) - 1) |
                   (1 << witness["oldbit"])).to_bytes(4096, "little")
            case = make_case("attaining/" + witness["metric"], entry, old, b"\xff" * 4096,
                             witness["oldbit"], witness["bits"])
            row = require_case(self, case, PROPERTY_OBSERVATIONS)
            actual = row["actual_interpreter"]
            self.assertEqual(row["return_u64"], witness["selected_bit"])
            self.assertEqual((actual["instructions"], actual["blocks"], len(actual["loads"])),
                             (witness["instructions"], witness["blocks"], witness["loads"]))
            maximum = proof["maxima"][str(witness["word_bits"])][witness["metric"]]["value"]
            value = len(actual["loads"]) if witness["metric"] == "loads" else actual[witness["metric"]]
            self.assertEqual(value, maximum)
        self.assertEqual(vm.INSTRUCTION_FUEL, {entry: 65536 for entry in EXPORTS})
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})

    def test_12_all_byte_popcounts_and_all_packed_summary_groups(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for value in range(256):
                product = value * 35185445863425
                self.assertLessEqual(product, MASK64)
                self.assertEqual((product & 76861433640456465) % 15,
                                 sum((value >> bit) & 1 for bit in range(8)))
                old = bytes((255, 1)) + b"\x00" * (unit - 2)
                new = bytes((value,)) + b"\x00" * (unit - 1)
                trace = value in (0, 1, 85, 128, 255)
                row = require_case(self, make_case("byte-pop/%d" % value, entry, old, new, 8, width),
                                   PROPERTY_OBSERVATIONS, trace=trace)
                if trace:
                    states = [state for state in row["actual_interpreter"]["block_states"]
                              if state["block"] == "bitmap_bitremap_engine:weight_test"]
                    self.assertEqual(len(states), 1)
                    self.assertEqual(states[0]["scalars"]["weight_test_weight"], value.bit_count())
                    self.assertEqual(states[0]["scalars"]["weight_test_n"], 8)
            for group in range(32):
                bit = group * 1024 + group % 8
                old = ((1 << 32) - 1).to_bytes(unit, "little")
                new = (1 << bit).to_bytes(4096, "little")
                row = require_case(self, make_case("packed-group/%d" % group,
                                   entry, old, new, 31, 32768), PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], bit)
                self.assertEqual(row["actual_interpreter"]["block_visits"]["bitmap_bitremap_select:group"],
                                 group % 4 + 1)
            for lane in range(4):
                for count in range(1025):
                    packed = count << (13 * lane)
                    self.assertEqual(packed % 8191, count)
            self.assertEqual(sum(1024 << (13 * lane) for lane in range(4)) % 8191, 4096)
            self.assertLess(4096, 8191)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 576)

    def test_13_exact_types_and_four_recorded_fuel_exceptions(self):
        start = len(REFUSAL_OBSERVATIONS)
        good = (b"\xff" * 8, b"\xff" * 8, 5, 8)
        for entry in EXPORTS:
            for index in (2, 3):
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
            for index in (0, 1):
                for bad in (None, "00", [0], memoryview(b"\x00" * 8)[::2],
                            memoryview(bytearray(8)).cast("H")):
                    args = list(good)
                    args[index] = bad
                    before = dict(vm.COUNTERS)
                    with self.assertRaises((TypeError, ValueError)) as caught:
                        vm.run(PROGRAM, entry, *args)
                    self.assertEqual(vm.COUNTERS, before)
                    REFUSAL_OBSERVATIONS.append({"kind": "readonly-carrier", "entry": entry, "index": index,
                                                 "python_type": type(bad).__name__, "error": str(caught.exception)})
            for fuel in (False, 0, 65537, 1.5):
                before = dict(vm.COUNTERS)
                with self.assertRaises(ValueError) as caught:
                    vm.run(PROGRAM, entry, *good, fuel=fuel)
                self.assertEqual(vm.COUNTERS, before)
                REFUSAL_OBSERVATIONS.append({"kind": "fuel-admission", "entry": entry,
                                             "value": fuel, "error": str(caught.exception)})
            for trace in (0, 1, None):
                before = dict(vm.COUNTERS)
                with self.assertRaises(ValueError) as caught:
                    vm.run(PROGRAM, entry, *good, trace=trace)
                self.assertEqual(vm.COUNTERS, before)
                REFUSAL_OBSERVATIONS.append({"kind": "trace-admission", "entry": entry,
                                             "value": trace, "error": str(caught.exception)})
            for args in ((), good[:1], good[:2], good[:3], good + (0,)):
                before = dict(vm.COUNTERS)
                with self.assertRaises(ValueError) as caught:
                    vm.run(PROGRAM, entry, *args)
                self.assertEqual(vm.COUNTERS, before)
                REFUSAL_OBSERVATIONS.append({"kind": "argument-count", "entry": entry,
                                             "arity": len(args), "error": str(caught.exception)})
            row = record_case(make_case("instruction-fuel", entry, *good), fuel=1)
            self.assertEqual(row["exception"]["type"], "ValueError")
            self.assertIn("transitive instruction fuel", row["exception"]["message"])
            self.assertEqual(row["counter_delta"],
                             {"parses": 0, "calls": 1, "returns": 0, "instructions": 2,
                              "blocks": 1, "internal_calls": 0, "loads": 0, "stores": 0})
            for name in ("old", "new"):
                self.assertEqual(row[name + "_root_before"], row[name + "_root_after"])
            REFUSAL_OBSERVATIONS.append({"kind": "actual-fuel-exception", "fuel_kind": "instruction",
                                         "observation": row})
            old_limit = vm.BLOCK_FUEL[entry]
            try:
                vm.BLOCK_FUEL[entry] = 0
                row = record_case(make_case("block-fuel", entry, *good))
            finally:
                vm.BLOCK_FUEL[entry] = old_limit
            self.assertEqual(row["exception"]["type"], "ValueError")
            self.assertIn("transitive block fuel", row["exception"]["message"])
            self.assertEqual(row["counter_delta"],
                             {"parses": 0, "calls": 1, "returns": 0, "instructions": 0,
                              "blocks": 1, "internal_calls": 0, "loads": 0, "stores": 0})
            for name in ("old", "new"):
                self.assertEqual(row[name + "_root_before"], row[name + "_root_after"])
            REFUSAL_OBSERVATIONS.append({"kind": "actual-fuel-exception", "fuel_kind": "block",
                                         "observation": row})
        for entry in ("unknown", False, None):
            before = dict(vm.COUNTERS)
            with self.assertRaises(ValueError) as caught:
                vm.run(PROGRAM, entry, *good)
            self.assertEqual(vm.COUNTERS, before)
            REFUSAL_OBSERVATIONS.append({"kind": "entry-admission", "value": entry,
                                         "error": str(caught.exception)})
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - start, 75)
        self.assertEqual(vm.BLOCK_FUEL, {entry: 8192 for entry in EXPORTS})

    def test_14_thirty_two_wrong_values_and_four_checked_exceptions(self):
        plan = json.loads((FIXTURES / "semantic-mutants.json").read_bytes())
        self.assertEqual(len(plan["mutants"]), 36)
        self.assertEqual((plan["numeric_mutants"], plan["checked_shift_mutants"],
                          plan["checked_remainder_mutants"]), (32, 2, 2))
        kinds = {"numeric": 0, "checked shift range": 0, "checked remainder divisor": 0}
        for item in plan["mutants"]:
            changed = scoped_replace(SOURCE, item["scope"], item["old"], item["new"])
            self.assertEqual(identity(changed.encode("ascii")),
                             {key: item["mutated_source"][key] for key in ("bytes", "sha256", "git_blob")})
            program = vm.parse(changed)
            case = mutant_case(item)
            row = record_case(case, program=program)
            self.assertEqual(row["expected_return_u64"], int(item["expected_return_u64"]))
            for name in ("old", "new"):
                self.assertEqual(row[name + "_root_before"], row[name + "_root_after"])
                self.assertEqual(row[name + "_before"], row[name + "_after"])
            if item["expected_exception"] is None:
                kinds["numeric"] += 1
                self.assertIsNone(row["exception"])
                self.assertIs(type(row["return_u64"]), int)
                self.assertEqual(row["return_u64"], int(item["expected_mutated_return_u64"]))
                self.assertNotEqual(row["return_u64"], row["expected_return_u64"])
                self.assertEqual((row["counter_delta"]["calls"], row["counter_delta"]["returns"]), (1, 1))
                with self.assertRaises(ValueError):
                    validate_observation(row)
            else:
                kind = item["expected_exception"]
                self.assertIn(kind, kinds)
                kinds[kind] += 1
                self.assertEqual(row["exception"]["type"], "ValueError")
                self.assertIn(kind, row["exception"]["message"])
                self.assertIsNone(row["return_u64"])
                self.assertIsNone(row["actual_interpreter"])
                for key, value in item["expected_counter_delta"].items():
                    self.assertEqual(row["counter_delta"][key], value)
                self.assertEqual(row["counter_delta"]["parses"], 0)
                self.assertEqual(row["counter_delta"]["internal_calls"],
                                 1 if kind == "checked shift range" else 41)
            MUTANT_OBSERVATIONS.append({"label": item["label"], "mutation": item,
                                        "mutated_source": identity(changed.encode("ascii")),
                                        "observation": row})
        self.assertEqual(kinds, {"numeric": 32, "checked shift range": 2, "checked remainder divisor": 2})

    def test_15_all_typed_parser_refusals_including_both_sixteen_caps(self):
        plan = json.loads((FIXTURES / "parser-refusals.json").read_bytes())
        self.assertEqual(len(plan["refusals"]), 32)
        for item in plan["refusals"]:
            changed = scoped_replace(SOURCE, item["scope"], item["old"], item["new"])
            self.assertEqual(identity(changed.encode("ascii")),
                             {key: item["mutated_source"][key] for key in ("bytes", "sha256", "git_blob")})
            before = dict(vm.COUNTERS)
            with self.assertRaises((TypeError, ValueError)) as caught:
                vm.parse(changed)
            self.assertEqual(vm.COUNTERS["calls"], before["calls"])
            self.assertEqual(vm.COUNTERS["parses"], before["parses"] + 1)
            with self.assertRaises((TypeError, ValueError)):
                author.compiler_shape(changed.encode("ascii"))
            PARSER_OBSERVATIONS.append({"label": item["label"], "mutation": item,
                                        "mutated_source": identity(changed.encode("ascii")),
                                        "exception": {"type": type(caught.exception).__name__,
                                                      "message": str(caught.exception)},
                                        "counts_before": before, "counts_after": dict(vm.COUNTERS)})
        self.assertEqual(len(PARSER_OBSERVATIONS), 32)

    def test_16_small_rank_modulo_domain_and_single_bit_selection(self):
        start = len(PROPERTY_OBSERVATIONS)
        for entry, width in zip(EXPORTS, WIDTHS):
            unit = width // 8
            for old_mask in range(16):
                for new_mask in range(16):
                    old = (old_mask | 128).to_bytes(unit, "little")
                    new = new_mask.to_bytes(unit, "little")
                    row = require_case(self, make_case("small-rank/%d/%d" % (old_mask, new_mask),
                                       entry, old, new, 7, 8), PROPERTY_OBSERVATIONS)
                    if new_mask:
                        positions = [bit for bit in range(4) if (new_mask >> bit) & 1]
                        wanted = positions[old_mask.bit_count() % len(positions)]
                    else:
                        wanted = 7
                    self.assertEqual(row["return_u64"], wanted)
            for pos in range(64):
                old = ((1 << (pos + 1)) - 1).to_bytes(8, "little")
                new = (1 << (63 - pos)).to_bytes(8, "little")
                row = require_case(self, make_case("basis-nth/%d" % pos, entry, old, new, pos, 64),
                                   PROPERTY_OBSERVATIONS)
                self.assertEqual(row["return_u64"], 63 - pos)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 640)

    def test_17_strict_observer_rejects_both_whole_roots_and_all_types(self):
        def field(name, value):
            return lambda row: row.__setitem__(name, value)
        start = len(REFUSAL_OBSERVATIONS)
        for entry in EXPORTS:
            original = require_case(self, make_case("observer-baseline", entry,
                                    b"\xff" * 16, b"\xab" * 16, 5, 128),
                                    PROPERTY_OBSERVATIONS, trace=True)
            changes = [
                ("case-bool", field("case", False)),
                ("entry-unknown", field("entry", "native_linux_bitmap_bitremap128_v1")),
                ("ordinal-bool", field("case_ordinal", True)),
                ("ordinal-float", field("case_ordinal", 0.0)),
                ("offset-bool", field("offset", False)),
                ("offset-float", field("offset", 0.0)),
                ("alias-integer", field("readonly_alias", 0)),
                ("alias-different-captures", field("readonly_alias", True)),
                ("return-bool", field("return_u64", False)),
                ("return-float", field("return_u64", float(original["return_u64"]))),
                ("expected-return-bool", field("expected_return_u64", False)),
                ("expected-return-float", field("expected_return_u64", float(original["expected_return_u64"]))),
                ("admitted-integer", field("expected_admitted", 1)),
                ("reason-empty", field("expected_reason", "")),
                ("exception-dict", field("exception", {})),
                ("vm-list", field("actual_interpreter", [])),
                ("vm-empty", field("actual_interpreter", {})),
                ("vm-return-bool", lambda row: row["actual_interpreter"].__setitem__("return", False)),
                ("vm-return-float", lambda row: row["actual_interpreter"].__setitem__("return", float(row["return_u64"]))),
                ("frame-bool", lambda row: row["actual_interpreter"].__setitem__("active_frames_max", True)),
                ("instructions-bool", lambda row: row["actual_interpreter"].__setitem__("instructions", True)),
                ("blocks-float", lambda row: row["actual_interpreter"].__setitem__("blocks", float(row["actual_interpreter"]["blocks"]))),
                ("loads-dict", lambda row: row["actual_interpreter"].__setitem__("loads", {})),
                ("stores-string", lambda row: row["actual_interpreter"].__setitem__("stores", "")),
                ("visits-list", lambda row: row["actual_interpreter"].__setitem__("block_visits", [])),
                ("visit-count-bool", lambda row: row["actual_interpreter"]["block_visits"].__setitem__(entry + ":start", True)),
                ("trace-dict", lambda row: row["actual_interpreter"].__setitem__("block_states", {})),
                ("trace-scalar-bool", lambda row: row["actual_interpreter"]["block_states"][0]["scalars"].__setitem__("start_raw_pos", False)),
                ("load-root-bool", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (row["actual_interpreter"]["loads"][0][0], True, 0, row["actual_interpreter"]["loads"][0][3]))),
                ("load-offset-float", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (row["actual_interpreter"]["loads"][0][0], 1, 0.0, row["actual_interpreter"]["loads"][0][3]))),
                ("load-value-bool", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, (row["actual_interpreter"]["loads"][0][0], 1, 0, False))),
                ("load-container-list", lambda row: row["actual_interpreter"]["loads"].__setitem__(0, list(row["actual_interpreter"]["loads"][0]))),
                ("load-order", lambda row: row["actual_interpreter"]["loads"].reverse()),
                ("delta-bool", lambda row: row["counter_delta"].__setitem__("instructions", True)),
                ("delta-extra", lambda row: row["counter_delta"].__setitem__("extra", 0)),
                ("extra-field", field("unexpected", 0)),
                ("missing-field", lambda row: row.pop("counter_delta")),
            ]
            for name in ("raw_oldbit", "raw_bits"):
                changes.extend(((name + "/bool", field(name, True)),
                                (name + "/float", field(name, float(original[name]))),
                                (name + "/negative", field(name, -1)),
                                (name + "/wide", field(name, MASK64 + 1))))
            for name in ("old_before", "new_before", "old_after", "new_after",
                         "old_root_before", "new_root_before", "old_root_after", "new_root_after",
                         "expected_old_root_after", "expected_new_root_after"):
                changes.extend(((name + "/uppercase", field(name, original[name].upper())),
                                (name + "/nonhex", field(name, "zz")),
                                (name + "/truncated", field(name, original[name][:-2]))))
            self.assertEqual(len(changes), OBSERVER_REFUSALS_PER_ENTRY)
            for label, mutate in changes:
                changed = copy.deepcopy(original)
                mutate(changed)
                with self.assertRaises(ValueError) as caught:
                    validate_observation(changed)
                REFUSAL_OBSERVATIONS.append({"kind": "strict-observer", "label": label,
                                             "entry": entry, "observation": changed,
                                             "exception": {"type": type(caught.exception).__name__,
                                                           "message": str(caught.exception)}})
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - start, 2 * OBSERVER_REFUSALS_PER_ENTRY)

    def test_18_complete_pin_hash_mode_and_exact_metadata_refusals(self):
        start = len(REFUSAL_OBSERVATIONS)
        for pin in author.PINS:
            data = (ROOT / pin["path"]).read_bytes()
            self.assertEqual(author.verify_pin(pin, data, pin["mode"]), data)
            changed = (bytes((data[0] ^ 1,)) + data[1:]) if data else b"x"
            for row, content, mode, kind in (
                (pin, changed, pin["mode"], "bytes"),
                (pin, data, pin["mode"] ^ 0o111, "mode"),
                (pin, data, True, "boolean-mode"),
                ({**pin, "bytes": True}, data, pin["mode"], "boolean-size"),
            ):
                with self.assertRaises(ValueError) as caught:
                    author.verify_pin(row, content, mode)
                REFUSAL_OBSERVATIONS.append({"kind": "pin-refusal", "path": pin["path"],
                                             "mutation": kind, "content_identity": identity(content),
                                             "error": str(caught.exception)})
        self.assertEqual(len(REFUSAL_OBSERVATIONS) - start, 4 * EXPECTED_PIN_COUNT)
        self.assertEqual(author.check()["status"], "PASS")

    def test_19_original_labels_duplicates_full_carriers_and_root_census(self):
        regenerated = list(cases.selected_cases())
        self.assertEqual(len(regenerated), 4554)
        single_state_guarded_bytes = 0
        for ordinal, (case, row) in enumerate(zip(regenerated, CORPUS_OBSERVATIONS)):
            old, new, raw_oldbit, raw_bits = case["arguments"]
            self.assertEqual((row["entry"], row["case"], row["case_ordinal"]),
                             (case["entry"], case["label"], ordinal))
            self.assertEqual((row["raw_oldbit"], row["raw_bits"]), (raw_oldbit, raw_bits))
            self.assertEqual((row["old_before"], row["new_before"]), (old.hex(), new.hex()))
            self.assertIs(type(raw_oldbit), int)
            self.assertIs(type(raw_bits), int)
            self.assertEqual(row["offset"], 0)
            single_state_guarded_bytes += 8 * (len(old) + len(new)) + 1080
        self.assertEqual(4554 * 8, 36432)
        self.assertEqual(single_state_guarded_bytes, 24935296)
        for entry in EXPORTS:
            rows = [case for case in regenerated if case["entry"] == entry]
            self.assertEqual(len(rows), 2277)
            duplicate = [case for case in rows if case["label"].endswith("intentional-identical-duplicate")]
            self.assertEqual(len(duplicate), 4)
            self.assertTrue(all(case == duplicate[0] for case in duplicate))
            self.assertTrue(any(case["arguments"][2] > MASK32 for case in rows))
            self.assertTrue(any(case["arguments"][3] > MASK32 for case in rows))
            self.assertTrue(any(len(case["arguments"][0]) > 4096 for case in rows))
            self.assertTrue(any(len(case["arguments"][1]) > 4096 for case in rows))

    def test_20_locked_linux_sequence_and_all_original_counter_contributions(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(set(lock), {"schema", "repository", "commit", "selected_functions",
                                    "scope", "files", "definitions", "exact_source_notes"})
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual((len(lock["files"]), len(lock["definitions"])), (35, 43))
        selected = next(row["text"] for row in lock["definitions"]
                        if row["upstream_path"] == "lib/bitmap.c" and row["first_line"] == 564)
        self.assertIn("int bitmap_bitremap(int oldbit", selected)
        self.assertIn("int w = bitmap_weight(new, bits);", selected)
        self.assertIn("int n = bitmap_pos_to_ord(old, oldbit, bits);", selected)
        self.assertLess(selected.index("bitmap_weight"), selected.index("bitmap_pos_to_ord"))
        self.assertLess(selected.index("bitmap_pos_to_ord"), selected.index("if (n < 0 || w == 0)"))
        self.assertIn("return oldbit;", selected)
        self.assertIn("return find_nth_bit(new, bits, n % w);", selected)
        self.assertNotIn("bitmap_ord_to_pos", selected)
        refusal_count = 75 + 2 * OBSERVER_REFUSALS_PER_ENTRY + 4 * EXPECTED_PIN_COUNT
        self.assertEqual([len(rows) for rows in (CORPUS_OBSERVATIONS, GOLDEN_OBSERVATIONS,
                          PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS, PARSER_OBSERVATIONS,
                          REFUSAL_OBSERVATIONS)], [4554, 1024, 1396, 36, 32, refusal_count])
        fuels = [row["observation"] for row in REFUSAL_OBSERVATIONS
                 if row["kind"] == "actual-fuel-exception"]
        self.assertEqual(len(fuels), 4)
        attempted = CORPUS_OBSERVATIONS + GOLDEN_OBSERVATIONS + PROPERTY_OBSERVATIONS
        attempted += [row["observation"] for row in MUTANT_OBSERVATIONS] + fuels
        returned = [row for row in attempted if row["exception"] is None]
        trapped = [row for row in attempted if row["exception"] is not None]
        self.assertEqual((len(attempted), len(returned), len(trapped)), (7014, 7006, 8))
        self.assertEqual(vm.COUNTERS["parses"], 69)
        for key in ("calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"):
            self.assertEqual(vm.COUNTERS[key], sum(row["counter_delta"][key] for row in attempted))
        self.assertEqual((vm.COUNTERS["calls"], vm.COUNTERS["returns"]), (7014, 7006))
        self.assertEqual(vm.COUNTERS["instructions"],
                         sum(row["actual_interpreter"]["instructions"] for row in returned) + 1294)
        self.assertEqual(vm.COUNTERS["blocks"],
                         sum(row["actual_interpreter"]["blocks"] for row in returned) + 268)
        self.assertEqual(vm.COUNTERS["loads"],
                         sum(len(row["actual_interpreter"]["loads"]) for row in returned) + 2)
        self.assertEqual(sum(row["counter_delta"]["internal_calls"] for row in trapped), 84)
        self.assertEqual(vm.COUNTERS["stores"], 0)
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
    author = importlib.import_module("author_linux_bitmap_bitremap_v1")
    ref = importlib.import_module("linux_bitmap_bitremap_v1_reference")
    cases = importlib.import_module("linux_bitmap_bitremap_v1_cases")
    vm = importlib.import_module("linux_bitmap_bitremap_v1_text")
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
        "schema": "heptakernel.linux-bitmap-bitremap-v1-source-controls.v1",
        "status": "PASS" if result.wasSuccessful() and before == after else "FAIL",
        "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "source_read_scope": "Declared snapshots include documentary inputs; actual functional reads require the external audit record.",
        "counts": dict(vm.COUNTERS), "observation_streams": streams,
        "literal_vectors": len(literal_rows()), "literal_fields": 11,
        "semantic_mutants": len(MUTANT_OBSERVATIONS), "parser_refusals": len(PARSER_OBSERVATIONS),
        "alignment_offsets": list(range(8)), "corpus_cases": len(CORPUS_OBSERVATIONS),
        "corpus_per_entry": {entry: sum(row["entry"] == entry for row in CORPUS_OBSERVATIONS)
                             for entry in EXPORTS},
        "corpus_alignment_offset": 0, "original_duplicate_ordinals_retained": True,
        "alias_contract": "Two complete stable readonly captures may alias; both original roots and guards are retained unchanged.",
        "zero_bits_contract": "Both capture caps and signed count domain precede zero; zero returns sign-extended oldbit with no byte reads.",
        "sequence_contract": "New weight always precedes old position and prefix rank, including when new weight is zero.",
        "raw_carriers": "Two complete original u64 words, each normalized independently to C int low32.",
        "public_exports": list(EXPORTS), "word_profiles": [32, 64],
        "instruction_fuel": 65536, "block_fuel": 8192, "maximum_active_frames": 4,
        "optimized_maximum": {
            "32": {"instructions": 64878, "blocks": 4651, "loads": 8324, "stores": 0},
            "64": {"instructions": 64910, "blocks": 4655, "loads": 8328, "stores": 0},
        },
        "maximum_scope": "Independent coordinate bounds; separate attaining witnesses are retained in the declared proof.",
        "admitted_expected_exceptions": {"fuel": 4, "checked_shift_mutants": 2, "checked_remainder_mutants": 2},
        "nonreturn_counter_contributions": {"instructions": 1294, "blocks": 268, "loads": 2, "internal_calls": 84},
        "max_captured_bytes_per_root": 4096, "readonly_roots": 2, "max_bitmap_bits": 32768,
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
