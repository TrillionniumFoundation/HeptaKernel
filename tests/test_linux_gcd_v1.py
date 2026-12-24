"""Source-only controls for two fixed Linux unsigned-word gcd value profiles."""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import re
import stat
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_linux_gcd_v1 as author
import linux_gcd_v1_reference as ref
import linux_gcd_v1_cases as cases
import linux_gcd_v1_text as vm

MASK = (1 << 64) - 1
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []
CALL_EVENTS = []
RAW = None
PROGRAM = None
ROWS = None
FACTS = None
OUTPUT = None

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def snapshot():
    rows = []
    for name in author.source_paths():
        path = ROOT / name
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or path.is_symlink() or before.st_nlink != 1:
            raise ValueError("regular single-link source")
        raw = path.read_bytes()
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns,
                before.st_mode) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                                   after.st_ctime_ns, after.st_mode):
            raise ValueError("source changed while reading")
        rows.append({"path": name, **identity(raw), "mode": stat.S_IMODE(before.st_mode)})
    return rows

def require_word_result(test, expected, actual):
    test.assertIs(type(expected), int)
    test.assertIs(type(actual), int)
    test.assertEqual(actual, expected)

def observe(test, entry, left, right, destination, label, *, program=None,
            fuel=vm.MAX_FUEL, trace=False, expect_match=True):
    """Retain every admitted raw-pair attempt and its actual return or exception."""
    target = PROGRAM if program is None else program
    expected = ref.expected(entry, left, right)
    call_id = len(CALL_EVENTS) // 2 + 1
    before_calls = vm.COUNTERS["calls"]
    CALL_EVENTS.append({"event": "attempt", "id": call_id, "label": label,
                        "entry": entry, "arguments": [left, right],
                        "argument_hex": [format(left, "016x"), format(right, "016x")],
                        "fuel": fuel, "trace": trace})
    try:
        actual = target.run(entry, left, right, fuel=fuel, trace=trace)
    except Exception as error:
        context = copy.deepcopy(target.last_context)
        CALL_EVENTS.append({"event": "raised", "id": call_id,
                            "error_type": type(error).__name__, "message": str(error),
                            "context": context})
        destination.append({"kind": "raised", "id": call_id, "label": label,
                            "entry": entry, "arguments": [left, right], "expected": expected,
                            "error_type": type(error).__name__, "message": str(error),
                            "context": context})
        test.assertEqual(vm.COUNTERS["calls"], before_calls + 1)
        raise
    context = copy.deepcopy(target.last_context)
    CALL_EVENTS.append({"event": "returned", "id": call_id, "result": actual,
                        "result_type": type(actual).__name__,
                        "instructions": context["instructions"]})
    destination.append({"kind": "returned", "id": call_id, "label": label,
                        "entry": entry, "arguments": [left, right],
                        "argument_hex": [format(left, "016x"), format(right, "016x")],
                        "expected": expected, "actual": actual,
                        "result_type": type(actual).__name__, "context": context})
    test.assertEqual(vm.COUNTERS["calls"], before_calls + 1)
    test.assertIs(type(actual), int)
    test.assertTrue(0 <= actual <= MASK)
    test.assertIs(context["returned"], True)
    test.assertEqual(context["result"], actual)
    test.assertEqual(context["raw_arguments"], (left, right))
    if expect_match:
        require_word_result(test, expected, actual)
        a, b = ref.normalize(entry, left, right)
        width = ref.BITS[entry]
        test.assertTrue(0 <= actual < (1 << width))
        if a or b:
            test.assertGreater(actual, 0)
            test.assertEqual(a % actual, 0)
            test.assertEqual(b % actual, 0)
        else:
            test.assertEqual(actual, 0)
        test.assertLessEqual(context["instructions"], 44 * width - 15)
        test.assertLessEqual(context["blocks"], 14 * width - 5)
        test.assertTrue(set(context["shift_counts"]) <= {"1"})
    return actual


def top_level_functions(text):
    tree = ast.parse(text)
    lines = text.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def semantic_mutations(entry):
    width = ref.BITS[entry]
    mask, other_mask = (1 << width) - 1, (1 << (64 if width == 32 else 32)) - 1
    return (
        ("normalize-left-add", b"normalized_left:u64 = bit.and(left,word_mask)",
         b"normalized_left:u64 = int.add.wrap(left,word_mask)", (0, 0)),
        ("normalize-right-add", b"normalized_right:u64 = bit.and(right,word_mask)",
         b"normalized_right:u64 = int.add.wrap(right,word_mask)", (0, 0)),
        ("zero-word-mask", ('word_mask:u64 = const() {"value":' + str(mask) + '}').encode(),
         b'word_mask:u64 = const() {"value":0}', (6, 9)),
        ("union-and", b"either_bits:u64 = bit.or(normalized_left,normalized_right)",
         b"either_bits:u64 = bit.and(normalized_left,normalized_right)", (0, 7)),
        ("lost-left-zero-return", b"branch left_is_zero done(either_bits)",
         b"branch left_is_zero done(initial_zero)", (0, 7)),
        ("lost-right-zero-return", b"branch right_is_zero done(nz_bits)",
         b"branch right_is_zero done(second_zero)", (7, 0)),
        ("lost-common-power", b"lowest_bit:u64 = bit.and(iso_bits,negative_bits)",
         b'lowest_bit:u64 = const() {"value":1}', (6, 10)),
        ("wrong-right-early-comparison", b"right_is_lowest:bool = compare.eq(br_b,br_r)",
         b"right_is_lowest:bool = compare.gt(br_b,br_r)", (3, 9)),
        ("wrong-left-early-comparison", b"left_is_lowest:bool = compare.eq(ar_a,ar_r)",
         b"left_is_lowest:bool = compare.gt(ar_a,ar_r)", (9, 3)),
        ("premature-equal-return", b"equal_words:bool = compare.eq(eq_a,eq_b)",
         b"equal_words:bool = compare.ge(eq_a,eq_b)", (9, 3)),
        ("bypassed-ordered-descent",
         b"branch right_is_larger subtract(or_b,or_a,or_r) subtract(or_a,or_b,or_r)",
         b"branch right_is_larger done(or_b) done(or_a)", (3, 9)),
        ("correction-or", b"corrected_half:u64 = int.add.wrap(co_half,co_b)",
         b"corrected_half:u64 = bit.or(co_half,co_b)", (21, 15)),
        ("right-shift-two", b'right_one:u64 = const() {"value":1}',
         b'right_one:u64 = const() {"value":2}', (3, 6)),
        ("final-shift-two", b'final_one:u64 = const() {"value":1}',
         b'final_one:u64 = const() {"value":2}', (21, 15)),
        ("other-word-width", ('word_mask:u64 = const() {"value":' + str(mask) + '}').encode(),
         ('word_mask:u64 = const() {"value":' + str(other_mask) + '}').encode(), (1 << 32, 0)),
        ("reversed-correction-test", b"correction_needed:bool = compare.gt(correction_bit,correction_zero)",
         b"correction_needed:bool = compare.eq(correction_bit,correction_zero)", (21, 15)),
    )


def function_text(raw, name):
    pattern = rb"(?m)^fn " + re.escape(name.encode()) + rb"\([^\n]*\)\n[\s\S]*?^end\n"
    matches = list(re.finditer(pattern, raw))
    if len(matches) != 1:
        raise ValueError("one complete named function")
    return matches[0]

def replace_in_function(raw, name, old, new):
    match = function_text(raw, name)
    body = match.group()
    if not old or old == new or body.count(old) != 1:
        raise ValueError("one nontrivial scoped mutation")
    changed = body.replace(old, new, 1)
    result = raw[:match.start()] + changed + raw[match.end():]
    if result[:match.start()] != raw[:match.start()] or result[match.start()+len(changed):] != raw[match.end():]:
        raise AssertionError("other full functions preserved")
    return result

class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global RAW, PROGRAM, ROWS, FACTS
        RAW = (ROOT / author.SOURCE_REL).read_bytes()
        PROGRAM = vm.Interpreter(RAW)
        ROWS = cases.corpus()
        tree = ast.parse((ROOT / author.LITERALS).read_text())
        assignments = [node for node in tree.body if isinstance(node, ast.Assign)]
        if (len(assignments) != 1 or len(assignments[0].targets) != 1 or
                not isinstance(assignments[0].targets[0], ast.Name) or
                assignments[0].targets[0].id != "LITERALS"):
            raise ValueError("single complete literal tuple")
        FACTS = ast.literal_eval(assignments[0].value)
        if type(FACTS) is not tuple or len(FACTS) != 112:
            raise ValueError("all 112 literal facts")

    def test_01_complete_source_pins_scalar_abi_and_function_wide_ssa(self):
        actual = author.check(ROOT)
        self.assertEqual(actual["declared_inputs"], 35)
        self.assertEqual(actual["source_counts"], {"functions": 2, "blocks": 30, "instructions": 98})
        self.assertEqual(tuple(actual["exports"]), ref.EXPORTS)
        self.assertEqual(ref.EXPORTS, vm.EXPORTS)
        self.assertEqual(ref.EXPORTS, cases.EXPORTS)
        self.assertEqual(RAW, author.render())
        self.assertEqual(len(author.PINS), 26)
        linux = [pin for pin in author.PINS if pin["repository"] == "torvalds/linux"]
        self.assertEqual(len(linux), 18)
        self.assertTrue(all(pin["commit"] == author.LINUX_COMMIT for pin in linux))
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(abi["linux_reference"], {"commit": author.LINUX_COMMIT, "lock": author.LOCK_REL})
        self.assertEqual(lock["commit"], author.LINUX_COMMIT)
        self.assertEqual([row["local_path"] for row in lock["files"]], [row["path"] for row in linux])
        self.assertEqual(abi["metadata_bytes_expected"], 32 + 320 * len(abi["exports"]))
        self.assertEqual(abi["metadata_bytes_expected"], 672)
        self.assertEqual((abi["import_count"], abi["imports"], abi["buffers"], abi["state"]), (0, [], 0, 0))
        self.assertEqual(abi["relocations_expected"], 0)
        self.assertEqual(abi["source_identity"], identity(RAW))
        self.assertIs(lock["numeric_profile_is_machine_abi"], False)
        for entry, row in zip(ref.EXPORTS, abi["exports"]):
            width = ref.BITS[entry]
            self.assertEqual(row["name"], entry)
            self.assertEqual(row["linux_name"], "gcd")
            self.assertEqual(row["parameters"], ["left:u64", "right:u64"])
            self.assertEqual(row["parameter_codes"], [1, 1])
            self.assertEqual((row["scalar_register_words"], row["result_code"], row["effect_mask"]), (2, 1, 8))
            self.assertEqual(row["result_range"], [0, (1 << width) - 1])
            self.assertIs(type(row["result_range"][1]), int)
            self.assertEqual(row["effects"], ["trap"])
            self.assertEqual(row["selected_bits"], width)
            function = PROGRAM.module["functions"][entry]
            self.assertEqual(function["parameters"], [("left", "u64"), ("right", "u64")])
            self.assertEqual(tuple(function["blocks"]), vm.BLOCKS)
            names = []
            for block in function["blocks"].values():
                names.extend(name for name, _ in block["parameters"])
                names.extend(node["name"] for node in block["ops"] if node["kind"] == "assign")
            self.assertEqual(len(names), 76)
            self.assertEqual(len(names), len(set(names)))
            self.assertEqual(names.count("left"), 1)
            self.assertEqual(names.count("right"), 1)
            self.assertEqual(function["calls"], [])
            self.assertNotIn(b"buffer.", function_text(RAW, entry).group())
        PROPERTY_OBSERVATIONS.append({"kind": "whole_source_contract", "inputs": 35,
                                      "pins": 26, "linux_files": 18, "exports": list(ref.EXPORTS),
                                      "metadata_expected_only": 672})

    def test_02_complete_raw_pair_corpus_and_divisibility(self):
        self.assertEqual(len(ROWS), 14880)
        self.assertEqual(len({row["id"] for row in ROWS}), 14880)
        counts = {entry: 0 for entry in ref.EXPORTS}
        for row in ROWS:
            self.assertEqual(set(row), {"id", "entry", "args", "output_index"})
            self.assertIs(type(row["id"]), str)
            self.assertIs(type(row["args"]), tuple)
            self.assertEqual(len(row["args"]), 2)
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK for value in row["args"]))
            self.assertIsNone(row["output_index"])
            observe(self, row["entry"], *row["args"], CORPUS_OBSERVATIONS, row["id"])
            counts[row["entry"]] += 1
        self.assertEqual(counts, {ref.EXPORTS[0]: 7216, ref.EXPORTS[1]: 7664})
        self.assertEqual(counts, cases.EXPECTED_COUNTS)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 14880)

    def test_03_one_hundred_twelve_literal_values(self):
        self.assertEqual(len(FACTS), 112)
        for index, fact in enumerate(FACTS):
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 4)
            entry, left, right, expected = fact
            self.assertIs(type(entry), str)
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK
                                for value in (left, right, expected)))
            self.assertEqual(ref.expected(entry, left, right), expected)
            actual = observe(self, entry, left, right, GOLDEN_OBSERVATIONS,
                             "literal/" + str(index), trace=True)
            require_word_result(self, expected, actual)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 112)

    def test_04_recorded_loop_invariants_and_exact_path_costs(self):
        selected = [row for row in ROWS if ":boundary:" in row["id"] or
                    (":lcg64:" in row["id"] and int(row["id"].rsplit(":", 1)[1]) < 8)]
        self.assertEqual(len(selected), 112)
        seen = set()
        for row in selected:
            entry, (raw_a, raw_b) = row["entry"], row["args"]
            expected = observe(self, entry, raw_a, raw_b, PROPERTY_OBSERVATIONS,
                               "trace/" + row["id"], trace=True)
            context = PROGRAM.last_context
            states = context["block_states"]
            a0, b0 = ref.normalize(entry, raw_a, raw_b)
            cap = (1 << ref.BITS[entry]) - 1
            self.assertEqual(len(states), context["blocks"])
            self.assertEqual(states[0], ("start", (raw_a, raw_b)))
            self.assertEqual(states[-1], ("done", (expected,)))
            visits = {}
            for label, values in states:
                seen.add(label)
                visits[label] = visits.get(label, 0) + 1
                self.assertIs(type(values), tuple)
                self.assertTrue(all(type(value) is int and 0 <= value <= MASK for value in values))
                if label == "start":
                    continue
                self.assertTrue(all(value <= cap for value in values))
                if label == "done":
                    self.assertEqual(values, (expected,))
                    continue
                a, b, third = values
                if label == "nonzero_left":
                    self.assertGreater(a, 0)
                    self.assertEqual(third, a | b)
                    continue
                if label == "isolate":
                    self.assertGreater(a, 0)
                    self.assertGreater(b, 0)
                    self.assertEqual(third, a | b)
                    continue
                r = third
                self.assertGreater(r, 0)
                self.assertEqual(r & (r - 1), 0)
                self.assertEqual(r, (a0 | b0) & -(a0 | b0))
                self.assertGreater(a, 0)
                self.assertGreater(b, 0)
                self.assertEqual(a % r, 0)
                self.assertEqual(b % r, 0)
                self.assertEqual(ref.expected(entry, a, b), expected)
                if label == "b_shift":
                    self.assertEqual(b & r, 0)
                    self.assertGreaterEqual(b, 2 * r)
                if label not in ("b_loop", "b_shift"):
                    self.assertNotEqual(b & r, 0)
                if label == "a_shift":
                    self.assertEqual(a & r, 0)
                    self.assertGreaterEqual(a, 2 * r)
                if label in ("a_ready", "equal", "order", "subtract", "correct"):
                    self.assertNotEqual(a & r, 0)
                if label == "order":
                    self.assertNotEqual(a, b)
                    self.assertNotEqual(a, r)
                    self.assertNotEqual(b, r)
                if label == "subtract":
                    self.assertGreater(a, b)
                    self.assertGreater(a - b, 0)
                if label == "correct":
                    self.assertLessEqual(a + b, cap)
                if label == "finish":
                    self.assertEqual(a % (2 * r), 0)
                    self.assertGreaterEqual(a, 2 * r)
            self.assertEqual(visits, context["block_visits"])
            shifts = visits.get("a_shift", 0) + visits.get("b_shift", 0)
            transformations = visits.get("subtract", 0)
            corrections = visits.get("correct", 0)
            self.assertEqual(context["subtractions"], transformations)
            self.assertLessEqual(corrections, transformations)
            if a0 == 0:
                instruction_count, block_count = 8, 2
            elif b0 == 0:
                instruction_count, block_count = 11, 3
            elif "a_loop" not in visits:
                instruction_count = 21 + 7 * shifts
                block_count = 6 + 2 * shifts
            else:
                ended_at_left = states[-2][0] == "a_ready"
                self.assertIn(states[-2][0], ("a_ready", "equal"))
                instruction_count = (27 if ended_at_left else 29) + 7 * shifts + 20 * transformations + 2 * corrections
                block_count = (8 if ended_at_left else 9) + 2 * shifts + 6 * transformations + corrections
            if a0 and b0:
                self.assertLessEqual(shifts + transformations, a0.bit_length() + b0.bit_length() - 2)
            self.assertEqual(context["instructions"], instruction_count)
            self.assertEqual(context["blocks"], block_count)
        self.assertEqual(seen, set(vm.BLOCKS))
        PROPERTY_OBSERVATIONS.append({"kind": "trace_invariants", "cases": len(selected),
                                      "all_blocks": sorted(seen),
                                      "instruction_bounds": [1393, 2801],
                                      "block_bounds": [443, 891]})

    def test_05_zero_high_bits_and_low32_normalization(self):
        for entry in ref.EXPORTS:
            width, cap = ref.BITS[entry], (1 << ref.BITS[entry]) - 1
            for raw in (0, 1, 2, 1 << (width - 1), cap, MASK):
                for left, right in ((0, raw), (raw, 0), (raw, raw)):
                    actual = observe(self, entry, left, right, PROPERTY_OBSERVATIONS,
                                     "zero-equal/" + entry + "/" + str((left, right)))
                    self.assertEqual(actual, raw & cap)
        low_pairs = ((0, 0), (6, 9), (1, 0xffffffff), (0xffffffff, 0xffffffff), (1 << 31, 0))
        for low_a, low_b in low_pairs:
            expected = ref.expected(ref.EXPORTS[0], low_a, low_b)
            for high_a, high_b in ((0, 0), (1, 0), (0, 1), (0xffffffff, 0x80000001)):
                left, right = (high_a << 32) | low_a, (high_b << 32) | low_b
                actual = observe(self, ref.EXPORTS[0], left, right, PROPERTY_OBSERVATIONS,
                                 "low32-alias/" + str((left, right)))
                self.assertEqual(actual, expected)
                observe(self, ref.EXPORTS[1], left, right, PROPERTY_OBSERVATIONS,
                        "full64-pair/" + str((left, right)))
        narrow = observe(self, ref.EXPORTS[0], 1 << 32, 0, PROPERTY_OBSERVATIONS, "width-separation32")
        wide = observe(self, ref.EXPORTS[1], 1 << 32, 0, PROPERTY_OBSERVATIONS, "width-separation64")
        self.assertEqual((narrow, wide), (0, 1 << 32))

    def test_06_exact_common_factors_and_coprime_neighbors(self):
        for entry in ref.EXPORTS:
            width, cap = ref.BITS[entry], (1 << ref.BITS[entry]) - 1
            for n in (1, 2, 3, 7, 15, 31, 255, 65535, (1 << (width - 1)) - 1,
                      1 << (width - 1), cap - 1):
                actual = observe(self, entry, n, n + 1, PROPERTY_OBSERVATIONS,
                                 "coprime-neighbors/" + entry + "/" + str(n))
                self.assertEqual(actual, 1)
            for divisor in (1, 2, 3, 7, cap // 7, 1 << (width - 2)):
                for left, right, factor in ((1, 1, 1), (2, 3, 1), (3, 5, 1), (6, 9, 3)):
                    if divisor * max(left, right) <= cap:
                        result = observe(self, entry, divisor * left, divisor * right,
                                         PROPERTY_OBSERVATIONS,
                                         "common-factor/" + entry + "/" + str((divisor, left, right)))
                        self.assertEqual(result, divisor * factor)

    def test_07_whole_linux_bodies_declaration_and_dispatch_context(self):
        inputs = author.read_pins(ROOT)
        definitions = author.linux_definitions(inputs)
        self.assertEqual(set(definitions), {"gcd", "binary_gcd"})
        self.assertEqual({name: row["text"] for name, row in author.EXPECTED_DEFINITIONS.items()}, definitions)
        locked = json.loads((ROOT / author.LOCK_REL).read_bytes())
        for name, body in definitions.items():
            self.assertEqual(locked["definitions"][name], {"text": body, **identity(body.encode("ascii"))})
        self.assertEqual(locked["declaration_context"],
                         {"text": author.DECLARATION_CONTEXT, **identity(author.DECLARATION_CONTEXT.encode("ascii"))})
        header = inputs[author.HEADER].decode("ascii")
        self.assertEqual(header.count("#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)"), 2)
        self.assertIn("if (!a || !b)\n\t\treturn r;", definitions["gcd"])
        self.assertIn("r &= -r;", definitions["gcd"])
        self.assertIn("if (a & r)\n\t\t\ta += b;", definitions["gcd"])
        self.assertIn("return binary_gcd(a, b);", definitions["gcd"])
        self.assertIn("DECLARE_STATIC_KEY_TRUE(efficient_ffs_key);", author.DECLARATION_CONTEXT)
        self.assertFalse(locked["numeric_profile_is_machine_abi"])
        PROPERTY_OBSERVATIONS.append({"kind": "complete_linux_value_context",
                                      "definitions": {name: identity(body.encode()) for name, body in definitions.items()},
                                      "selected_profile": "unsigned-long fallback values",
                                      "static_key_executions": 0, "config_or_kernel_executions": 0})

    def test_08_symmetry_preserves_full_raw_arguments(self):
        selected = ROWS[::257]
        self.assertGreater(len(selected), 50)
        for row in selected:
            left, right = row["args"]
            first = observe(self, row["entry"], left, right, PROPERTY_OBSERVATIONS, "symmetric-a/" + row["id"])
            second = observe(self, row["entry"], right, left, PROPERTY_OBSERVATIONS, "symmetric-b/" + row["id"])
            self.assertEqual(first, second)

    def test_09_euclidean_linear_combination_property(self):
        for entry in ref.EXPORTS:
            for left in range(1, 9):
                for right in range(1, 9):
                    original = observe(self, entry, left, right, PROPERTY_OBSERVATIONS,
                                       "euclid-base/" + entry + "/" + str((left, right)))
                    for factor in (1, 2, 7):
                        changed = observe(self, entry, left + factor * right, right,
                                          PROPERTY_OBSERVATIONS,
                                          "euclid-add/" + entry + "/" + str((left, right, factor)))
                        self.assertEqual(changed, original)

    def test_10_exact_fuel_boundary_and_four_admitted_refusals(self):
        refused = 0
        for entry in ref.EXPORTS:
            for left, right, required in ((0, MASK, 8), (6, 9, 58)):
                result = observe(self, entry, left, right, PROPERTY_OBSERVATIONS,
                                 "exact-fuel/" + entry + "/" + str((left, right)), fuel=required)
                self.assertEqual(result, ref.expected(entry, left, right))
                self.assertEqual(PROGRAM.last_context["instructions"], required)
                before = dict(vm.COUNTERS)
                with self.assertRaisesRegex(ValueError, "bounded interpreter fuel"):
                    observe(self, entry, left, right, PROPERTY_OBSERVATIONS,
                            "fuel-refused/" + entry + "/" + str((left, right)), fuel=required - 1)
                context = PROGRAM.last_context
                self.assertEqual(context["instructions"], required - 1)
                self.assertIs(context["returned"], False)
                self.assertIsNone(context["result"])
                self.assertEqual(vm.COUNTERS["calls"], before["calls"] + 1)
                self.assertEqual(vm.COUNTERS["returns"], before["returns"])
                refused += 1
        self.assertEqual(refused, 4)

    def test_11_thirty_two_scoped_numeric_hia_mutants(self):
        tested = []
        for entry in ref.EXPORTS:
            width = ref.BITS[entry]
            cap = (1 << width) - 1
            wrong_results = (cap, cap, 0, 0, 0, 0, 1, 1, 1, 9, 9, 1, 1, 1,
                             (1 << 32) if width == 32 else 0, 1)
            mutations = semantic_mutations(entry)
            self.assertEqual(len(mutations), 16)
            for index, (label, old, new, args) in enumerate(mutations):
                changed = replace_in_function(RAW, entry, old, new)
                program = vm.Interpreter(changed)
                actual = observe(self, entry, *args, MUTANT_OBSERVATIONS,
                                 "semantic/" + entry + "/" + label, program=program, expect_match=False)
                self.assertNotEqual(actual, ref.expected(entry, *args))
                self.assertEqual(actual, wrong_results[index])
                MUTANT_OBSERVATIONS[-1]["changed_source"] = identity(changed)
                MUTANT_OBSERVATIONS[-1]["mutation"] = {"old": old.decode(), "new": new.decode(), "label": label}
                tested.append((entry, label))
        self.assertEqual(len(tested), len(set(tested)))
        self.assertEqual(len(tested), 32)

    def test_12_two_checked_shift_refusals_preserve_attempt_counts(self):
        for entry in ref.EXPORTS:
            changed = replace_in_function(RAW, entry,
                                          b'right_one:u64 = const() {"value":1}',
                                          b'right_one:u64 = const() {"value":64}')
            program = vm.Interpreter(changed)
            before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "checked shift"):
                observe(self, entry, 3, 6, MUTANT_OBSERVATIONS,
                        "shift-refused/" + entry, program=program, expect_match=False)
            self.assertIs(program.last_context["returned"], False)
            self.assertIsNone(program.last_context["result"])
            self.assertEqual(vm.COUNTERS["calls"], before["calls"] + 1)
            self.assertEqual(vm.COUNTERS["returns"], before["returns"])
            MUTANT_OBSERVATIONS[-1]["changed_source"] = identity(changed)

    def test_13_thirty_eight_structural_parser_refusals(self):
        entry = ref.EXPORTS[0]
        mutants = []
        def whole(label, old, new):
            if RAW.count(old) != 1 or old == new:
                raise AssertionError("one whole-source mutation: " + label)
            mutants.append((label, RAW.replace(old, new, 1)))
        def scoped(label, old, new):
            mutants.append((label, replace_in_function(RAW, entry, old, new)))
        whole("profile", b"hia-asm.v1", b"hia-asm.v2")
        old_exports = ("exports(" + ",".join(ref.EXPORTS) + ")").encode()
        whole("export-order", old_exports, ("exports(" + ",".join(reversed(ref.EXPORTS)) + ")").encode())
        whole("duplicate-export", old_exports, ("exports(" + entry + "," + entry + ")").encode())
        scoped("unknown-function", ("fn " + entry + "(").encode(), b"fn unknown(")
        scoped("return-type", b"-> (u64)", b"-> (bool)")
        scoped("effect-obligation", b"effects(trap)", b"effects()")
        scoped("entry-label", b"entry(start)", b"entry(b_loop)")
        scoped("signature-parameter", ("fn " + entry + "(left:u64,right:u64)").encode(),
               ("fn " + entry + "(left:u64,other:u64)").encode())
        scoped("entry-parameter-type", b"block start(left:u64,right:u64)", b"block start(left:bool,right:u64)")
        scoped("duplicate-block-parameter", b"block b_loop(bl_a:u64,bl_b:u64,bl_r:u64)",
               b"block b_loop(bl_a:u64,bl_a:u64,bl_r:u64)")
        scoped("duplicate-block", b"block b_shift(", b"block b_loop(")
        scoped("function-wide-block-ssa", b"block done(done_value:u64)\n  ret(done_value)",
               b"block done(left:u64)\n  ret(left)")
        scoped("function-wide-result-ssa", b"second_zero:u64 = const()", b"word_mask:u64 = const()")
        scoped("undefined-value", b"int.sub.wrap(sub_large,sub_small)", b"int.sub.wrap(missing,sub_small)")
        scoped("block-external-value", b"int.sub.wrap(sub_large,sub_small)", b"int.sub.wrap(normalized_left,sub_small)")
        scoped("u64-branch-condition", b"branch right_even b_shift(", b"branch bl_b b_shift(")
        scoped("successor-arity", b"nonzero_left(normalized_left,normalized_right,either_bits)",
               b"nonzero_left(normalized_left,normalized_right)")
        scoped("successor-type", b"nonzero_left(normalized_left,normalized_right,either_bits)",
               b"nonzero_left(left_is_zero,normalized_right,either_bits)")
        scoped("successor-target", b"isolate(nz_a,nz_b,nz_bits)", b"absent(nz_a,nz_b,nz_bits)")
        scoped("constant-bool", b'initial_zero:u64 = const() {"value":0}',
               b'initial_zero:u64 = const() {"value":false}')
        scoped("constant-float", b'initial_zero:u64 = const() {"value":0}',
               b'initial_zero:u64 = const() {"value":0.0}')
        scoped("constant-negative", b'initial_zero:u64 = const() {"value":0}',
               b'initial_zero:u64 = const() {"value":-1}')
        scoped("constant-overflow", b'initial_zero:u64 = const() {"value":0}',
               b'initial_zero:u64 = const() {"value":18446744073709551616}')
        scoped("duplicate-constant-key", b'initial_zero:u64 = const() {"value":0}',
               b'initial_zero:u64 = const() {"value":0,"value":0}')
        scoped("extra-constant-key", b'initial_zero:u64 = const() {"value":0}',
               b'initial_zero:u64 = const() {"value":0,"extra":0}')
        scoped("noncanonical-constant-space", b'initial_zero:u64 = const() {"value":0}',
               b'initial_zero:u64 = const() {"value": 0}')
        edge = b"  branch left_is_zero done(either_bits) nonzero_left(normalized_left,normalized_right,either_bits)\n"
        scoped("early-terminator", edge, edge + edge)
        scoped("missing-terminator", b"  ret(done_value)\n", b'  unused:u64 = const() {"value":0}\n')
        scoped("unsupported-opcode", b"normalized_left:u64 = bit.and(left,word_mask)",
               b"normalized_left:u64 = bit.xor(left,word_mask)")
        scoped("call-instruction", b"normalized_left:u64 = bit.and(left,word_mask)",
               b'normalized_left:u64 = call(left) {"callee":"unknown"}')
        mutants.append(("non-ascii", RAW.replace(b"effects(trap)", b"effects(trap\xc3\xa9)", 1)))
        mutants.append(("empty-line", RAW.replace(b"\n", b"\n\n", 1)))
        mutants.append(("carriage-return", RAW.replace(b"\n", b"\r\n", 1)))
        mutants.append(("missing-final-newline", RAW[:-1]))
        mutants.append(("incomplete-function", RAW[:-4]))
        extra = b"".join(('  extra' + str(index) + ':u64 = const() {"value":0}\n').encode()
                         for index in range(16))
        scoped("instruction-inventory", edge, extra + edge)
        mutants.append(("source-byte-bound", b"x" * 8193 + b"end\n"))
        first, second = (function_text(RAW, name).group() for name in ref.EXPORTS)
        mutants.append(("function-order", RAW[:function_text(RAW, entry).start()] + second + first))
        self.assertEqual(len(mutants), 38)
        self.assertEqual(len({name for name, _ in mutants}), 38)
        for label, changed in mutants:
            self.assertNotEqual(changed, RAW)
            before_calls = vm.COUNTERS["calls"]
            with self.assertRaises(ValueError) as refused:
                vm.Interpreter(changed)
            self.assertEqual(vm.COUNTERS["calls"], before_calls)
            PARSER_OBSERVATIONS.append({"label": label, "source": identity(changed),
                                        "error_type": type(refused.exception).__name__,
                                        "message": str(refused.exception)})
        self.assertEqual(len(PARSER_OBSERVATIONS), 38)

    def test_14_exact_python_carriers_reject_before_admission(self):
        class IntSubclass(int):
            pass
        class StrSubclass(str):
            pass
        before = dict(vm.COUNTERS)
        for entry in ref.EXPORTS:
            for value in (True, False, 0.0, 1.0, -1, 1 << 64, "0", None, IntSubclass(0)):
                for left, right in ((value, 3), (3, value)):
                    with self.assertRaises(ValueError):
                        ref.expected(entry, left, right)
                    with self.assertRaises(ValueError):
                        PROGRAM.run(entry, left, right)
        for entry in (None, 0, False, "", "gcd", StrSubclass(ref.EXPORTS[0])):
            with self.assertRaises(ValueError):
                ref.expected(entry, 0, 0)
            with self.assertRaises(ValueError):
                PROGRAM.run(entry, 0, 0)
        for fuel in (True, False, 1.0, 0, -1, 4097, "4096", None, IntSubclass(4096)):
            with self.assertRaises(ValueError):
                PROGRAM.run(ref.EXPORTS[0], 0, 0, fuel=fuel)
        for trace in (0, 1, 0.0, 1.0, "", None):
            with self.assertRaises(ValueError):
                PROGRAM.run(ref.EXPORTS[0], 0, 0, trace=trace)
        for value, kind in ((True, "u64"), (False, "u64"), (1.0, "u64"),
                            (0, "bool"), (1, "bool"), (0.0, "bool"), (None, "bool")):
            with self.assertRaises(ValueError):
                vm.Interpreter.typed(value, kind)
        self.assertEqual(vm.COUNTERS, before)
        self.assertEqual(ref.raw_word(0), 0)
        self.assertEqual(ref.raw_word(MASK), MASK)
        self.assertIs(vm.Interpreter.typed(True, "bool"), True)
        self.assertIs(vm.Interpreter.typed(False, "bool"), False)
        PROPERTY_OBSERVATIONS.append({"kind": "preflight_type_refusals", "admitted_calls": 0,
                                      "original_counters_unchanged": True})

    def test_15_independent_euclidean_remainder_oracle(self):
        source = (ROOT / "tests/linux_gcd_v1_reference.py").read_text()
        tree = ast.parse(source)
        self.assertFalse(any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in tree.body))
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == "expected")
        self.assertTrue(any(isinstance(node, ast.While) for node in ast.walk(function)))
        self.assertTrue(any(isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)
                            for node in ast.walk(function)))
        self.assertFalse(any(isinstance(node, ast.BinOp) and
                             isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.RShift, ast.LShift))
                             for node in ast.walk(function)))
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & {"gcd", "eval", "exec", "compile", "Interpreter", "float"})
        for entry in ref.EXPORTS:
            cap = (1 << ref.BITS[entry]) - 1
            self.assertEqual(ref.expected(entry, 0, 0), 0)
            self.assertEqual(ref.expected(entry, cap, cap), cap)
            self.assertEqual(ref.expected(entry, 0, MASK), cap)
        PROPERTY_OBSERVATIONS.append({"kind": "independent_division_oracle",
                                      "recurrence": "a,b = b,a % b",
                                      "source_binary_shift_body_imported": False})

    def test_16_common_power_scaling_without_wrap(self):
        seeds = ((1, 1), (3, 5), (6, 9), (7, 21), (12, 18), (21, 15))
        for entry in ref.EXPORTS:
            width, cap = ref.BITS[entry], (1 << ref.BITS[entry]) - 1
            for left, right in seeds:
                base = observe(self, entry, left, right, PROPERTY_OBSERVATIONS,
                               "scale-base/" + entry + "/" + str((left, right)))
                for shift in range(width):
                    if (max(left, right) << shift) <= cap:
                        actual = observe(self, entry, left << shift, right << shift,
                                         PROPERTY_OBSERVATIONS,
                                         "scaled/" + entry + "/" + str((left, right, shift)))
                        self.assertEqual(actual, base << shift)

    def test_17_exact_pin_and_fixed_linux_semantic_refusals(self):
        original = author.read_pins(ROOT)
        first = author.PINS[0]
        for field, value in (("bytes", first["bytes"] + 1), ("sha256", "0" * 64),
                             ("git_blob", "0" * 40), ("mode", 0o600)):
            changed = dict(first)
            changed[field] = value
            original_pins = author.PINS
            try:
                author.PINS = [changed]
                with self.assertRaises(ValueError) as refusal:
                    author.read_pins(ROOT)
            finally:
                author.PINS = original_pins
            PROPERTY_OBSERVATIONS.append({"kind": "author_pin_refusal", "field": field,
                                          "message": str(refusal.exception)})
        mutations = (
            ("zero-return", author.HEADER, b"if (!a || !b)", b"if (!a && !b)", 1),
            ("isolated-common-bit", author.HEADER, b"r &= -r;", b"r |= -r;", 1),
            ("conditional-correction", author.HEADER, b"\t\t\ta += b;", b"\t\t\ta -= b;", 1),
            ("fast-condition", author.HEADER, b"#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)",
             b"#if defined(CONFIG_CPU_NO_EFFICIENT_FFS)", 2),
            ("unsigned-word-declaration", author.DECLARATION_HEADER,
             b"unsigned long gcd(unsigned long a, unsigned long b)",
             b"unsigned long gcd(unsigned long a, unsigned int b)", 1),
            ("u32-type", "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
             b"typedef unsigned int __u32;", b"typedef unsigned short __u32;", 1),
            ("long-width", "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
             b"#define BITS_PER_LONG 64", b"#define BITS_PER_LONG 32", 1),
            ("x86-ilp32-condition", "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
             b"#if defined(__x86_64__) && !defined(__ILP32__)", b"#if defined(__x86_64__)", 1),
            ("swap-macro", "tests/linux_reference/gcd_locked/include/linux/minmax.h",
             b"#define swap(a, b)", b"#define swap(a, c)", 1),
            ("ffs-zero-exclusion", "tests/linux_reference/gcd_locked/include/asm-generic/bitops/__ffs.h",
             b"Undefined if no bit exists", b"Defined if no bit exists", 1),
            ("compiler-or-operation", author.COMPILER_FIXTURES + "generate_hia_selfhost.py.txt",
             b"@bit.or@", b"@bit.xor@", 1),
            ("checked-shift-effect", author.COMPILER_FIXTURES + "hia_selfhost_effects.py.txt",
             b'"int.shr.checked": 8', b'"int.shr.checked": 0', 1),
        )
        for label, path, old, new, count in mutations:
            self.assertEqual(original[path].count(old), count)
            altered = dict(original)
            altered[path] = original[path].replace(old, new, count)
            with self.assertRaises(ValueError) as refusal:
                author.linux_definitions(altered)
            PROPERTY_OBSERVATIONS.append({"kind": "fixed_definition_refusal", "label": label,
                                          "path": path, "original": identity(original[path]),
                                          "changed": identity(altered[path]),
                                          "message": str(refusal.exception)})
        self.assertEqual(len(mutations), 12)
        self.assertEqual(author.read_pins(ROOT), original)

    def test_18_complete_typed_parent_forward_and_inverse(self):
        parent = (ROOT / author.VM_PARENT).read_text()
        current = (ROOT / "tests/linux_gcd_v1_text.py").read_text()
        proof = json.loads((ROOT / author.VM_LINEAGE).read_bytes())
        self.assertEqual(identity(parent.encode())["git_blob"], proof["parent"]["git_blob_sha"])
        self.assertEqual(identity(current.encode())["git_blob"], proof["candidate"]["git_blob_sha"])
        self.assertEqual(len(proof["edits"]), 22)
        forward = parent
        for edit in proof["edits"]:
            position, old, new = edit["position"], edit["old"], edit["new"]
            self.assertEqual(forward.count(old), edit["count"])
            self.assertEqual(forward[position:position + len(old)], old)
            forward = forward[:position] + new + forward[position + len(old):]
        self.assertEqual(forward, current)
        restored = current
        for edit in reversed(proof["edits"]):
            position, old, new = edit["position"], edit["old"], edit["new"]
            self.assertEqual(restored[position:position + len(new)], new)
            restored = restored[:position] + old + restored[position + len(new):]
        self.assertEqual(restored, parent)
        a, b = top_level_functions(parent), top_level_functions(current)
        for name in ("parameters", "arguments"):
            self.assertEqual(a[name], b[name])
        PROPERTY_OBSERVATIONS.append({"kind": "complete_typed_parent_inverse", "edits": 22,
                                      "parent": identity(parent.encode()),
                                      "current": identity(current.encode()),
                                      "ancestor_executed": False})

    def test_19_deterministic_corpus_and_preserved_author_helpers(self):
        repeated = cases.corpus()
        self.assertEqual(repeated, ROWS)
        self.assertTrue(all(a is not b for a, b in zip(ROWS, repeated)))
        repeated[0]["id"] = "changed-independent-row"
        self.assertNotEqual(repeated[0]["id"], ROWS[0]["id"])
        self.assertEqual(len(author.source_paths()), 35)
        self.assertEqual(len(set(author.source_paths())), 35)
        parent = (ROOT / (author.FIXTURES + "author-parent.py.txt")).read_text()
        current = (ROOT / "tools/author_linux_gcd_v1.py").read_text()
        before, after = top_level_functions(parent), top_level_functions(current)
        self.assertEqual(set(before), set(after))
        unchanged = ("identity", "json_bytes", "read_pins", "render", "emit", "main")
        for name in unchanged:
            self.assertEqual(before[name], after[name])
        for entry in ref.EXPORTS:
            function = PROGRAM.module["functions"][entry]
            constants, shifts = {}, []
            for block in function["blocks"].values():
                local = {}
                for node in block["ops"]:
                    if node["kind"] != "assign":
                        continue
                    if node["op"] == "const":
                        local[node["name"]] = node["attrs"]["value"]
                        constants[node["name"]] = node["attrs"]["value"]
                    elif node["op"] == "int.shr.checked":
                        self.assertIn(node["args"][1], local)
                        shifts.append(local[node["args"][1]])
            self.assertEqual(shifts, [1, 1, 1, 1])
            self.assertEqual(constants["word_mask"], (1 << ref.BITS[entry]) - 1)
        PROPERTY_OBSERVATIONS.append({"kind": "deterministic_inputs_and_unchanged_helpers",
                                      "rows": len(ROWS), "unchanged_author_helpers": list(unchanged),
                                      "all_shift_constants": [1, 1, 1, 1], "effect_mask": 8})

    def test_20_complete_attempt_return_raise_census_and_original_counters(self):
        self.assertEqual(len(CALL_EVENTS) % 2, 0)
        attempts, returned, raised = [], [], []
        for offset in range(0, len(CALL_EVENTS), 2):
            attempt, outcome = CALL_EVENTS[offset:offset + 2]
            self.assertEqual(attempt["event"], "attempt")
            self.assertEqual(attempt["id"], offset // 2 + 1)
            self.assertEqual(outcome["id"], attempt["id"])
            self.assertIs(type(attempt["arguments"]), list)
            self.assertEqual(len(attempt["arguments"]), 2)
            self.assertTrue(all(type(word) is int and 0 <= word <= MASK for word in attempt["arguments"]))
            self.assertEqual(attempt["argument_hex"], [format(word, "016x") for word in attempt["arguments"]])
            self.assertIs(type(attempt["fuel"]), int)
            self.assertTrue(1 <= attempt["fuel"] <= vm.MAX_FUEL)
            self.assertIs(type(attempt["trace"]), bool)
            attempts.append(attempt)
            if outcome["event"] == "returned":
                self.assertIs(type(outcome["result"]), int)
                self.assertEqual(outcome["result_type"], "int")
                returned.append(outcome)
            else:
                self.assertEqual(outcome["event"], "raised")
                self.assertEqual(outcome["error_type"], "ValueError")
                raised.append(outcome)
        rows = [row for group in (CORPUS_OBSERVATIONS, GOLDEN_OBSERVATIONS,
                                  PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS)
                for row in group if row.get("kind") in ("returned", "raised")]
        self.assertEqual(len(rows), len(attempts))
        self.assertEqual(len({row["id"] for row in rows}), len(rows))
        by_id = {row["id"]: row for row in rows}
        for attempt in attempts:
            row = by_id[attempt["id"]]
            self.assertEqual(row["entry"], attempt["entry"])
            self.assertEqual(row["arguments"], attempt["arguments"])
            self.assertEqual(row["context"]["raw_arguments"], tuple(attempt["arguments"]))
        self.assertEqual(vm.COUNTERS["calls"], len(attempts))
        self.assertEqual(vm.COUNTERS["returns"], len(returned))
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], len(raised))
        self.assertEqual(len(raised), 6)
        self.assertEqual(sum("bounded interpreter fuel" in row["message"] for row in raised), 4)
        self.assertEqual(sum("checked shift" in row["message"] for row in raised), 2)
        self.assertEqual(vm.COUNTERS["steps"], sum(row["context"]["instructions"] for row in rows))
        self.assertEqual(vm.COUNTERS["blocks"], sum(row["context"]["blocks"] for row in rows))
        self.assertEqual(vm.COUNTERS["checked_shifts"],
                         sum(sum(row["context"]["shift_counts"].values()) for row in rows))
        self.assertEqual(vm.COUNTERS["parses"], 1 + 32 + 2 + 38)
        self.assertTrue(58 <= PROGRAM.stats["maximum_call_steps"] <= 2801)
        self.assertEqual((PROGRAM.stats["minimum_shift"], PROGRAM.stats["maximum_shift"]), (1, 1))
        PROPERTY_OBSERVATIONS.append({"kind": "actual_census", "calls": len(attempts),
                                      "returns": len(returned), "raised": len(raised),
                                      "counts": dict(vm.COUNTERS),
                                      "canonical_program_stats": copy.deepcopy(PROGRAM.stats)})


def main():
    global OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    OUTPUT = args.output
    if (not OUTPUT.is_absolute() or OUTPUT.resolve() != OUTPUT or
            ROOT == OUTPUT or ROOT in OUTPUT.parents or OUTPUT in ROOT.parents or OUTPUT.exists()):
        raise ValueError("fresh canonical output outside source root")
    OUTPUT.mkdir(parents=True, mode=0o700, exist_ok=False)
    before = snapshot()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    after = snapshot()
    streams = {}
    for name, rows in (("corpus", CORPUS_OBSERVATIONS), ("goldens", GOLDEN_OBSERVATIONS),
                       ("properties", PROPERTY_OBSERVATIONS), ("mutants", MUTANT_OBSERVATIONS),
                       ("parser-refusals", PARSER_OBSERVATIONS), ("call-events", CALL_EVENTS)):
        raw = b"".join((json.dumps(row, sort_keys=True) + "\n").encode() for row in rows)
        path = OUTPUT / (name + ".jsonl")
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(0o600)
        if path.read_bytes() != raw:
            raise AssertionError("complete original observation readback")
        streams[name] = {"path": str(path), "rows": len(rows), **identity(raw), "mode": 0o600}
    passed = result.wasSuccessful() and result.testsRun == 20 and before == after
    report = {
        "schema": "heptakernel.linux-gcd-v1-source-controls.v1",
        "status": "PASS" if passed else "FAIL", "tests_run": result.testsRun,
        "expected_tests": 20, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "observation_streams": streams, "counts": dict(vm.COUNTERS),
        "vm_calls_minus_returns": vm.COUNTERS["calls"] - vm.COUNTERS["returns"],
        "canonical_program_stats": copy.deepcopy(PROGRAM.stats) if PROGRAM is not None else None,
        "scope": "Actual bounded HIA text interpretation and independent Euclidean division; no machine execution.",
        "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
        "native_loads": 0, "native_calls": 0, "guest_executions": 0,
    }
    raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    path = OUTPUT / "report.json"
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    if path.read_bytes() != raw:
        raise AssertionError("original report readback")
    print(json.dumps({"status": report["status"], "tests": result.testsRun,
                      "corpus": len(CORPUS_OBSERVATIONS),
                      "calls": vm.COUNTERS["calls"], "returns": vm.COUNTERS["returns"]}, sort_keys=True))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
