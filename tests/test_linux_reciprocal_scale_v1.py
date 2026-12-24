"""Source-only controls for the exact fixed Linux reciprocal_scale scalar leaf."""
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
import author_linux_reciprocal_scale_v1 as author
import linux_reciprocal_scale_v1_reference as ref
import linux_reciprocal_scale_v1_cases as cases
import linux_reciprocal_scale_v1_text as vm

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
    """Retain every admitted call attempt and its actual return or exception."""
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
        a, b = left & ref.MASK32, right & ref.MASK32
        product = a * b
        test.assertTrue(actual * (1 << 32) <= product < (actual + 1) * (1 << 32))
        test.assertTrue(0 <= actual <= 4294967294)
        if b:
            test.assertLess(actual, b)
        else:
            test.assertEqual(actual, 0)
        test.assertEqual(context["instructions"], 7)
        test.assertEqual(context["blocks"], 1)
        test.assertEqual(context["shift_counts"], {"32": 1})
    return actual


def top_level_functions(text):
    tree = ast.parse(text)
    lines = text.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def semantic_mutations(entry):
    if entry != ref.EXPORTS[0]:
        raise ValueError("one exact leaf")
    return (
        ("normalize-left-add", "normalized_left:u64 = bit.and(left,word_mask)".encode(),
         "normalized_left:u64 = int.add.wrap(left,word_mask)".encode(), 0, 2),
        ("normalize-right-add", "normalized_right:u64 = bit.and(right,word_mask)".encode(),
         "normalized_right:u64 = int.add.wrap(right,word_mask)".encode(), 2, 0),
        ("normalize-left-or", "normalized_left:u64 = bit.and(left,word_mask)".encode(),
         "normalized_left:u64 = bit.or(left,word_mask)".encode(), 0, 2),
        ("normalize-right-or", "normalized_right:u64 = bit.and(right,word_mask)".encode(),
         "normalized_right:u64 = bit.or(right,word_mask)".encode(), 2, 0),
        ("left-unmasked", "normalized_left:u64 = bit.and(left,word_mask)".encode(),
         "normalized_left:u64 = bit.and(left,left)".encode(), 4294967296, 2),
        ("right-unmasked", "normalized_right:u64 = bit.and(right,word_mask)".encode(),
         "normalized_right:u64 = bit.and(right,right)".encode(), 2, 4294967296),
        ("zero-mask", "word_mask:u64 = const() {\"value\":4294967295}".encode(),
         "word_mask:u64 = const() {\"value\":0}".encode(), 4294967295, 4294967295),
        ("sixteen-bit-mask", "word_mask:u64 = const() {\"value\":4294967295}".encode(),
         "word_mask:u64 = const() {\"value\":65535}".encode(), 65536, 65536),
        ("signed-width-mask", "word_mask:u64 = const() {\"value\":4294967295}".encode(),
         "word_mask:u64 = const() {\"value\":2147483647}".encode(), 2147483648, 2),
        ("full-u64-mask", "word_mask:u64 = const() {\"value\":4294967295}".encode(),
         "word_mask:u64 = const() {\"value\":18446744073709551615}".encode(), 18446744073709551615, 18446744073709551615),
        ("product-add", "product:u64 = int.mul.wrap(normalized_left,normalized_right)".encode(),
         "product:u64 = int.add.wrap(normalized_left,normalized_right)".encode(), 65536, 65536),
        ("product-subtract", "product:u64 = int.mul.wrap(normalized_left,normalized_right)".encode(),
         "product:u64 = int.sub.wrap(normalized_left,normalized_right)".encode(), 65536, 65536),
        ("product-and", "product:u64 = int.mul.wrap(normalized_left,normalized_right)".encode(),
         "product:u64 = bit.and(normalized_left,normalized_right)".encode(), 65536, 65536),
        ("product-or", "product:u64 = int.mul.wrap(normalized_left,normalized_right)".encode(),
         "product:u64 = bit.or(normalized_left,normalized_right)".encode(), 65536, 65536),
        ("left-square", "product:u64 = int.mul.wrap(normalized_left,normalized_right)".encode(),
         "product:u64 = int.mul.wrap(normalized_left,normalized_left)".encode(), 65536, 1),
        ("right-square", "product:u64 = int.mul.wrap(normalized_left,normalized_right)".encode(),
         "product:u64 = int.mul.wrap(normalized_right,normalized_right)".encode(), 1, 65536),
        ("early-product-u32", "result:u64 = int.shr.checked(product,shift)".encode(),
         "low_product:u64 = bit.and(product,word_mask)\n  result:u64 = int.shr.checked(low_product,shift)".encode(), 65536, 65536),
        ("shift-thirty-one", "shift:u64 = const() {\"value\":32}".encode(),
         "shift:u64 = const() {\"value\":31}".encode(), 65536, 65536),
        ("shift-thirty-three", "shift:u64 = const() {\"value\":32}".encode(),
         "shift:u64 = const() {\"value\":33}".encode(), 65536, 65536),
        ("shift-zero", "shift:u64 = const() {\"value\":32}".encode(),
         "shift:u64 = const() {\"value\":0}".encode(), 65536, 65536),
        ("shift-sixty-three", "shift:u64 = const() {\"value\":32}".encode(),
         "shift:u64 = const() {\"value\":63}".encode(), 4294967295, 4294967295),
        ("return-left", "ret(result)".encode(),
         "ret(normalized_left)".encode(), 1, 0),
        ("return-right", "ret(result)".encode(),
         "ret(normalized_right)".encode(), 0, 1),
        ("return-product", "ret(result)".encode(),
         "ret(product)".encode(), 65536, 65536),
        ("round-up", "result:u64 = int.shr.checked(product,shift)".encode(),
         "biased_product:u64 = int.add.wrap(product,word_mask)\n  result:u64 = int.shr.checked(biased_product,shift)".encode(), 1, 1),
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
        ROWS = cases.selected_cases()
        tree = ast.parse((ROOT / author.LITERALS).read_text())
        assignments = [node for node in tree.body if isinstance(node, ast.Assign)]
        if (len(assignments) != 1 or len(assignments[0].targets) != 1 or
                not isinstance(assignments[0].targets[0], ast.Name) or
                assignments[0].targets[0].id != "LITERAL_GOLDENS"):
            raise ValueError("single complete literal tuple")
        FACTS = ast.literal_eval(assignments[0].value)
        if type(FACTS) is not tuple or len(FACTS) != 64:
            raise ValueError("all64 independent literal facts")

    def test_01_complete_source_pins_scalar_abi_and_function_wide_ssa(self):
        actual = author.check(ROOT)
        self.assertEqual(actual["declared_inputs"], 26)
        self.assertEqual(actual["source_counts"], {"functions": 1, "blocks": 1, "instructions": 7})
        self.assertEqual(tuple(actual["exports"]), ref.EXPORTS)
        self.assertEqual(ref.EXPORTS, vm.EXPORTS)
        self.assertEqual(ref.EXPORTS, cases.EXPORTS)
        self.assertEqual(RAW, author.render())
        self.assertEqual(len(author.PINS), 17)
        linux = [pin for pin in author.PINS if pin["repository"] == "torvalds/linux"]
        self.assertEqual(len(linux), 9)
        self.assertTrue(all(pin["commit"] == author.LINUX_COMMIT for pin in linux))
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(abi["linux_reference"], {"commit": author.LINUX_COMMIT, "lock": author.LOCK_REL})
        self.assertEqual(lock["commit"], author.LINUX_COMMIT)
        self.assertEqual([row["local_path"] for row in lock["files"]], [row["path"] for row in linux])
        self.assertEqual(abi["metadata_bytes_expected"], 352)
        self.assertEqual((abi["import_count"], abi["imports"], abi["buffers"], abi["state"]), (0, [], 0, 0))
        self.assertEqual(abi["relocations_expected"], 0)
        self.assertEqual(abi["source_identity"], identity(RAW))
        self.assertEqual(len(abi["exports"]), 1)
        row = abi["exports"][0]
        self.assertEqual(row["name"], ref.EXPORTS[0])
        self.assertEqual(row["parameters"], ["left:u64", "right:u64"])
        self.assertEqual(row["linux_parameter_order"], ["val", "ep_ro"])
        self.assertEqual(row["parameter_codes"], [1, 1])
        self.assertEqual((row["scalar_register_words"], row["result_code"], row["effect_mask"]), (2, 1, 8))
        self.assertEqual(row["result_range"], [0, 4294967294])
        self.assertEqual(row["effects"], ["trap"])
        function = PROGRAM.module["functions"][ref.EXPORTS[0]]
        self.assertEqual(function["parameters"], [("left", "u64"), ("right", "u64")])
        self.assertEqual(tuple(function["blocks"]), ("start",))
        block = function["blocks"]["start"]
        names = [name for name, _ in block["parameters"]]
        names += [node["name"] for node in block["ops"] if node["kind"] == "assign"]
        self.assertEqual(len(names), 8)
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(function["calls"], [])
        self.assertNotIn(b"buffer.", RAW)
        PROPERTY_OBSERVATIONS.append({"kind": "whole_source_contract", "inputs": 26,
                                      "pins": 17, "linux_files": 9, "exports": list(ref.EXPORTS),
                                      "metadata_expected_only": 352, "function_wide_ssa_names": names})

    def test_02_complete_raw_corpus_and_full_product_inequality(self):
        self.assertEqual(len(ROWS), 8097)
        self.assertEqual(len({row["label"] for row in ROWS}), 8097)
        group_counts = {}
        for row in ROWS:
            self.assertIs(type(row), dict)
            self.assertEqual(set(row), {"label", "entry", "arguments"})
            self.assertIs(type(row["arguments"]), tuple)
            self.assertEqual(len(row["arguments"]), 2)
            self.assertTrue(all(type(value) is int for value in row["arguments"]))
            observe(self, row["entry"], *row["arguments"], CORPUS_OBSERVATIONS, row["label"])
            group = row["label"].split("/")[1]
            group_counts[group] = group_counts.get(group, 0) + 1
        self.assertEqual(group_counts, {"boundary": 256, "high6-cartesian": 4096, "power": 480,
                                       "threshold": 193, "raw-pairs": 2048, "paired-alias": 1024})
        low = [row for row in CORPUS_OBSERVATIONS if "/high6-cartesian/" in row["label"]]
        self.assertEqual([row["arguments"] for row in low],
                         [[left << 26, right << 26] for left in range(64) for right in range(64)])
        self.assertEqual([row["actual"] for row in low],
                         [left * right * (1 << 20) for left in range(64) for right in range(64)])

    def test_03_sixty_four_independent_literal_facts(self):
        self.assertEqual(len({row[0] for row in FACTS}), 64)
        for fact in FACTS:
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 5)
            label, entry, left, right, literal = fact
            self.assertTrue(all(type(value) is int for value in (left, right, literal)))
            require_word_result(self, literal, ref.expected(entry, left, right))
            actual = observe(self, entry, left, right, GOLDEN_OBSERVATIONS, label)
            require_word_result(self, literal, actual)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 64)

    def test_04_one_block_constant_cost_and_full_raw_trace(self):
        for label, entry, left, right, literal in FACTS:
            result = observe(self, entry, left, right, PROPERTY_OBSERVATIONS, "trace/" + label, trace=True)
            context = PROGRAM.last_context
            self.assertEqual(context["raw_arguments"], (left, right))
            self.assertEqual(context["instructions"], 7)
            self.assertEqual(context["blocks"], 1)
            self.assertEqual(context["block_visits"], {"start": 1})
            self.assertEqual(context["block_states"], [("start", (left, right))])
            self.assertEqual(context["shift_counts"], {"32": 1})
            self.assertEqual(context["subtractions"], 0)
            self.assertEqual(result, literal)
        function = PROGRAM.module["functions"][ref.EXPORTS[0]]
        operations = function["blocks"]["start"]["ops"]
        self.assertEqual([row.get("op", row["kind"]) for row in operations],
                         ["const", "bit.and", "bit.and", "int.mul.wrap", "const", "int.shr.checked", "ret"])
        self.assertEqual(operations[0]["attrs"], {"value": 4294967295})
        self.assertEqual(operations[4]["attrs"], {"value": 32})
        self.assertEqual(operations[3]["args"], ["normalized_left", "normalized_right"])
        self.assertEqual(operations[5]["args"], ["product", "shift"])

    def test_05_threshold_neighbors_and_floor_steps(self):
        trials = cases.threshold_cases()
        self.assertEqual(len(trials), 193)
        for endpoint, level, boundary, delta, value in trials:
            actual = observe(self, ref.EXPORTS[0], value, endpoint, PROPERTY_OBSERVATIONS,
                             "threshold-proof/" + str(endpoint) + "/" + str(level) + "/" + str(delta))
            self.assertEqual(boundary, (level * (1 << 32) + endpoint - 1) // endpoint)
            if delta == 0:
                self.assertEqual(actual, level)
            elif delta == -1:
                self.assertEqual(actual, level - 1)
            else:
                self.assertIn(actual, (level, level + 1))
            self.assertTrue(actual * (1 << 32) <= value * endpoint < (actual + 1) * (1 << 32))

    def test_06_complete_paired_raw_high_word_aliases(self):
        for left in cases.ALIAS_LOW:
            for right in cases.ALIAS_LOW:
                base = observe(self, ref.EXPORTS[0], left, right, PROPERTY_OBSERVATIONS,
                               "alias-base/" + str(left) + "/" + str(right))
                for left_index, left_upper in enumerate(cases.UPPER_WORDS):
                    for right_index, right_upper in enumerate(cases.UPPER_WORDS):
                        a, b = left_upper | left, right_upper | right
                        actual = observe(self, ref.EXPORTS[0], a, b, PROPERTY_OBSERVATIONS,
                                         "alias-pair/" + str(left) + "/" + str(right) + "/" +
                                         str(left_index) + "/" + str(right_index))
                        self.assertEqual(actual, base)
                        self.assertEqual(PROGRAM.last_context["raw_arguments"], (a, b))
        for a, b in ((1 << 32, 2), (2, 1 << 32), (MASK, MASK)):
            actual = observe(self, ref.EXPORTS[0], a, b, PROPERTY_OBSERVATIONS, "normalize-before-product/" + str(a) + "/" + str(b))
            incorrect = ((a * b) & MASK) >> 32
            self.assertNotEqual(actual, incorrect)

    def test_07_full_linux_definition_and_zero_endpoint(self):
        inputs = author.read_pins(ROOT)
        definitions = author.linux_definitions(inputs)
        self.assertEqual(set(definitions), {"reciprocal_scale"})
        self.assertEqual(definitions["reciprocal_scale"], author.EXPECTED_DEFINITIONS["reciprocal_scale"]["text"])
        self.assertIn("return (u32)(((u64) val * ep_ro) >> 32);", definitions["reciprocal_scale"])
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(lock["selection"]["excluded"],
                         ["reciprocal_divide", "reciprocal_value", "reciprocal_value_adv"])
        for raw_endpoint in cases.UPPER_WORDS:
            for left in (0, 1, 65536, 1 << 31, (1 << 32) - 1, MASK):
                actual = observe(self, ref.EXPORTS[0], left, raw_endpoint, PROPERTY_OBSERVATIONS,
                                 "zero-endpoint/" + str(left) + "/" + str(raw_endpoint))
                self.assertEqual(actual, 0)
        PROPERTY_OBSERVATIONS.append({"kind": "fixed_linux_scope", "function": "reciprocal_scale",
                                      "zero_endpoint_defined": True, "division_operations": 0,
                                      "reciprocal_divide_qualification": False, "c_execution": 0})

    def test_08_monotonicity_symmetry_and_single_step_increment(self):
        points = sorted(set(cases.BOUNDARIES) | {row[4] for row in cases.threshold_cases()})
        for endpoint in cases.BOUNDARIES:
            previous = None
            for value in points:
                actual = observe(self, ref.EXPORTS[0], value, endpoint, PROPERTY_OBSERVATIONS,
                                 "monotonic/" + str(endpoint) + "/" + str(value))
                if previous is not None:
                    self.assertGreaterEqual(actual, previous)
                previous = actual
                swapped = observe(self, ref.EXPORTS[0], endpoint, value, PROPERTY_OBSERVATIONS,
                                  "symmetric/" + str(endpoint) + "/" + str(value))
                self.assertEqual(swapped, actual)
                if value < ref.MASK32:
                    successor = observe(self, ref.EXPORTS[0], value + 1, endpoint, PROPERTY_OBSERVATIONS,
                                        "single-step/" + str(endpoint) + "/" + str(value))
                    self.assertIn(successor - actual, (0, 1))
                if value and endpoint:
                    self.assertLess(actual, min(value, endpoint))

    def test_09_zero_extended_data_and_exact_maximum(self):
        for left, right, expected in ((0, 0, 0), (1, 1, 0), (65536, 65536, 1),
                                      (ref.MASK32, ref.MASK32, 4294967294), (MASK, MASK, 4294967294)):
            actual = observe(self, ref.EXPORTS[0], left, right, PROPERTY_OBSERVATIONS,
                             "result-bytes/" + str(left) + "/" + str(right))
            self.assertEqual(actual, expected)
            raw = actual.to_bytes(8, "little")
            self.assertEqual(raw[4:], b"\0" * 4)
            self.assertEqual(int.from_bytes(raw, "little"), actual)
            PROPERTY_OBSERVATIONS.append({"kind": "scalar_result_bytes", "arguments": [left, right],
                                          "result": actual, "little_endian": raw.hex()})
        maximum_product = ref.MASK32 * ref.MASK32
        self.assertEqual(maximum_product, 18446744065119617025)
        self.assertLess(maximum_product, 1 << 64)
        self.assertEqual(maximum_product // (1 << 32), 4294967294)

    def test_10_exact_fuel_boundary_and_four_admitted_refusals(self):
        for left, right in ((0, 0), (1, ref.MASK32), (ref.MASK32, ref.MASK32), (MASK, MASK)):
            result = observe(self, ref.EXPORTS[0], left, right, PROPERTY_OBSERVATIONS,
                             "exact-fuel/" + str(left) + "/" + str(right), fuel=7)
            self.assertEqual(result, ref.expected(ref.EXPORTS[0], left, right))
            before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "bounded interpreter fuel"):
                observe(self, ref.EXPORTS[0], left, right, PROPERTY_OBSERVATIONS,
                        "fuel-refused/" + str(left) + "/" + str(right), fuel=6)
            self.assertEqual(PROGRAM.last_context["instructions"], 6)
            self.assertIs(PROGRAM.last_context["returned"], False)
            self.assertIsNone(PROGRAM.last_context["result"])
            self.assertEqual(vm.COUNTERS["calls"], before["calls"] + 1)
            self.assertEqual(vm.COUNTERS["returns"], before["returns"])

    def test_11_twenty_five_scoped_numeric_hia_mutants(self):
        entry = ref.EXPORTS[0]
        mutations = semantic_mutations(entry)
        self.assertEqual(len(mutations), 25)
        self.assertEqual(len({row[0] for row in mutations}), 25)
        for name, old, new, left, right in mutations:
            changed = replace_in_function(RAW, entry, old, new)
            self.assertNotEqual(changed, RAW)
            mutant = vm.Interpreter(changed)
            actual = observe(self, entry, left, right, MUTANT_OBSERVATIONS, name,
                             program=mutant, expect_match=False)
            self.assertNotEqual(actual, ref.expected(entry, left, right))
            MUTANT_OBSERVATIONS[-1].update({"mutant": name, "source": identity(changed),
                                           "old": old.decode(), "new": new.decode()})
        self.assertEqual(len(MUTANT_OBSERVATIONS), 25)
        self.assertTrue(all(row["kind"] == "returned" for row in MUTANT_OBSERVATIONS))

    def test_12_two_checked_shift_refusals_preserve_attempt_counts(self):
        for shift in (64, MASK):
            changed = replace_in_function(RAW, ref.EXPORTS[0],
                        b'shift:u64 = const() {"value":32}',
                        ('shift:u64 = const() {"value":' + str(shift) + '}').encode())
            program = vm.Interpreter(changed)
            before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "checked shift"):
                observe(self, ref.EXPORTS[0], 65536, 65536, PROPERTY_OBSERVATIONS,
                        "checked-shift-refused/" + str(shift), program=program, expect_match=False)
            self.assertEqual(vm.COUNTERS["calls"], before["calls"] + 1)
            self.assertEqual(vm.COUNTERS["returns"], before["returns"])
            self.assertIs(program.last_context["returned"], False)
            self.assertEqual(program.last_context["instructions"], 6)
            self.assertEqual(program.last_context["shift_counts"], {})
            PROPERTY_OBSERVATIONS[-1]["source"] = identity(changed)

    def test_13_thirty_two_complete_parser_refusals(self):
        entry = ref.EXPORTS[0]
        mutations = []
        def changed(label, old, new):
            self.assertEqual(RAW.count(old), 1)
            self.assertNotEqual(old, new)
            mutations.append((label, RAW.replace(old, new, 1)))
        changed("profile", b"hia-asm.v1", b"hia-asm.v2")
        changed("export-name", ("exports(" + entry + ")").encode(), b"exports(unknown)")
        changed("duplicate-export", ("exports(" + entry + ")").encode(),
                ("exports(" + entry + "," + entry + ")").encode())
        changed("unknown-function", ("fn " + entry + "(").encode(), b"fn unknown(")
        changed("return-type", b"-> (u64)", b"-> (bool)")
        changed("effect-obligation", b"effects(trap)", b"effects()")
        changed("entry-label", b"entry(start)", b"entry(missing)")
        changed("parameter-order", ("fn " + entry + "(left:u64,right:u64)").encode(),
                ("fn " + entry + "(right:u64,left:u64)").encode())
        changed("entry-parameter-type", b"block start(left:u64,right:u64)",
                b"block start(left:bool,right:u64)")
        changed("duplicate-block-parameter", b"block start(left:u64,right:u64)",
                b"block start(left:u64,left:u64)")
        changed("result-ssa", b"normalized_left:u64 = bit.and", b"word_mask:u64 = bit.and")
        changed("parameter-ssa", b"normalized_left:u64 = bit.and", b"left:u64 = bit.and")
        changed("undefined-value", b"bit.and(left,word_mask)", b"bit.and(missing,word_mask)")
        changed("binary-arity", b"int.mul.wrap(normalized_left,normalized_right)", b"int.mul.wrap(normalized_left)")
        changed("binary-result-type", b"product:u64 = int.mul.wrap", b"product:bool = int.mul.wrap")
        changed("comparison-result-type", b"product:u64 = int.mul.wrap", b"product:u64 = compare.eq")
        changed("constant-bool", b'shift:u64 = const() {"value":32}', b'shift:u64 = const() {"value":true}')
        changed("constant-float", b'shift:u64 = const() {"value":32}', b'shift:u64 = const() {"value":32.0}')
        changed("constant-negative", b'shift:u64 = const() {"value":32}', b'shift:u64 = const() {"value":-1}')
        changed("constant-overflow", b'shift:u64 = const() {"value":32}',
                b'shift:u64 = const() {"value":18446744073709551616}')
        changed("duplicate-constant-key", b'shift:u64 = const() {"value":32}',
                b'shift:u64 = const() {"value":32,"value":32}')
        changed("extra-constant-key", b'shift:u64 = const() {"value":32}',
                b'shift:u64 = const() {"value":32,"extra":0}')
        changed("constant-space", b'shift:u64 = const() {"value":32}',
                b'shift:u64 = const() {"value": 32}')
        changed("early-return", b"  product:u64 = int.mul.wrap", b"  ret(normalized_left)\n  product:u64 = int.mul.wrap")
        changed("missing-return", b"  ret(result)\n", b'  unused:u64 = const() {"value":0}\n')
        changed("unsupported-opcode", b"int.mul.wrap(normalized_left,normalized_right)",
                b"int.div(normalized_left,normalized_right)")
        changed("external-call", b"int.mul.wrap(normalized_left,normalized_right)",
                b'call(normalized_left,normalized_right) {"callee":"unknown"}')
        mutations.append(("non-ascii", RAW.replace(b"effects(trap)", b"effects(trap\xc3\xa9)", 1)))
        mutations.append(("empty-line", RAW.replace(b"\n", b"\n\n", 1)))
        mutations.append(("carriage-return", RAW.replace(b"\n", b"\r\n", 1)))
        mutations.append(("missing-final-newline", RAW[:-1]))
        mutations.append(("source-byte-bound", b"x" * 8193 + b"end\n"))
        self.assertEqual(len(mutations), 32)
        self.assertEqual(len({name for name, _ in mutations}), 32)
        for label, source in mutations:
            before_calls = vm.COUNTERS["calls"]
            with self.assertRaises(ValueError) as refused:
                vm.Interpreter(source)
            self.assertEqual(vm.COUNTERS["calls"], before_calls)
            PARSER_OBSERVATIONS.append({"label": label, "source": identity(source),
                                        "error_type": type(refused.exception).__name__,
                                        "message": str(refused.exception)})
        self.assertEqual(len(PARSER_OBSERVATIONS), 32)

    def test_14_strict_raw_carriers_and_flags_reject_before_admission(self):
        class IntSubclass(int):
            pass
        class StrSubclass(str):
            pass
        before = dict(vm.COUNTERS)
        for value in (True, False, 0.0, 1.0, -1, 1 << 64, "0", None, IntSubclass(0)):
            for pair in ((value, 1), (1, value)):
                with self.assertRaises(ValueError):
                    ref.expected(ref.EXPORTS[0], *pair)
                with self.assertRaises(ValueError):
                    PROGRAM.run(ref.EXPORTS[0], *pair)
        for entry in (None, 0, False, "", "reciprocal_scale", StrSubclass(ref.EXPORTS[0])):
            with self.assertRaises(ValueError):
                ref.expected(entry, 0, 0)
            with self.assertRaises(ValueError):
                PROGRAM.run(entry, 0, 0)
        for fuel in (True, False, 1.0, 0, -1, 65, "64", None, IntSubclass(64)):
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

    def test_15_independent_limb_oracle_avoids_full_product_and_shift(self):
        source = (ROOT / "tests/linux_reciprocal_scale_v1_reference.py").read_text()
        tree = ast.parse(source)
        self.assertFalse(any(isinstance(node, (ast.Import, ast.ImportFrom)) and
                             getattr(node, "module", None) != "__future__" for node in tree.body))
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == "high_product_limb16")
        calls = {node.func.id for node in ast.walk(function)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertIn("divmod", calls)
        self.assertFalse(calls & {"float", "eval", "exec", "compile"})
        self.assertFalse(any(isinstance(node, ast.BinOp) and isinstance(node.op, (ast.LShift, ast.RShift))
                             for node in ast.walk(function)))
        products = [node for node in ast.walk(function)
                    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult)]
        pairs = {(node.left.id, node.right.id) for node in products
                 if isinstance(node.left, ast.Name) and isinstance(node.right, ast.Name)}
        self.assertEqual(pairs, {("left_low", "right_low"), ("left_high", "right_low"),
                                 ("left_low", "right_high"), ("left_high", "right_high")})
        self.assertEqual(len(products), 4)
        for pair in ((-1, 0), (0, -1), (1 << 32, 0), (0, 1 << 32), (False, 0), (0, 1.0)):
            with self.assertRaises(ValueError):
                ref.high_product_limb16(*pair)
        self.assertEqual(ref.high_product_limb16(ref.MASK32, ref.MASK32), 4294967294)
        PROPERTY_OBSERVATIONS.append({"kind": "independent_limb_oracle",
                                      "radix": 65536, "partial_products": 4,
                                      "full_operand_product_in_oracle": False,
                                      "right_shift_in_oracle": False})

    def test_16_complete_selected_halfword_carry_grid(self):
        limbs = (0, 1, 2, 255, 256, 32768, 65534, 65535)
        count = 0
        for left_high in limbs:
            for left_low in limbs:
                for right_high in limbs:
                    for right_low in limbs:
                        left = left_high * 65536 + left_low
                        right = right_high * 65536 + right_low
                        result = observe(self, ref.EXPORTS[0], left, right, PROPERTY_OBSERVATIONS,
                                         "limb-grid/" + "/".join(map(str, (left_high, left_low, right_high, right_low))))
                        carry = (left_low * right_low) // 65536
                        cross = left_high * right_low + left_low * right_high + carry
                        self.assertEqual(result, left_high * right_high + cross // 65536)
                        self.assertTrue(0 <= carry < 65536)
                        self.assertTrue(0 <= cross < (1 << 33))
                        self.assertEqual(result, (left * right) // (1 << 32))
                        count += 1
        self.assertEqual(count, 4096)
        PROPERTY_OBSERVATIONS.append({"kind": "halfword_grid", "limb_values": list(limbs),
                                      "complete_cartesian_rows": count, "all_u32_domain_exhaustive": False})

    def test_17_complete_pin_and_original_definition_refusals(self):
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
            ("widen-before-product", author.HEADER, b"(u64) val * ep_ro", b"val * ep_ro", 1),
            ("shift-count", author.HEADER, b"((u64) val * ep_ro) >> 32", b"((u64) val * ep_ro) >> 31", 1),
            ("parameter-width", author.HEADER, b"reciprocal_scale(u32 val, u32 ep_ro)",
             b"reciprocal_scale(u64 val, u32 ep_ro)", 1),
            ("u32-type", "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
             b"typedef unsigned int __u32;", b"typedef unsigned short __u32;", 1),
            ("u64-type", "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
             b"typedef unsigned long long __u64;", b"typedef unsigned long __u64;", 2),
            ("u32-alias", "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
             b"typedef __u32 u32;", b"typedef __u16 u32;", 1),
            ("u64-alias", "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
             b"typedef __u64 u64;", b"typedef __u32 u64;", 1),
            ("type-chain", "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
             b"#include <asm-generic/int-ll64.h>", b"#include <asm-generic/int-l64.h>", 1),
            ("compiler-scalar-code", author.COMPILER_FIXTURES + "generate_hia_selfhost.py.txt",
             b'"u64": 1', b'"u64": 5', 1),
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
                                          "changed": identity(altered[path]), "message": str(refusal.exception)})
        self.assertEqual(len(mutations), 10)
        self.assertEqual(author.read_pins(ROOT), original)

    def test_18_complete_typed_parent_forward_and_inverse(self):
        parent = (ROOT / author.VM_PARENT).read_text()
        current = (ROOT / "tests/linux_reciprocal_scale_v1_text.py").read_text()
        proof = json.loads((ROOT / author.VM_LINEAGE).read_bytes())
        self.assertEqual(identity(parent.encode())["git_blob"], proof["parent"]["git_blob_sha"])
        self.assertEqual(identity(current.encode())["git_blob"], proof["candidate"]["git_blob_sha"])
        self.assertEqual(len(proof["edits"]), 4)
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
        before, after = top_level_functions(parent), top_level_functions(current)
        for name in ("parameters", "arguments"):
            self.assertEqual(before[name], after[name])
        def interpreter_body(text):
            tree = ast.parse(text)
            lines = text.splitlines(keepends=True)
            classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Interpreter"]
            self.assertEqual(len(classes), 1)
            node = classes[0]
            return "".join(lines[node.lineno - 1:node.end_lineno])
        self.assertEqual(interpreter_body(parent), interpreter_body(current))
        PROPERTY_OBSERVATIONS.append({"kind": "complete_typed_parent_inverse", "edits": 4,
                                      "parent": identity(parent.encode()), "current": identity(current.encode()),
                                      "complete_interpreter_class_unchanged": True,
                                      "parent_data_not_executed_by_this_test": True})

    def test_19_deterministic_corpus_parities_and_unchanged_author_helpers(self):
        repeated = cases.selected_cases()
        self.assertEqual(repeated, ROWS)
        self.assertTrue(all(a is not b for a, b in zip(ROWS, repeated)))
        repeated[0]["label"] = "changed-independent-row"
        self.assertNotEqual(repeated[0]["label"], ROWS[0]["label"])
        self.assertEqual(len(author.source_paths()), 26)
        self.assertEqual(len(set(author.source_paths())), 26)
        parent = (ROOT / (author.FIXTURES + "author-parent.py.txt")).read_text()
        current = (ROOT / "tools/author_linux_reciprocal_scale_v1.py").read_text()
        before, after = top_level_functions(parent), top_level_functions(current)
        self.assertEqual(set(before), set(after))
        unchanged = ("identity", "json_bytes", "read_pins", "render", "emit", "main")
        for name in unchanged:
            self.assertEqual(before[name], after[name])
        pairs = [row for row in ROWS if "/raw-pairs/" in row["label"]]
        parity = {}
        for row in pairs:
            left, right = row["arguments"]
            key = (left & 1, right & 1)
            parity[key] = parity.get(key, 0) + 1
        self.assertEqual(parity, {(0, 0): 512, (0, 1): 512, (1, 0): 512, (1, 1): 512})
        self.assertTrue(any(row["arguments"][0] > ref.MASK32 for row in pairs))
        self.assertTrue(any(row["arguments"][1] > ref.MASK32 for row in pairs))
        PROPERTY_OBSERVATIONS.append({"kind": "deterministic_inputs_and_unchanged_helpers",
                                      "rows": len(ROWS), "unchanged_author_helpers": list(unchanged),
                                      "raw_parity_counts": [[*key, value] for key, value in sorted(parity.items())],
                                      "all_shift_constants": [32], "effect_mask": 8,
                                      "finite_corpus_not_full_u32_domain": True})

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
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK for value in attempt["arguments"]))
            self.assertEqual(attempt["argument_hex"], [format(value, "016x") for value in attempt["arguments"]])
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
        self.assertEqual(vm.COUNTERS["parses"], 1 + 25 + 2 + 32)
        self.assertEqual(PROGRAM.stats["maximum_call_steps"], 7)
        self.assertEqual((PROGRAM.stats["minimum_shift"], PROGRAM.stats["maximum_shift"]), (32, 32))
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
        "schema": "heptakernel.linux-reciprocal-scale-v1-source-controls.v1",
        "status": "PASS" if passed else "FAIL", "tests_run": result.testsRun,
        "expected_tests": 20, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "observation_streams": streams, "counts": dict(vm.COUNTERS),
        "vm_calls_minus_returns": vm.COUNTERS["calls"] - vm.COUNTERS["returns"],
        "canonical_program_stats": copy.deepcopy(PROGRAM.stats) if PROGRAM is not None else None,
        "scope": "Actual bounded HIA text interpretation, independent16-bit partial-product oracle and full-product inequalities; no machine execution.",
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
