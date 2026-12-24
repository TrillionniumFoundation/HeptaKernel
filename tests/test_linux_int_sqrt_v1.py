"""Source-only controls for two fixed Linux integer-square-root word profiles."""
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
import author_linux_int_sqrt_v1 as author
import linux_int_sqrt_v1_reference as ref
import linux_int_sqrt_v1_cases as cases
import linux_int_sqrt_v1_text as vm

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

def observe(test, entry, word, destination, label, *, program=None,
            fuel=vm.MAX_FUEL, trace=False, expect_match=True):
    """Retain every admitted call attempt and its actual return or exception."""
    target = PROGRAM if program is None else program
    expected = ref.expected(entry, word)
    call_id = len(CALL_EVENTS) // 2 + 1
    before_calls = vm.COUNTERS["calls"]
    CALL_EVENTS.append({"event": "attempt", "id": call_id, "label": label,
                        "entry": entry, "word": word, "word_hex": format(word, "016x"),
                        "fuel": fuel, "trace": trace})
    try:
        actual = target.run(entry, word, fuel=fuel, trace=trace)
    except Exception as error:
        context = copy.deepcopy(target.last_context)
        CALL_EVENTS.append({"event": "raised", "id": call_id,
                            "error_type": type(error).__name__, "message": str(error),
                            "context": context})
        destination.append({"kind": "raised", "id": call_id, "label": label,
                            "entry": entry, "arguments": [word], "expected": expected,
                            "error_type": type(error).__name__, "message": str(error),
                            "context": context})
        test.assertEqual(vm.COUNTERS["calls"], before_calls + 1)
        raise
    context = copy.deepcopy(target.last_context)
    CALL_EVENTS.append({"event": "returned", "id": call_id, "result": actual,
                        "result_type": type(actual).__name__,
                        "instructions": context["instructions"]})
    destination.append({"kind": "returned", "id": call_id, "label": label,
                        "entry": entry, "arguments": [word],
                        "argument_hex": format(word, "016x"), "expected": expected,
                        "actual": actual, "result_type": type(actual).__name__,
                        "context": context})
    test.assertEqual(vm.COUNTERS["calls"], before_calls + 1)
    test.assertIs(type(actual), int)
    test.assertTrue(0 <= actual <= MASK)
    test.assertIs(context["returned"], True)
    test.assertEqual(context["result"], actual)
    if expect_match:
        require_word_result(test, expected, actual)
        width = ref.WIDTHS[entry]
        normalized = word & ((1 << width) - 1)
        test.assertTrue(actual * actual <= normalized < (actual + 1) * (actual + 1))
        test.assertTrue(0 <= actual < (1 << (width // 2)))
        test.assertEqual(context["instructions"], 9 + 11 * (width // 2) + 2 * actual.bit_count())
    return actual


def top_level_functions(text):
    tree = ast.parse(text)
    lines = text.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def semantic_mutations(entry):
    width = ref.WIDTHS[entry]
    cap, power = (1 << width) - 1, 1 << (width - 2)
    return (
        ("normalize-add", b"normalized:u64 = bit.and(value,word_mask)",
         b"normalized:u64 = int.add.wrap(value,word_mask)", 0),
        ("zero-mask", ('word_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
         b'word_mask:u64 = const() {"value":0}', 4),
        ("missing-highest-power", ('initial_power:u64 = const() {"value":' + str(power) + '}').encode(),
         ('initial_power:u64 = const() {"value":' + str(power // 4) + '}').encode(), cap),
        ("nonzero-initial-root", b'initial_result:u64 = const() {"value":0}',
         ('initial_result:u64 = const() {"value":' + str(power) + '}').encode(), 0),
        ("trial-subtract", b"trial:u64 = int.add.wrap(step_y,step_m)",
         b"trial:u64 = int.sub.wrap(step_y,step_m)", 4),
        ("half-and", b"half:u64 = int.shr.checked(step_y,one)",
         b"half:u64 = bit.and(step_y,one)", 16),
        ("strict-comparison", b"take:bool = compare.ge(step_x,trial)",
         b"take:bool = compare.gt(step_x,trial)", 1),
        ("equality-comparison", b"take:bool = compare.ge(step_x,trial)",
         b"take:bool = compare.eq(step_x,trial)", 2),
        ("remainder-add", b"remainder:u64 = int.sub.wrap(sub_x,sub_trial)",
         b"remainder:u64 = int.add.wrap(sub_x,sub_trial)", 16),
        ("root-subtract", b"next_y:u64 = int.add.wrap(sub_y,sub_m)",
         b"next_y:u64 = int.sub.wrap(sub_y,sub_m)", 1),
        ("accepted-power-and", b"next_m:u64 = int.shr.checked(sub_m,two)",
         b"next_m:u64 = bit.and(sub_m,two)", 4),
        ("rejected-power-and", b"skip_next_m:u64 = int.shr.checked(skip_m,skip_two)",
         b"skip_next_m:u64 = bit.and(skip_m,skip_two)", 4),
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
        if type(FACTS) is not tuple or len(FACTS) != 96:
            raise ValueError("all 96 literal facts")

    def test_01_complete_source_pins_scalar_abi_and_function_wide_ssa(self):
        actual = author.check(ROOT)
        self.assertEqual(actual["declared_inputs"], 34)
        self.assertEqual(actual["source_counts"], {"functions": 2, "blocks": 12, "instructions": 44})
        self.assertEqual(tuple(actual["exports"]), ref.EXPORTS)
        self.assertEqual(ref.EXPORTS, vm.EXPORTS)
        self.assertEqual(ref.EXPORTS, cases.EXPORTS)
        self.assertEqual(RAW, author.render())
        self.assertEqual(len(author.PINS), 25)
        linux = [pin for pin in author.PINS if pin["repository"] == "torvalds/linux"]
        self.assertEqual(len(linux), 17)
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
        for entry, row in zip(ref.EXPORTS, abi["exports"]):
            width = ref.WIDTHS[entry]
            self.assertEqual(row["name"], entry)
            self.assertEqual(row["parameters"], ["value:u64"])
            self.assertEqual(row["parameter_codes"], [1])
            self.assertEqual((row["scalar_register_words"], row["result_code"], row["effect_mask"]), (1, 1, 8))
            self.assertEqual(row["result_range"], [0, (1 << (width // 2)) - 1])
            self.assertEqual(row["fixed_rounds"], width // 2)
            self.assertEqual(row["effects"], ["trap"])
            function = PROGRAM.module["functions"][entry]
            self.assertEqual(function["parameters"], [("value", "u64")])
            self.assertEqual(tuple(function["blocks"]), vm.BLOCKS)
            names = []
            for block in function["blocks"].values():
                names.extend(name for name, _ in block["parameters"])
                names.extend(node["name"] for node in block["ops"] if node["kind"] == "assign")
            self.assertEqual(len(names), len(set(names)))
            self.assertEqual(names.count("value"), 1)
            self.assertEqual(function["calls"], [])
            self.assertNotIn(b"buffer.", function_text(RAW, entry).group())
        PROPERTY_OBSERVATIONS.append({"kind": "whole_source_contract", "inputs": 34,
                                      "pins": 25, "linux_files": 17, "exports": list(ref.EXPORTS),
                                      "metadata_expected_only": 672})

    def test_02_complete_raw_corpus_and_floor_inequalities(self):
        self.assertEqual(len(ROWS), 15362)
        self.assertEqual(len({row["label"] for row in ROWS}), 15362)
        counts = dict.fromkeys(ref.EXPORTS, 0)
        for row in ROWS:
            self.assertIs(type(row), dict)
            self.assertEqual(set(row), {"label", "entry", "arguments"})
            self.assertIs(type(row["arguments"]), tuple)
            self.assertEqual(len(row["arguments"]), 1)
            self.assertIs(type(row["arguments"][0]), int)
            observe(self, row["entry"], row["arguments"][0], CORPUS_OBSERVATIONS, row["label"])
            counts[row["entry"]] += 1
        self.assertEqual(counts, dict.fromkeys(ref.EXPORTS, 7681))
        for entry in ref.EXPORTS:
            low = [row for row in CORPUS_OBSERVATIONS
                   if row["label"].startswith(entry + "/exhaustive-low12/")]
            self.assertEqual([row["arguments"][0] for row in low], list(range(4096)))

    def test_03_ninety_six_literal_square_root_facts(self):
        self.assertEqual(len({row[0] for row in FACTS}), 96)
        for fact in FACTS:
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 4)
            label, entry, word, literal = fact
            self.assertIs(type(word), int)
            self.assertIs(type(literal), int)
            require_word_result(self, literal, ref.expected(entry, word))
            actual = observe(self, entry, word, GOLDEN_OBSERVATIONS, label)
            require_word_result(self, literal, actual)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 96)

    def test_04_recorded_loop_invariant_and_exact_instruction_bound(self):
        for label, entry, word, literal in FACTS:
            actual = observe(self, entry, word, PROPERTY_OBSERVATIONS, "trace/" + label, trace=True)
            context = PROGRAM.last_context
            width, rounds = ref.WIDTHS[entry], ref.WIDTHS[entry] // 2
            normalized = word & ((1 << width) - 1)
            visits = context["block_visits"]
            self.assertEqual(visits.get("start", 0), 1)
            self.assertEqual(visits.get("loop", 0), rounds + 1)
            self.assertEqual(visits.get("step", 0), rounds)
            self.assertEqual(visits.get("subtract", 0), actual.bit_count())
            self.assertEqual(visits.get("skip", 0), rounds - actual.bit_count())
            self.assertEqual(visits.get("done", 0), 1)
            self.assertEqual(context["blocks"], 3 * rounds + 3)
            self.assertEqual(context["subtractions"], actual.bit_count())
            self.assertEqual(context["shift_counts"], {"1": rounds, "2": rounds})
            self.assertEqual(context["instructions"], 9 + 11 * rounds + 2 * actual.bit_count())
            self.assertLessEqual(context["instructions"], 217 if width == 32 else 425)
            loops = [values for name, values in context["block_states"] if name == "loop"]
            self.assertEqual(len(loops), rounds + 1)
            self.assertEqual(loops[-1], (normalized - actual * actual, actual, 0))
            for index, (x, y, m) in enumerate(loops[:-1]):
                k = rounds - 1 - index
                self.assertEqual(m, 1 << (2 * k))
                denominator = 2 * (1 << k)
                self.assertEqual(y % denominator, 0)
                prefix = y // denominator
                self.assertEqual(prefix % (1 << (k + 1)), 0)
                self.assertEqual(prefix, (literal >> (k + 1)) << (k + 1))
                self.assertEqual(x, normalized - prefix * prefix)
                trial = y + m
                self.assertEqual(trial, (prefix + (1 << k)) ** 2 - prefix ** 2)
                self.assertTrue(0 <= x <= normalized)
                self.assertTrue(0 <= trial < (1 << width))
                self.assertEqual(x >= trial, normalized >= (prefix + (1 << k)) ** 2)
            self.assertEqual(actual, literal)

    def test_05_perfect_squares_and_adjacent_values(self):
        for entry in ref.EXPORTS:
            width = ref.WIDTHS[entry]
            cap, maximum_root = (1 << width) - 1, (1 << (width // 2)) - 1
            roots = [root for root in cases.ROOT_BOUNDARIES if root <= maximum_root]
            for root in roots:
                for delta in (-1, 0, 1):
                    word = root * root + delta
                    if not 0 <= word <= cap:
                        continue
                    expected = root - 1 if delta == -1 else (1 if root == 0 and delta == 1 else root)
                    actual = observe(self, entry, word, PROPERTY_OBSERVATIONS,
                                     "square-neighbor/" + entry + "/" + str(root) + "/" + str(delta))
                    self.assertEqual(actual, expected)
            upper = (maximum_root + 1) ** 2
            self.assertEqual(upper, 1 << width)
            self.assertGreater(upper, cap)
            PROPERTY_OBSERVATIONS.append({"kind": "unbounded_upper_square", "entry": entry,
                                          "maximum_root": maximum_root, "upper_square": upper,
                                          "domain_max": cap})

    def test_06_raw_high_words_low32_aliases_and_full64_distinction(self):
        low_entry, full_entry = ref.EXPORTS
        for low in range(128):
            expected = ref.expected(low_entry, low)
            for index, upper in enumerate(cases.UPPER_WORDS):
                word = upper | low
                actual = observe(self, low_entry, word, PROPERTY_OBSERVATIONS,
                                 "low32-alias/" + str(low) + "/" + str(index))
                self.assertEqual(actual, expected)
                self.assertEqual(PROGRAM.last_context["raw_word"], word)
        for word, low_result, full_result in (
                (1 << 32, 0, 65536),
                ((1 << 32) + 1, 1, 65536),
                (1 << 63, 0, 3037000499),
                (MASK, 65535, 4294967295)):
            observed_low = observe(self, low_entry, word, PROPERTY_OBSERVATIONS, "different-low/" + str(word))
            observed_full = observe(self, full_entry, word, PROPERTY_OBSERVATIONS, "different-full/" + str(word))
            self.assertEqual((observed_low, observed_full), (low_result, full_result))
            self.assertNotEqual(observed_low, observed_full)

    def test_07_exact_linux_definitions_and_both_int_sqrt64_forms(self):
        inputs = author.read_pins(ROOT)
        definitions = author.linux_definitions(inputs)
        self.assertEqual(set(definitions), {"int_sqrt", "int_sqrt64_ilp32", "int_sqrt64_lp64_inline"})
        for name, expected in author.EXPECTED_DEFINITIONS.items():
            self.assertEqual(definitions[name], expected["text"])
        out_of_line = definitions["int_sqrt64_ilp32"]
        inline = definitions["int_sqrt64_lp64_inline"]
        self.assertIn("if (x <= ULONG_MAX)", out_of_line)
        self.assertIn("return int_sqrt((unsigned long) x);", out_of_line)
        self.assertIn("return (u32)int_sqrt(x);", inline)
        self.assertIn("#if BITS_PER_LONG < 64", author.DECLARATION_CONTEXT)
        for word in (0, 1, 2, 3, 65535, 65536, (1 << 32) - 2, (1 << 32) - 1):
            low = observe(self, ref.EXPORTS[0], word, PROPERTY_OBSERVATIONS, "ilp32-delegated/" + str(word))
            full = observe(self, ref.EXPORTS[1], word, PROPERTY_OBSERVATIONS, "same-full/" + str(word))
            self.assertEqual(low, full)
        for word in ((1 << 32), (1 << 32) + 1, (1 << 63), MASK):
            actual = observe(self, ref.EXPORTS[1], word, PROPERTY_OBSERVATIONS, "int-sqrt64-wide/" + str(word))
            self.assertEqual(actual & 0xffffffff, actual)
        PROPERTY_OBSERVATIONS.append({
            "kind": "fixed_linux_symbol_bindings",
            "int_sqrt32": "numeric unsigned-long-32 conversion model; no 32-bit native ABI executed",
            "int_sqrt64": "LP64 int_sqrt, ILP32 out-of-line int_sqrt64 and LP64 inline int_sqrt64",
            "c_execution": 0})

    def test_08_monotonicity_and_single_step_root_changes(self):
        for entry in ref.EXPORTS:
            cap = (1 << ref.WIDTHS[entry]) - 1
            seeds = {word & cap for _, word in cases.LITERAL_WORDS}
            seeds.update((1 << bit) & cap for bit in range(ref.WIDTHS[entry]))
            seeds.update(row["arguments"][0] & cap for row in ROWS
                         if row["entry"] == entry and "/raw-lcg/" in row["label"]
                         and int(row["label"].rsplit("/", 1)[1]) < 128)
            last_word, last_result = None, None
            for word in sorted(seeds):
                actual = observe(self, entry, word, PROPERTY_OBSERVATIONS, "monotonic/" + entry + "/" + str(word))
                if last_word is not None:
                    self.assertGreater(word, last_word)
                    self.assertGreaterEqual(actual, last_result)
                if word < cap:
                    successor = observe(self, entry, word + 1, PROPERTY_OBSERVATIONS,
                                        "successor/" + entry + "/" + str(word))
                    self.assertIn(successor - actual, (0, 1))
                last_word, last_result = word, actual

    def test_09_canonical_result_is_zero_extended_data(self):
        for entry in ref.EXPORTS:
            width = ref.WIDTHS[entry]
            for word in (0, 1, 2, (1 << width) - 1, MASK):
                result = observe(self, entry, word, PROPERTY_OBSERVATIONS, "result-bytes/" + entry + "/" + str(word))
                encoded = result.to_bytes(8, "little")
                self.assertEqual(len(encoded), 8)
                self.assertEqual(int.from_bytes(encoded, "little"), result)
                self.assertEqual(encoded[width // 16:], b"\0" * (8 - width // 16))
                PROPERTY_OBSERVATIONS.append({"kind": "zero_extended_result", "entry": entry,
                                              "word": word, "result": result,
                                              "eight_bytes_little_endian": encoded.hex()})
        maximum = ref.expected(ref.EXPORTS[1], MASK)
        self.assertEqual(maximum, 4294967295)
        self.assertGreater(maximum, 0)
        self.assertIs(type(maximum), int)

    def test_10_exact_fuel_boundary_and_four_admitted_refusals(self):
        refused = 0
        for entry in ref.EXPORTS:
            rounds = ref.WIDTHS[entry] // 2
            for word in (0, MASK):
                expected = ref.expected(entry, word)
                required = 9 + 11 * rounds + 2 * expected.bit_count()
                result = observe(self, entry, word, PROPERTY_OBSERVATIONS,
                                 "exact-fuel/" + entry + "/" + str(word), fuel=required)
                self.assertEqual(result, expected)
                self.assertEqual(PROGRAM.last_context["instructions"], required)
                before = dict(vm.COUNTERS)
                with self.assertRaisesRegex(ValueError, "bounded interpreter fuel"):
                    observe(self, entry, word, PROPERTY_OBSERVATIONS,
                            "fuel-refused/" + entry + "/" + str(word), fuel=required - 1)
                context = PROGRAM.last_context
                self.assertEqual(context["instructions"], required - 1)
                self.assertIs(context["returned"], False)
                self.assertIsNone(context["result"])
                self.assertEqual(vm.COUNTERS["calls"], before["calls"] + 1)
                self.assertEqual(vm.COUNTERS["returns"], before["returns"])
                refused += 1
        self.assertEqual(refused, 4)

    def test_11_twenty_four_scoped_numeric_hia_mutants(self):
        seen = set()
        for entry in ref.EXPORTS:
            other = ref.EXPORTS[1] if entry == ref.EXPORTS[0] else ref.EXPORTS[0]
            for name, old, new, word in semantic_mutations(entry):
                key = entry + "/" + name
                self.assertNotIn(key, seen)
                seen.add(key)
                changed = replace_in_function(RAW, entry, old, new)
                self.assertNotEqual(changed, RAW)
                self.assertEqual(function_text(changed, other).group(), function_text(RAW, other).group())
                mutant = vm.Interpreter(changed)
                actual = observe(self, entry, word, MUTANT_OBSERVATIONS, key,
                                 program=mutant, expect_match=False)
                expected = ref.expected(entry, word)
                self.assertNotEqual(actual, expected)
                MUTANT_OBSERVATIONS[-1].update({"mutant": name, "source": identity(changed),
                                               "old": old.decode(), "new": new.decode()})
        self.assertEqual(len(seen), 24)
        self.assertEqual(len(MUTANT_OBSERVATIONS), 24)
        self.assertTrue(all(row["kind"] == "returned" for row in MUTANT_OBSERVATIONS))

    def test_12_two_checked_shift_refusals_preserve_attempt_counts(self):
        trials = (
            (ref.EXPORTS[0], b'one:u64 = const() {"value":1}',
             b'one:u64 = const() {"value":64}', 0),
            (ref.EXPORTS[1], b'  two:u64 = const() {"value":2}',
             b'  two:u64 = const() {"value":64}', 1),
        )
        for index, (entry, old, new, word) in enumerate(trials):
            changed = replace_in_function(RAW, entry, old, new)
            program = vm.Interpreter(changed)
            before = dict(vm.COUNTERS)
            with self.assertRaisesRegex(ValueError, "checked shift"):
                observe(self, entry, word, PROPERTY_OBSERVATIONS, "checked-shift-refused/" + str(index),
                        program=program, expect_match=False)
            self.assertEqual(vm.COUNTERS["calls"], before["calls"] + 1)
            self.assertEqual(vm.COUNTERS["returns"], before["returns"])
            self.assertIs(program.last_context["returned"], False)
            self.assertLess(program.last_context["instructions"], vm.MAX_FUEL)
            PROPERTY_OBSERVATIONS[-1]["source"] = identity(changed)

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
        scoped("entry-label", b"entry(start)", b"entry(loop)")
        scoped("signature-parameter", ("fn " + entry + "(value:u64)").encode(),
               ("fn " + entry + "(word:u64)").encode())
        scoped("entry-parameter-type", b"block start(value:u64)", b"block start(value:bool)")
        scoped("duplicate-block-parameter", b"block loop(loop_x:u64,loop_y:u64,loop_m:u64)",
               b"block loop(loop_x:u64,loop_x:u64,loop_m:u64)")
        scoped("duplicate-block", b"block skip(", b"block subtract(")
        scoped("function-wide-block-ssa", b"block done(done_y:u64)\n  ret(done_y)",
               b"block done(value:u64)\n  ret(value)")
        scoped("function-wide-result-ssa", b"loop_zero:u64 = const()", b"word_mask:u64 = const()")
        scoped("undefined-value", b"int.add.wrap(step_y,step_m)", b"int.add.wrap(missing,step_m)")
        scoped("block-external-value", b"int.add.wrap(step_y,step_m)", b"int.add.wrap(normalized,step_m)")
        scoped("u64-branch-condition", b"branch more step(", b"branch loop_m step(")
        scoped("successor-arity", b"jump loop(normalized,initial_result,initial_power)",
               b"jump loop(normalized,initial_result)")
        scoped("successor-type", b"step(loop_x,loop_y,loop_m)", b"step(more,loop_y,loop_m)")
        scoped("successor-target", b"jump loop(normalized,initial_result,initial_power)",
               b"jump absent(normalized,initial_result,initial_power)")
        scoped("constant-bool", b'initial_result:u64 = const() {"value":0}',
               b'initial_result:u64 = const() {"value":false}')
        scoped("constant-float", b'initial_result:u64 = const() {"value":0}',
               b'initial_result:u64 = const() {"value":0.0}')
        scoped("constant-negative", b'initial_result:u64 = const() {"value":0}',
               b'initial_result:u64 = const() {"value":-1}')
        scoped("constant-overflow", b'initial_result:u64 = const() {"value":0}',
               b'initial_result:u64 = const() {"value":18446744073709551616}')
        scoped("duplicate-constant-key", b'initial_result:u64 = const() {"value":0}',
               b'initial_result:u64 = const() {"value":0,"value":0}')
        scoped("extra-constant-key", b'initial_result:u64 = const() {"value":0}',
               b'initial_result:u64 = const() {"value":0,"extra":0}')
        scoped("noncanonical-constant-space", b'initial_result:u64 = const() {"value":0}',
               b'initial_result:u64 = const() {"value": 0}')
        scoped("early-terminator", b"  jump loop(normalized,initial_result,initial_power)\n",
               b"  jump loop(normalized,initial_result,initial_power)\n  jump loop(normalized,initial_result,initial_power)\n")
        scoped("missing-terminator", b"  ret(done_y)\n", b'  unused:u64 = const() {"value":0}\n')
        scoped("unsupported-opcode", b"normalized:u64 = bit.and(value,word_mask)",
               b"normalized:u64 = bit.or(value,word_mask)")
        scoped("call-instruction", b"normalized:u64 = bit.and(value,word_mask)",
               b'normalized:u64 = call(value) {"callee":"unknown"}')
        mutants.append(("non-ascii", RAW.replace(b"effects(trap)", b"effects(trap\xc3\xa9)", 1)))
        mutants.append(("empty-line", RAW.replace(b"\n", b"\n\n", 1)))
        mutants.append(("carriage-return", RAW.replace(b"\n", b"\r\n", 1)))
        mutants.append(("missing-final-newline", RAW[:-1]))
        mutants.append(("incomplete-function", RAW[:-4]))
        extra = b"".join(('  extra' + str(index) + ':u64 = const() {"value":0}\n').encode()
                         for index in range(13))
        scoped("instruction-inventory", b"  jump loop(normalized,initial_result,initial_power)\n",
               extra + b"  jump loop(normalized,initial_result,initial_power)\n")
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
        for value in (True, False, 0.0, 1.0, -1, 1 << 64, "0", None, IntSubclass(0)):
            with self.assertRaises(ValueError):
                ref.expected(ref.EXPORTS[0], value)
            with self.assertRaises(ValueError):
                PROGRAM.run(ref.EXPORTS[0], value)
        for entry in (None, 0, False, "", "int_sqrt", StrSubclass(ref.EXPORTS[0])):
            with self.assertRaises(ValueError):
                ref.expected(entry, 0)
            with self.assertRaises(ValueError):
                PROGRAM.run(entry, 0)
        for fuel in (True, False, 1.0, 0, -1, 513, "512", None, IntSubclass(512)):
            with self.assertRaises(ValueError):
                PROGRAM.run(ref.EXPORTS[0], 0, fuel=fuel)
        for trace in (0, 1, 0.0, 1.0, "", None):
            with self.assertRaises(ValueError):
                PROGRAM.run(ref.EXPORTS[0], 0, trace=trace)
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

    def test_15_independent_oracle_uses_unbounded_square_comparisons(self):
        source = (ROOT / "tests/linux_int_sqrt_v1_reference.py").read_text()
        tree = ast.parse(source)
        self.assertFalse(any(isinstance(node, (ast.Import, ast.ImportFrom)) and
                             getattr(node, "module", None) != "__future__"
                             for node in tree.body))
        called = {node.func.id for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(called & {"sqrt", "isqrt", "float", "eval", "exec", "compile"})
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == "floor_sqrt_nonnegative")
        self.assertTrue(any(isinstance(node, ast.While) for node in ast.walk(function)))
        squares = [node for node in ast.walk(function)
                   if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult)]
        self.assertTrue(any(isinstance(node.left, ast.Name) and node.left.id == "middle" and
                            isinstance(node.right, ast.Name) and node.right.id == "middle"
                            for node in squares))
        self.assertFalse(any(isinstance(node, ast.BinOp) and isinstance(node.op, (ast.RShift, ast.LShift, ast.BitAnd))
                             for node in ast.walk(function) if not
                             (isinstance(node, ast.BinOp) and isinstance(node.op, ast.LShift) and
                              isinstance(node.left, ast.Constant) and node.left.value == 1)))
        for value, expected in ((0, 0), (1, 1), ((1 << 64) - 1, (1 << 32) - 1),
                                (1 << 64, 1 << 32)):
            self.assertEqual(ref.floor_sqrt_nonnegative(value), expected)
            self.assertTrue(expected * expected <= value < (expected + 1) ** 2)
        with self.assertRaises(ValueError):
            ref.expected(ref.EXPORTS[1], 1 << 64)
        PROPERTY_OBSERVATIONS.append({"kind": "independent_unbounded_square_oracle",
                                      "upper_sentinel": 1 << 64, "upper_root": 1 << 32,
                                      "public_raw_word_bound_retained": True})

    def test_16_scaled_squares_and_fourfold_floor_relationship(self):
        for entry in ref.EXPORTS:
            width = ref.WIDTHS[entry]
            cap = (1 << width) - 1
            seeds = set(range(65)) | {255, 65535, 65536, 1 << 30, 1 << 60, cap // 4}
            for word in sorted(value for value in seeds if 4 * value <= cap):
                root = observe(self, entry, word, PROPERTY_OBSERVATIONS, "scale-base/" + entry + "/" + str(word))
                scaled = observe(self, entry, 4 * word, PROPERTY_OBSERVATIONS, "scale-four/" + entry + "/" + str(word))
                self.assertIn(scaled, (2 * root, 2 * root + 1))
                if root * root == word:
                    self.assertEqual(scaled, 2 * root)
                PROPERTY_OBSERVATIONS.append({"kind": "fourfold_square_relation", "entry": entry,
                                              "word": word, "root": root, "scaled_word": 4 * word,
                                              "scaled_root": scaled})

    def test_17_exact_pin_and_original_linux_semantic_refusals(self):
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
            ("sqrt-guard", author.HEADER, b"if (x >= b)", b"if (x > b)", 2),
            ("sqrt64-delegation-bound", author.HEADER, b"if (x <= ULONG_MAX)", b"if (x < ULONG_MAX)", 1),
            ("out-of-line-condition", author.HEADER, b"#if BITS_PER_LONG < 64",
             b"#if BITS_PER_LONG <= 64", 1),
            ("inline-cast", author.MATH_HEADER, b"return (u32)int_sqrt(x);",
             b"return (u32)int_sqrt(x) + 1;", 1),
            ("declaration-condition", author.MATH_HEADER, b"#if BITS_PER_LONG < 64",
             b"#if BITS_PER_LONG <= 64", 1),
            ("u32-type", "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
             b"typedef unsigned int __u32;", b"typedef unsigned short __u32;", 1),
            ("long-width", "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
             b"#define BITS_PER_LONG 64", b"#define BITS_PER_LONG 32", 1),
            ("x86-ilp32-condition", "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
             b"#if defined(__x86_64__) && !defined(__ILP32__)", b"#if defined(__x86_64__)", 1),
            ("ulong-max", "tests/linux_reference/int_sqrt_locked/include/vdso/limits.h",
             b"#define ULONG_MAX\t(~0UL)", b"#define ULONG_MAX\t(0UL)", 1),
            ("fls64-one-based", "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls64.h",
             b"return __fls(x) + 1;", b"return __fls(x);", 1),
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
                                          "changed": identity(altered[path]),
                                          "message": str(refusal.exception)})
        self.assertEqual(len(mutations), 12)
        self.assertEqual(author.read_pins(ROOT), original)

    def test_18_complete_typed_parent_forward_and_inverse(self):
        parent = (ROOT / author.VM_PARENT).read_text()
        current = (ROOT / "tests/linux_int_sqrt_v1_text.py").read_text()
        proof = json.loads((ROOT / author.VM_LINEAGE).read_bytes())
        self.assertEqual(identity(parent.encode())["git_blob"], proof["parent"]["git_blob_sha"])
        self.assertEqual(identity(current.encode())["git_blob"], proof["candidate"]["git_blob_sha"])
        self.assertEqual(len(proof["edits"]), 10)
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
        PROPERTY_OBSERVATIONS.append({"kind": "complete_typed_parent_inverse", "edits": 10,
                                      "parent": identity(parent.encode()),
                                      "current": identity(current.encode()),
                                      "ancestor_executed": False})

    def test_19_deterministic_raw_corpus_and_preserved_author_helpers(self):
        repeated = cases.selected_cases()
        self.assertEqual(repeated, ROWS)
        self.assertTrue(all(a is not b for a, b in zip(ROWS, repeated)))
        repeated[0]["label"] = "changed-independent-row"
        self.assertNotEqual(repeated[0]["label"], ROWS[0]["label"])
        self.assertEqual(len(author.source_paths()), 34)
        self.assertEqual(len(set(author.source_paths())), 34)
        parent = (ROOT / (author.FIXTURES + "author-parent.py.txt")).read_text()
        current = (ROOT / "tools/author_linux_int_sqrt_v1.py").read_text()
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
            self.assertEqual(shifts, [1, 2, 2])
            self.assertEqual(constants["word_mask"], (1 << ref.WIDTHS[entry]) - 1)
            self.assertEqual(constants["initial_power"], 1 << (ref.WIDTHS[entry] - 2))
        PROPERTY_OBSERVATIONS.append({"kind": "deterministic_inputs_and_unchanged_helpers",
                                      "rows": len(ROWS), "unchanged_author_helpers": list(unchanged),
                                      "all_shift_constants": [1, 2, 2], "effect_mask": 8})

    def test_20_complete_attempt_return_raise_census_and_original_counters(self):
        self.assertEqual(len(CALL_EVENTS) % 2, 0)
        attempts, returned, raised = [], [], []
        for offset in range(0, len(CALL_EVENTS), 2):
            attempt, outcome = CALL_EVENTS[offset:offset + 2]
            self.assertEqual(attempt["event"], "attempt")
            self.assertEqual(attempt["id"], offset // 2 + 1)
            self.assertEqual(outcome["id"], attempt["id"])
            self.assertIs(type(attempt["word"]), int)
            self.assertTrue(0 <= attempt["word"] <= MASK)
            self.assertEqual(attempt["word_hex"], format(attempt["word"], "016x"))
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
            self.assertEqual(row["arguments"], [attempt["word"]])
            self.assertEqual(row["context"]["raw_word"], attempt["word"])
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
        self.assertEqual(vm.COUNTERS["parses"], 1 + 24 + 2 + 38)
        self.assertEqual(PROGRAM.stats["maximum_call_steps"], 425)
        self.assertEqual((PROGRAM.stats["minimum_shift"], PROGRAM.stats["maximum_shift"]), (1, 2))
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
        "schema": "heptakernel.linux-int-sqrt-v1-source-controls.v1",
        "status": "PASS" if passed else "FAIL", "tests_run": result.testsRun,
        "expected_tests": 20, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "observation_streams": streams, "counts": dict(vm.COUNTERS),
        "vm_calls_minus_returns": vm.COUNTERS["calls"] - vm.COUNTERS["returns"],
        "canonical_program_stats": copy.deepcopy(PROGRAM.stats) if PROGRAM is not None else None,
        "scope": "Actual bounded HIA text interpretation and independent unbounded integer square comparisons; no machine execution.",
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
