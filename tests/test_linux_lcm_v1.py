"""Source-only controls for four fixed Linux unsigned-word LCM value profiles."""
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
import author_linux_lcm_v1 as author
import linux_lcm_v1_reference as ref
import linux_lcm_v1_cases as cases
import linux_lcm_v1_text as vm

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
            fuel=vm.MAX_FUEL, trace=False, expect_match=True, private=False):
    """Keep every admitted full-word attempt, return and raised exception."""
    target = PROGRAM if program is None else program
    if private:
        if entry != "lcm_div_u64_v1" or type(right) is not int or right <= 0:
            raise ValueError("this observation oracle admits only nonzero u64 division")
        expected = left // right
    else:
        expected = ref.expected(entry, left, right)
    call_id = len(CALL_EVENTS) // 2 + 1
    before_calls = vm.COUNTERS["calls"]
    CALL_EVENTS.append({"event": "attempt", "id": call_id, "label": label,
                        "entry": entry, "arguments": [left, right],
                        "argument_hex": [format(left, "016x"), format(right, "016x")],
                        "fuel": fuel, "trace": trace, "private": private})
    try:
        runner = target.run_private if private else target.run
        actual = runner(entry, left, right, fuel=fuel, trace=trace)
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
    test.assertIs(context["private"], private)
    if expect_match:
        require_word_result(test, expected, actual)
        test.assertLessEqual(context["maximum_depth"], 3)
        test.assertTrue(set(context["shift_counts"]) <= {str(n) for n in range(64)})
        if private:
            test.assertEqual(context["division_rounds"], 64)
            test.assertEqual(context["instructions"], 904 + 3 * actual.bit_count())
            test.assertEqual(context["blocks"], 195)
        else:
            a, b, cap = ref.normalize(entry, left, right)
            width = ref.BITS[entry]
            test.assertTrue(0 <= actual <= cap)
            test.assertLessEqual(context["instructions"], 44 * width + 1104)
            test.assertLessEqual(context["blocks"], 14 * width + 195)
            if a and b:
                test.assertGreater(actual, 0)
                x, y = a, b
                while y:
                    x, y = y, x % y
                test.assertEqual((actual * x) & cap, (a * b) & cap)
                test.assertEqual(context["division_rounds"], 64)
            else:
                test.assertEqual(context["division_rounds"], 0)
                test.assertFalse(any(key.startswith("lcm_gcd") or key.startswith("lcm_div")
                                     for key in context["block_visits"]))
    return actual

def top_level_functions(text):
    tree = ast.parse(text)
    lines = text.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def semantic_mutations():
    rows = []
    for width, entry in zip((32, 64), ref.EXPORTS[:2]):
        cap, other = (1 << width) - 1, (1 << (64 if width == 32 else 32)) - 1
        mutations = (
            ("left-add", b"normalized_left:u64 = bit.and(left,word_mask)",
             b"normalized_left:u64 = int.add.wrap(left,word_mask)", (0, 1)),
            ("right-add", b"normalized_right:u64 = bit.and(right,word_mask)",
             b"normalized_right:u64 = int.add.wrap(right,word_mask)", (1, 0)),
            ("zero-input-mask", ('word_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             b'word_mask:u64 = const() {"value":0}', (6, 9)),
            ("wrong-left-zero", b"branch left_is_zero done(initial_zero)",
             b"branch left_is_zero done(normalized_right)", (0, 7)),
            ("wrong-right-zero", b"branch right_is_zero done(second_zero)",
             b"branch right_is_zero done(nz_left)", (7, 0)),
            ("divide-right", b"exact_quotient:u64 = call(co_left,common_divisor)",
             b"exact_quotient:u64 = call(co_right,common_divisor)", (6, 9)),
            ("gcd-left-left", b"common_divisor:u64 = call(co_left,co_right)",
             b"common_divisor:u64 = call(co_left,co_left)", (6, 9)),
            ("add-instead-of-product", b"wrapped_product:u64 = int.mul.wrap(exact_quotient,co_right)",
             b"wrapped_product:u64 = int.add.wrap(exact_quotient,co_right)", (6, 9)),
            ("zero-output-mask", ('output_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             b'output_mask:u64 = const() {"value":0}', (6, 9)),
            ("multiply-before-divide",
             b'exact_quotient:u64 = call(co_left,common_divisor) {"function":"lcm_div_u64_v1"}\n'
             b'  wrapped_product:u64 = int.mul.wrap(exact_quotient,co_right)',
             b'early_product:u64 = int.mul.wrap(co_left,co_right)\n'
             + ('  early_mask:u64 = const() {"value":' + str(cap) + '}\n').encode()
             + b'  early_narrowed:u64 = bit.and(early_product,early_mask)\n'
             b'  exact_quotient:u64 = call(early_narrowed,common_divisor) {"function":"lcm_div_u64_v1"}\n'
             b'  wrapped_product:u64 = bit.and(exact_quotient,early_mask)', (cap, cap)),
            ("divide-by-right-not-gcd", b"exact_quotient:u64 = call(co_left,common_divisor)",
             b"exact_quotient:u64 = call(co_left,co_right)", (6, 9)),
            ("wrong-input-width", ('word_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             ('word_mask:u64 = const() {"value":' + str(other) + '}').encode(), ((1 << 32) + 6, 9)),
        )
        rows.extend((str(width) + ":" + label, entry, entry, old, new, args)
                    for label, old, new, args in mutations)
    for width, entry in zip((32, 64), ref.EXPORTS[2:]):
        cap = (1 << width) - 1
        mutations = (
            ("wrong-right-fallback", b"branch right_is_nonzero done(fallback_right)",
             b"branch right_is_nonzero done(fallback_left)", (0, 7)),
            ("lost-left-fallback", b"done(fallback_right) done(fallback_left)",
             b"done(fallback_right) done(fallback_zero)", (7, 0)),
            ("reverse-result-test", b"lcm_is_nonzero:bool = compare.gt(lcm_value,initial_zero)",
             b"lcm_is_nonzero:bool = compare.eq(lcm_value,initial_zero)", (6, 9)),
            ("return-left-not-lcm", b"branch lcm_is_nonzero done(lcm_value)",
             b"branch lcm_is_nonzero done(normalized_left)", (6, 9)),
            ("left-add", b"normalized_left:u64 = bit.and(left,word_mask)",
             b"normalized_left:u64 = int.add.wrap(left,word_mask)", (0, 0)),
            ("zero-input-mask", ('word_mask:u64 = const() {"value":' + str(cap) + '}').encode(),
             b'word_mask:u64 = const() {"value":0}', (6, 9)),
        )
        rows.extend(("not-zero" + str(width) + ":" + label, entry, entry, old, new, args)
                    for label, old, new, args in mutations)
    for width, entry in zip((32, 64), ref.EXPORTS[:2]):
        rows.append(("gcd-correction-or" + str(width), "lcm_gcd" + str(width) + "_v1", entry,
                     b"corrected_half:u64 = int.add.wrap(co_half,co_b)",
                     b"corrected_half:u64 = bit.or(co_half,co_b)", (21, 15)))
    for label, old, new, args in (
        ("missing-top-bit", b'bit_count:u64 = const() {"value":64}',
         b'bit_count:u64 = const() {"value":63}', (1 << 63, 1)),
        ("strict-remainder-comparison", b"takes_one:bool = compare.ge(remainder_candidate,bit_divisor)",
         b"takes_one:bool = compare.gt(remainder_candidate,bit_divisor)", (6, 9)),
        ("negative-quotient-digit", b"advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)",
         b"advanced_quotient:u64 = int.sub.wrap(subtract_quotient,subtract_one)", (6, 9)),
        ("add-remainder", b"reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)",
         b"reduced_remainder:u64 = int.add.wrap(subtract_remainder,subtract_divisor)", (6, 9)),
    ):
        rows.append(("divider:" + label, "lcm_div_u64_v1", ref.EXPORTS[1], old, new, args))
    if len(rows) != 42 or len({row[0] for row in rows}) != 42:
        raise AssertionError("exact scoped semantic-mutant inventory")
    return tuple(rows)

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
                assignments[0].targets[0].id != "GOLDENS"):
            raise ValueError("single complete literal tuple")
        FACTS = ast.literal_eval(assignments[0].value)
        if type(FACTS) is not tuple or len(FACTS) != 128:
            raise ValueError("one hundred twenty-eight frozen facts")

    def test_01_complete_source_pins_four_scalar_records_and_global_ssa(self):
        result = author.check(ROOT)
        self.assertEqual(result["status"], "SOURCE_BOUND")
        self.assertEqual(result["declared_inputs"], 42)
        self.assertEqual(len(author.PINS), 33)
        self.assertEqual(len(set(row["path"] for row in author.PINS)), 33)
        abi = json.loads((ROOT / author.ABI_REL).read_text())
        self.assertEqual(abi, author.make_abi())
        self.assertEqual(abi["source_identity"], identity(RAW))
        self.assertEqual(abi["source_counts"], {"functions": 7, "blocks": 50, "instructions": 175})
        self.assertEqual(abi["record_count_expected"], 4)
        self.assertEqual(abi["metadata_bytes_expected"], 32 + 320 * 4)
        self.assertEqual(abi["metadata_bytes_expected"], 1312)
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["buffers"], 0)
        self.assertEqual(abi["state"], 0)
        self.assertEqual(abi["maximum_call_depth"], 3)
        self.assertEqual(abi["internal_calls"], 6)
        self.assertEqual([row["name"] for row in abi["exports"]], list(ref.EXPORTS))
        for width, row in zip((32, 64, 32, 64), abi["exports"]):
            self.assertEqual(row["parameter_codes"], [1, 1])
            self.assertEqual(row["parameters"], ["left:u64", "right:u64"])
            self.assertEqual(row["scalar_register_words"], 2)
            self.assertEqual(row["result_code"], 1)
            self.assertEqual(row["effect_mask"], 8)
            self.assertEqual(row["metadata_contract"], 1)
            self.assertEqual(row["selected_bits"], width)
            self.assertEqual(row["result_range"], [0, (1 << width) - 1])
        module = PROGRAM.module
        self.assertEqual(tuple(module["functions"]), vm.ALL_FUNCTIONS)
        self.assertEqual(sum(len(fn["blocks"]) for fn in module["functions"].values()), 50)
        self.assertEqual(sum(len(block["ops"]) for fn in module["functions"].values()
                             for block in fn["blocks"].values()), 175)
        for fn in module["functions"].values():
            seen = set()
            for block in fn["blocks"].values():
                names = [name for name, _ in block["parameters"]]
                names += [node["name"] for node in block["ops"] if node["kind"] == "assign"]
                for name in names:
                    self.assertNotIn(name, seen)
                    seen.add(name)
        self.assertEqual(vm.MAX_FUEL, 4096)
        self.assertEqual(vm.MAX_BLOCKS, 2048)
        PROPERTY_OBSERVATIONS.append({"check": "four-scalar-records", "source": identity(RAW),
                                      "metadata_bytes": 1312, "functions": 7, "blocks": 50,
                                      "instructions": 175, "imports": 0, "buffers": 0})

    def test_02_complete_original_pair_domains_twice_and_wrapped_values(self):
        self.assertEqual(len(ROWS), 29760)
        self.assertEqual(len({row["id"] for row in ROWS}), 29760)
        for entry, expected_count in zip(ref.EXPORTS, (7216, 7664, 7216, 7664)):
            selected = [row for row in ROWS if row["entry"] == entry]
            self.assertEqual(len(selected), expected_count)
            for row in selected:
                self.assertIs(type(row["args"]), tuple)
                self.assertEqual(len(row["args"]), 2)
                self.assertIsNone(row["output_index"])
                observe(self, entry, *row["args"], CORPUS_OBSERVATIONS, row["id"])
        self.assertEqual(len(CORPUS_OBSERVATIONS), 29760)

    def test_03_one_hundred_twenty_eight_independent_literals(self):
        self.assertEqual(len({row[0] for row in FACTS}), 128)
        for row in FACTS:
            self.assertIs(type(row), tuple)
            self.assertEqual(len(row), 5)
            label, entry, left, right, expected = row
            self.assertIs(type(label), str)
            self.assertIn(entry, ref.EXPORTS)
            for value in (left, right, expected):
                self.assertIs(type(value), int)
                self.assertTrue(0 <= value <= MASK)
            require_word_result(self, expected, ref.expected(entry, left, right))
            actual = observe(self, entry, left, right, GOLDEN_OBSERVATIONS, label)
            require_word_result(self, expected, actual)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 128)

    def test_04_full_width_divider_prefix_invariants_and_exact_cost(self):
        numerators = (0, 1, 2, 3, 7, 15, 255, 65535, (1 << 32) - 1,
                      1 << 32, (1 << 32) + 1, (1 << 63) - 1, 1 << 63,
                      (1 << 63) + 1, MASK - 2, MASK - 1, MASK)
        divisors = (1, 2, 3, 7, 255, 65535, (1 << 32) - 1, 1 << 32,
                    (1 << 63) - 1, 1 << 63, (1 << 63) + 1, MASK - 1, MASK)
        for ni, numerator in enumerate(numerators):
            for di, divisor in enumerate(divisors):
                quotient = observe(self, "lcm_div_u64_v1", numerator, divisor,
                                   PROPERTY_OBSERVATIONS, f"divider:{ni}:{di}",
                                   trace=True, private=True)
                context = PROGRAM.last_context
                loops = [values for name, block, values in context["block_states"]
                         if name == "lcm_div_u64_v1" and block == "loop"]
                self.assertEqual(len(loops), 65)
                self.assertEqual([state[1] for state in loops], list(range(64, -1, -1)))
                for value, remaining, q, remainder, d in loops:
                    self.assertEqual(value, numerator)
                    self.assertEqual(d, divisor)
                    processed = 64 - remaining
                    prefix = numerator >> remaining
                    self.assertEqual(prefix, q * d + remainder)
                    self.assertTrue(0 <= remainder < d)
                    self.assertTrue(remainder < (1 << processed))
                    if remaining:
                        digit = (numerator >> (remaining - 1)) & 1
                        trial = 2 * remainder + digit
                        self.assertTrue(trial <= MASK)
                        self.assertTrue(trial < 2 * d)
                self.assertEqual(quotient, numerator // divisor)
                self.assertEqual(context["instructions"], 904 + 3 * quotient.bit_count())
                self.assertEqual(context["blocks"], 195)
                self.assertEqual(context["maximum_depth"], 1)
        PROPERTY_OBSERVATIONS.append({"check": "full64-division-prefix-proof",
                                      "divisions": 17 * 13, "rounds_each": 64,
                                      "maximum_divisor": MASK, "no_trial_overflow": True})

    def test_05_zero_contract_high_carriers_and_low32_aliases(self):
        words = (0, 1, 2, (1 << 32) - 1, 1 << 32, (1 << 32) + 7, 1 << 63, MASK)
        for entry in ref.EXPORTS:
            cap = (1 << ref.BITS[entry]) - 1
            for index, word in enumerate(words):
                a = observe(self, entry, word, 0, PROPERTY_OBSERVATIONS, f"zero-right:{entry}:{index}")
                b = observe(self, entry, 0, word, PROPERTY_OBSERVATIONS, f"zero-left:{entry}:{index}")
                value = word & cap if entry in ref.NOT_ZERO else 0
                require_word_result(self, value, a)
                require_word_result(self, value, b)
        for entry in (ref.EXPORTS[0], ref.EXPORTS[2]):
            for index in range(32):
                a, b = index * 65537, index * 17 + 3
                raw_a = a | (((index * 0x9E3779B9 + 1) & 0xffffffff) << 32)
                raw_b = b | (((index * 0x85EBCA77 + 7) & 0xffffffff) << 32)
                actual = observe(self, entry, raw_a, raw_b, PROPERTY_OBSERVATIONS,
                                 f"raw-alias:{entry}:{index}")
                require_word_result(self, ref.expected(entry, a, b), actual)

    def test_06_divide_before_multiply_and_nonzero_modular_overflow(self):
        for entry in ref.EXPORTS:
            width = ref.BITS[entry]
            cap, high = (1 << width) - 1, 1 << (width - 1)
            probes = ((cap, cap), (cap, cap - 1), (cap - 1, cap),
                      (high, high + 1), (high - 1, high + 1), (cap - 2, 3))
            for index, (a, b) in enumerate(probes):
                x, y = a, b
                while y:
                    x, y = y, x % y
                wide = (a * b) // x
                actual = observe(self, entry, a, b, PROPERTY_OBSERVATIONS,
                                 f"modular-overflow:{entry}:{index}")
                self.assertEqual(actual, wide & cap)
                self.assertNotEqual(actual, 0)
                if index == 0:
                    self.assertEqual(actual, cap)
                    self.assertNotEqual(actual, ((a * b) & cap) // x)
                if index in (1, 2):
                    self.assertEqual(actual, 2)
                    self.assertGreater(wide, cap)
            for index, (a, b) in enumerate(((3, 5), (6, 9), (12, 18), (21, 15), (255, 257))):
                actual = observe(self, entry, a, b, PROPERTY_OBSERVATIONS,
                                 f"no-wrap-divisibility:{entry}:{index}")
                self.assertEqual(actual % a, 0)
                self.assertEqual(actual % b, 0)

    def test_07_complete_linux_definitions_and_exact_helper_lineage(self):
        inputs = author.read_pins(ROOT)
        definitions = author.linux_definitions(inputs)
        self.assertEqual(set(definitions), {"lcm", "lcm_not_zero", "gcd", "binary_gcd"})
        self.assertIn("return (a / gcd(a, b)) * b;", definitions["lcm"])
        self.assertIn("unsigned long l = lcm(a, b);", definitions["lcm_not_zero"])
        self.assertIn("if (l)\n\t\treturn l;", definitions["lcm_not_zero"])
        self.assertIn("return (b ? : a);", definitions["lcm_not_zero"])
        self.assertIn("static_branch_likely(&efficient_ffs_key)", definitions["gcd"])
        self.assertIn("b >>= __ffs(b);", definitions["binary_gcd"])
        lock = json.loads((ROOT / author.LOCK_REL).read_text())
        self.assertEqual(lock, author.make_lock(inputs))
        self.assertEqual(len(lock["files"]), 20)
        self.assertTrue(all(row["local_path"] == row["path"] for row in lock["files"]))
        lineage = json.loads(inputs[author.FIXTURES + "hia-whole-inverse.json"])
        old_module = inputs[author.FIXTURES + "gcd-parent.hepta.txt"]
        self.assertEqual(identity(old_module), {k: lineage["parent"][k] for k in identity(old_module)})
        forward = old_module.decode("ascii")
        for edit in lineage["edits"]:
            at = edit["position"]
            self.assertEqual(forward[at:at + len(edit["old"])], edit["old"])
            forward = forward[:at] + edit["new"] + forward[at + len(edit["old"]):]
        self.assertEqual(forward.encode("ascii"), RAW)
        reverse = RAW.decode("ascii")
        for edit in reversed(lineage["edits"]):
            at = edit["position"]
            self.assertEqual(reverse[at:at + len(edit["new"])], edit["new"])
            reverse = reverse[:at] + edit["old"] + reverse[at + len(edit["new"]):]
        self.assertEqual(reverse.encode("ascii"), old_module)
        for row in lineage["gcd_functions"]:
            old_name = "native_linux_gcd" + str(row["bits"]) + "_v1"
            new_name = "lcm_gcd" + str(row["bits"]) + "_v1"
            old = function_text(old_module, old_name).group()
            new = function_text(RAW, new_name).group()
            self.assertEqual(old.decode(), row["old"])
            self.assertEqual(new.decode(), row["new"])
            self.assertEqual(new.replace(new_name.encode(), old_name.encode(), 1), old)
        divider_parent = inputs[author.FIXTURES + "divider-parent.hepta.txt"]
        self.assertEqual(function_text(divider_parent, "lktime_delta_div_1000_v1").group().decode(),
                         lineage["divider"]["old"])
        self.assertEqual(function_text(RAW, "lcm_div_u64_v1").group().decode(),
                         lineage["divider"]["new"])
        PROPERTY_OBSERVATIONS.append({"check": "complete-four-Linux-and-three-private-bodies",
                                      "linux_files": 20, "complete_hia_inverse": True})

    def test_08_symmetry_and_not_zero_identities_preserve_raw_words(self):
        for index, row in enumerate(ROWS[::509]):
            entry, (left, right) = row["entry"], row["args"]
            value = observe(self, entry, left, right, PROPERTY_OBSERVATIONS, f"symmetric-a:{index}")
            swapped = observe(self, entry, right, left, PROPERTY_OBSERVATIONS, f"symmetric-b:{index}")
            require_word_result(self, value, swapped)
        for index, (normal, fallback) in enumerate(zip(ref.EXPORTS[:2], ref.EXPORTS[2:])):
            for a, b in ((0, 0), (0, 7), (7, 0), (6, 9), (MASK, MASK - 1), (1 << 63, MASK)):
                first = observe(self, normal, a, b, PROPERTY_OBSERVATIONS, f"normal:{index}:{a}:{b}")
                second = observe(self, fallback, a, b, PROPERTY_OBSERVATIONS, f"not-zero:{index}:{a}:{b}")
                aa, bb, _ = ref.normalize(normal, a, b)
                self.assertEqual(second, first if first else (bb if bb else aa))

    def test_09_modular_gcd_lcm_product_and_small_complete_grid(self):
        for entry in ref.EXPORTS:
            width, cap = ref.BITS[entry], (1 << ref.BITS[entry]) - 1
            for a in range(1, 17):
                for b in range(1, 17):
                    value = observe(self, entry, a, b, PROPERTY_OBSERVATIONS,
                                    f"grid:{entry}:{a}:{b}")
                    x, y = a, b
                    while y:
                        x, y = y, x % y
                    self.assertEqual(value * x, a * b)
                    self.assertEqual(value % a, 0)
                    self.assertEqual(value % b, 0)
            for index in range(32):
                a = (cap - index * 65537) & cap
                b = (cap - index * 17 - 1) & cap
                value = observe(self, entry, a, b, PROPERTY_OBSERVATIONS,
                                f"wide-product:{entry}:{index}")
                x, y = a, b
                while y:
                    x, y = y, x % y
                self.assertEqual((value * x) & cap, (a * b) & cap)

    def test_10_exact_fuel_boundary_and_four_recorded_refusals(self):
        before_calls, before_returns = vm.COUNTERS["calls"], vm.COUNTERS["returns"]
        for index, entry in enumerate(ref.EXPORTS):
            observe(self, entry, 21, 15, PROPERTY_OBSERVATIONS, f"fuel-baseline:{index}")
            exact = PROGRAM.last_context["instructions"]
            observe(self, entry, 21, 15, PROPERTY_OBSERVATIONS, f"fuel-exact:{index}", fuel=exact)
            with self.assertRaisesRegex(ValueError, "bounded interpreter fuel"):
                observe(self, entry, 21, 15, PROPERTY_OBSERVATIONS,
                        f"fuel-one-short:{index}", fuel=exact - 1)
        self.assertEqual(vm.COUNTERS["calls"] - before_calls, 12)
        self.assertEqual(vm.COUNTERS["returns"] - before_returns, 8)

    def test_11_forty_two_scoped_wrong_result_hia_mutants(self):
        before = len(MUTANT_OBSERVATIONS)
        for label, function, entry, old, new, arguments in semantic_mutations():
            changed = replace_in_function(RAW, function, old, new)
            program = vm.Interpreter(changed)
            expected = ref.expected(entry, *arguments)
            actual = observe(self, entry, *arguments, MUTANT_OBSERVATIONS, label,
                             program=program, expect_match=False)
            self.assertIs(type(actual), int)
            self.assertNotEqual(actual, expected, label)
            MUTANT_OBSERVATIONS[-1]["mutant_source"] = identity(changed)
            MUTANT_OBSERVATIONS[-1]["mutated_function"] = function
            MUTANT_OBSERVATIONS[-1]["old"] = old.decode()
            MUTANT_OBSERVATIONS[-1]["new"] = new.decode()
            MUTANT_OBSERVATIONS[-1]["distinguished"] = True
        self.assertEqual(len(MUTANT_OBSERVATIONS) - before, 42)

    def test_12_three_recorded_checked_shift_refusals(self):
        cases_to_refuse = [
            ("gcd-shift32", "lcm_gcd32_v1", ref.EXPORTS[0],
             b'right_one:u64 = const() {"value":1}',
             b'right_one:u64 = const() {"value":64}', (3, 6)),
            ("gcd-shift64", "lcm_gcd64_v1", ref.EXPORTS[1],
             b'right_one:u64 = const() {"value":1}',
             b'right_one:u64 = const() {"value":64}', (3, 6)),
            ("divider-shift65", "lcm_div_u64_v1", ref.EXPORTS[1],
             b"next_index:u64 = int.sub.wrap(bit_index,one)",
             b"next_index:u64 = int.add.wrap(bit_index,one)", (6, 9)),
        ]
        before_calls, before_returns = vm.COUNTERS["calls"], vm.COUNTERS["returns"]
        for label, function, entry, old, new, args in cases_to_refuse:
            changed = replace_in_function(RAW, function, old, new)
            program = vm.Interpreter(changed)
            with self.assertRaisesRegex(ValueError, "checked shift"):
                observe(self, entry, *args, MUTANT_OBSERVATIONS, label,
                        program=program, expect_match=False)
            MUTANT_OBSERVATIONS[-1]["mutant_source"] = identity(changed)
            MUTANT_OBSERVATIONS[-1]["mutated_function"] = function
            self.assertFalse(program.last_context["returned"])
        self.assertEqual(vm.COUNTERS["calls"] - before_calls, 3)
        self.assertEqual(vm.COUNTERS["returns"], before_returns)

    def test_13_fifty_typed_grammar_and_call_graph_refusals(self):
        rows = (
            ("wrong-profile", RAW.replace(b"hepta.hia.program.disjoint.v1", b"hepta.hia.program.v8", 1)),
            ("exports-order", RAW.replace(("exports(" + ",".join(ref.EXPORTS) + ")").encode(), ("exports(" + ",".join(reversed(ref.EXPORTS)) + ")").encode(), 1)),
            ("duplicate-export", RAW.replace(("exports(" + ",".join(ref.EXPORTS) + ")").encode(), ("exports(" + ",".join((ref.EXPORTS[0],) * 4) + ")").encode(), 1)),
            ("unknown-function", RAW.replace(b"fn lcm_gcd32_v1(", b"fn unknown_gcd(", 1)),
            ("return-type", RAW.replace(b" -> (u64) effects(trap)", b" -> (bool) effects(trap)", 1)),
            ("effect-drop", RAW.replace(b"effects(trap)", b"effects()", 1)),
            ("wrong-entry", RAW.replace(b"entry(start)", b"entry(done)", 1)),
            ("function-signature", RAW.replace(b"(left:u64,right:u64) ->", b"(left:bool,right:u64) ->", 1)),
            ("entry-block-signature", RAW.replace(b"block start(left:u64,right:u64)", b"block start(left:bool,right:u64)", 1)),
            ("duplicate-parameter", RAW.replace(b"block compute(co_left:u64,co_right:u64)", b"block compute(co_left:u64,co_left:u64)", 1)),
            ("duplicate-block", RAW.replace(b"block done(done_value:u64)", b"block start(done_value:u64)", 1)),
            ("duplicate-global-block-ssa", RAW.replace(b"block done(done_value:u64)\n  ret(done_value)", b"block done(left:u64)\n  ret(left)", 1)),
            ("duplicate-result-ssa", RAW.replace(b"word_mask:u64 = const()", b"left:u64 = const()", 1)),
            ("undefined-value", RAW.replace(b"bit.and(left,word_mask)", b"bit.and(missing,word_mask)", 1)),
            ("cross-block-value", RAW.replace(b"call(co_left,co_right)", b"call(left,co_right)", 1)),
            ("u64-condition", RAW.replace(b"branch left_is_zero ", b"branch initial_zero ", 1)),
            ("edge-arity", RAW.replace(b"done(initial_zero)", b"done(initial_zero,normalized_left)", 1)),
            ("edge-type", RAW.replace(b"done(initial_zero)", b"done(left_is_zero)", 1)),
            ("unknown-block", RAW.replace(b"done(initial_zero)", b"absent(initial_zero)", 1)),
            ("bool-constant", RAW.replace(b'{"value":4294967295}', b'{"value":true}', 1)),
            ("float-constant", RAW.replace(b'{"value":4294967295}', b'{"value":1.0}', 1)),
            ("negative-constant", RAW.replace(b'{"value":4294967295}', b'{"value":-1}', 1)),
            ("overflow-constant", RAW.replace(b'{"value":4294967295}', b'{"value":18446744073709551616}', 1)),
            ("duplicate-constant-key", RAW.replace(b'{"value":4294967295}', b'{"value":1,"value":4294967295}', 1)),
            ("extra-constant-key", RAW.replace(b'{"value":4294967295}', b'{"value":4294967295,"extra":0}', 1)),
            ("noncanonical-constant-space", RAW.replace(b'{"value":4294967295}', b'{"value": 4294967295}', 1)),
            ("early-terminator", RAW.replace(b"  word_mask:u64 = const()", b"  ret(left)\n  word_mask:u64 = const()", 1)),
            ("missing-terminator", RAW.replace(b"  ret(selected_product)\n", b"", 1)),
            ("unsupported-operation", RAW.replace(b"bit.and(left,word_mask)", b"bit.xor(left,word_mask)", 1)),
            ("external-call", RAW.replace(b'{"function":"lcm_gcd32_v1"}', b'{"function":"external_function"}', 1)),
            ("recursive-call", RAW.replace(b'{"function":"lcm_gcd32_v1"}', b'{"function":"native_linux_lcm32_v1"}', 1)),
            ("wrong-fixed-call-order", RAW.replace(b'{"function":"lcm_gcd32_v1"}', b'{"function":"lcm_div_u64_v1"}', 1)),
            ("missing-fixed-call", RAW.replace(b'call(co_left,co_right) {"function":"lcm_gcd32_v1"}', b'bit.or(co_left,co_right)', 1)),
            ("duplicate-fixed-call", RAW.replace(b"  common_divisor:u64 = call", b'  redundant_call:u64 = call(co_left,co_right) {"function":"lcm_gcd32_v1"}\n  common_divisor:u64 = call', 1)),
            ("call-result-type", RAW.replace(b"common_divisor:u64 = call", b"common_divisor:bool = call", 1)),
            ("call-too-few-args", RAW.replace(b"call(co_left,co_right)", b"call(co_left)", 1)),
            ("call-too-many-args", RAW.replace(b"call(co_left,co_right)", b"call(co_left,co_right,co_left)", 1)),
            ("call-argument-type", RAW.replace(b"  common_divisor:u64 = call(co_left,co_right)", b"  wrong_type:bool = compare.eq(co_left,co_right)\n  common_divisor:u64 = call(wrong_type,co_right)", 1)),
            ("extra-call-attribute", RAW.replace(b'{"function":"lcm_gcd32_v1"}', b'{"function":"lcm_gcd32_v1","extra":0}', 1)),
            ("duplicate-call-attribute", RAW.replace(b'{"function":"lcm_gcd32_v1"}', b'{"function":"bad","function":"lcm_gcd32_v1"}', 1)),
            ("call-nonstring-target", RAW.replace(b'{"function":"lcm_gcd32_v1"}', b'{"function":1}', 1)),
            ("call-noncanonical-space", RAW.replace(b'{"function":"lcm_gcd32_v1"}', b'{"function": "lcm_gcd32_v1"}', 1)),
            ("non-ascii", RAW.replace(b"word_mask", b"word_\xffmask", 1)),
            ("blank-line", RAW.replace(b"\nfn ", b"\n\nfn ", 1)),
            ("carriage-return", RAW.replace(b"\n", b"\r\n", 1)),
            ("missing-final-lf", RAW[:-1]),
            ("incomplete-function", RAW[:-4]),
            ("bounded-instruction-inventory", RAW.replace(b"  ret(selected_product)\n", b"".join(("  surplus" + str(i) + ':u64 = const() {"value":0}\n').encode() for i in range(49)) + b"  ret(selected_product)\n", 1)),
            ("bounded-source-bytes", RAW[:-4] + b" " * 16385 + b"end\n"),
            ("function-order", RAW[:RAW.index(b"fn ")] + b"".join(function_text(RAW, name).group() for name in reversed(vm.ALL_FUNCTIONS))),
        )
        self.assertEqual(len(rows), 50)
        self.assertEqual(len({label for label, _ in rows}), 50)
        calls_before = vm.COUNTERS["calls"]
        for label, changed in rows:
            self.assertNotEqual(changed, RAW)
            try:
                vm.Interpreter(changed)
            except (ValueError, UnicodeError, json.JSONDecodeError) as error:
                PARSER_OBSERVATIONS.append({"label": label, "source": identity(changed),
                                            "error_type": type(error).__name__, "message": str(error)})
            else:
                self.fail("parser accepted " + label)
        self.assertEqual(len(PARSER_OBSERVATIONS), 50)
        self.assertEqual(vm.COUNTERS["calls"], calls_before)

    def test_14_exact_python_carriers_and_private_divisor_admission(self):
        class Word(int):
            pass
        before_calls = vm.COUNTERS["calls"]
        bad_words = (False, True, 0.0, 1.0, -1, 1 << 64, "0", None, Word(0))
        refusals = 0
        for entry in ref.EXPORTS:
            for value in bad_words:
                for args in ((value, 1), (1, value)):
                    with self.assertRaises(ValueError):
                        PROGRAM.run(entry, *args)
                    with self.assertRaises(ValueError):
                        ref.expected(entry, *args)
                    refusals += 1
        for name in ("lcm_gcd32_v1", "lcm_div_u64_v1", "", False, 0, None):
            with self.assertRaises(ValueError):
                PROGRAM.run(name, 1, 1)
            refusals += 1
        for fuel in (False, 1.0, 0, -1, 4097):
            with self.assertRaises(ValueError):
                PROGRAM.run(ref.EXPORTS[0], 1, 1, fuel=fuel)
            refusals += 1
        for trace in (0, 1, None, "true"):
            with self.assertRaises(ValueError):
                PROGRAM.run(ref.EXPORTS[0], 1, 1, trace=trace)
            refusals += 1
        for divisor in (0, False, 1.0, -1, 1 << 64):
            with self.assertRaises(ValueError):
                PROGRAM.run_private("lcm_div_u64_v1", 1, divisor)
            refusals += 1
        with self.assertRaises(ValueError):
            PROGRAM.run_private(ref.EXPORTS[0], 1, 1)
        refusals += 1
        self.assertEqual(refusals, 93)
        self.assertEqual(vm.COUNTERS["calls"], before_calls)
        PROPERTY_OBSERVATIONS.append({"check": "pre-admission-refusals", "refusals": refusals,
                                      "new_interpreter_calls": 0, "strict_bool_float": True})

    def test_15_wide_product_oracle_remains_independent_of_hia(self):
        raw = (ROOT / "tests/linux_lcm_v1_reference.py").read_text()
        tree = ast.parse(raw)
        self.assertFalse(any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in ast.walk(tree)))
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertEqual(set(functions), {"raw_word", "normalize", "expected"})
        expected = functions["expected"]
        calls = {node.func.id for node in ast.walk(expected)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertEqual(calls, {"normalize"})
        operations = [type(node.op) for node in ast.walk(expected) if isinstance(node, ast.BinOp)]
        self.assertIn(ast.Mod, operations)
        self.assertIn(ast.Mult, operations)
        self.assertIn(ast.FloorDiv, operations)
        self.assertIn(ast.BitAnd, operations)
        self.assertIn("((a * b) // x) & mask", raw)
        self.assertNotIn("int.shr.checked", raw)
        self.assertNotIn("lcm_gcd", raw)
        self.assertNotIn("lcm_div", raw)
        for entry in ref.EXPORTS:
            cap = (1 << ref.BITS[entry]) - 1
            require_word_result(self, cap, ref.expected(entry, cap, cap))
            require_word_result(self, 2, ref.expected(entry, cap, cap - 1))
        PROPERTY_OBSERVATIONS.append({"check": "independent-wide-product-division-oracle",
                                      "imports": 0, "implementation_calls": 0})

    def test_16_exact_scaling_and_positive_modular_lcm_valuation(self):
        count = 0
        for entry in ref.EXPORTS:
            width, cap = ref.BITS[entry], (1 << ref.BITS[entry]) - 1
            for base_index, (a, b, least) in enumerate(((3, 5, 15), (6, 9, 18), (7, 21, 21))):
                for shift in range(width):
                    if least << shift > cap:
                        continue
                    result = observe(self, entry, a << shift, b << shift,
                                     PROPERTY_OBSERVATIONS, f"scale:{entry}:{base_index}:{shift}")
                    self.assertEqual(result, least << shift)
                    count += 1
        self.assertEqual(count, 532)
        positives = 0
        for row in CORPUS_OBSERVATIONS:
            a, b, _ = ref.normalize(row["entry"], *row["arguments"])
            if a and b:
                actual = row["actual"]
                self.assertGreater(actual, 0)
                valuation = (actual & -actual).bit_length() - 1
                expected = max((a & -a).bit_length() - 1, (b & -b).bit_length() - 1)
                self.assertEqual(valuation, expected)
                self.assertLess(valuation, ref.BITS[row["entry"]])
                positives += 1
        PROPERTY_OBSERVATIONS.append({"check": "nonzero-modular-LCM-valuation",
                                      "positive_corpus_rows": positives, "scaling_rows": count})

    def test_17_four_pin_and_twelve_fixed_source_refusals(self):
        original = author.PINS
        for field, replacement in (("bytes", 0), ("sha256", "0" * 64),
                                   ("git_blob", "0" * 40), ("mode", 0)):
            changed = copy.deepcopy(original)
            changed[0][field] = replacement
            author.PINS = changed
            try:
                with self.assertRaises(ValueError):
                    author.read_pins(ROOT)
            finally:
                author.PINS = original
            PROPERTY_OBSERVATIONS.append({"check": "pin-refusal", "field": field,
                                          "replacement": replacement})
        inputs = author.read_pins(ROOT)
        mutations = (
            ("lcm-divide-before-multiply", author.LCM_HEADER,
             b"return (a / gcd(a, b)) * b;", b"return (a * b) / gcd(a, b);"),
            ("not-zero-fallback", author.LCM_HEADER,
             b"return (b ? : a);", b"return (a ? : b);"),
            ("gcd-zero-guard", author.HEADER, b"if (!a || !b)", b"if (!a && !b)"),
            ("binary-gcd-scan", author.HEADER, b"b >>= __ffs(b);", b"b >>= 1;"),
            ("lcm-declaration", author.LCM_DECLARATION_HEADER,
             b"unsigned long lcm(", b"unsigned int lcm("),
            ("gcd-declaration", author.DECLARATION_HEADER,
             b"DECLARE_STATIC_KEY_TRUE(efficient_ffs_key);", b"DECLARE_STATIC_KEY_TRUE(other_key);"),
            ("u32-type", "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
             b"typedef unsigned int __u32;", b"typedef unsigned long __u32;"),
            ("word-width", "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
             b"#define BITS_PER_LONG 64", b"#define BITS_PER_LONG 63"),
            ("x86-width", "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
             b"defined(__x86_64__) && !defined(__ILP32__)", b"defined(__x86_64__) && defined(__ILP32__)"),
            ("swap", "tests/linux_reference/lcm_locked/include/linux/minmax.h",
             b"#define swap(a, b)", b"#define alternate_swap(a, b)"),
            ("u64-code", author.COMPILER_FIXTURES + "generate_hia_selfhost.py.txt",
             b'"u64": 1', b'"u64": 2'),
            ("checked-shift-effect", author.COMPILER_FIXTURES + "hia_selfhost_effects.py.txt",
             b'"int.shr.checked": 8', b'"int.shr.checked": 0'),
        )
        for label, path, old, new in mutations:
            self.assertIn(old, inputs[path])
            changed = dict(inputs)
            changed[path] = inputs[path].replace(old, new)
            with self.assertRaises(ValueError):
                author.linux_definitions(changed)
            PROPERTY_OBSERVATIONS.append({"check": "fixed-semantic-refusal", "label": label,
                                          "path": path, "old": old.decode(), "new": new.decode(),
                                          "changed_source": identity(changed[path])})
        self.assertEqual(len(mutations), 12)
        self.assertIs(author.PINS, original)

    def test_18_complete_typed_parent_reconstruction_and_scope(self):
        parent = (ROOT / author.VM_PARENT).read_bytes()
        current = (ROOT / "tests/linux_lcm_v1_text.py").read_bytes()
        proof = json.loads((ROOT / author.VM_LINEAGE).read_text())
        self.assertEqual(identity(parent), {key: proof["parent"][key] for key in identity(parent)})
        self.assertEqual(identity(current), {key: proof["candidate"][key] for key in identity(current)})
        self.assertEqual(len(proof["edits"]), 16)
        forward = parent.decode("ascii")
        for edit in proof["edits"]:
            at = edit["position"]
            self.assertEqual(forward[at:at + len(edit["old"])], edit["old"])
            forward = forward[:at] + edit["new"] + forward[at + len(edit["old"]):]
        self.assertEqual(forward.encode("ascii"), current)
        reverse = current.decode("ascii")
        for edit in reversed(proof["edits"]):
            at = edit["position"]
            self.assertEqual(reverse[at:at + len(edit["new"])], edit["new"])
            reverse = reverse[:at] + edit["old"] + reverse[at + len(edit["new"]):]
        self.assertEqual(reverse.encode("ascii"), parent)
        before_functions, after_functions = top_level_functions(parent.decode()), top_level_functions(current.decode())
        for name in ("parameters", "arguments"):
            self.assertEqual(before_functions[name], after_functions[name])
        typed_fragments = []
        for raw in (parent, current):
            text = raw.decode()
            lines = text.splitlines(keepends=True)
            module = ast.parse(text)
            cls = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "Interpreter")
            node = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "typed")
            first = min([node.lineno] + [item.lineno for item in node.decorator_list])
            typed_fragments.append("".join(lines[first - 1:node.end_lineno]))
        self.assertEqual(*typed_fragments)
        self.assertNotIn("eval(", current.decode())
        self.assertNotIn("exec(", current.decode())
        self.assertNotIn("ctypes", current.decode())
        self.assertNotIn("subprocess", current.decode())
        PROPERTY_OBSERVATIONS.append({"check": "typed-full-parent-inverse",
                                      "edits": 16, "ancestor_execution": 0,
                                      "strict_typed_helper_unchanged": True})

    def test_19_deterministic_pair_parent_and_author_helpers(self):
        self.assertEqual(cases.corpus(), ROWS)
        parent = (ROOT / (author.FIXTURES + "cases-parent.py.txt")).read_text()
        current = (ROOT / "tests/linux_lcm_v1_cases.py").read_text()
        proof = json.loads((ROOT / (author.FIXTURES + "cases-whole-inverse.json")).read_text())
        forward = parent
        for edit in proof["edits"]:
            at = edit["position"]
            self.assertEqual(forward[at:at + len(edit["old"])], edit["old"])
            forward = forward[:at] + edit["new"] + forward[at + len(edit["old"]):]
        self.assertEqual(forward, current)
        reverse = current
        for edit in reversed(proof["edits"]):
            at = edit["position"]
            self.assertEqual(reverse[at:at + len(edit["new"])], edit["new"])
            reverse = reverse[:at] + edit["old"] + reverse[at + len(edit["new"]):]
        self.assertEqual(reverse, parent)
        old, new = top_level_functions(parent), top_level_functions(current)
        for name in ("boundary_pairs", "pairs"):
            self.assertEqual(old[name], new[name])
        old = top_level_functions((ROOT / (author.FIXTURES + "author-parent.py.txt")).read_text())
        new = top_level_functions((ROOT / "tools/author_linux_lcm_v1.py").read_text())
        for name in ("identity", "json_bytes", "read_pins", "render", "emit", "main"):
            self.assertEqual(old[name], new[name])
        self.assertEqual(author.render(), RAW)
        self.assertEqual(author.json_bytes(author.make_abi()), (ROOT / author.ABI_REL).read_bytes())
        self.assertEqual(author.json_bytes(author.make_lock(author.read_pins(ROOT))),
                         (ROOT / author.LOCK_REL).read_bytes())
        PROPERTY_OBSERVATIONS.append({"check": "complete-case-and-author-parent-bodies",
                                      "pair_functions_unchanged": 2, "author_functions_unchanged": 6,
                                      "ancestor_execution": 0})

    def test_20_complete_attempt_return_exception_and_parser_census(self):
        attempts = CALL_EVENTS[::2]
        outcomes = CALL_EVENTS[1::2]
        self.assertEqual(len(attempts), len(outcomes))
        self.assertEqual([row["id"] for row in attempts], list(range(1, len(attempts) + 1)))
        self.assertTrue(all(row["event"] == "attempt" for row in attempts))
        self.assertEqual([row["id"] for row in outcomes], [row["id"] for row in attempts])
        returned = [row for row in outcomes if row["event"] == "returned"]
        raised = [row for row in outcomes if row["event"] == "raised"]
        self.assertEqual(len(returned) + len(raised), len(attempts))
        self.assertEqual(len(raised), 7)
        self.assertTrue(all(row["error_type"] == "ValueError" for row in raised))
        self.assertEqual(vm.COUNTERS["calls"], len(attempts))
        self.assertEqual(vm.COUNTERS["returns"], len(returned))
        self.assertEqual(vm.COUNTERS["calls"] - vm.COUNTERS["returns"], 7)
        self.assertEqual(vm.COUNTERS["parses"], 96)
        admitted = [row for rows in (CORPUS_OBSERVATIONS, GOLDEN_OBSERVATIONS,
                                     PROPERTY_OBSERVATIONS, MUTANT_OBSERVATIONS)
                    for row in rows if row.get("kind") in ("returned", "raised")]
        self.assertEqual(len(admitted), len(attempts))
        self.assertEqual({row["id"] for row in admitted}, {row["id"] for row in attempts})
        self.assertEqual(len(CORPUS_OBSERVATIONS), 29760)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 128)
        self.assertEqual(len(MUTANT_OBSERVATIONS), 45)
        self.assertEqual(sum(row["kind"] == "returned" for row in MUTANT_OBSERVATIONS), 42)
        self.assertEqual(len(PARSER_OBSERVATIONS), 50)
        self.assertLessEqual(PROGRAM.stats["maximum_call_steps"], 3920)
        self.assertEqual(PROGRAM.stats["maximum_call_depth"], 3)
        PROPERTY_OBSERVATIONS.append({"check": "complete-original-counters",
                                      "counts": dict(vm.COUNTERS), "raises": len(raised),
                                      "attempt_records": len(attempts), "outcome_records": len(outcomes),
                                      "new_machine_execution": 0})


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
        "schema": "heptakernel.linux-lcm-v1-source-controls.v1",
        "status": "PASS" if passed else "FAIL", "tests_run": result.testsRun,
        "expected_tests": 20, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "observation_streams": streams, "counts": dict(vm.COUNTERS),
        "vm_calls_minus_returns": vm.COUNTERS["calls"] - vm.COUNTERS["returns"],
        "canonical_program_stats": copy.deepcopy(PROGRAM.stats) if PROGRAM is not None else None,
        "scope": "Actual bounded HIA text interpretation with fixed internal calls and independent wide-product LCM oracle; no machine execution.",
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
