#!/usr/bin/env python3
"""Pure source/model/text-IR controls; no compiler, native loader or hardware."""
import ast
import hashlib
import json
import unittest
from pathlib import Path

import author_linux_ktime_order_v1 as author
import linux_ktime_order_v1_reference as reference
import linux_ktime_order_v1_cases as cases
import linux_ktime_order_v1_text as text_ir

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = {"vectors": [], "mutants": [], "facts": {}, "refusals": []}


class KtimeOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = {name: (ROOT / name).read_bytes() for name in author.source_paths()}
        cls.source = cls.bundle[author.SOURCE].decode()
        cls.parsed = text_ir.parse(cls.source)
        cls.rows = cases.selected_cases()

    def test_complete_source_binding(self):
        result = author.check(ROOT)
        self.assertEqual(result["status"], "SOURCE_BOUND")
        self.assertTrue(result["whole_compare_inverse"])
        self.assertEqual(result["functions"], 3)
        self.assertEqual(result["blocks"], 7)
        self.assertEqual(tuple(result["exports"]), reference.ENTRIES)
        self.assertEqual(result["imports"], [])
        self.assertEqual(set(result["inputs"]), set(self.bundle))
        for key in ("compiler_executions", "decoder_executions", "gate_calls",
                    "subject_loads", "native_calls", "guest_executions"):
            self.assertEqual(result[key], 0)
        EVIDENCE["source_binding"] = result

    def test_exact_mixed_scalar_abi(self):
        abi = json.loads(self.bundle[author.ABI])
        self.assertEqual(abi["export_count"], 3)
        self.assertEqual(abi["buffer_roots"], 0)
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual([e["name"] for e in abi["exports"]], list(reference.ENTRIES))
        self.assertEqual([e["result_code"] for e in abi["exports"]], [1, 5, 5])
        self.assertEqual([e["result"] for e in abi["exports"]], ["u64", "bool", "bool"])
        for entry in abi["exports"]:
            self.assertEqual(entry["parameter_codes"], [1, 1])
            self.assertEqual(entry["scalar_register_words"], 2)
            self.assertEqual(entry["effect_mask"], 0)
            self.assertEqual(entry["effects"], [])
            self.assertEqual(entry["metadata_contract"], 1)
        self.assertEqual(abi["exports"][0]["canonical_raw_returns"],
                         [0, 1, reference.MASK])
        self.assertFalse(abi["compare_return"]["negative_one_is_errno"])
        self.assertFalse(abi["compare_return"]["upper_bits_unspecified"])
        self.assertFalse(abi["default_runtime_integrated"])

    def test_pinned_c_and_type_definitions(self):
        lock = json.loads(self.bundle[author.LOCK])
        self.assertEqual(lock["commit"], author.LINUX_COMMIT)
        self.assertEqual(set(lock["source_functions"]),
                         {"ktime_compare", "ktime_after", "ktime_before"})
        originals = author.linux_functions(self.bundle[author.HEADER].decode())
        for name, original in originals.items():
            self.assertEqual(lock["source_functions"][name]["original_text"], original)
            for key, value in author.identity(original.encode()).items():
                self.assertEqual(lock["source_functions"][name][key], value)
        self.assertEqual(lock["type_chain"],
                         ["ktime_t is s64", "s64 is __s64", "__s64 is signed long long"])
        self.assertEqual(set(lock["files"]), set(author.LINUX_PINS))

    def test_independent_oracle_has_no_source_dependency(self):
        for path, permitted in (
            (author.REFERENCE, set()),
            (author.CASES, {"linux_ktime_order_v1_reference"}),
        ):
            tree = ast.parse(self.bundle[path])
            seen = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    seen.update(x.name for x in node.names)
                if isinstance(node, ast.ImportFrom):
                    seen.add(node.module)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec", "compile", "open", "__import__"})
            self.assertEqual(seen, permitted)
        self.assertNotIn("author.", self.bundle[author.REFERENCE].decode())
        self.assertNotIn("text_ir", self.bundle[author.REFERENCE].decode())

    def test_exact_raw_u64_domain_refusals(self):
        invalid = (-1, 1 << 64, True, False, 0.0, 1.0, None, "1", b"1", [], {})
        for entry in reference.ENTRIES:
            for bad in invalid:
                for arguments in ((bad, 0), (0, bad)):
                    with self.assertRaises(ValueError):
                        reference.expected(entry, arguments)
                    with self.assertRaises(ValueError):
                        text_ir.run(self.parsed, entry, *arguments)
        for arguments in ((), (0,), (0, 0, 0), "00", {0: 0, 1: 0}):
            with self.assertRaises(ValueError):
                reference.expected(reference.ENTRIES[0], arguments)
        with self.assertRaises(ValueError):
            reference.oracle("not-a-public-entry", 0, 0)
        for bad in (reference.S64_MIN - 1, reference.S64_MAX + 1, True, None):
            with self.assertRaises(ValueError):
                reference.encode_signed(bad)
        EVIDENCE["facts"]["raw_domain"] = "All integers 0..UINT64_MAX; Python bool and coercions refused."

    def test_literal_signed_goldens(self):
        for lhs, rhs, relation in cases.mathematical_goldens():
            args = (reference.encode_signed(lhs), reference.encode_signed(rhs))
            wanted = (reference.MASK if relation == -1 else relation,
                      int(relation == 1), int(relation == -1))
            for entry, expected in zip(reference.ENTRIES, wanted):
                self.assertEqual(reference.oracle(entry, *args), expected)
                self.assertEqual(text_ir.run(self.parsed, entry, *args)["return"], expected)
        EVIDENCE["facts"]["literal_goldens"] = len(cases.mathematical_goldens())

    def test_corpus_unique_and_complete_bit_stimuli(self):
        pairs = cases.selected_pairs()
        args = [row["arguments"] for row in pairs]
        self.assertEqual(len(args), len(set(args)))
        self.assertGreater(len(args), 1000)
        self.assertLessEqual(len(args), 4096)
        self.assertEqual(len(self.rows), 3 * len(args))
        self.assertEqual(len({row["id"] for row in self.rows}), len(self.rows))
        self.assertEqual(self.rows, cases.selected_cases())
        arg_set = set(args)
        for bit in range(64):
            for value in (1 << bit, reference.MASK ^ (1 << bit)):
                self.assertIn((value, value), arg_set)
                for anchor in cases.ANCHORS:
                    self.assertIn((value, anchor), arg_set)
                    self.assertIn((anchor, value), arg_set)
        for lhs in cases.BOUNDARY_SIGNED:
            for rhs in cases.BOUNDARY_SIGNED:
                self.assertIn((reference.encode_signed(lhs),
                               reference.encode_signed(rhs)), arg_set)
        EVIDENCE["facts"]["unique_ordered_pairs"] = len(args)
        EVIDENCE["facts"]["unique_vectors"] = len(self.rows)
        EVIDENCE["facts"]["entry_counts"] = {
            entry: sum(row["entry"] == entry for row in self.rows)
            for entry in reference.ENTRIES
        }

    def test_all_vectors_against_text_interpreter(self):
        visited = {entry: set() for entry in reference.ENTRIES}
        for row in self.rows:
            observation = text_ir.run(self.parsed, row["entry"], *row["arguments"])
            expected = reference.expected(row["entry"], row["arguments"])
            self.assertEqual(type(observation["return"]), int)
            self.assertEqual(row["expected_return"], expected)
            self.assertEqual(observation["return"], expected, row["id"])
            if row["entry"] == reference.ENTRIES[0]:
                self.assertIn(observation["return"], (0, 1, reference.MASK))
            else:
                self.assertIn(observation["return"], (0, 1))
            visited[row["entry"]].update(observation["blocks"])
            EVIDENCE["vectors"].append({**row, "observed_text_return": observation["return"],
                                        "visited_blocks": observation["blocks"],
                                        "interpreted_instructions": observation["instructions"]})
        for entry, labels in visited.items():
            self.assertEqual(labels, set(self.parsed[entry]["blocks"]))
        EVIDENCE["facts"]["all_blocks_covered"] = {k: sorted(v) for k, v in visited.items()}

    def test_reflexivity_antisymmetry_and_predicate_relation(self):
        cmp, after, before = reference.ENTRIES
        for row in cases.selected_pairs():
            a, b = row["arguments"]
            left = reference.signed_value(reference.oracle(cmp, a, b))
            right = reference.signed_value(reference.oracle(cmp, b, a))
            self.assertEqual(left, -right)
            self.assertEqual(reference.oracle(after, a, b), int(left > 0))
            self.assertEqual(reference.oracle(before, a, b), int(left < 0))
            self.assertEqual(reference.oracle(cmp, a, a), 0)
            self.assertEqual(reference.oracle(after, a, a), 0)
            self.assertEqual(reference.oracle(before, a, a), 0)

    def test_transitivity_and_all_u64_rank_partition(self):
        values = cases.BOUNDARY_SIGNED
        raw = [reference.encode_signed(x) for x in values]
        ranks = [(x + reference.SIGN) % reference.MODULUS for x in raw]
        self.assertEqual(ranks, [x + reference.SIGN for x in values])
        self.assertEqual(ranks, sorted(ranks))
        for a, b, c in zip(values, values[1:], values[2:]):
            self.assertLess(a, b)
            self.assertLess(b, c)
            self.assertEqual(reference.oracle(reference.ENTRIES[0],
                                               reference.encode_signed(a),
                                               reference.encode_signed(c)), reference.MASK)
        # An exact half-range separation has ordinary signed ordering, with no
        # jiffies ring ambiguity and no subtraction overflow.
        self.assertEqual(reference.oracle(reference.ENTRIES[0], 0, reference.SIGN), 1)
        self.assertEqual(reference.oracle(reference.ENTRIES[0], reference.SIGN, 0), reference.MASK)
        self.assertEqual(reference.oracle(reference.ENTRIES[1], 0, reference.SIGN), 1)
        self.assertEqual(reference.oracle(reference.ENTRIES[1], reference.SIGN, 0), 0)
        EVIDENCE["facts"]["full_domain_proof"] = (
            "For x<2^63 rank=x+2^63; for x>=2^63 rank=x-2^63; "
            "both equal signed(x)+2^63. These two cases partition every u64."
        )

    def assert_semantic_mutant(self, name, changed, entry, args):
        self.assertNotEqual(changed, self.source)
        parsed = text_ir.parse(changed)
        actual = text_ir.run(parsed, entry, *args)["return"]
        expected = reference.oracle(entry, *args)
        self.assertNotEqual(actual, expected, name)
        EVIDENCE["mutants"].append({
            "name": name, "source_sha256": hashlib.sha256(changed.encode()).hexdigest(),
            "entry": entry, "arguments": args, "mutant_return": actual,
            "independent_expected": expected, "rejected_by": "semantic mismatch",
        })

    def test_mutant_unsigned_order(self):
        changed = self.source.replace('{"value":9223372036854775808}', '{"value":0}')
        self.assert_semantic_mutant("unsigned-order", changed, reference.ENTRIES[0],
                                   (reference.MASK, 0))

    def test_mutant_off_by_one_sign_boundary(self):
        changed = self.source.replace('{"value":9223372036854775808}',
                                      '{"value":9223372036854775807}')
        self.assert_semantic_mutant("sign-boundary-minus-one", changed, reference.ENTRIES[0],
                                   (reference.SIGN, reference.SIGN + 1))

    def test_mutant_negative_one_narrowed_to_u32(self):
        changed = self.source.replace('{"value":18446744073709551615}',
                                      '{"value":4294967295}')
        self.assert_semantic_mutant("negative-one-loses-upper32", changed,
                                   reference.ENTRIES[0], (reference.MASK, 0))

    def test_mutant_after_direction(self):
        changed = self.source.replace("answer:bool = compare.gt(", "answer:bool = compare.lt(", 1)
        self.assert_semantic_mutant("after-direction", changed, reference.ENTRIES[1],
                                   (1, reference.MASK))

    def test_mutant_before_direction(self):
        changed = self.source.replace("answer:bool = compare.lt(", "answer:bool = compare.gt(", 1)
        self.assert_semantic_mutant("before-direction", changed, reference.ENTRIES[2],
                                   (reference.SIGN, reference.SIGN - 1))

    def test_mutant_equal_is_one(self):
        changed = self.source.replace('zero:u64 = const() {"value":0}',
                                      'zero:u64 = const() {"value":1}', 1)
        self.assert_semantic_mutant("equality-is-one", changed, reference.ENTRIES[0],
                                   (reference.SIGN, reference.SIGN))

    def test_structural_scalar_refusals(self):
        mutations = {
            "bool-as-u64": self.source.replace("-> (bool) effects()", "-> (u64) effects()", 1),
            "new-effect": self.source.replace("effects() entry", "effects(read) entry", 1),
            "new-import": self.source.replace("\nfn ", "\nimports(forbidden)\nfn ", 1),
            "truncated-parameter": self.source.replace("lhs:u64,rhs:u64", "lhs:u32,rhs:u64", 1),
            "unknown-operation": self.source.replace("int.add.wrap", "call", 1),
            "negative-constant": self.source.replace('{"value":9223372036854775808}', '{"value":-1}', 1),
            "out-of-u64-constant": self.source.replace('{"value":9223372036854775808}', '{"value":18446744073709551616}', 1),
            "branch-binding": self.source.replace("not_less(ordered_lhs,ordered_rhs)",
                                                  "not_less(ordered_lhs)", 1),
            "return-cycle": self.source.replace("branch greater greater_result() equal_result()",
                                                 "branch greater not_less(not_less_lhs,not_less_rhs) equal_result()", 1),
        }
        for name, changed in mutations.items():
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    text_ir.parse(changed)
            EVIDENCE["refusals"].append({
                "name": name, "source_sha256": hashlib.sha256(changed.encode()).hexdigest(),
                "rejected_by": "bounded typed scalar parser",
            })

    def test_pinned_input_and_complete_abi_refusals(self):
        for path in (*author.PINS, *author.LINUX_PINS):
            bundle = dict(self.bundle)
            bundle[path] = bytes([bundle[path][0] ^ 1]) + bundle[path][1:]
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    author.validate_bundle(bundle)
        for path in (author.SOURCE, author.ABI, author.LOCK):
            bundle = dict(self.bundle)
            bundle[path] += b"\n"
            with self.assertRaises(ValueError):
                author.validate_bundle(bundle)
        bundle = dict(self.bundle)
        abi = json.loads(bundle[author.ABI])
        abi["exports"][1]["result_code"] = 1
        bundle[author.ABI] = author.json_bytes(abi)
        with self.assertRaises(ValueError):
            author.validate_bundle(bundle)
        missing = dict(self.bundle)
        del missing[author.DOC]
        with self.assertRaises(ValueError):
            author.validate_bundle(missing)
        extra = dict(self.bundle)
        extra["unexpected-source.py"] = b""
        with self.assertRaises(ValueError):
            author.validate_bundle(extra)

    def test_full_compare_inverse(self):
        original = author.function_text(self.bundle[author.ANCESTOR].decode(),
                                        "ltv_signed_compare_v1")
        candidate = author.function_text(self.source, reference.ENTRIES[0])
        restored = candidate.replace("fn native_linux_ktime_compare_v1(",
                                     "fn ltv_signed_compare_v1(", 1)
        self.assertEqual(restored.encode(), original.encode())
        EVIDENCE["facts"]["whole_compare_inverse_sha256"] = hashlib.sha256(
            original.encode()).hexdigest()


if __name__ == "__main__":
    unittest.main(verbosity=2)
