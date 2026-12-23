"""Full-word semantic checks for the fixed Linux ktime_add_safe source."""
import ast
import json
import os
import unittest
from pathlib import Path
import author_linux_ktime_add_safe_v1 as author
import linux_ktime_add_safe_v1_reference as reference
import linux_ktime_add_safe_v1_cases as cases
import linux_ktime_add_safe_v1_text as text_ir

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = {"vectors": [], "mutants": [], "facts": {}, "refusals": []}

class KtimeAddSafeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE_REL).read_text()
        cls.program = text_ir.parse(cls.source)
        cls.rows = cases.selected_cases()

    def test_complete_authored_source_and_capacity(self):
        report = author.check(ROOT)
        self.assertEqual(report["status"], "SOURCE_BOUND")
        self.assertEqual(report["declared_inputs"], 24)
        self.assertEqual(report["source_counts"], {"functions": 1, "blocks": 5, "instructions": 16})
        self.assertEqual(tuple(report["exports"]), reference.EXPORTS)
        self.assertEqual(self.source.encode(), author.render())
        EVIDENCE["source_binding"] = report

    def test_exact_scalar_abi_and_linux_lock(self):
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual((abi["export_count"], abi["import_count"], abi["buffers"], abi["state"]),
                         (1, 0, 0, 0))
        row = abi["exports"][0]
        self.assertEqual(row["name"], reference.EXPORTS[0])
        self.assertEqual(row["parameters"], ["lhs:u64", "rhs:u64"])
        self.assertEqual(row["parameter_codes"], [1, 1])
        self.assertEqual((row["scalar_register_words"], row["result"], row["result_code"],
                          row["effect_mask"], row["effects"]), (2, "u64", 1, 0, []))
        self.assertEqual(abi["linux_reference"], {"commit": author.LINUX_COMMIT, "lock": author.LOCK_REL})
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(len(lock["files"]), 11)
        self.assertEqual(set(lock["definitions"]), set(author.EXPECTED_DEFINITIONS))
        self.assertTrue(all(row["path"] == row["local_path"] for row in lock["files"]))
        self.assertEqual((lock["selection"]["BITS_PER_LONG"], lock["selection"]["abi"]), (64, "LP64"))

    def test_original_linux_definitions_and_fallback(self):
        inputs = author.read_pins(ROOT)
        self.assertEqual(author.linux_definitions(inputs), author.EXPECTED_DEFINITIONS)
        changes = [
            (author.IMPLEMENTATION, b"res < 0 || res < lhs || res < rhs", b"res < 0 || res < lhs"),
            (author.HEADER, b"secs >= KTIME_SEC_MAX", b"secs > KTIME_SEC_MAX"),
            (author.HEADER, b"((u64) (lhs) + (rhs))", b"((lhs) + (rhs))"),
            (author.TIME_HEADER, b"#define KTIME_MAX\t\t\t((s64)~((u64)1 << 63))",
             b"#define KTIME_MAX\t\t\t((s64)~((u64)1 << 62))"),
        ]
        for path, old, new in changes:
            altered = dict(inputs)
            self.assertEqual(altered[path].count(old), 1)
            altered[path] = altered[path].replace(old, new, 1)
            with self.assertRaises(ValueError):
                author.linux_definitions(altered)
        EVIDENCE["facts"]["linux_definitions"] = author.EXPECTED_DEFINITIONS
        EVIDENCE["facts"]["ktime_set_at_KTIME_SEC_MAX"] = reference.MAXIMUM

    def test_independent_oracle_and_unchanged_text_interpreter(self):
        for path, allowed in (("tests/linux_ktime_add_safe_v1_reference.py", set()),
                              ("tests/linux_ktime_add_safe_v1_cases.py",
                               {"linux_ktime_add_safe_v1_reference"})):
            tree = ast.parse((ROOT / path).read_bytes())
            imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                       for alias in node.names}
            self.assertEqual(imports, allowed)
            self.assertFalse(any(isinstance(node, ast.ImportFrom) for node in ast.walk(tree)))
            calls = {node.func.id for node in ast.walk(tree)
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
            self.assertFalse(calls & {"open", "eval", "exec", "compile", "__import__"})
        raw = (ROOT / "tests/linux_ktime_add_safe_v1_text.py").read_bytes()
        old = b'ENTRIES = (("native_linux_ktime_add_safe_v1", "u64"),)'
        restored = raw.replace(old, b'''ENTRIES = (
    ("native_linux_ktime_compare_v1", "u64"),
    ("native_linux_ktime_after_v1", "bool"),
    ("native_linux_ktime_before_v1", "bool"),
)''', 1)
        self.assertEqual(raw.count(old), 1)
        self.assertEqual(author.identity(restored)["git_blob"],
                         "b3a2966ff488aa31e6b71286f534ff658a8d62ee")
        self.assertEqual(len(restored), 10415)
        EVIDENCE["facts"]["whole_interpreter_ancestor"] = author.identity(restored)

    def test_corpus_unique_and_complete_boundary_partners(self):
        self.assertEqual(self.rows, cases.selected_cases())
        self.assertEqual(len(self.rows), len({row["id"] for row in self.rows}))
        pairs = set(cases.selected_pairs())
        self.assertEqual(len(self.rows), len(pairs))
        self.assertGreater(len(pairs), 1000)
        self.assertLess(len(pairs), 25000)
        m, h = reference.MODULUS, reference.SIGN
        for a in cases.selected_words():
            self.assertIn((a, a), pairs)
            for boundary in (h, m):
                for delta in (-2, -1, 0, 1, 2):
                    b = (boundary - a + delta) % m
                    self.assertIn((a, b), pairs)
                    self.assertIn((b, a), pairs)
        for bit in range(64):
            self.assertIn(1 << bit, cases.selected_words())
        EVIDENCE["facts"]["word_count"] = len(cases.selected_words())
        EVIDENCE["facts"]["pair_count"] = len(pairs)
        EVIDENCE["facts"]["corpus_count"] = len(self.rows)
        EVIDENCE["facts"]["per_export"] = {reference.EXPORTS[0]: len(self.rows)}

    def test_all_source_returns_and_readonly_arguments(self):
        traces = {}
        for row in self.rows:
            original = list(row["args"])
            expected, unchanged = cases.expected(row)
            actual = text_ir.run(self.program, row["entry"], *row["args"])
            self.assertEqual(actual["return"], expected, row["id"])
            self.assertEqual(unchanged, original)
            self.assertEqual(row["args"], original)
            self.assertIsNot(unchanged, row["args"])
            self.assertTrue(type(actual["return"]) is int and 0 <= actual["return"] <= reference.MAXIMUM)
            self.assertLessEqual(actual["instructions"], 15)
            name = "/".join(actual["blocks"])
            traces[name] = traces.get(name, 0) + 1
            EVIDENCE["vectors"].append({**row, "expected_return": expected,
                "observed_text_return": actual["return"], "blocks": list(actual["blocks"]),
                "interpreted_instructions": actual["instructions"]})
        self.assertEqual(set(traces), {
            "start/saturated", "start/check_left/saturated",
            "start/check_left/check_right/saturated", "start/check_left/check_right/complete"})
        EVIDENCE["facts"]["branch_paths"] = traces

    def test_literal_full_word_goldens(self):
        m, h, maximum = reference.MODULUS, reference.SIGN, reference.MAXIMUM
        goldens = [
            (0, 0, 0), (1, 0, 1), (12, 17, 29), (0, maximum, maximum),
            (1, maximum, maximum), (maximum, maximum, maximum),
            (h, h, 0), (h, h + 1, 1), (h, m - 1, maximum),
            (h + 1, m - 1, maximum), (m - 1, m - 1, maximum),
            (m - 1, 2, maximum), (2, m - 1, maximum), (h, maximum, maximum),
            (h, 0, maximum), (m - 4, h + 2, maximum - 1),
            (h + 2, m - 4, maximum - 1), (m - 4, 7, maximum),
            (4294967296, 4294967297, 8589934593),
        ]
        entry = reference.EXPORTS[0]
        for a, b, wanted in goldens:
            self.assertEqual(reference.oracle(entry, [a, b]), wanted)
            self.assertEqual(text_ir.run(self.program, entry, a, b)["return"], wanted)
        EVIDENCE["facts"]["literal_goldens"] = goldens

    def test_exhaustive_small_word_partition_equivalence(self):
        checked = {}
        for bits in range(2, 9):
            modulus, half = 1 << bits, 1 << (bits - 1)
            maximum = half - 1
            count = 0
            for left in range(modulus):
                a = left if left < half else left - modulus
                for right in range(modulus):
                    b = right if right < half else right - modulus
                    word = (left + right) % modulus
                    signed_sum = word if word < half else word - modulus
                    original = maximum if signed_sum < 0 or signed_sum < a or signed_sum < b else signed_sum
                    if a >= 0 and b >= 0:
                        closed = min(a + b, maximum)
                    elif a < 0 and b < 0 and a + b < -half:
                        closed = a + b + modulus
                    else:
                        closed = maximum
                    self.assertEqual(original, closed, (bits, left, right))
                    count += 1
            checked[str(bits)] = count
        EVIDENCE["facts"]["small_word_exhaustive_pairs"] = checked

    def test_full_width_sign_partitions_and_commutativity(self):
        groups = {}
        entry = reference.EXPORTS[0]
        for left, right in cases.selected_pairs():
            a, b = reference.signed(left), reference.signed(right)
            result = reference.oracle(entry, [left, right])
            self.assertEqual(result, reference.oracle(entry, [right, left]))
            if a >= 0 and b >= 0:
                name = "nonnegative"
                self.assertEqual(result, min(a + b, reference.MAXIMUM))
            elif a < 0 and b < 0 and a + b < -reference.SIGN:
                name = "two-negative-underflow"
                self.assertEqual(result, a + b + reference.MODULUS)
            else:
                name = "fallback"
                self.assertEqual(result, reference.MAXIMUM)
            groups[name] = groups.get(name, 0) + 1
        self.assertEqual(set(groups), {"nonnegative", "two-negative-underflow", "fallback"})
        EVIDENCE["facts"]["signed_partition_counts"] = groups

    def test_raw_domain_and_argument_refusals(self):
        entry = reference.EXPORTS[0]
        for bad in (-1, 1 << 64, True, False, None, 0.0, "1", b"1", [], {}):
            for values in ([bad, 0], [0, bad]):
                with self.assertRaises(ValueError):
                    reference.oracle(entry, values)
                with self.assertRaises(ValueError):
                    text_ir.run(self.program, entry, *values)
        for args in ([], [0], [0, 0, 0], "00", {0: 0, 1: 0}, None):
            with self.assertRaises(ValueError):
                reference.oracle(entry, args)
        with self.assertRaises(ValueError):
            reference.oracle("unknown", [0, 0])

    def test_exact_case_schema_refusals(self):
        original = self.rows[0]
        mutations = [
            {**original, "output_index": 0}, {**original, "id": "truncated"},
            {**original, "args": [True, 0]}, {**original, "args": [-1, 0]},
            {**original, "args": [0, 1 << 64]}, {**original, "args": tuple(original["args"])},
            {**original, "args": [0]}, {**original, "extra": 0}, {**original, "entry": "unknown"},
            {k: v for k, v in original.items() if k != "output_index"},
        ]
        for case in mutations:
            with self.assertRaises(ValueError):
                cases.expected(case)

    def test_semantic_mutants_have_distinct_full_word_results(self):
        h, m = reference.SIGN, reference.MODULUS
        mutations = [
            ("wrong-sum", "int.add.wrap(lhs,rhs)", "int.add.wrap(lhs,lhs)", [2, 3]),
            ("inverted-sign", "compare.lt(sum,sign_bit)", "compare.gt(sum,sign_bit)", [1, 2]),
            ("inverted-left", "compare.lt(ranked_sum,ranked_lhs)", "compare.gt(ranked_sum,ranked_lhs)", [1, 2]),
            ("inverted-right", "compare.lt(ranked_sum_right,ranked_rhs)", "compare.gt(ranked_sum_right,ranked_rhs)", [1, 2]),
            ("wrong-sum-rank", "int.add.wrap(sum_left,left_sign_bit)", "int.add.wrap(sum_left,sum_left)", [1, 2]),
            ("wrong-left-rank", "int.add.wrap(lhs_left,left_sign_bit)", "int.add.wrap(lhs_left,lhs_left)", [2, m - 1]),
            ("wrong-right-rank", "int.add.wrap(rhs_right,right_sign_bit)", "int.add.wrap(rhs_right,rhs_right)", [m - 1, 2]),
            ("wrong-maximum", '{"value":9223372036854775807}', '{"value":9223372036854775806}', [h, 0]),
        ]
        entry = reference.EXPORTS[0]
        for name, before, after, args in mutations:
            self.assertEqual(self.source.count(before), 1)
            changed = self.source.replace(before, after, 1)
            observed = text_ir.run(text_ir.parse(changed), entry, *args)["return"]
            wanted = reference.oracle(entry, args)
            self.assertNotEqual(observed, wanted, name)
            EVIDENCE["mutants"].append({"name": name, "source": author.identity(changed.encode()),
                "entry": entry, "arguments": args, "mutant_return": observed, "expected_return": wanted})

    def test_grammar_types_effects_and_cycles_are_rejected(self):
        changes = {
            "empty-line": self.source.replace("\nblock ", "\n\nblock ", 1),
            "u32-argument": self.source.replace("lhs:u64", "lhs:u32", 1),
            "bool-result": self.source.replace("-> (u64)", "-> (bool)", 1),
            "new-effect": self.source.replace("effects()", "effects(trap)", 1),
            "call": self.source.replace("int.add.wrap(lhs,rhs)", "call(lhs,rhs)", 1),
            "new-import": self.source.replace("\nfn ", "\nimports(foreign)\nfn ", 1),
            "unknown-value": self.source.replace("ret(answer)", "ret(unknown)", 1),
            "negative-literal": self.source.replace('{"value":9223372036854775808}', '{"value":-1}', 1),
            "overlarge-literal": self.source.replace('{"value":9223372036854775808}', '{"value":18446744073709551616}', 1),
            "boolean-literal": self.source.replace('{"value":9223372036854775808}', '{"value":true}', 1),
            "nonboolean-branch": self.source.replace("branch nonnegative", "branch sum", 1),
            "cycle": self.source.replace("branch nonnegative check_left(sum,lhs,rhs) saturated()",
                                        "branch nonnegative start(lhs,rhs) check_left(sum,lhs,rhs)", 1),
        }
        for name, changed in changes.items():
            self.assertNotEqual(changed, self.source)
            with self.subTest(name=name), self.assertRaises(ValueError):
                text_ir.parse(changed)
            EVIDENCE["refusals"].append({"name": name, "source": author.identity(changed.encode())})

    def test_pinned_reader_rejects_bytes_mode_and_missing_file(self):
        base = Path(os.environ["HEPTA_KTIME_ADD_SAFE_EVIDENCE"]) / "pin-reader-controls"
        base.mkdir()
        for row in author.PINS:
            target = base / row["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / row["path"]).read_bytes())
            target.chmod(row["mode"])
        self.assertEqual(set(author.read_pins(base)), {row["path"] for row in author.PINS})
        target = base / author.IMPLEMENTATION
        original = target.read_bytes()
        target.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        with self.assertRaisesRegex(ValueError, "pinned input changed"):
            author.read_pins(base)
        target.write_bytes(original)
        target.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "pinned mode changed"):
            author.read_pins(base)
        target.chmod(0o644)
        target.unlink()
        with self.assertRaises(FileNotFoundError):
            author.read_pins(base)
        target.write_bytes(original)
        target.chmod(0o644)
        self.assertEqual(set(author.read_pins(base)), {row["path"] for row in author.PINS})

if __name__ == "__main__":
    unittest.main(verbosity=2)
