"""Semantic and source-binding checks for nine supplied-word HIA helpers."""
import ast
import json
import os
import unittest
from pathlib import Path
import author_linux_ktime_scalars_v1 as author
import linux_ktime_scalars_v1_reference as reference
import linux_ktime_scalars_v1_cases as cases
import linux_ktime_scalars_v1_text as text_ir

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = {"vectors": [], "mutants": [], "facts": {}, "refusals": []}

class KtimeScalarsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE_REL).read_bytes()
        cls.program = text_ir.parse(cls.source)
        cls.rows = cases.selected_cases()

    def test_complete_authored_source_and_capacity(self):
        report = author.check(ROOT)
        self.assertEqual(report["status"], "SOURCE_BOUND")
        self.assertEqual(report["declared_inputs"], 22)
        self.assertEqual(report["source_counts"], {"functions": 9, "blocks": 9, "instructions": 26})
        self.assertEqual(tuple(report["exports"]), reference.EXPORTS)
        self.assertEqual(self.source, author.render())
        self.assertNotIn(b"\n\n", self.source)
        EVIDENCE["source_binding"] = report

    def test_exact_scalar_abi_and_linux_lock(self):
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual([x["name"] for x in abi["exports"]], list(reference.EXPORTS))
        self.assertEqual([x["scalar_register_words"] for x in abi["exports"]], [1] * 4 + [2] * 5)
        for row in abi["exports"]:
            self.assertEqual(row["parameter_codes"], [1] * row["scalar_register_words"])
            self.assertEqual((row["result"], row["result_code"], row["effect_mask"], row["effects"]),
                             ("u64", 1, 0, []))
        self.assertEqual((abi["export_count"], abi["import_count"], abi["buffers"], abi["state"]),
                         (9, 0, 0, 0))
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(len(lock["files"]), 9)
        self.assertEqual(len(lock["definitions"]), 11)
        self.assertTrue(all(x["path"] == x["local_path"] for x in lock["files"]))
        self.assertEqual(abi["linux_reference"], {"commit": author.LINUX_COMMIT, "lock": author.LOCK_REL})
        self.assertEqual((lock["selection"]["BITS_PER_LONG"], lock["selection"]["abi"]), (64, "LP64"))

    def test_original_linux_definitions_and_factors(self):
        inputs = author.read_pins(ROOT)
        definitions = author.linux_definitions(inputs)
        self.assertEqual(set(definitions), set(author.EXPECTED_FUNCTIONS) | set(author.EXPECTED_MACROS))
        altered = dict(inputs)
        altered[author.HEADER] = altered[author.HEADER].replace(b"return us * NSEC_PER_USEC;",
                                                               b"return us * NSEC_PER_MSEC;", 1)
        with self.assertRaises(ValueError):
            author.linux_definitions(altered)
        EVIDENCE["facts"]["linux_definitions"] = definitions

    def test_independent_oracle_imports(self):
        for path, allowed in (("tests/linux_ktime_scalars_v1_reference.py", set()),
                              ("tests/linux_ktime_scalars_v1_cases.py", {"linux_ktime_scalars_v1_reference"})):
            tree = ast.parse((ROOT / path).read_bytes())
            imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            self.assertEqual(imports, allowed)
            self.assertFalse(any(isinstance(n, ast.ImportFrom) for n in ast.walk(tree)))
            calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
            self.assertFalse(calls & {"open", "eval", "exec", "compile", "__import__"})

    def test_corpus_unique_and_overflow_boundaries(self):
        self.assertEqual(self.rows, cases.selected_cases())
        self.assertEqual(len(self.rows), len({r["id"] for r in self.rows}))
        words = set(cases.selected_words())
        for bit in range(64):
            self.assertIn(1 << bit, words)
        for factor in (1000, 1000000):
            for target in (reference.MODULUS, 1 << 63):
                for delta in (-1, 0, 1):
                    self.assertIn((target // factor + delta) % reference.MODULUS, words)
        self.assertLess(len(self.rows), 25000)
        self.assertGreater(len(self.rows), 1000)
        EVIDENCE["facts"]["word_count"] = len(words)
        EVIDENCE["facts"]["pair_count"] = len(cases.selected_pairs())
        EVIDENCE["facts"]["corpus_count"] = len(self.rows)
        EVIDENCE["facts"]["per_export"] = {e: sum(r["entry"] == e for r in self.rows) for e in reference.EXPORTS}

    def test_all_source_returns_and_arguments(self):
        for row in self.rows:
            expected, unchanged = cases.expected(row)
            actual, steps = text_ir.run(self.program, row["entry"], row["args"])
            self.assertEqual(actual, expected, row["id"])
            self.assertEqual(unchanged, row["args"])
            self.assertTrue(type(actual) is int and 0 <= actual <= reference.MASK)
            self.assertLessEqual(steps, 4)
            EVIDENCE["vectors"].append({**row, "expected_return": expected,
                                        "observed_text_return": actual,
                                        "interpreted_instructions": steps})

    def test_literal_full_word_goldens(self):
        m, s = reference.MODULUS, 1 << 63
        entries = reference.EXPORTS
        goldens = [
            (entries[0], [m - 1], m - 1), (entries[1], [s], s),
            (entries[2], [m - 1], m - 1000), (entries[2], [s], 0),
            (entries[3], [m - 1], m - 1000000), (entries[3], [s], 0),
            (entries[4], [m - 999, 1], 1), (entries[5], [m - 999999, 1], 1),
            (entries[6], [0, 1], m - 1000), (entries[7], [0, 1], m - 1000000),
            (entries[8], [m - 1, 1], 0), (entries[8], [s, s], 0),
            (entries[2], [1 << 32], 4294967296000),
            (entries[3], [1 << 32], 4294967296000000),
        ]
        for entry, args, expected in goldens:
            self.assertEqual(reference.oracle(entry, args), expected)
            self.assertEqual(text_ir.run(self.program, entry, args)[0], expected)
        EVIDENCE["facts"]["literal_goldens"] = goldens

    def test_unsigned_add_sub_inverse(self):
        for value, delta in cases.selected_pairs():
            for add, sub in ((reference.EXPORTS[4], reference.EXPORTS[6]),
                             (reference.EXPORTS[5], reference.EXPORTS[7])):
                moved = reference.oracle(add, [value, delta])
                self.assertEqual(reference.oracle(sub, [moved, delta]), value)
                moved = reference.oracle(sub, [value, delta])
                self.assertEqual(reference.oracle(add, [moved, delta]), value)

    def test_scale_and_translation_relations(self):
        us, ms, add_us, add_ms = (reference.EXPORTS[i] for i in (2, 3, 4, 5))
        for value in cases.selected_words():
            first = reference.oracle(us, [value])
            self.assertEqual(reference.oracle(us, [first]), reference.oracle(ms, [value]))
            self.assertEqual(reference.oracle(add_us, [value, reference.MODULUS // 8]),
                             value)
            for base in (0, 1, reference.MASK):
                self.assertEqual(reference.oracle(add_ms, [base, value]),
                                 (base + reference.oracle(ms, [value])) % reference.MODULUS)

    def test_full_domain_input_refusals(self):
        invalid = (-1, 1 << 64, True, False, None, 0.0, "1", b"1", [], {})
        for entry in reference.EXPORTS:
            good = [0] * reference.ARITY[entry]
            for bad in invalid:
                for index in range(len(good)):
                    args = list(good)
                    args[index] = bad
                    with self.assertRaises(ValueError):
                        reference.oracle(entry, args)
                    with self.assertRaises(ValueError):
                        text_ir.run(self.program, entry, args)
            for args in ([], good + [0], "0", {0: 0}):
                with self.assertRaises(ValueError):
                    reference.oracle(entry, args)
        with self.assertRaises(ValueError):
            reference.oracle("unknown", [0])

    def test_shared_case_schema_refusals(self):
        original = self.rows[0]
        mutations = [
            {**original, "output_index": 0}, {**original, "id": "truncated"},
            {**original, "args": [True]}, {**original, "args": [-1]},
            {**original, "args": [1 << 64]}, {**original, "args": tuple(original["args"])},
            {**original, "extra": 0}, {**original, "entry": "unknown"},
            {k: v for k, v in original.items() if k != "output_index"},
        ]
        for case in mutations:
            with self.assertRaises(ValueError):
                cases.expected(case)
        expected, unchanged = cases.expected(original)
        self.assertEqual(unchanged, original["args"])
        self.assertIsNot(unchanged, original["args"])

    def test_semantic_mutants_have_counterexamples(self):
        e = reference.EXPORTS
        mutations = [
            ("micro-factor", b'{"value":1000}', b'{"value":999}', e[2], [1]),
            ("milli-factor", b'{"value":1000000}', b'{"value":999999}', e[3], [1]),
            ("scale-is-add", b"int.mul.wrap(value,factor)", b"int.add.wrap(value,factor)", e[2], [2]),
            ("scale-is-input", b"  ret(scaled)", b"  ret(value)", e[2], [2]),
            ("delta-is-value", b"int.mul.wrap(delta,factor)", b"int.mul.wrap(value,factor)", e[4], [2, 3]),
            ("add-drops-delta", b"int.add.wrap(value,scaled)", b"int.add.wrap(value,value)", e[4], [2, 3]),
            ("sub-is-add", b"int.sub.wrap(value,scaled)", b"int.add.wrap(value,scaled)", e[6], [0, 1]),
            ("raw-add-is-sub", b"int.add.wrap(value,delta)", b"int.sub.wrap(value,delta)", e[8], [0, 1]),
        ]
        for name, before, after, entry, args in mutations:
            changed = self.source.replace(before, after, 1)
            self.assertNotEqual(changed, self.source)
            observed = text_ir.run(text_ir.parse(changed), entry, args)[0]
            wanted = reference.oracle(entry, args)
            self.assertNotEqual(observed, wanted, name)
            EVIDENCE["mutants"].append({"name": name, "source": author.identity(changed), "entry": entry,
                                        "arguments": args, "mutant_return": observed, "expected_return": wanted})

    def test_grammar_type_and_effect_refusals(self):
        mutations = {
            "empty-line": self.source.replace(b"\nend\nfn ", b"\nend\n\nfn ", 1),
            "u32-argument": self.source.replace(b"value:u64", b"value:u32", 1),
            "bool-result": self.source.replace(b"-> (u64)", b"-> (bool)", 1),
            "new-effect": self.source.replace(b"effects()", b"effects(trap)", 1),
            "call": self.source.replace(b"int.mul.wrap", b"call", 1),
            "new-import": self.source.replace(b"\nfn ", b"\nimports(foreign)\nfn ", 1),
            "unknown-value": self.source.replace(b"ret(value)", b"ret(unknown)", 1),
            "negative-literal": self.source.replace(b'{"value":1000}', b'{"value":-1}', 1),
            "overlarge-literal": self.source.replace(b'{"value":1000}', b'{"value":18446744073709551616}', 1),
            "boolean-literal": self.source.replace(b'{"value":1000}', b'{"value":true}', 1),
        }
        for name, changed in mutations.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                text_ir.parse(changed)
            EVIDENCE["refusals"].append({"name": name, "source": author.identity(changed)})

    def test_pinned_reader_rejects_byte_mode_and_missing_file(self):
        base = Path(os.environ["HEPTA_KTIME_SCALAR_EVIDENCE"]) / "pin-reader-controls"
        base.mkdir()
        for row in author.PINS:
            destination = base / row["path"]
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / row["path"]).read_bytes())
            destination.chmod(row["mode"])
        self.assertEqual(set(author.read_pins(base)), {r["path"] for r in author.PINS})
        target = base / author.HEADER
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
        self.assertEqual(set(author.read_pins(base)), {r["path"] for r in author.PINS})

if __name__ == "__main__":
    unittest.main(verbosity=2)
