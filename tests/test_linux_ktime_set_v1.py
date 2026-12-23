"""Full-word source/model checks for fixed Linux ktime_set semantics."""
import ast
import json
import unittest
from pathlib import Path
import author_linux_ktime_set_v1 as author
import linux_ktime_set_v1_reference as reference
import linux_ktime_set_v1_cases as cases
import linux_ktime_set_v1_text as text_ir

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = {"vectors": [], "mutants": [], "facts": {}, "refusals": []}
GOLDENS = (
    (0, 0, 0),
    (0, 18446744073709551615, 18446744073709551615),
    (1, 0, 1000000000),
    (1, 18446744073709551615, 999999999),
    (18446744073709551615, 0, 18446744072709551616),
    (18446744073709551615, 999999999, 18446744073709551615),
    (18446744073709551615, 1000000000, 0),
    (18446744073709551615, 18446744073709551615, 18446744072709551615),
    (9223372036854775808, 0, 0),
    (9223372036854775808, 18446744073709551615, 18446744073709551615),
    (9223372036854775809, 0, 1000000000),
    (9223372036854775809, 18446744073709551615, 999999999),
    (9223372035, 999999999, 9223372035999999999),
    (9223372035, 1854775808, 9223372036854775808),
    (9223372036, 0, 9223372036854775807),
    (9223372036, 18446744073709551615, 9223372036854775807),
    (9223372037, 0, 9223372036854775807),
    (9223372036854775807, 18446744073709551615, 9223372036854775807),
)
INTERPRETER_EDITS = json.loads(r'''[
  [
    "ENTRIES = ((\"native_linux_ktime_add_safe_v1\", \"u64\"),)",
    "ENTRIES = ((\"native_linux_ktime_set_v1\", \"u64\"),)"
  ],
  [
    "parameters(params) == ((\"lhs\", \"u64\"), (\"rhs\", \"u64\"))",
    "parameters(params) == ((\"secs\", \"u64\"), (\"nsecs\", \"u64\"))"
  ],
  [
    "elif operation == \"int.add.wrap\":\n                        require",
    "elif operation in (\"int.add.wrap\", \"int.mul.wrap\"):\n                        require"
  ],
  [
    "\"unsigned add contract\"",
    "\"unsigned arithmetic contract\""
  ],
  [
    "\"u64 add operands\"",
    "\"u64 arithmetic operands\""
  ],
  [
    "                elif operation == \"compare.lt\":\n                    value = int(values[0] < values[1])",
    "                elif operation == \"int.mul.wrap\":\n                    value = (values[0] * values[1]) & MASK\n                elif operation == \"compare.lt\":\n                    value = int(values[0] < values[1])"
  ]
]''')


class KtimeSetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE_REL).read_text()
        cls.program = text_ir.parse(cls.source)
        cls.rows = cases.selected_cases()

    def test_complete_authored_source_and_capacity(self):
        report = author.check(ROOT)
        self.assertEqual(report["status"], "SOURCE_BOUND")
        self.assertEqual(report["declared_inputs"], 25)
        self.assertEqual(report["source_counts"], {"functions": 1, "blocks": 3, "instructions": 11})
        self.assertEqual(tuple(report["exports"]), reference.EXPORTS)
        self.assertEqual(self.source.encode(), author.render())
        EVIDENCE["source_binding"] = report

    def test_exact_scalar_abi_and_linux_flag_lock(self):
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual((abi["export_count"], abi["import_count"], abi["buffers"], abi["state"]),
                         (1, 0, 0, 0))
        row = abi["exports"][0]
        self.assertEqual(row["name"], reference.EXPORTS[0])
        self.assertEqual(row["parameters"], ["secs:u64", "nsecs:u64"])
        self.assertEqual(row["parameter_codes"], [1, 1])
        self.assertEqual((row["scalar_register_words"], row["result"], row["result_code"],
                          row["effect_mask"], row["effects"]), (2, "u64", 1, 0, []))
        lock = json.loads((ROOT / author.LOCK_REL).read_bytes())
        self.assertEqual(len(lock["files"]), 12)
        self.assertEqual(set(lock["definitions"]), set(author.EXPECTED_DEFINITIONS))
        self.assertEqual(lock["selection"]["KBUILD_CFLAGS"], "-fno-strict-overflow")
        self.assertIs(lock["selection"]["later_flag_overrides"], False)
        self.assertEqual((lock["selection"]["BITS_PER_LONG"], lock["selection"]["abi"]), (64, "LP64"))
        EVIDENCE["facts"]["selected_linux_flags"] = lock["selection"]

    def test_whole_linux_definitions_and_overflow_flags(self):
        inputs = author.read_pins(ROOT)
        self.assertEqual(author.linux_definitions(inputs), author.EXPECTED_DEFINITIONS)
        changes = [
            (author.HEADER, b"secs >= KTIME_SEC_MAX", b"secs > KTIME_SEC_MAX"),
            (author.HEADER, b"secs * NSEC_PER_SEC + (s64)nsecs", b"secs * NSEC_PER_SEC"),
            (author.TIME_HEADER, b"#define KTIME_MAX\t\t\t((s64)~((u64)1 << 63))",
             b"#define KTIME_MAX\t\t\t((s64)~((u64)1 << 62))"),
            (author.LINUX_MAKE, b"KBUILD_CFLAGS\t+= -fno-strict-overflow",
             b"KBUILD_CFLAGS\t+= -fstrict-overflow"),
            (author.LINUX_INTEGER_DOC, b"(which implies -fwrapv)", b"(without wrap semantics)"),
        ]
        for path, old, new in changes:
            altered = dict(inputs)
            self.assertEqual(altered[path].count(old), 1)
            altered[path] = altered[path].replace(old, new, 1)
            with self.assertRaises(ValueError):
                author.linux_definitions(altered)
        EVIDENCE["facts"]["linux_definitions"] = author.EXPECTED_DEFINITIONS

    def test_independent_model_and_complete_interpreter_inverse(self):
        for path, allowed in (("tests/linux_ktime_set_v1_reference.py", set()),
                              ("tests/linux_ktime_set_v1_cases.py", {"linux_ktime_set_v1_reference"})):
            tree = ast.parse((ROOT / path).read_bytes())
            imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                       for alias in node.names}
            self.assertEqual(imports, allowed)
            self.assertFalse(any(isinstance(node, ast.ImportFrom) for node in ast.walk(tree)))
            calls = {node.func.id for node in ast.walk(tree)
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
            self.assertFalse(calls & {"open", "eval", "exec", "compile", "__import__"})
        raw = (ROOT / "tests/linux_ktime_set_v1_text.py").read_text()
        for old, new in reversed(INTERPRETER_EDITS):
            self.assertEqual(raw.count(new), 1)
            raw = raw.replace(new, old, 1)
        self.assertEqual(author.identity(raw.encode())["git_blob"],
                         "946c2b7b371eeb6470b4ac9e96a7c67602f87718")
        self.assertEqual(len(raw.encode()), 10319)
        EVIDENCE["facts"]["whole_interpreter_parent"] = author.identity(raw.encode())

    def test_corpus_unique_and_complete_boundary_partners(self):
        self.assertEqual(self.rows, cases.selected_cases())
        pairs = set(cases.selected_pairs())
        self.assertEqual(len(self.rows), len(pairs))
        self.assertEqual(len(self.rows), len({row["id"] for row in self.rows}))
        self.assertGreater(len(pairs), 1000)
        self.assertLess(len(pairs), 25000)
        m, h, b, s = reference.MODULUS, reference.SIGN, reference.NSEC_PER_SEC, reference.SECONDS_LIMIT
        for word in cases.selected_words():
            for nsec in (0, 1, b - 1, b, b + 1, h - 1, h, h + 1, m - 1):
                self.assertIn((word, nsec), pairs)
            for sec in (s - 1, s, s + 1, h, h + 1, m - 1):
                self.assertIn((sec, word), pairs)
            for target in (0, 1, h - 1, h, m - 1):
                self.assertIn((word, (target - word * b) % m), pairs)
        self.assertTrue(all(row["output_index"] is None for row in self.rows))
        EVIDENCE["facts"]["corpus"] = {"words": len(cases.selected_words()), "pairs": len(pairs)}

    def test_full_word_corpus_and_both_actual_paths(self):
        coverage = {}
        for row in self.rows:
            want = reference.expected(row)
            actual = text_ir.run(self.program, row["export"], *row["args"])
            self.assertEqual(actual["return"], want, row)
            self.assertIs(type(actual["return"]), int)
            self.assertLess(actual["return"], reference.MODULUS)
            self.assertLessEqual(actual["instructions"], 9)
            path = "/".join(actual["blocks"])
            coverage[path] = coverage.get(path, 0) + 1
            EVIDENCE["vectors"].append({**row, "expected": want, "actual": actual})
        self.assertEqual(set(coverage), {"start/combine", "start/saturated"})
        EVIDENCE["facts"]["branch_paths"] = coverage

    def test_eighteen_literal_goldens(self):
        self.assertEqual(len(GOLDENS), 18)
        for sec, nsec, want in GOLDENS:
            self.assertEqual(reference.expected_words(sec, nsec), want)
            self.assertEqual(text_ir.run(self.program, reference.EXPORTS[0], sec, nsec)["return"], want)
        EVIDENCE["facts"]["literal_goldens"] = GOLDENS

    def test_inclusive_seconds_cap_ignores_complete_nanoseconds_word(self):
        s, h, m = reference.SECONDS_LIMIT, reference.SIGN, reference.MODULUS
        for sec in (s, s + 1, s + 100, h - 1):
            for ns in cases.selected_words():
                self.assertEqual(reference.expected_words(sec, ns), h - 1)
        for ns in (0, 1, m - 1):
            actual = text_ir.run(self.program, reference.EXPORTS[0], s, ns)
            self.assertEqual(actual["blocks"], ("start", "saturated"))
            self.assertEqual(actual["instructions"], 7)
        self.assertEqual(reference.expected_words(s - 1, 1854775808), h)

    def test_negative_seconds_and_unrestricted_nanoseconds_wrap(self):
        h, m, b = reference.SIGN, reference.MODULUS, reference.NSEC_PER_SEC
        for ns in cases.selected_words():
            self.assertEqual(reference.expected_words(0, ns), ns)
            self.assertEqual(reference.expected_words(h, ns), ns)
            self.assertEqual(reference.expected_words(h + 1, ns), (b + ns) % m)
            self.assertEqual(reference.expected_words(m - 1, ns), (ns - b) % m)
        self.assertEqual(reference.expected_words(0, m - 1), m - 1)
        EVIDENCE["facts"]["nanoseconds_normalization_required"] = False

    def test_reduced_word_exhaustive_order_and_wrapping_proof(self):
        count = 0
        for width in range(2, 9):
            modulus, sign = 1 << width, 1 << (width - 1)
            maximum = sign - 1
            for factor in (2, 3, 5, 7):
                limit = maximum // factor
                for sec in range(modulus):
                    signed = sec if sec < sign else sec - modulus
                    rank = (sec + sign) % modulus
                    self.assertEqual(rank, signed + sign)
                    for ns in range(modulus):
                        # Model uses unbounded signed integers; lowered algebra uses two wrap steps.
                        expected = maximum if signed >= limit else (signed * factor + ns) % modulus
                        actual = (((sec * factor) % modulus + ns) % modulus
                                  if rank < sign + limit else maximum)
                        self.assertEqual(actual, expected)
                        count += 1
        self.assertEqual(count, 349504)
        EVIDENCE["facts"]["reduced_word_exhaustive_pairs"] = count

    def test_semantic_mutants_have_actual_counterexamples(self):
        changes = [
            ("signed-bound", "compare.lt(ranked_secs,ranked_limit)", "compare.gt(ranked_secs,ranked_limit)"),
            ("inclusive-cap", '{"value":9223372046078147844}', '{"value":9223372046078147845}'),
            ("early-cap", '{"value":9223372046078147844}', '{"value":9223372046078147843}'),
            ("unit", '{"value":1000000000}', '{"value":1000000}'),
            ("multiply", "int.mul.wrap(combine_secs,per_second)", "int.add.wrap(combine_secs,per_second)"),
            ("addition", "int.add.wrap(product,combine_nsecs)", "int.mul.wrap(product,combine_nsecs)"),
            ("ranking", "int.add.wrap(secs,sign_bit)", "int.mul.wrap(secs,sign_bit)"),
            ("argument-order", "combine(secs,nsecs) saturated()", "combine(nsecs,secs) saturated()"),
            ("maximum", '{"value":9223372036854775807}', '{"value":18446744073709551615}'),
        ]
        for name, old, new in changes:
            self.assertEqual(self.source.count(old), 1)
            changed = self.source.replace(old, new, 1)
            program = text_ir.parse(changed)
            witness = None
            for sec, ns, want in GOLDENS:
                got = text_ir.run(program, reference.EXPORTS[0], sec, ns)["return"]
                if got != want:
                    witness = {"name": name, "args": [sec, ns], "expected": want, "actual": got,
                               "source": author.identity(changed.encode())}
                    break
            self.assertIsNotNone(witness, name)
            EVIDENCE["mutants"].append(witness)

    def test_structural_and_effect_refusals(self):
        changes = [
            ("effect", "effects() entry(start)", "effects(read) entry(start)"),
            ("load", "int.mul.wrap(combine_secs,per_second)", "load.u64(combine_secs,per_second)"),
            ("unknown", "int.add.wrap(product,combine_nsecs)", "int.div.wrap(product,combine_nsecs)"),
            ("const-bool", '{"value":1000000000}', '{"value":true}'),
            ("const-range", '{"value":1000000000}', '{"value":18446744073709551616}'),
            ("result-type", "-> (u64)", "-> (bool)"),
            ("branch-type", "branch below_limit", "branch ranked_secs"),
            ("branch-binding", "combine(secs,nsecs) saturated()", "combine(secs) saturated()"),
            ("unknown-target", "combine(secs,nsecs) saturated()", "missing(secs,nsecs) saturated()"),
            ("cycle", "combine(secs,nsecs) saturated()", "start(secs,nsecs) saturated()"),
            ("unknown-value", "int.add.wrap(product,combine_nsecs)", "int.add.wrap(product,absent)"),
            ("missing-end", "\nend\n", "\n"),
        ]
        for name, old, new in changes:
            self.assertEqual(self.source.count(old), 1)
            changed = self.source.replace(old, new, 1)
            with self.assertRaises(ValueError):
                text_ir.parse(changed)
            EVIDENCE["refusals"].append({"name": name, "source": author.identity(changed.encode())})

    def test_exact_raw_types_and_parameter_domain(self):
        bad = (-1, 1 << 64, True, False, 1.0, "1", None)
        for value in bad:
            for pair in ((value, 0), (0, value)):
                with self.assertRaises(ValueError):
                    reference.expected_words(*pair)
                with self.assertRaises(ValueError):
                    text_ir.run(self.program, reference.EXPORTS[0], *pair)
        with self.assertRaises(ValueError):
            reference.expected({"export": "unknown", "args": [0, 0]})
        with self.assertRaises(ValueError):
            reference.expected({"export": reference.EXPORTS[0], "args": [0]})

    def test_parameter_order_and_no_postaddition_clamp(self):
        a = text_ir.run(self.program, reference.EXPORTS[0], 1, 2)["return"]
        b = text_ir.run(self.program, reference.EXPORTS[0], 2, 1)["return"]
        self.assertEqual((a, b), (1000000002, 2000000001))
        self.assertNotEqual(a, b)
        s, h, m = reference.SECONDS_LIMIT, reference.SIGN, reference.MODULUS
        for sec, ns, expected in ((s - 1, 1854775808, h), (0, m - 1, m - 1), (h, h, h)):
            got = text_ir.run(self.program, reference.EXPORTS[0], sec, ns)
            self.assertEqual(got["return"], expected)
            self.assertEqual(got["blocks"], ("start", "combine"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
