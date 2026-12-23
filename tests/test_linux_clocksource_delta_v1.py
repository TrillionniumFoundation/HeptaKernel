"""Source, model and refusal checks for Linux clocksource_delta."""
import ast
import json
import unittest
from pathlib import Path
import author_linux_clocksource_delta_v1 as author
import linux_clocksource_delta_v1_reference as reference
import linux_clocksource_delta_v1_cases as cases
import linux_clocksource_delta_v1_text as text_ir

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = {"vectors": [], "mutants": [], "facts": {}, "refusals": []}
GOLDENS = (
    (0, 0, 18446744073709551615, 18446744073709551615, 0),
    (0, 1, 18446744073709551615, 18446744073709551615, 18446744073709551615),
    (0, 1, 18446744073709551615, 18446744073709551614, 0),
    (0, 18446744073709551615, 18446744073709551615, 1, 1),
    (1, 18446744073709551615, 3, 2, 2),
    (50, 5, 21, 5, 5),
    (50, 5, 21, 4, 0),
    (0, 1, 0, 18446744073709551615, 0),
    (9223372036854775813, 0, 18446744073709551615, 9223372036854775813, 9223372036854775813),
    (9223372036854775813, 0, 18446744073709551615, 9223372036854775812, 0),
    (9223372036854775808, 0, 9223372036854775808, 9223372036854775808, 9223372036854775808),
    (0, 9223372036854775808, 9223372036854775808, 9223372036854775808, 9223372036854775808),
    (18446744073709551615, 0, 18446744073709551615, 18446744073709551615, 18446744073709551615),
    (18446744073709551615, 0, 9223372036854775807, 9223372036854775807, 9223372036854775807),
)
INTERPRETER_EDITS = json.loads(r'''[
  {
    "old": "ENTRIES = ((\"native_linux_ktime_set_v1\", \"u64\"),)",
    "new": "ENTRIES = ((\"native_linux_clocksource_delta_v1\", \"u64\"),)"
  },
  {
    "old": "require(parameters(params) == ((\"secs\", \"u64\"), (\"nsecs\", \"u64\")), \"two full u64 args\")",
    "new": "require(parameters(params) == ((\"now\", \"u64\"), (\"last\", \"u64\"),\n                                           (\"mask\", \"u64\"), (\"max_delta\", \"u64\")),\n                    \"four full u64 args\")"
  },
  {
    "old": "elif operation in (\"int.add.wrap\", \"int.mul.wrap\"):",
    "new": "elif operation in (\"int.sub.wrap\", \"bit.and\"):"
  },
  {
    "old": "def run(functions, entry, lhs, rhs):\n    require(type(lhs) is int and 0 <= lhs <= MASK, \"raw lhs u64\")\n    require(type(rhs) is int and 0 <= rhs <= MASK, \"raw rhs u64\")",
    "new": "def run(functions, entry, *words):\n    require(len(words) == 4, \"four raw input words\")\n    require(all(type(word) is int and 0 <= word <= MASK for word in words),\n            \"raw input u64 words\")"
  },
  {
    "old": "label, supplied = \"start\", (lhs, rhs)",
    "new": "label, supplied = \"start\", tuple(words)"
  },
  {
    "old": "elif operation == \"int.add.wrap\":\n                    value = (values[0] + values[1]) & MASK\n                elif operation == \"int.mul.wrap\":\n                    value = (values[0] * values[1]) & MASK",
    "new": "elif operation == \"int.sub.wrap\":\n                    value = (values[0] - values[1]) & MASK\n                elif operation == \"bit.and\":\n                    value = values[0] & values[1]"
  },
  {
    "old": "def interpret(source, entry, lhs, rhs):\n    return run(parse(source), entry, lhs, rhs)[\"return\"]",
    "new": "def interpret(source, entry, *words):\n    return run(parse(source), entry, *words)[\"return\"]"
  }
]''')


class ClocksourceDeltaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE_REL).read_text()
        cls.program = text_ir.parse(cls.source)
        cls.rows = cases.selected_cases()

    def test_author_and_complete_source_identity(self):
        bound = author.check(ROOT)
        self.assertEqual(bound["status"], "SOURCE_BOUND")
        self.assertEqual(bound["declared_inputs"], 21)
        self.assertEqual(bound["source_counts"], {"functions": 1, "blocks": 3, "instructions": 7})
        self.assertEqual(bound["exports"], list(reference.EXPORTS))
        self.assertEqual(self.source.encode(), author.render())
        self.assertEqual(len(author.PINS), 12)
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["exports"][0]["parameter_codes"], [1, 1, 1, 1])
        self.assertEqual(abi["exports"][0]["scalar_register_words"], 4)
        self.assertEqual(abi["exports"][0]["result_code"], 1)
        self.assertEqual(abi["exports"][0]["effect_mask"], 0)
        self.assertEqual(abi["source_counts"], bound["source_counts"])
        EVIDENCE["facts"]["source_binding"] = bound

    def test_complete_linux_definition_and_unsigned_type(self):
        inputs = author.read_pins(ROOT)
        self.assertEqual(author.linux_definitions(inputs), author.EXPECTED_DEFINITIONS)
        alterations = (
            (b"(now - last) & mask", b"(last - now) & mask"),
            (b"ret > max_delta", b"ret >= max_delta"),
            (b"ret > max_delta", b"ret < max_delta"),
            (b"? 0 : ret", b"? ret : 0"),
        )
        for old, new in alterations:
            altered = dict(inputs)
            self.assertEqual(altered[author.HEADER].count(old), 1)
            altered[author.HEADER] = altered[author.HEADER].replace(old, new, 1)
            with self.assertRaises(ValueError):
                author.linux_definitions(altered)
        path = "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h"
        altered = dict(inputs)
        self.assertEqual(altered[path].count(b"typedef __u64 u64;"), 1)
        altered[path] = altered[path].replace(b"typedef __u64 u64;", b"typedef __s64 u64;")
        with self.assertRaises(ValueError):
            author.linux_definitions(altered)
        EVIDENCE["facts"]["linux_definitions"] = author.EXPECTED_DEFINITIONS

    def test_independent_model_and_complete_interpreter_inverse(self):
        for path, allowed in (("tests/linux_clocksource_delta_v1_reference.py", set()),
                              ("tests/linux_clocksource_delta_v1_cases.py",
                               {"linux_clocksource_delta_v1_reference"})):
            tree = ast.parse((ROOT / path).read_bytes())
            imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            self.assertEqual(imports, allowed)
            self.assertFalse(any(isinstance(n, ast.ImportFrom) for n in ast.walk(tree)))
            calls = {n.func.id for n in ast.walk(tree)
                     if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
            self.assertFalse(calls & {"open", "exec", "eval", "compile", "__import__"})
        restored = (ROOT / "tests/linux_clocksource_delta_v1_text.py").read_text()
        for edit in reversed(INTERPRETER_EDITS):
            self.assertEqual(restored.count(edit["new"]), 1)
            restored = restored.replace(edit["new"], edit["old"], 1)
        self.assertEqual(author.identity(restored.encode())["git_blob"],
                         "2a907e45adbe54dc8f18d6edd48cb3c3694c739c")
        self.assertEqual(len(restored.encode()), 10458)
        EVIDENCE["facts"]["whole_interpreter_parent"] = author.identity(restored.encode())

    def test_literal_full_word_goldens(self):
        for *arguments, expected in GOLDENS:
            self.assertEqual(reference.expected_words(*arguments), expected)
            self.assertEqual(text_ir.run(self.program, reference.EXPORTS[0], *arguments)["return"],
                             expected)
        EVIDENCE["facts"]["literal_goldens"] = [list(row) for row in GOLDENS]

    def test_full_corpus_order_shapes_and_both_return_paths(self):
        self.assertEqual(self.rows, cases.selected_cases())
        unique = {tuple(row["args"]) for row in self.rows}
        self.assertEqual(len(unique), len(self.rows))
        self.assertEqual(len({row["id"] for row in self.rows}), len(self.rows))
        self.assertGreater(len(self.rows), 2000)
        self.assertLess(len(self.rows), 50000)
        paths, categories = {}, {}
        for row in self.rows:
            self.assertEqual(set(row), {"id", "category", "entry", "args", "output_index"})
            self.assertEqual(row["entry"], reference.EXPORTS[0])
            self.assertIsNone(row["output_index"])
            self.assertEqual(len(row["args"]), 4)
            before = tuple(row["args"])
            expected, preserved = reference.expected(row)
            actual = text_ir.run(self.program, row["entry"], *row["args"])
            self.assertEqual(actual["return"], expected)
            self.assertEqual(tuple(row["args"]), before)
            self.assertEqual(tuple(preserved), before)
            self.assertLessEqual(actual["return"], row["args"][3])
            self.assertEqual(actual["return"] & (reference.MASK ^ row["args"][2]), 0)
            path = "/".join(actual["blocks"])
            paths[path] = paths.get(path, 0) + 1
            categories[row["category"]] = categories.get(row["category"], 0) + 1
            EVIDENCE["vectors"].append({"case": row, "expected": expected, "actual": actual,
                                       "observation_kind": "text-interpreter-only"})
        self.assertEqual(set(paths), {"start/accept", "start/reject"})
        EVIDENCE["facts"]["corpus"] = {"vectors": len(self.rows), "unique": len(unique),
                                     "paths": paths, "categories": categories}

    def test_exhaustive_four_bit_low_mask_embedding(self):
        count = 0
        for now in range(16):
            for last in range(16):
                for mask in range(16):
                    for maximum in range(16):
                        delta = ((now - last) % 16) & mask
                        expected = 0 if delta > maximum else delta
                        got = text_ir.run(self.program, reference.EXPORTS[0],
                                          now, last, mask, maximum)["return"]
                        self.assertEqual(got, expected)
                        count += 1
        self.assertEqual(count, 65536)
        EVIDENCE["facts"]["four_bit_low_mask_embedding"] = {
            "quadruples": count, "source_execution_width": 64,
            "domain": "All now/last/mask/max in 0..15; low masks commute with unsigned wrap"}

    def test_structural_effect_and_control_flow_refusals(self):
        changes = (
            ("effect", "effects() entry(start)", "effects(read) entry(start)"),
            ("load", "bit.and(elapsed,mask)", "load.u64(elapsed,mask)"),
            ("unknown", "bit.and(elapsed,mask)", "int.div.wrap(elapsed,mask)"),
            ("const-bool", '{"value":0}', '{"value":false}'),
            ("const-range", '{"value":0}', '{"value":18446744073709551616}'),
            ("result-type", "-> (u64)", "-> (bool)"),
            ("branch-type", "branch backwards", "branch elapsed"),
            ("branch-binding", "reject() accept(masked)", "reject() accept(masked,max_delta)"),
            ("unknown-target", "reject() accept(masked)", "missing() accept(masked)"),
            ("cycle", "reject() accept(masked)", "start(now,last,mask,max_delta) accept(masked)"),
            ("unknown-value", "bit.and(elapsed,mask)", "bit.and(elapsed,absent)"),
            ("missing-end", "\nend\n", "\n"),
        )
        for name, old, new in changes:
            self.assertEqual(self.source.count(old), 1)
            changed = self.source.replace(old, new, 1)
            with self.assertRaises(ValueError):
                text_ir.parse(changed)
            EVIDENCE["refusals"].append({"name": name, "source": author.identity(changed.encode())})

    def test_exact_input_types_arity_and_argument_order(self):
        bad = (-1, 1 << 64, True, False, 1.0, "1", None)
        for value in bad:
            for position in range(4):
                arguments = [0, 0, reference.MASK, reference.MASK]
                arguments[position] = value
                with self.assertRaises(ValueError):
                    reference.expected_words(*arguments)
                with self.assertRaises(ValueError):
                    text_ir.run(self.program, reference.EXPORTS[0], *arguments)
        for length in (0, 1, 2, 3, 5):
            with self.assertRaises(ValueError):
                reference.expected({"entry": reference.EXPORTS[0], "args": [0] * length,
                                    "output_index": None})
            with self.assertRaises(ValueError):
                text_ir.run(self.program, reference.EXPORTS[0], *([0] * length))
        with self.assertRaises(ValueError):
            reference.expected({"entry": "unknown", "args": [0] * 4, "output_index": None})
        with self.assertRaises(ValueError):
            reference.expected({"entry": reference.EXPORTS[0], "args": [0] * 4,
                                "output_index": 0})
        forward = text_ir.run(self.program, reference.EXPORTS[0], 5, 2,
                              reference.MASK, reference.MASK)["return"]
        reversed_args = text_ir.run(self.program, reference.EXPORTS[0], 2, 5,
                                    reference.MASK, reference.MASK)["return"]
        self.assertEqual((forward, reversed_args), (3, 18446744073709551613))

    def test_semantic_mutants_have_concrete_counterexamples(self):
        changes = (
            ("subtraction-order", "int.sub.wrap(now,last)", "int.sub.wrap(last,now)"),
            ("mask-omitted", "bit.and(elapsed,mask)", "bit.and(elapsed,elapsed)"),
            ("wrong-now-mask", "bit.and(elapsed,mask)", "bit.and(elapsed,now)"),
            ("wrong-last-mask", "bit.and(elapsed,mask)", "bit.and(elapsed,last)"),
            ("limit-before-mask", "compare.gt(masked,max_delta)", "compare.gt(elapsed,max_delta)"),
            ("comparison-direction", "compare.gt(masked,max_delta)", "compare.lt(masked,max_delta)"),
            ("branches-swapped", "branch backwards reject() accept(masked)",
             "branch backwards accept(masked) reject()"),
            ("rejection-value", '{"value":0}', '{"value":1}'),
            ("return-limit", "reject() accept(masked)", "reject() accept(max_delta)"),
        )
        for name, old, new in changes:
            self.assertEqual(self.source.count(old), 1)
            mutated = self.source.replace(old, new, 1)
            program = text_ir.parse(mutated)
            witness = None
            for row in self.rows:
                expected, _ = reference.expected(row)
                actual = text_ir.run(program, row["entry"], *row["args"])["return"]
                if actual != expected:
                    witness = {"name": name, "args": row["args"], "expected": expected,
                               "actual": actual, "source": author.identity(mutated.encode())}
                    break
            self.assertIsNotNone(witness, name)
            EVIDENCE["mutants"].append(witness)


if __name__ == "__main__":
    unittest.main(verbosity=2)
