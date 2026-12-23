#!/usr/bin/env python3
"""Source composition controls; no machine code is compiled or loaded."""
import ast
from pathlib import Path
import unittest
import author_linux_clocksource_elapsed_v1 as author
import linux_clocksource_elapsed_v1_reference as reference
import linux_clocksource_elapsed_v1_cases as cases
import linux_clocksource_elapsed_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
EINVAL = (1 << 64) - 22
ENTRY = "native_linux_clocksource_elapsed_v1"
GOLDENS = (
    ("zero", (0, 0, MASK, MASK, 1, 0), 0, "0000000000000000"),
    ("difference", (5, 2, MASK, MASK, 3, 0), 0, "0900000000000000"),
    ("counter-wrap", (1, MASK, MASK, MASK, 7, 1), 0, "0700000000000000"),
    ("masked", (256, 0, 255, MASK, 3, 0), 0, "0000000000000000"),
    ("over-limit", (10, 0, MASK, 9, 1, 0), 0, "0000000000000000"),
    ("equal-limit", (10, 0, MASK, 10, 1, 0), 0, "0a00000000000000"),
    ("multiply-wrap", (MASK, 0, MASK, MASK, 2, 0), 0, "feffffffffffffff"),
    ("signed-data", (1 << 63, 0, MASK, MASK, 1, 0), 0, "0000000000000080"),
    ("wide-product", (MASK, 0, MASK, MASK, (1 << 32) - 1, 0), 0, "01000000ffffffff"),
    ("high32-alias", (5, 0, MASK, MASK, (1 << 63) + 3, (1 << 32) + 1), 0, "0700000000000000"),
    ("last-maximum", (0, MASK, MASK, MASK, 1, 0), 0, "0100000000000000"),
    ("largest-shift", (MASK, 0, MASK, MASK, 1, 63), 0, "0100000000000000"),
    ("noncontiguous-mask", (MASK, 0, 0xAAAAAAAAAAAAAAAA, MASK, 1, 0), 0, "aaaaaaaaaaaaaaaa"),
    ("bad-shift", (5, 0, MASK, MASK, 1, 64), EINVAL, "a5a5a5a5a5a5a5a5"),
    ("clipped-bad-shift", (10, 0, MASK, 9, 1, 64), EINVAL, "a5a5a5a5a5a5a5a5"),
)
OBSERVATIONS, MUTANTS, MODEL_WITNESSES, PARSER_REFUSALS = [], [], [], []

def golden_case(item):
    return cases.row("literal/" + item[0], cases.encode(item[1]), b"\xa5" * 8, "literal-golden")

class ElapsedSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "src/linux_clocksource_elapsed_v1.hepta").read_text()
        cls.delta_source = (ROOT / "src/linux_clocksource_delta_v1.hepta").read_text()
        cls.cyc_source = (ROOT / "src/linux_clocksource_cyc2ns_v1.hepta").read_text()
        cls.program = vm.parse(cls.source)
        cls.delta_program = vm.delta_vm.parse(cls.delta_source)
        cls.cyc_program = vm.cyc_vm.parse(cls.cyc_source)
        cls.corpus = cases.selected_cases()

    def observe(self, case, *, program=None, delta=None, cyc=None):
        sample, initial_output = case["args"]
        before_input = bytes(range(32)) + bytes(sample) + bytes(range(32, 64))
        before_output = bytes(range(64, 96)) + bytes(initial_output) + bytes(range(96, 128))
        input_root, output_root = bytearray(before_input), bytearray(before_output)
        iv = memoryview(input_root)[32:32 + len(sample)].toreadonly()
        ov = memoryview(output_root)[32:32 + len(initial_output)]
        result = vm.run(self.program if program is None else program,
                        self.delta_program if delta is None else delta,
                        self.cyc_program if cyc is None else cyc, iv, ov)
        return {"id": case["id"], "origin": case["origin"], "parent_id": case.get("parent_id"),
                "return": result["return"], "input_before_hex": before_input.hex(),
                "input_after_hex": input_root.hex(), "output_before_hex": before_output.hex(),
                "output_after_hex": output_root.hex(), "output_payload_hex": bytes(ov).hex(),
                "instructions": result["instructions"], "reads": result["reads"],
                "internal_calls": result["internal_calls"], "provider_calls": result["provider_calls"]}

    def assert_observation(self, case, observed):
        expected, payloads = reference.expected(case)
        self.assertEqual(observed["return"], expected)
        self.assertEqual(observed["input_before_hex"], observed["input_after_hex"])
        wanted = bytes(range(64, 96)) + bytes(payloads[1]) + bytes(range(96, 128))
        self.assertEqual(observed["output_after_hex"], wanted.hex())
        if len(case["args"][0]) != 48 or len(case["args"][1]) != 8:
            self.assertEqual((observed["reads"], observed["internal_calls"], observed["provider_calls"]), ([], [], []))
        else:
            words = tuple(int.from_bytes(case["args"][0][i:i + 8], "little") for i in range(0, 48, 8))
            self.assertEqual([x[0] for x in observed["reads"]], list(range(48)))
            self.assertEqual([x["offset"] for x in observed["internal_calls"]], list(range(0, 48, 8)))
            imports = observed["provider_calls"]
            self.assertEqual([x["function"] for x in imports], [vm.DELTA, vm.CYC])
            self.assertEqual(imports[0]["arguments"], words[:4])
            self.assertEqual(imports[1]["arguments"][:3], (imports[0]["observation"]["return"], words[4], words[5]))
            if expected == EINVAL:
                self.assertEqual(imports[1]["observation"]["writes"], ())
                self.assertEqual(observed["output_before_hex"], observed["output_after_hex"])

    def test_complete_parent_corpora_full_roots_and_shape_order(self):
        self.assertEqual(len(self.corpus), 25059)
        for case in self.corpus:
            observed = self.observe(case)
            self.assert_observation(case, observed)
            OBSERVATIONS.append(observed)

    def test_parent_ids_words_and_initial_payloads_preserved(self):
        delta, cyc = cases.delta_cases.selected_cases(), cases.cyc_cases.selected_cases()
        drows, crows = self.corpus[:19900], self.corpus[19900:24864]
        self.assertEqual([x["parent_id"] for x in drows], [x["id"] for x in delta])
        self.assertEqual([x["parent_id"] for x in crows], [x["id"] for x in cyc])
        for old, new in zip(delta, drows):
            self.assertEqual(new["args"][0][:32], b"".join(v.to_bytes(8, "little") for v in old["args"]))
        for old, new in zip(cyc, crows):
            cycles, mult, shift, output = old["args"]
            self.assertEqual(new["args"][0], cases.encode((cycles, 0, MASK, MASK, mult, shift)))
            self.assertEqual(new["args"][1], output)
        self.assertEqual(len(self.corpus[24864:]), 195)
        self.assertEqual(len({x["id"] for x in self.corpus}), 25059)

    def test_literal_full_width_and_failure_goldens(self):
        self.assertEqual(len(GOLDENS), 15)
        for item in GOLDENS:
            case = golden_case(item)
            expected, payloads = reference.expected(case)
            self.assertEqual((expected, bytes(payloads[1]).hex()), item[2:])
            observed = self.observe(case)
            self.assertEqual((observed["return"], observed["output_payload_hex"]), item[2:])
            self.assert_observation(case, observed)

    def test_clipped_cycles_still_use_cyc2ns_shift_refusal(self):
        for item in (GOLDENS[4], GOLDENS[-1]):
            observed = self.observe(golden_case(item))
            self.assertEqual(len(observed["provider_calls"]), 2)
            self.assertEqual(observed["provider_calls"][0]["observation"]["return"], 0)
            self.assertEqual(observed["provider_calls"][1]["arguments"][0], 0)
            self.assertEqual((observed["return"], observed["output_payload_hex"]), item[2:])

    def test_independent_wrong_algorithm_witnesses(self):
        values = (
            ("no-counter-clipping", (10, 0, MASK, 9, 3, 0), 30),
            ("shift-before-multiply", (3, 0, MASK, MASK, 3, 1), 3),
            ("unwrapped-multiply", (MASK, 0, MASK, MASK, 2, 1), MASK),
        )
        for label, words, wrong in values:
            case = cases.row("wrong/" + label, cases.encode(words), b"\xa5" * 8, "wrong-algorithm-witness")
            status, args = reference.expected(case)
            self.assertEqual(status, 0)
            correct = int.from_bytes(args[1], "little")
            self.assertNotEqual(wrong, correct)
            observed = self.observe(case)
            self.assert_observation(case, observed)
            MODEL_WITNESSES.append({"label": label, "input_words": words, "wrong": wrong,
                                    "correct": correct, "observed": observed})

    def test_actual_composition_and_provider_semantic_mutants(self):
        replacements = (
            ("subtraction-order", "call(now,last,mask,max_delta)", "call(last,now,mask,max_delta)"),
            ("wrong-mask", "call(now,last,mask,max_delta)", "call(now,last,max_delta,max_delta)"),
            ("wrong-limit-field", 'offset_3:usize = const() {"value":24}', 'offset_3:usize = const() {"value":16}'),
            ("skip-delta-result", "call(elapsed,raw_mult,raw_shift,result_output)", "call(now,raw_mult,raw_shift,result_output)"),
            ("swapped-mult-shift", "call(elapsed,raw_mult,raw_shift,result_output)", "call(elapsed,raw_shift,raw_mult,result_output)"),
            ("lost-high-byte", 'shift_7:u64 = const() {"value":56}', 'shift_7:u64 = const() {"value":24}'),
            ("wrong-high-byte-address", 'delta_7:usize = const() {"value":7}', 'delta_7:usize = const() {"value":0}'),
            ("discard-error-status", "  ret(status)", '  forced_status:u64 = const() {"value":0}\n  ret(forced_status)'),
            ("wrong-input-shape", 'sample_extent:usize = const() {"value":48}', 'sample_extent:usize = const() {"value":47}'),
            ("wrong-output-shape", 'output_extent:usize = const() {"value":8}', 'output_extent:usize = const() {"value":9}'),
        )
        candidates = []
        for label, old, new in replacements:
            self.assertEqual(self.source.count(old), 1)
            candidates.append((label, vm.parse(self.source.replace(old, new, 1)), None, None))
        self.assertEqual(self.delta_source.count("compare.gt(masked,max_delta)"), 1)
        candidates.append(("provider-limit-direction", None, vm.delta_vm.parse(
            self.delta_source.replace("compare.gt(masked,max_delta)", "compare.lt(masked,max_delta)", 1)), None))
        self.assertEqual(self.cyc_source.count("int.mul.wrap(publish_cycles,publish_mult)"), 1)
        candidates.append(("provider-product-operation", None, None, vm.cyc_vm.parse(
            self.cyc_source.replace("int.mul.wrap(publish_cycles,publish_mult)",
                                    "int.sub.wrap(publish_cycles,publish_mult)", 1))))
        for label, program, delta, cyc in candidates:
            witness = None
            for item in GOLDENS:
                observed = self.observe(golden_case(item), program=program, delta=delta, cyc=cyc)
                if (observed["return"], observed["output_payload_hex"]) != item[2:]:
                    witness = {"mutant": label, "literal": item[0], "expected_status": item[2],
                               "expected_output_hex": item[3], "observed": observed}
                    break
            self.assertIsNotNone(witness, label)
            MUTANTS.append(witness)
        self.assertEqual(len(MUTANTS), 12)

    def test_parser_rejects_import_type_effect_and_cycle_changes(self):
        bad = (
            ("profile", "hepta.hia.program.disjoint.v1", "hepta.hia.program.v1"),
            ("unknown-provider", "import " + vm.DELTA, "import unqualified_provider"),
            ("provider-return", '-> (u64) effects()\n', '-> (bool) effects()\n'),
            ("provider-effects", '-> (u64) effects(write,trap)\n', '-> (u64) effects(read,trap)\n'),
            ("local-effects", "effects(read,write,trap) entry(start)", "effects(read,trap) entry(start)"),
            ("mutable-input", "(sample:readbuf,output:mutbuf)", "(sample:mutbuf,output:mutbuf)"),
            ("boolean-literal", 'sample_extent:usize = const() {"value":48}', 'sample_extent:usize = const() {"value":true}'),
            ("unknown-operation", "bit.or(zero,limb_0)", "unsafe.evaluate(zero,limb_0)"),
            ("duplicate-ssa", "offset_1:usize =", "offset_0:usize ="),
            ("recursive-call", "  ret(value_7)", '  again:u64 = call(input,offset) {"function":"elapsed_read_u64_le"}\n  ret(again)'),
            ("unknown-byte-view", "buffer.load(input,address_0)", "buffer.load(output,address_0)"),
        )
        for name, old, new in bad:
            self.assertIn(old, self.source)
            with self.assertRaises(ValueError, msg=name):
                vm.parse(self.source.replace(old, new, 1))
            PARSER_REFUSALS.append(name)

    def test_non_byte_and_nonmutable_views_refused(self):
        sample = cases.encode((5, 2, MASK, MASK, 3, 0))
        for value in (None, 48, [0] * 48, memoryview(bytearray(96))[::2]):
            with self.assertRaises(ValueError):
                vm.run(self.program, self.delta_program, self.cyc_program, value, bytearray(8))
        for value in (None, 8, b"\0" * 8, memoryview(b"\0" * 8), memoryview(bytearray(16))[::2]):
            with self.assertRaises(ValueError):
                vm.run(self.program, self.delta_program, self.cyc_program, sample, value)

    def test_complete_author_pins_linux_definitions_and_abi(self):
        report = author.check(ROOT)
        self.assertEqual(report["status"], "PASS_SOURCE_IDENTITY")
        self.assertEqual(len(report["pins"]), 16)
        self.assertEqual(author.source().decode(), self.source)
        contract = author.metadata()
        self.assertEqual((contract["import_count"], contract["export_count"]), (2, 1))
        self.assertEqual(contract["exports"][0]["parameter_codes"], [6, 7])
        self.assertEqual(contract["exports"][0]["scalar_register_words"], 4)
        self.assertEqual(contract["exports"][0]["effect_mask"], 14)
        self.assertEqual(contract["source_counts"], {"functions": 2, "blocks": 5, "instructions": 83})
        self.assertEqual(len(self.program), 2)
        self.assertEqual(sum(len(f["blocks"]) for f in self.program.values()), 5)
        self.assertEqual(sum(len(b["instructions"]) for f in self.program.values() for b in f["blocks"].values()), 83)
        internal = (ROOT / "tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h").read_text()
        header = (ROOT / "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h").read_text()
        self.assertIn("u64 ret = (now - last) & mask;", internal)
        self.assertIn("return ret > max_delta ? 0 : ret;", internal)
        self.assertIn("return ((u64) cycles * mult) >> shift;", header)
        self.assertEqual([x["offset"] for x in contract["fields"]], list(range(0, 48, 8)))

    def test_model_and_interpreter_dependency_boundaries(self):
        paths = ("tests/linux_clocksource_elapsed_v1_reference.py",
                 "tests/linux_clocksource_elapsed_v1_cases.py",
                 "tests/linux_clocksource_elapsed_v1_text.py")
        admitted = (set(), {"linux_clocksource_delta_v1_cases", "linux_clocksource_cyc2ns_v1_cases"},
                    {"json", "re", "linux_clocksource_delta_v1_text", "linux_clocksource_cyc2ns_v1_text"})
        for path, permitted in zip(paths, admitted):
            tree = ast.parse((ROOT / path).read_text())
            imports = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(x.name for x in node.names)
                if isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("eval", "exec", "compile", "__import__"))
            self.assertEqual(imports, permitted)

if __name__ == "__main__":
    unittest.main()
