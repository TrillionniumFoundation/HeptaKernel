"""Source, provenance and complete-inverse controls; no machine execution."""
from __future__ import annotations

import ast
import json
import stat
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import author_linux_ktime_delta_v1 as author
import linux_ktime_delta_v1_interpreter as interpreted

OLD_RUN = r'''    def run(self, export: str, word: int) -> int:
        if export not in self.module["exports"]:
            raise ValueError("not an export")
        self.typed(word, "u64")
        budget = [0]
        result = self._call(export, [word], budget, 0)
        self.stats["interpreted_public_calls"] += 1
        self.stats["maximum_call_steps"] = max(self.stats["maximum_call_steps"], budget[0])
        return self.typed(result, "u64")
'''
NEW_RUN = r'''    def run(self, export: str, later: int, earlier: int) -> int:
        if export not in self.module["exports"]:
            raise ValueError("not an export")
        self.typed(later, "u64")
        self.typed(earlier, "u64")
        budget = [0]
        result = self._call(export, [later, earlier], budget, 0)
        self.stats["interpreted_public_calls"] += 1
        self.stats["maximum_call_steps"] = max(self.stats["maximum_call_steps"], budget[0])
        return self.typed(result, "u64")
'''


class DeltaSource(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = author.read_inputs()
        cls.source = (ROOT / author.SOURCE_REL).read_bytes()

    def test_explicit_input_set_and_full_pins(self):
        paths = author.source_paths()
        self.assertEqual(len(paths), 28)
        self.assertEqual(len(author.PINS), 18)
        self.assertEqual(sum(row["repository"] == "torvalds/linux" for row in author.PINS), 12)
        self.assertEqual(len(paths), len(set(paths)))
        for row in author.PINS:
            self.assertEqual(author.identity(self.inputs[row["path"]]),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
        for name in paths:
            path = ROOT / name
            self.assertTrue(path.is_file())
            self.assertFalse(path.is_symlink())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_deterministic_hia_abi_and_linux_lock(self):
        source, abi, lock, proof = author.author()
        self.assertEqual(source, self.source)
        self.assertEqual((ROOT / author.ABI_REL).read_bytes(), author.encoded(abi))
        self.assertEqual((ROOT / author.LOCK_REL).read_bytes(), author.encoded(lock))
        self.assertEqual(proof["functions"], 6)
        self.assertEqual(proof["blocks"], 20)
        self.assertEqual(proof["instructions"], 76)
        self.assertEqual(abi["source_identity"], author.identity(self.source))
        self.assertEqual(json.loads(author.encoded(abi)), abi)
        self.assertEqual(abi["input_domain"]["raw_max"], (1 << 64) - 1)

    def test_complete_four_function_and_parent_module_inverse(self):
        self.assertEqual(author.restore_parent(self.source, self.inputs), self.inputs[author.PARENT])
        functions = author.functions(self.source)
        parent_functions = author.functions(self.inputs[author.PARENT])
        reverse = {new: old for old, new in author.RENAMES.items()}
        for old, new in author.RENAMES.items():
            self.assertEqual(author.renamed(functions[new], reverse), parent_functions[old])
        self.assertEqual(list(functions), author.EXPORTS + list(author.RENAMES.values()))

    def test_two_scalar_signatures_and_subtraction_order(self):
        module = interpreted.parse(self.source)
        self.assertEqual(module["exports"], author.EXPORTS)
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["buffers"], 0)
        self.assertEqual(abi["state"], 0)
        self.assertEqual(abi["time_reads"], 0)
        for row in abi["exports"]:
            self.assertEqual(row["parameter_codes"], [1, 1])
            self.assertEqual(row["parameters"], ["later:u64", "earlier:u64"])
            self.assertEqual(row["result_code"], 1)
            self.assertEqual(row["effect_mask"], 8)
            self.assertEqual(row["scalar_register_words"], 2)
            function = module["functions"][row["name"]]
            operations = function["blocks"]["start"]["ops"]
            self.assertEqual([op["kind"] for op in operations], ["assign", "assign", "ret"])
            self.assertEqual(operations[0]["op"], "int.sub.wrap")
            self.assertEqual(operations[0]["args"], ["later", "earlier"])
            self.assertEqual(operations[1]["args"], ["delta"])

    def test_kernel_wrap_contract_is_explicit_not_iso_c_assumption(self):
        author.verify_upstream(self.inputs)
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        target = abi["target_selection"]
        self.assertEqual(target["kernel_C_flag"], "-fno-strict-overflow")
        self.assertEqual(target["KCFLAGS"], "")
        self.assertFalse(target["later_flag_override"])
        self.assertEqual(target["BITS_PER_LONG"], 64)
        self.assertTrue(target["CONFIG_64BIT"])
        self.assertIn("not a claim about ISO C overflow", target["scope"])
        self.assertIn("not a recursive Linux C build-input closure", author.lock_document()["scope"])

    def test_flag_documentation_and_delta_macro_mutants_refuse(self):
        prefix = "tests/linux_reference/ktime_delta_locked/"
        changes = (
            (prefix + "Makefile", b"-fno-strict-overflow", b"-fstrict-overflow"),
            (prefix + "Documentation/atomic_t.txt", b"2s-complement.", b"undefined."),
            (prefix + "include/linux/ktime.h", b"((lhs) - (rhs))", b"((lhs) + (rhs))"),
            (prefix + "include/vdso/time64.h", b"1000000L", b"1000001L"),
        )
        for name, before, after in changes:
            self.assertIn(before, self.inputs[name])
            mutated = {**self.inputs, name: self.inputs[name].replace(before, after, 1)}
            with self.subTest(name=name), self.assertRaises(AssertionError):
                author.verify_upstream(mutated)

    def test_parent_body_and_source_shape_mutants_refuse(self):
        mutations = (
            self.source.replace(b"compare.ge(remainder_candidate,divisor)", b"compare.gt(remainder_candidate,divisor)", 1),
            self.source.replace(b"int.sub.wrap(negative_zero,quotient)", b"int.add.wrap(negative_zero,quotient)", 1),
            self.source.replace(b"\nfn ", b"\n\nfn ", 1),
            self.source + b"\n",
        )
        for candidate in mutations:
            with self.assertRaises(AssertionError):
                author.inverse_report(candidate, self.inputs)

    def test_public_argument_and_unit_mutants_refuse(self):
        for candidate in (
            self.source.replace(b"int.sub.wrap(later,earlier)", b"int.sub.wrap(earlier,later)", 1),
            self.source.replace(b"call(delta)", b"call(later)", 1),
            self.source.replace(b'{"function":"lktime_delta_to_us_v1"}', b'{"function":"lktime_delta_to_ms_v1"}', 1),
        ):
            with self.assertRaises(AssertionError):
                author.inverse_report(candidate, self.inputs)

    def test_whole_interpreter_inverse_only_changes_public_arity(self):
        old = self.inputs[author.INTERPRETER_PARENT]
        current = (ROOT / "tests/linux_ktime_delta_v1_interpreter.py").read_bytes()
        self.assertEqual(old.count(OLD_RUN.encode()), 1)
        self.assertEqual(current.count(NEW_RUN.encode()), 1)
        self.assertEqual(current.replace(NEW_RUN.encode(), OLD_RUN.encode(), 1), old)
        old_ast = ast.parse(old)
        new_ast = ast.parse(current)
        old_class = next(node for node in old_ast.body if isinstance(node, ast.ClassDef))
        new_class = next(node for node in new_ast.body if isinstance(node, ast.ClassDef))
        old_methods = {node.name: ast.get_source_segment(old.decode(), node)
                       for node in old_class.body if isinstance(node, ast.FunctionDef)}
        new_methods = {node.name: ast.get_source_segment(current.decode(), node)
                       for node in new_class.body if isinstance(node, ast.FunctionDef)}
        for name in ("__init__", "typed", "_call"):
            self.assertEqual(new_methods[name], old_methods[name])

    def test_fixed_unsigned_hia_contract_and_function_capacity(self):
        proof = author.inverse_report(self.source, self.inputs)
        lock = json.loads(self.inputs["compatibility/hia-link-disjoint-toolchain-lock.json"])
        self.assertLessEqual(proof["functions"], lock["link_payload_limits"]["functions"])
        self.assertEqual(proof["signed_machine_operations"], 0)
        self.assertEqual(proof["external_imports"], 0)
        self.assertNotIn(b":s64", self.source)
        self.assertNotIn(b"readbuf", self.source)
        self.assertNotIn(b"mutbuf", self.source)
        self.assertNotIn(b"\nimports(", self.source)
        parsed = interpreted.parse(self.source)
        self.assertEqual(len(parsed["functions"]), 6)
        self.assertEqual(sum(len(fn["blocks"]) for fn in parsed["functions"].values()), 20)
        self.assertEqual(sum(len(block["ops"]) for fn in parsed["functions"].values()
                             for block in fn["blocks"].values()), 76)

    def test_source_modules_do_not_import_machine_or_ancestor_modules(self):
        forbidden = {"subprocess", "ctypes", "cffi", "socket", "multiprocessing",
                     "generate_hia_selfhost", "hia_selfhost_signed"}
        for name in author.NEW_INPUTS:
            if not name.endswith(".py"):
                continue
            tree = ast.parse((ROOT / name).read_bytes(), filename=name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    imported = [(node.module or "").split(".")[0]]
                else:
                    continue
                self.assertFalse(forbidden.intersection(imported), (name, imported))
        self.assertTrue(all(name.endswith(".py.txt") for name in (
            author.INTERPRETER_PARENT,
            "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt",
            "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt")))

    def test_qualification_has_no_machine_or_default_credit(self):
        report = author.check()
        abi = json.loads((ROOT / author.ABI_REL).read_bytes())
        self.assertEqual(report["status"], "PASS")
        qualification = abi["qualification"]
        self.assertEqual(qualification["stage"], "source_and_model_only")
        self.assertFalse(qualification["actual_Linux_C_build"])
        for key, value in qualification.items():
            if key.startswith("new_"):
                self.assertEqual(value, 0, key)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")


if __name__ == "__main__":
    unittest.main(verbosity=2)
