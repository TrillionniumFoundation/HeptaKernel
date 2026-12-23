#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure data/source controls for the exact ktime order mixed-result contract leaf."""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import unittest

import linux_ktime_order_static_contract as leaf

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = [
    ["native_linux_ktime_compare_v1", 2, [1, 1], 1, 0, 2, 0, 1],
    ["native_linux_ktime_after_v1", 2, [1, 1], 5, 0, 2, 0, 1],
    ["native_linux_ktime_before_v1", 2, [1, 1], 5, 0, 2, 0, 1],
]


class OrderStaticContractControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "src/linux_ktime_order_v1.hepta").read_bytes()
        cls.abi = (ROOT / "compatibility/native-linux-ktime-order-v1-abi.json").read_bytes()
        cls.contract = json.loads(cls.abi)

    def reject_contract(self, changed):
        with self.assertRaises(leaf.OrderContractError):
            leaf.pinned_order_records(changed, self.source, self.abi)

    def test_published_full_file_pins(self):
        for role, raw in (("source", self.source), ("abi", self.abi)):
            pin = leaf.PINS[role]
            self.assertEqual(len(raw), pin["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pin["sha256"])
            git = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            self.assertEqual(git, pin["git_blob"])
        self.assertEqual(leaf.SOURCE_COMMIT, "2fea0e62c13007998ffc33cd78e9dc3788e9c602")

    def test_exact_three_export_records(self):
        actual = leaf.pinned_order_records(self.contract, self.source, self.abi)
        self.assertEqual(actual, EXPECTED)
        self.assertEqual(len(actual), 3)
        self.assertEqual([row[3] for row in actual], [1, 5, 5])
        self.assertEqual(32 + 320 * len(actual), 992)
        self.assertEqual(self.contract["imports"], [])
        self.assertEqual(self.contract["import_count"], 0)

    def test_compare_negative_one_is_full_word_data(self):
        row = self.contract["exports"][0]
        self.assertEqual(row["canonical_raw_returns"], [0, 1, 18446744073709551615])
        self.assertEqual(row["result"], "u64")
        self.assertFalse(self.contract["compare_return"]["negative_one_is_errno"])
        self.assertEqual(self.contract["compare_return"]["negative_one_raw"], (1 << 64) - 1)
        self.assertNotIn("canonical_result_values", row)
        self.assertEqual(leaf.pinned_order_records(self.contract, self.source, self.abi)[0][3], 1)

    def test_both_predicates_keep_real_bool_metadata(self):
        records = leaf.pinned_order_records(self.contract, self.source, self.abi)
        for index, name in ((1, "native_linux_ktime_after_v1"), (2, "native_linux_ktime_before_v1")):
            row = self.contract["exports"][index]
            self.assertEqual((row["name"], row["result"], row["result_code"]), (name, "bool", 5))
            self.assertEqual(row["canonical_result_values"], [0, 1])
            self.assertTrue(all(type(value) is int for value in row["canonical_result_values"]))
            self.assertEqual(records[index], EXPECTED[index])

    def test_whole_source_identity_refuses_all_byte_changes(self):
        mutants = (
            self.source + b"\n", self.source[:-1],
            self.source.replace(b"compare.gt", b"compare.lt", 1),
            self.source.replace(b"-> (bool)", b"-> (u64)", 1),
            self.source.replace(b"native_linux_ktime_after_v1", b"native_linux_ktime_other_v1"),
        )
        for raw in mutants:
            with self.subTest(raw_length=len(raw)):
                self.assertNotEqual(raw, self.source)
                with self.assertRaises(leaf.OrderContractError):
                    leaf.pinned_order_records(self.contract, raw, self.abi)

    def test_whole_abi_identity_is_not_semantic_json_equality(self):
        compact = json.dumps(self.contract, separators=(",", ":")).encode()
        mutants = (self.abi + b" ", self.abi[:-1], compact,
                   self.abi.replace(b"Source candidate only", b"Source verified only", 1))
        for raw in mutants:
            with self.subTest(raw_length=len(raw)):
                self.assertNotEqual(raw, self.abi)
                with self.assertRaises(leaf.OrderContractError):
                    leaf.pinned_order_records(self.contract, self.source, raw)

    def test_only_exact_immutable_bytes_are_inputs(self):
        class BytesSubclass(bytes):
            pass
        for raw in (bytearray(self.source), memoryview(self.source), self.source.decode(),
                    BytesSubclass(self.source), None):
            with self.subTest(container=type(raw).__name__):
                with self.assertRaises(leaf.OrderContractError):
                    leaf.pinned_order_records(self.contract, raw, self.abi)
        for raw in (bytearray(self.abi), memoryview(self.abi), self.abi.decode(),
                    BytesSubclass(self.abi), None):
            with self.subTest(container=type(raw).__name__):
                with self.assertRaises(leaf.OrderContractError):
                    leaf.pinned_order_records(self.contract, self.source, raw)

    def test_contract_must_be_the_complete_native_json_tree(self):
        class DictSubclass(dict):
            pass
        for value in (None, [], tuple(self.contract.items()), DictSubclass(self.contract)):
            self.reject_contract(value)
        for operation in ("extra", "missing", "non_string_key"):
            changed = copy.deepcopy(self.contract)
            if operation == "extra":
                changed["extra"] = 0
            elif operation == "missing":
                del changed["arithmetic"]
            else:
                changed[1] = "integer key"
            self.reject_contract(changed)

    def test_complete_nonmetadata_contract_is_bound(self):
        for key, value in (
            ("current_qualification", "native qualified"),
            ("default_runtime_integrated", True),
            ("linux_commit", "0" * 40),
            ("source_counts", {"functions": 5, "blocks": 7, "instructions": 23}),
            ("compare_return", {"negative_one_is_errno": True}),
        ):
            with self.subTest(field=key):
                changed = copy.deepcopy(self.contract)
                changed[key] = value
                self.reject_contract(changed)

    def test_closed_ordinary_source_profile_and_counts_are_exact(self):
        mutations = (
            ("source", "src/linux_jiffies64_v1.hepta"),
            ("profile", "hepta.hia.program.kernel.v1"),
            ("imports", [{"name": "external_provider"}]),
            ("import_count", 1),
            ("export_count", 5),
            ("buffer_roots", 1),
            ("metadata_contract", 2),
        )
        for key, value in mutations:
            with self.subTest(field=key):
                changed = copy.deepcopy(self.contract)
                changed[key] = value
                self.reject_contract(changed)
        for key in ("bytes", "sha256", "git_blob"):
            changed = copy.deepcopy(self.contract)
            changed["source_identity"][key] = 0
            self.reject_contract(changed)

    def test_export_set_order_and_names_cannot_change(self):
        for kind in ("reorder", "duplicate", "missing", "extra", "rename"):
            with self.subTest(kind=kind):
                changed = copy.deepcopy(self.contract)
                rows = changed["exports"]
                if kind == "reorder":
                    rows[1], rows[2] = rows[2], rows[1]
                elif kind == "duplicate":
                    rows[2] = copy.deepcopy(rows[1])
                elif kind == "missing":
                    rows.pop()
                elif kind == "extra":
                    rows.append(copy.deepcopy(rows[0]))
                else:
                    rows[1]["name"] = "native_linux_time_after64_v1"
                self.reject_contract(changed)

    def test_signature_and_result_mutations_are_refused(self):
        fields = (
            ("parameters", ["lhs:u64", "rhs:bool"]),
            ("parameter_codes", [1, 5]),
            ("result", "u64"), ("result_code", 1),
            ("effect_mask", 1), ("effects", ["read"]),
            ("scalar_register_words", 3), ("metadata_contract", 2),
        )
        for key, value in fields:
            with self.subTest(field=key):
                changed = copy.deepcopy(self.contract)
                changed["exports"][1][key] = value
                self.reject_contract(changed)
        changed = copy.deepcopy(self.contract)
        changed["exports"][0]["result"] = "bool"
        changed["exports"][0]["result_code"] = 5
        self.reject_contract(changed)

    def test_python_bool_float_and_subclasses_never_stand_for_integer_fields(self):
        class IntSubclass(int):
            pass
        for key, value in (("result_code", True), ("result_code", 1.0),
                           ("effect_mask", False), ("scalar_register_words", 2.0),
                           ("metadata_contract", IntSubclass(1))):
            changed = copy.deepcopy(self.contract)
            changed["exports"][0][key] = value
            self.reject_contract(changed)
        for value in ([True, 1], [1.0, 1], (1, 1)):
            changed = copy.deepcopy(self.contract)
            changed["exports"][0]["parameter_codes"] = value
            self.reject_contract(changed)
        changed = copy.deepcopy(self.contract)
        changed["import_count"] = False
        self.reject_contract(changed)

    def test_canonical_return_lists_require_exact_integer_elements(self):
        for index, field, values in (
            (0, "canonical_raw_returns", [0, 1, -1]),
            (0, "canonical_raw_returns", [0, 1, 4294967295]),
            (1, "canonical_raw_returns", [False, True]),
            (1, "canonical_result_values", [False, True]),
            (1, "canonical_result_values", [0.0, 1.0]),
            (1, "canonical_result_values", [1, 0]),
            (2, "canonical_result_values", [0, 1, 2]),
            (2, "canonical_result_values", (0, 1)),
        ):
            changed = copy.deepcopy(self.contract)
            changed["exports"][index][field] = values
            self.reject_contract(changed)
        changed = copy.deepcopy(self.contract)
        del changed["exports"][1]["canonical_result_values"]
        self.reject_contract(changed)

    def test_all_three_parsed_metadata_rows_are_checked(self):
        observed = copy.deepcopy(EXPECTED)
        result = leaf.validate_order_metadata(observed, self.contract, self.source, self.abi)
        self.assertEqual(result, EXPECTED)
        self.assertIsNot(result, observed)
        self.assertIsNot(result[0], observed[0])
        self.assertIsNot(result[0][2], observed[0][2])

    def test_observed_metadata_field_mutants_are_refused(self):
        changes = ((0, "unknown"), (1, 1), (2, [1, 6]), (3, 1),
                   (4, 1), (5, 3), (6, 1), (7, 2))
        for column, value in changes:
            with self.subTest(column=column):
                rows = copy.deepcopy(EXPECTED)
                rows[1][column] = value
                with self.assertRaises(leaf.OrderContractError):
                    leaf.validate_order_metadata(rows, self.contract, self.source, self.abi)
        for rows in (EXPECTED[:2], EXPECTED + [EXPECTED[0]],
                     [EXPECTED[0], EXPECTED[2], EXPECTED[1]],
                     [EXPECTED[0], EXPECTED[1], EXPECTED[1]]):
            with self.assertRaises(leaf.OrderContractError):
                leaf.validate_order_metadata(rows, self.contract, self.source, self.abi)

    def test_observed_metadata_types_are_strict(self):
        for column, value in ((1, 2.0), (2, (1, 1)), (3, True),
                              (4, False), (5, 2.0), (6, False), (7, True)):
            rows = copy.deepcopy(EXPECTED)
            rows[0][column] = value
            with self.assertRaises(leaf.OrderContractError):
                leaf.validate_order_metadata(rows, self.contract, self.source, self.abi)
        for rows in (tuple(EXPECTED), None, {"records": EXPECTED}):
            with self.assertRaises(leaf.OrderContractError):
                leaf.validate_order_metadata(rows, self.contract, self.source, self.abi)

    def test_returned_records_have_no_persistent_mutable_alias(self):
        first = leaf.pinned_order_records(self.contract, self.source, self.abi)
        first[1][3] = 1
        first[0][2][0] = 5
        first.append(["extra"])
        second = leaf.pinned_order_records(self.contract, self.source, self.abi)
        self.assertEqual(second, EXPECTED)
        self.assertEqual(self.contract, json.loads(self.abi))

    def test_success_and_failure_preserve_all_supplied_inputs(self):
        contract = copy.deepcopy(self.contract)
        observed = copy.deepcopy(EXPECTED)
        before = (copy.deepcopy(contract), copy.deepcopy(observed), self.source, self.abi)
        leaf.validate_order_metadata(observed, contract, self.source, self.abi)
        with self.assertRaises(leaf.OrderContractError):
            leaf.pinned_order_records(contract, self.source + b"\n", self.abi)
        wrong = copy.deepcopy(observed)
        wrong[2][3] = 1
        wrong_before = copy.deepcopy(wrong)
        with self.assertRaises(leaf.OrderContractError):
            leaf.validate_order_metadata(wrong, contract, self.source, self.abi)
        self.assertEqual((contract, observed, self.source, self.abi), before)
        self.assertEqual(wrong, wrong_before)

    def test_leaf_imports_only_stdlib_data_modules_and_has_no_io_entry(self):
        raw = (ROOT / "tests/linux_ktime_order_static_contract.py").read_text()
        tree = ast.parse(raw)
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.module, "__future__")
        self.assertEqual(imports, ["hashlib", "json"])
        forbidden = {"open", "exec", "eval", "compile", "__import__", "getattr",
                     "CDLL", "PyDLL", "Popen", "run", "system", "read_bytes", "read_text",
                     "write_bytes", "write_text", "load_unified_gate", "gate_call"}
        calls = {node.func.id if isinstance(node.func, ast.Name) else node.func.attr
                 for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, (ast.Name, ast.Attribute))}
        self.assertFalse(calls & forbidden)
        self.assertNotIn("__main__", raw)

    def test_leaf_does_not_coerce_boolean_metadata_or_use_assert_guards(self):
        tree = ast.parse((ROOT / "tests/linux_ktime_order_static_contract.py").read_text())
        self.assertFalse(any(isinstance(node, ast.Assert) for node in ast.walk(tree)))
        coercions = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Name) and node.func.id in {"int", "bool", "float"}]
        self.assertEqual(coercions, [])
        self.assertTrue(issubclass(leaf.OrderContractError, ValueError))

    def test_interface_document_retains_pending_admission_boundary(self):
        text = (ROOT / "docs/native-linux-ktime-order-static-contract.md").read_text()
        for marker in ("pinned_order_records", "validate_order_metadata", "[1, 5, 5]",
                       "992", "75c9d406932ce08f9b860eca087eb98d181d1707",
                       "327b01bd195d4e446e854519caeed5394ee3a0f4",
                       "not an ELF", "jiffies", "No shared file is changed"):
            self.assertIn(marker, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
