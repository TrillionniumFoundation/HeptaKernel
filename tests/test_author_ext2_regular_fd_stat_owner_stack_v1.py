#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-only inverses and independent full-u64 classification proof."""
from __future__ import annotations
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

if not __debug__:
    raise RuntimeError("Optimized Python cannot run source qualification")

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "regular_owner_stack_author_under_test", ROOT / "tools/author_ext2_regular_fd_stat_owner_stack_v1.py")
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)
DOMAIN = 1 << 64


def split_functions(raw):
    """Independent line-oriented function inventory, including complete bytes."""
    result = {}
    current = None
    body = []
    for line in raw.decode().splitlines(keepends=True):
        if line.startswith("fn "):
            if current is not None:
                raise ValueError("Nested function")
            current = line[3:].split("(", 1)[0]
            if current in result:
                raise ValueError("Duplicate function")
            body = [line]
        elif current is not None:
            body.append(line)
        if line == "end\n" and current is not None:
            result[current] = "".join(body)
            current = None
    if current is not None:
        raise ValueError("Unclosed function")
    return result


def block_text(function, name):
    lines = function.splitlines(keepends=True)
    target = "block " + name + "("
    indices = [i for i, line in enumerate(lines) if line.startswith(target)]
    if len(indices) != 1:
        raise ValueError("Block is not unique")
    start = indices[0] + 1
    end = start
    while end < len(lines) and not lines[end].startswith("block ") and lines[end] != "end\n":
        end += 1
    return "".join(lines[start:end])


def branch_expression(block, number):
    """Skip the original request load, then retain the pure branch predicate."""
    lines = block.splitlines()
    load = [i for i, line in enumerate(lines) if line.startswith("  " + number + ":u64 = call(")]
    if load:
        if len(load) != 1:
            raise ValueError("Nonunique number load")
        lines = lines[load[0] + 1:]
    if not lines or not lines[-1].startswith("  branch "):
        raise ValueError("Missing classifier branch")
    output = lines[-1].split()[1]
    return "\n".join(lines[:-1]) + "\n", output


def pure_expression(expression, number, output, concrete=None):
    """Exact typed grammar; symbolic Booleans denote finite true-value sets."""
    if concrete is not None and (type(concrete) is not int or not 0 <= concrete < DOMAIN):
        raise ValueError("Input is not u64")
    env = {number: ("input", None) if concrete is None else ("u64", concrete)}
    used = set()
    definitions = []
    for line in expression.splitlines():
        match = re.fullmatch(r"  (\w+):(u64|bool) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
        if not match:
            raise ValueError("Unknown predicate grammar")
        name, kind, operation, argument_text, attributes = match.groups()
        if name in env:
            raise ValueError("Redefined predicate value")
        args = [] if not argument_text else argument_text.split(",")
        if operation == "const":
            if kind != "u64" or args or attributes is None:
                raise ValueError("Invalid constant")
            parsed = json.loads(attributes)
            if set(parsed) != {"value"} or type(parsed["value"]) is not int or not 0 <= parsed["value"] < DOMAIN:
                raise ValueError("Invalid u64 constant")
            env[name] = ("u64", parsed["value"])
        else:
            if kind != "bool" or attributes is not None or len(args) != 2:
                raise ValueError("Invalid Boolean operation")
            if any(x not in env for x in args):
                raise ValueError("Uncaptured or forward value")
            used.update(args)
            a, b = [env[x] for x in args]
            if operation == "compare.eq":
                if concrete is None:
                    if a[0] == "input" and b[0] == "u64":
                        value = frozenset({b[1]})
                    elif b[0] == "input" and a[0] == "u64":
                        value = frozenset({a[1]})
                    else:
                        raise ValueError("Comparison is outside single-u64 grammar")
                else:
                    if a[0] != b[0] or a[0] != "u64":
                        raise ValueError("Wrong concrete comparison type")
                    value = a[1] == b[1]
            elif operation == "bool.or":
                if a[0] != "bool" or b[0] != "bool":
                    raise ValueError("OR of non-Booleans")
                value = a[1] | b[1] if concrete is None else a[1] or b[1]
            else:
                raise ValueError("Non-pure or unrecognized operation")
            env[name] = ("bool", value)
        definitions.append(name)
    if output not in env or env[output][0] != "bool" or number not in used:
        raise ValueError("Predicate result/capture differs")
    return env[output][1], definitions


def predicate_parts(parent, candidate):
    old = split_functions(parent)
    new = split_functions(candidate)
    expression, output = branch_expression(block_text(old[author.DISPATCH], "fd_number"), "fd_number_number")
    body = block_text(new[author.PREDICATE], "start")
    lines = body.splitlines()
    result = re.fullmatch(r"  ret\((\w+)\)", lines[-1])
    if result is None:
        raise ValueError("Private predicate must directly return Boolean")
    replacement = "\n".join(lines[:-1]) + "\n"
    return old, new, expression, output, replacement, result[1]


def symbolic_proof(parent=None, candidate=None):
    parent = (ROOT / author.PARENT_SOURCE).read_bytes() if parent is None else parent
    candidate = (ROOT / author.SOURCE_REL).read_bytes() if candidate is None else candidate
    old, new, before, old_out, after, new_out = predicate_parts(parent, candidate)
    old_fd, old_defs = pure_expression(before, "fd_number_number", old_out)
    new_fd, new_defs = pure_expression(after, "fd_number_number", new_out)
    if old_fd != new_fd or before != after or old_out != new_out:
        raise ValueError("Full-domain descriptor predicate changed")
    groups = {}
    for block, name, output_group in (("number", "v104", "lifecycle"),
                                     ("replace_number", "replace_number_number", "replacement")):
        old_block = block_text(old[author.DISPATCH], block)
        if old_block != block_text(new[author.DISPATCH], block):
            raise ValueError("Earlier dispatch block changed")
        expr, out = branch_expression(old_block, name)
        groups[output_group] = pure_expression(expr, name, out)[0]
    groups["descriptor"] = old_fd
    values = list(groups.values())
    if any(values[i] & values[j] for i in range(3) for j in range(i)):
        raise ValueError("Dispatch classes overlap")
    accepted = frozenset().union(*values)
    return {"method": "Exact typed expression interpretation into finite true sets; complement covers every other u64.",
            "lifecycle": sorted(groups["lifecycle"]), "replacement": sorted(groups["replacement"]),
            "descriptor": sorted(old_fd), "accepted": sorted(accepted),
            "accepted_singleton_classes": len(accepted),
            "complement_classes": 1, "partition_classes": len(accepted) + 1,
            "domain_size": DOMAIN, "complement_value_count": DOMAIN - len(accepted),
            "predicate_definitions": len(old_defs), "candidate_definitions": len(new_defs),
            "exact_expression_bytes_equal": True,
            "full_u64_equivalence": True, "actual_hia_execution": False}



def concrete_vectors(proof):
    accepted = set(proof["accepted"])
    values = {0, 1, (1 << 32) - 1, 1 << 32, (1 << 63) - 1, 1 << 63, DOMAIN - 1}
    for number in accepted:
        values.add(number)
        if number:
            values.add(number - 1)
        if number + 1 < DOMAIN:
            values.add(number + 1)
        values.add(number + (1 << 32))
        values.add(number + (1 << 63))
    return sorted(values)


class RegularOwnerStackSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = author.read_inputs(ROOT)
        cls.parent = cls.inputs[author.PARENT_SOURCE]
        cls.source = (ROOT / author.SOURCE_REL).read_bytes()
        cls.abi = (ROOT / author.ABI_REL).read_bytes()
        cls.old, cls.new, cls.before, cls.before_out, cls.after, cls.after_out = predicate_parts(
            cls.parent, cls.source)

    def rejected(self, source=None, abi=None, inputs=None):
        with self.assertRaises(ValueError):
            author.verify_candidate(self.source if source is None else source,
                                    self.abi if abi is None else abi,
                                    self.inputs if inputs is None else inputs)

    def test_deterministic_source_abi_and_json_report(self):
        self.assertEqual(author.derive_source(self.inputs), self.source)
        self.assertEqual(author.abi_bytes(self.inputs), self.abi)
        report = author.check(ROOT)
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertIsNone(report["measured_stack_reduction_bytes"])
        self.assertEqual(len(report["source_inputs"]), 8)
        for field in ("new_hia_compilers", "new_native_gates", "new_subject_calls",
                      "new_privileged_operations", "new_guest_executions"):
            self.assertEqual(report[field], 0)

    def test_whole_dispatch_and_module_inverse(self):
        helper = self.new[author.PREDICATE]
        dispatch = self.new[author.DISPATCH]
        self.assertEqual(dispatch.count(author.CALL), 1)
        restored_dispatch = dispatch.replace(author.CALL, self.before, 1)
        self.assertEqual(restored_dispatch, self.old[author.DISPATCH])
        restored = self.source.decode().replace(helper, "", 1).replace(
            dispatch, restored_dispatch, 1)
        self.assertEqual(restored.encode(), self.parent)
        self.assertEqual(author.restore_parent(self.source, self.inputs), self.parent)

    def test_other_124_complete_functions_unchanged(self):
        self.assertEqual(len(self.old), 125)
        self.assertEqual(len(self.new), 126)
        self.assertEqual(set(self.new) - set(self.old), {author.PREDICATE})
        preserved = [name for name in self.old if name != author.DISPATCH]
        self.assertEqual(len(preserved), 124)
        for name in preserved:
            with self.subTest(function=name):
                self.assertEqual(self.old[name], self.new[name])

    def test_exact_pure_expression_and_single_capture(self):
        self.assertEqual(self.before, self.after)
        self.assertEqual(self.before_out, self.after_out)
        self.assertEqual(self.new[author.PREDICATE].splitlines()[0],
                         "fn dfo_fd_number_known_regular_stack_v1(fd_number_number:u64) -> (bool) effects() entry(start)")
        symbolic, definitions = pure_expression(self.after, "fd_number_number", self.after_out)
        self.assertEqual(len(definitions), 32)
        self.assertEqual(len(symbolic), 11)
        self.assertNotRegex(self.after, r"call\(|load|store|readbuf|mutbuf|bit\.and")
        self.assertEqual(block_text(self.new[author.DISPATCH], "fd_number"),
                         author.CALL + author.BRANCH)

    def test_public_preamble_exports_and_imports_unchanged(self):
        old_prefix = self.parent[:self.parent.index(b"fn ")]
        new_prefix = self.source[:self.source.index(b"fn ")]
        self.assertEqual(new_prefix, old_prefix)
        self.assertNotIn(author.PREDICATE.encode(), new_prefix)
        for name in author.EXPORTS:
            self.assertEqual(self.old[name].splitlines()[0], self.new[name].splitlines()[0])

    def test_full_u64_partition_equivalence(self):
        proof = symbolic_proof(self.parent, self.source)
        self.assertEqual(proof["lifecycle"], [3, 32])
        self.assertEqual(proof["replacement"], [33, 292])
        self.assertEqual(proof["descriptor"], [0, 1, 5, 8, 17, 18, 19, 20, 72, 77, 217])
        self.assertEqual(proof["accepted_singleton_classes"], 15)
        self.assertEqual(proof["partition_classes"], 16)
        self.assertEqual(proof["complement_value_count"], DOMAIN - 15)
        self.assertTrue(proof["full_u64_equivalence"])
        self.assertEqual(sum((len(proof[x]) for x in ("lifecycle", "replacement", "descriptor"))), 15)

    def test_concrete_boundary_and_high_word_vectors(self):
        proof = symbolic_proof(self.parent, self.source)
        want = set(proof["descriptor"])
        for value in concrete_vectors(proof):
            with self.subTest(number=value):
                before, _ = pure_expression(self.before, "fd_number_number", self.before_out, value)
                after, _ = pure_expression(self.after, "fd_number_number", self.after_out, value)
                self.assertIs(before, value in want)
                self.assertIs(after, before)
        for low in proof["accepted"]:
            self.assertNotIn(low + (1 << 32), proof["accepted"])
            self.assertNotIn(low + (1 << 63), proof["accepted"])

    def test_error_precedence_and_all_other_dispatch_blocks_unchanged(self):
        old_dispatch = self.old[author.DISPATCH]
        new_dispatch = self.new[author.DISPATCH]
        names = re.findall(r"^block (\w+)\(", old_dispatch, re.M)
        self.assertEqual(names, re.findall(r"^block (\w+)\(", new_dispatch, re.M))
        self.assertEqual(names[:6], ["start", "bound", "number", "replace_number", "fd_number", "lookup"])
        for name in names:
            if name != "fd_number":
                with self.subTest(block=name):
                    self.assertEqual(block_text(old_dispatch, name), block_text(new_dispatch, name))
        self.assertTrue(block_text(new_dispatch, "fd_number").endswith(author.BRANCH))
        self.assertIn(" nosys()", author.BRANCH)
        self.assertNotIn("badfd()", block_text(new_dispatch, "fd_number"))

    def test_original_abi_semantics_unchanged(self):
        old = json.loads(self.inputs[author.PARENT_ABI])
        new = json.loads(self.abi)
        self.assertEqual(new["ancestor_derivation"], old["derived_from"])
        self.assertEqual(new["ancestor_source"], old["source"])
        self.assertEqual(new["ancestor_regular_source_inverse"],
                         old["regular_v1"]["full_source_inverse"])
        self.assertEqual(new["source"], {"path": author.SOURCE_REL,
                                         **author.identity(self.source)})
        active = new["regular_v1"]["full_source_inverse"]
        self.assertEqual((active["original_functions"], active["total_functions"],
                          active["unchanged_function_count"]), (125, 126, 124))
        self.assertEqual(active["added_functions"], [author.PREDICATE])
        self.assertEqual(active["modified_original_functions"], [author.DISPATCH])
        self.assertEqual(new["derived_from"]["original_function_count"], 125)
        self.assertEqual(new["derived_from"]["candidate_function_count"], 126)
        self.assertEqual(new["derived_from"]["immutable_source_packet"],
                         author.PARENT_SOURCE_PACKET)
        self.assertEqual(new["ancestor_regular_source_inverse"]["total_functions"], 125)
        old_semantics = {k: v for k, v in old.items() if k not in {"schema", "derived_from"}}
        new_semantics = {k: v for k, v in new.items()
                         if k not in {"schema", "derived_from", "ancestor_derivation",
                                      "ancestor_source", "ancestor_regular_source_inverse",
                                      "stack_source_split"}}
        new_semantics["source"] = new["ancestor_source"]
        new_semantics["regular_v1"] = dict(new_semantics["regular_v1"])
        new_semantics["regular_v1"]["full_source_inverse"] = new["ancestor_regular_source_inverse"]
        self.assertEqual(new_semantics, old_semantics)
        self.assertEqual(author.SOURCE, ROOT / author.SOURCE_REL)
        self.assertEqual(author.ABI, ROOT / author.ABI_REL)
        self.assertEqual(author.EXPORTS, new["exports"])
        self.assertEqual(author.IMPORTS, [row["name"] for row in new["imports"]])
        self.assertEqual(new["parameter_codes"], [6, 7, 7])
        self.assertEqual((new["result"], new["effects"], new["register_words"]), (1, 14, 6))
        self.assertEqual(new["context"]["exact_bytes"], 1336192)
        self.assertEqual(new["output"]["exact_bytes"], 4096)
        self.assertFalse(new["stack_source_split"]["machine_stack_reduction_measured"])
        self.assertTrue(new["stack_source_split"]["no_stack_budget_or_verifier_change"])

    def test_getdents_commit_and_stat_are_not_refactored(self):
        names = ["dfo_getdents", "dfo_commit_cursor", "dfstat1_fstat", "drf1_fstat",
                 "native_ext2_regular_fd_open_v1", "drf1_bound_regular", "drf1_regular_size"]
        for name in names:
            self.assertIn(name, self.old)
            self.assertEqual(self.old[name], self.new[name])

    def test_rejects_changed_predicate_constant(self):
        helper = self.new[author.PREDICATE]
        changed = helper.replace('const() {"value":8}', 'const() {"value":9}', 1)
        self.assertNotEqual(helper, changed)
        candidate = self.source.replace(helper.encode(), changed.encode(), 1)
        self.rejected(source=candidate)
        with self.assertRaises(ValueError):
            symbolic_proof(self.parent, candidate)

    def test_rejects_extra_capture_or_effect(self):
        helper = self.new[author.PREDICATE]
        for changed in (helper.replace("effects()", "effects(read)", 1),
                        helper.replace("compare.eq(fd_number_number,v115)",
                                       "compare.eq(other_number,v115)", 1)):
            with self.subTest(change=changed.splitlines()[0]):
                self.assertNotEqual(helper, changed)
                self.rejected(source=self.source.replace(helper.encode(), changed.encode(), 1))

    def test_rejects_dispatch_branch_or_errno_mutation(self):
        dispatch = self.new[author.DISPATCH]
        for changed in (dispatch.replace(author.BRANCH, author.BRANCH.replace("nosys()", "badfd()"), 1),
                        dispatch.replace('{"value":18446744073709551578}',
                                         '{"value":18446744073709551607}', 1)):
            with self.subTest(change=author.sha(changed.encode())):
                self.assertNotEqual(dispatch, changed)
                self.rejected(source=self.source.replace(dispatch.encode(), changed.encode(), 1))

    def test_rejects_untouched_getdents_mutation(self):
        original = self.new["dfo_getdents"]
        changed = original.replace('const() {"value":4096}', 'const() {"value":4095}', 1)
        self.assertNotEqual(original, changed)
        self.rejected(source=self.source.replace(original.encode(), changed.encode(), 1))

    def test_rejects_preamble_or_inventory_mutation(self):
        self.rejected(source=b"# altered source preamble\n" + self.source)
        self.rejected(source=self.source + self.new[author.PREDICATE].encode())

    def test_rejects_abi_contract_mutation(self):
        abi = json.loads(self.abi)
        abi["stack_source_split"]["no_stack_budget_or_verifier_change"] = False
        changed = (json.dumps(abi, sort_keys=True, indent=2) + "\n").encode()
        self.rejected(abi=changed)

    def test_rejects_changed_parent_identity(self):
        changed = dict(self.inputs)
        changed[author.PARENT_SOURCE] = self.parent + b"\n"
        self.rejected(inputs=changed)

    def test_independent_grammar_rejects_nonpure_and_bad_capture(self):
        mutations = [self.after.replace("compare.eq(fd_number_number,v115)",
                                         "compare.eq(other_number,v115)", 1),
                     self.after.replace("bool.or(v116,v118)", "bool.and(v116,v118)", 1),
                     self.after.replace('const() {"value":8}',
                                        'const() {"value":18446744073709551616}', 1)]
        for expression in mutations:
            with self.subTest(expression=author.sha(expression.encode())):
                with self.assertRaises(ValueError):
                    pure_expression(expression, "fd_number_number", self.after_out)


if __name__ == "__main__":
    result = unittest.main(verbosity=2, exit=False).result
    if not result.wasSuccessful():
        raise SystemExit(1)
    proof = symbolic_proof()
    print(json.dumps({"status": "SOURCE_TESTS_PASS", "tests_run": result.testsRun,
                      "symbolic_proof": proof, "concrete_vector_count": len(concrete_vectors(proof)),
                      "new_hia_compilers": 0, "new_native_gates": 0, "new_subject_calls": 0,
                      "new_privileged_operations": 0, "new_guest_executions": 0}, sort_keys=True))
