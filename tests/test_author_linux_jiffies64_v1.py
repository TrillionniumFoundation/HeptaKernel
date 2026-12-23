#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret actual small HIA source; no HIA compiler, object decoder or native."""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import author_linux_jiffies64_v1 as author
import linux_jiffies64_v1_reference as reference
import linux_jiffies64_v1_cases as fixtures

OUTPUT = None
OBSERVATIONS = []
MUTANTS = []
INTERPRETED_CALLS = 0
INTERPRETED_INSTRUCTIONS = 0


class SourceInterpreter:
    """A finite parser/interpreter for the actual scalar instructions used here."""

    def __init__(self, source: bytes):
        self.source = source
        text = source.decode("ascii")
        lines = text.splitlines()
        if lines[0] != "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf":
            raise ValueError("profile")
        match = re.fullmatch(r"exports\(([a-zA-Z0-9_,]+)\)", lines[1])
        if match is None:
            raise ValueError("exports")
        self.exports = tuple(match.group(1).split(","))
        self.functions = {}
        cursor = 2
        while cursor < len(lines):
            match = re.fullmatch(r"fn (\w+)\(([^)]*)\) -> \(bool\) effects\(\) entry\(start\)", lines[cursor])
            if match is None:
                raise ValueError("function declaration")
            name, signature = match.groups()
            parameters = tuple(part.split(":") for part in signature.split(","))
            if any(len(part) != 2 or part[1] != "u64" for part in parameters):
                raise ValueError("scalar parameters")
            if len({part[0] for part in parameters}) != len(parameters):
                raise ValueError("duplicate parameter")
            cursor += 1
            if lines[cursor] != "block start(" + signature + ")":
                raise ValueError("entry signature")
            cursor += 1
            instructions = []
            defined = {part[0] for part in parameters}
            returned = False
            while cursor < len(lines) and lines[cursor] != "end":
                line = lines[cursor]
                if returned:
                    raise ValueError("instruction after return")
                ret = re.fullmatch(r"  ret\((\w+)\)", line)
                if ret:
                    if ret.group(1) not in defined:
                        raise ValueError("undefined return")
                    instructions.append(("ret", ret.group(1)))
                    returned = True
                else:
                    op = re.fullmatch(r"  (\w+):(u64|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                    if op is None:
                        raise ValueError("instruction grammar")
                    target, typ, operation, raw_args, raw_attrs = op.groups()
                    arguments = tuple(raw_args.split(",")) if raw_args else ()
                    attrs = json.loads(raw_attrs) if raw_attrs else {}
                    if target in defined or any(arg not in defined for arg in arguments):
                        raise ValueError("SSA or undefined argument")
                    if operation not in {"const", "int.sub.wrap", "bit.and",
                                         "compare.lt", "compare.ge", "compare.gt",
                                         "compare.le", "bool.and", "bool.or"}:
                        raise ValueError("unsupported operation")
                    defined.add(target)
                    instructions.append((target, typ, operation, arguments, attrs))
                cursor += 1
            if cursor >= len(lines) or not returned or name in self.functions:
                raise ValueError("function terminator")
            self.functions[name] = (tuple(part[0] for part in parameters), tuple(instructions))
            cursor += 1
        if tuple(self.functions) != self.exports or len(set(self.exports)) != len(self.exports):
            raise ValueError("export binding")

    def call(self, name: str, arguments: tuple[int, ...]) -> bool:
        global INTERPRETED_CALLS, INTERPRETED_INSTRUCTIONS
        parameters, instructions = self.functions[name]
        if len(parameters) != len(arguments):
            raise ValueError("call arity")
        for argument in arguments:
            reference.validate_word(argument)
        values = dict(zip(parameters, arguments))
        INTERPRETED_CALLS += 1
        for instruction in instructions:
            INTERPRETED_INSTRUCTIONS += 1
            if instruction[0] == "ret":
                result = values[instruction[1]]
                if type(result) is not bool:
                    raise ValueError("non-bool return")
                return result
            target, typ, operation, argument_names, attrs = instruction
            args = tuple(values[item] for item in argument_names)
            if operation == "const":
                if args or set(attrs) != {"value"} or type(attrs["value"]) is not int:
                    raise ValueError("constant")
                result = attrs["value"]
            else:
                if attrs or len(args) != 2:
                    raise ValueError("binary operation")
                if operation.startswith("bool."):
                    if any(type(value) is not bool for value in args):
                        raise ValueError("boolean argument")
                    result = (args[0] and args[1]) if operation == "bool.and" else (args[0] or args[1])
                else:
                    if any(type(value) is not int for value in args):
                        raise ValueError("integer argument")
                    left, right = args
                    if operation == "int.sub.wrap":
                        result = (left - right) & ((1 << 64) - 1)
                    elif operation == "bit.and":
                        result = left & right
                    elif operation == "compare.lt":
                        result = left < right
                    elif operation == "compare.ge":
                        result = left >= right
                    elif operation == "compare.gt":
                        result = left > right
                    elif operation == "compare.le":
                        result = left <= right
                    else:
                        raise ValueError("operator")
            if typ == "u64":
                reference.validate_word(result)
            elif type(result) is not bool:
                raise ValueError("boolean result")
            values[target] = result
        raise ValueError("missing return")


def once(source: bytes, old: bytes, new: bytes) -> bytes:
    if source.count(old) != 1:
        raise AssertionError(("mutation anchor", old, source.count(old)))
    return source.replace(old, new, 1)


def function_mutation(source: bytes, operation: str, old: bytes, new: bytes) -> bytes:
    name = "native_linux_" + operation + "_v1"
    pattern = rb"^fn " + name.encode() + rb"\(.*?^end\n"
    found = re.search(pattern, source, re.S | re.M)
    if found is None:
        raise AssertionError(name)
    function = found.group()
    return source[:found.start()] + once(function, old, new) + source[found.end():]


def semantic_mutants(source: bytes) -> list[tuple]:
    half = 1 << 63
    rows = [
        ("after-reversed", "time_after64", b"int.sub.wrap(b,a)", b"int.sub.wrap(a,b)", (1, 0)),
        ("after-half-exclusive", "time_after64", b"compare.ge(distance,half)", b"compare.gt(distance,half)", (0, half)),
        ("after-half-plus-one", "time_after64", str(half).encode(), str(half + 1).encode(), (0, half)),
        ("after-32bit-threshold", "time_after64", str(half).encode(), str(1 << 32).encode(), (0, 1 << 33)),
        ("after-eq-reversed", "time_after_eq64", b"int.sub.wrap(a,b)", b"int.sub.wrap(b,a)", (1, 0)),
        ("after-eq-antipodal-inclusive", "time_after_eq64", b"compare.lt(distance,half)", b"compare.le(distance,half)", (0, half)),
        ("before-eq-reversed", "time_before_eq64", b"int.sub.wrap(b,a)", b"int.sub.wrap(a,b)", (0, 1)),
        ("range-or", "time_in_range64", b"bool.and(after_start,before_end)", b"bool.or(after_start,before_end)", (5, 6, 7)),
        ("range-discard-end", "time_in_range64", b"ret(answer)", b"ret(after_start)", (7, 5, 6)),
        ("range-reverse-end", "time_in_range64", b"int.sub.wrap(c,a)", b"int.sub.wrap(a,c)", (5, 5, 6)),
    ]
    result = [(name, operation, function_mutation(source, operation, old, new), arguments)
              for name, operation, old, new, arguments in rows]
    truncation = (b'  mask:u64 = const() {"value":4294967295}\n'
                  b"  aa:u64 = bit.and(a,mask)\n"
                  b"  bb:u64 = bit.and(b,mask)\n"
                  b"  distance:u64 = int.sub.wrap(bb,aa)")
    result.append(("after-truncate-inputs", "time_after64",
                   function_mutation(source, "time_after64",
                                     b"  distance:u64 = int.sub.wrap(b,a)", truncation),
                   (1 << 32, 0)))
    return result


class SourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE_REL).read_bytes()
        cls.abi = (ROOT / author.ABI_REL).read_bytes()
        cls.interpreter = SourceInterpreter(cls.source)

    def test_exact_authorship_and_source_shape(self):
        result = author.check()
        self.assertEqual((result["functions"], result["blocks"], result["instructions"]), (5, 5, 23))
        self.assertEqual(result["declared_inputs"], 13)
        self.assertEqual(result["compiler_executions"], 0)
        self.assertEqual(len(self.interpreter.exports), 5)

    def test_actual_scalar_exports_are_pure(self):
        self.assertEqual(self.interpreter.exports, author.EXPORTS)
        for name, (parameters, instructions) in self.interpreter.functions.items():
            self.assertEqual(len(parameters), 3 if "in_range" in name else 2)
            self.assertEqual(instructions[-1][0], "ret")
        for token in (b"import ", b"buffer.", b"borrow.", b"call(", b"get_jiffies",
                      b"effects(read", b"effects(write", b"effects(trap", b"effects(alloc"):
            self.assertNotIn(token, self.source)

    def test_interpret_every_full_width_golden(self):
        for row in fixtures.cases():
            exported = "native_linux_" + row["operation"] + "_v1"
            result = self.interpreter.call(exported, tuple(row["arguments"]))
            OBSERVATIONS.append({**row, "export":exported, "actual":result,
                                 "source_identity":author.identity(self.source)})
            self.assertIs(result, row["expected"], row["name"])

    def test_eleven_actual_source_mutants_have_independent_counterexamples(self):
        rows = semantic_mutants(self.source)
        self.assertEqual(len(rows), 11)
        for name, operation, mutant, arguments in rows:
            with self.assertRaises(AssertionError):
                author.check(source=mutant)
            result = SourceInterpreter(mutant).call("native_linux_" + operation + "_v1", arguments)
            expected = reference.evaluate(operation, *arguments)
            self.assertIsNot(result, expected, name)
            evidence = {"name":name,"operation":operation,"arguments":list(arguments),
                        "expected":expected,"actual_mutant":result,
                        "mutant_source_identity":author.identity(mutant),
                        "authorship_refused":True,"counterexample_observed":True}
            MUTANTS.append(evidence)
            if OUTPUT is not None:
                target = OUTPUT / "mutants" / (name + ".hepta")
                target.parent.mkdir(exist_ok=True)
                target.write_bytes(mutant)

    def test_abi_drift_is_refused(self):
        original = json.loads(self.abi)
        variants = []
        for field, value in (("result_code", 1), ("result", "u64"),
                             ("effect_mask", 8), ("effects", ["trap"]),
                             ("scalar_register_words", 6), ("parameter_codes", [1, 7])):
            changed = json.loads(self.abi)
            changed["exports"][0][field] = value
            variants.append(changed)
        changed = json.loads(self.abi)
        changed["wrap_semantics"]["antipodal_strict_predicates"] = [True, False]
        variants.append(changed)
        self.assertEqual(original["exports"][0]["result_code"], 5)
        for changed in variants:
            with self.assertRaises(AssertionError):
                author.check(abi=author.json_bytes(changed))

    def test_whole_upstream_inputs_are_pinned(self):
        inputs = author.read_inputs()
        for path, raw in inputs.items():
            changed = dict(inputs)
            changed[path] = raw + b"\n"
            with self.assertRaises(AssertionError):
                author.verify_pins(changed)
        missing = dict(inputs)
        missing.pop(next(iter(missing)))
        with self.assertRaises(AssertionError):
            author.verify_pins(missing)

    def test_selected_macros_and_linux_lock_are_exact(self):
        inputs = author.read_inputs()
        proof = author.macro_proof(inputs)
        self.assertEqual(set(proof), set(reference.OPERATIONS))
        path = author.LINUX_PREFIX + "include/linux/jiffies.h"
        changed = dict(inputs)
        changed[path] = once(inputs[path], b"((__s64)((b) - (a)) < 0)", b"((__s64)((b) - (a)) <= 0)")
        with self.assertRaises(AssertionError):
            author.macro_proof(changed)
        locked = json.loads((ROOT / author.LINUX_LOCK_REL).read_bytes())
        locked["commit"] = "0" * 40
        with self.assertRaises(AssertionError):
            author.check(linux_lock=author.json_bytes(locked))

    def test_explicit_input_inventory_without_recursive_discovery(self):
        paths = author.source_paths()
        self.assertEqual(len(paths), len(set(paths)))
        self.assertEqual(len(paths), 13)
        for path in paths:
            self.assertTrue(path.is_file())
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertNotIn("rglob(", (ROOT / "tools/author_linux_jiffies64_v1.py").read_text())

    def test_profile_contract_has_no_artificial_buffer(self):
        proof = author.profile_proof(author.read_inputs())
        self.assertEqual(proof["scalar_codes"], {"u64":1, "bool":5})
        self.assertEqual(proof["maximum_register_words_used"], 3)
        self.assertEqual(proof["effects"], [])
        self.assertFalse(proof["new_compiler_execution_claimed"])
        metadata = json.loads(self.abi)
        self.assertEqual(metadata["buffer_roots"], 0)
        self.assertEqual(metadata["imports"], [])

    def test_interpreter_rejects_unmodeled_instructions_and_wrong_arguments(self):
        mutant = function_mutation(self.source, "time_after64",
                                   b"compare.ge(distance,half)", b"compare.eq(distance,half)")
        with self.assertRaises(ValueError):
            SourceInterpreter(mutant)
        for arguments in ((0,), (0, True), (0, 1 << 64)):
            with self.assertRaises(ValueError):
                self.interpreter.call("native_linux_time_after64_v1", arguments)


def main() -> None:
    global OUTPUT
    if not __debug__:
        raise SystemExit("optimized source controls are not permitted")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output is not None:
        if not args.output.is_absolute():
            raise SystemExit("--output must be an absolute fresh directory")
        OUTPUT = args.output.resolve()
        if OUTPUT.is_relative_to(ROOT.resolve()) or OUTPUT.exists():
            raise SystemExit("--output must be fresh and outside the source checkout")
        OUTPUT.mkdir(mode=0o700, parents=True)
    before = {str(path.relative_to(ROOT)): {**author.identity(path.read_bytes()),
               "mode":path.stat().st_mode & 0o777} for path in author.source_paths()}
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SourceControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    after = {str(path.relative_to(ROOT)): {**author.identity(path.read_bytes()),
              "mode":path.stat().st_mode & 0o777} for path in author.source_paths()}
    unchanged = before == after
    report = {"schema":"heptakernel.linux-jiffies64-source-controls.v1",
              "status":"PASS" if result.wasSuccessful() and unchanged else "FAIL",
              "tests":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),
              "source_before":before,"source_after":after,"all_source_bytes_modes_unchanged":unchanged,
              "golden_observations":len(OBSERVATIONS), "mutant_counterexamples":len(MUTANTS),
              "interpreted_calls":INTERPRETED_CALLS,
              "interpreted_instructions":INTERPRETED_INSTRUCTIONS,
              "interpreter_scope":"Only whitelisted instructions from actual HIA source; no compiler/native credit.",
              "compiler_executions":0,"decoder_executions":0,"gate_executions":0,
              "library_loads":0,"native_executions":0,"guest_executions":0}
    if OUTPUT is not None:
        (OUTPUT / "report.json").write_bytes(author.json_bytes(report))
        for name, rows in (("observations", OBSERVATIONS), ("mutant-counterexamples", MUTANTS)):
            data = b"".join((json.dumps(row,sort_keys=True)+"\n").encode() for row in rows)
            (OUTPUT / (name+".jsonl.xz")).write_bytes(lzma.compress(data))
        (OUTPUT / "actual-subject.hepta").write_bytes((ROOT / author.SOURCE_REL).read_bytes())
    print(json.dumps({key:value for key,value in report.items()
                      if key not in ("source_before","source_after")},sort_keys=True),flush=True)
    raise SystemExit(0 if report["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
