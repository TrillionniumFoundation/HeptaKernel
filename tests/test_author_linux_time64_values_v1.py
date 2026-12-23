#!/usr/bin/env python3
"""Source-only execution of the actual time64 HIA text against an independent oracle."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ORACLE_PINS = {
    "tests/linux_time64_values_v1_reference.py": "73e0f8fbdf9f68e22bcf7d5621d4efa2f7f5b4fbfee97fad766039849694e5ef",
    "tests/linux_time64_values_v1_cases.py": "49bcf4a58312e9dd471dcdeafb1b749a520615b144875cf768d25dd277dc5820",
}
WIDTHS = {"bool": 1, "u8": 8, "u32": 32, "u64": 64, "usize": 64}
U64 = (1 << 64) - 1
EINVAL = (-22) & U64
CTX = {}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def fields(text):
    if not text:
        return []
    pairs = [part.split(":") for part in text.split(",")]
    assert all(len(pair) == 2 and pair[1] in (*WIDTHS, "readbuf", "mutbuf") for pair in pairs)
    return [tuple(pair) for pair in pairs]

class View:
    def __init__(self, data, mutable):
        assert isinstance(data, (bytes, bytearray))
        assert not mutable or isinstance(data, bytearray)
        self.data, self.mutable = data, mutable

class HiaText:
    """Small fail-closed interpreter, not a compiler or native execution engine."""
    def __init__(self, text):
        lines = text.splitlines()
        assert lines[0] == "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
        declaration = re.fullmatch(r"exports\(([A-Za-z0-9_,]+)\)", lines[1])
        assert declaration
        self.exports = tuple(declaration.group(1).split(","))
        self.functions = {}
        current = None
        block = None
        for line in lines[2:]:
            if line.startswith("fn "):
                assert current is None
                match = re.fullmatch(r"fn ([A-Za-z0-9_]+)\(([^()]*)\) -> \((\w+)\) effects\(([^()]*)\) entry\((\w+)\)", line)
                assert match, line
                name, parameters, result, effects, entry = match.groups()
                assert name not in self.functions and result in WIDTHS
                current = {"name": name, "parameters": fields(parameters), "result": result,
                           "effects": effects.split(",") if effects else [], "entry": entry, "blocks": {}}
                self.functions[name] = current
            elif line.startswith("block "):
                assert current is not None
                match = re.fullmatch(r"block (\w+)\(([^()]*)\)", line)
                assert match, line
                name, parameters = match.groups()
                assert name not in current["blocks"]
                block = {"parameters": fields(parameters), "lines": []}
                current["blocks"][name] = block
            elif line == "end":
                assert current is not None and block is not None
                assert current["entry"] in current["blocks"]
                assert current["parameters"] == current["blocks"][current["entry"]]["parameters"]
                current = block = None
            else:
                assert current is not None and block is not None and line.startswith("  "), line
                block["lines"].append(line.strip())
        assert current is None and set(self.exports) <= set(self.functions)
        assert len(self.functions) <= 128
        self.calls = Counter()
        self.operations = Counter()
        self.steps = 0
        self.loads = 0
        self.stores = 0
        self.division_shifts = []

    @staticmethod
    def value(value, kind):
        if kind in ("readbuf", "mutbuf"):
            if isinstance(value, View):
                assert not (kind == "mutbuf" and not value.mutable)
                return value
            return View(value, kind == "mutbuf")
        assert isinstance(value, (int, bool))
        number = int(value)
        assert 0 <= number < (1 << WIDTHS[kind]), (kind, number)
        return bool(number) if kind == "bool" else number

    def invoke(self, name, args, depth=0):
        assert depth < 32 and name in self.functions, name
        fn = self.functions[name]
        assert len(args) == len(fn["parameters"])
        values = tuple(self.value(value, kind) for value, (_, kind) in zip(args, fn["parameters"]))
        label = fn["entry"]
        self.calls[name] += 1
        while True:
            node = fn["blocks"][label]
            assert len(values) == len(node["parameters"])
            env = {name: self.value(value, kind) for value, (name, kind) in zip(values, node["parameters"])}
            transferred = False
            for line in node["lines"]:
                self.steps += 1
                assert self.steps <= 1_000_000, "bounded source interpretation"
                if line.startswith("branch "):
                    match = re.fullmatch(r"branch (\w+) (\w+)\(([^()]*)\) (\w+)\(([^()]*)\)", line)
                    assert match, line
                    condition, yes, yes_args, no, no_args = match.groups()
                    assert isinstance(env[condition], bool)
                    label, names = (yes, yes_args) if env[condition] else (no, no_args)
                    values = tuple(env[x] for x in names.split(",")) if names else ()
                    transferred = True
                    self.operations["branch"] += 1
                    break
                if line.startswith("jump "):
                    match = re.fullmatch(r"jump (\w+)\(([^()]*)\)", line)
                    assert match, line
                    label, names = match.groups()
                    values = tuple(env[x] for x in names.split(",")) if names else ()
                    transferred = True
                    self.operations["jump"] += 1
                    break
                if line.startswith("ret("):
                    match = re.fullmatch(r"ret\((\w+)\)", line)
                    assert match, line
                    self.operations["ret"] += 1
                    return self.value(env[match.group(1)], fn["result"])
                match = re.fullmatch(r"(\w+)(?::(\w+))? = ([a-z0-9_.]+)\(([^()]*)\)(?: (\{.*\}))?", line)
                assert match, line
                target, kind, op, names, attributes = match.groups()
                operands = [env[x] for x in names.split(",")] if names else []
                attrs = json.loads(attributes) if attributes else {}
                self.operations[op] += 1
                if op == "const":
                    assert not operands and set(attrs) == {"value"}
                    result = attrs["value"]
                elif op == "buffer.len":
                    assert len(operands) == 1 and isinstance(operands[0], View)
                    result = len(operands[0].data)
                elif op == "buffer.load":
                    view, address = operands
                    assert isinstance(view, View) and 0 <= address < len(view.data)
                    result = view.data[address]
                    self.loads += 1
                elif op == "buffer.store":
                    view, address, octet = operands
                    assert isinstance(view, View) and view.mutable and 0 <= address < len(view.data)
                    assert 0 <= octet <= 255
                    view.data[address] = octet
                    self.stores += 1
                    result = None
                elif op == "call":
                    assert set(attrs) == {"function"}
                    result = self.invoke(attrs["function"], operands, depth + 1)
                elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                    left, right = operands
                    if op == "int.add.wrap":
                        result = left + right
                    elif op == "int.sub.wrap":
                        result = left - right
                    else:
                        result = left * right
                    result &= (1 << WIDTHS[kind]) - 1
                elif op == "int.cast":
                    assert attrs == {"mode": "wrap"}
                    result = int(operands[0]) & ((1 << WIDTHS[kind]) - 1)
                elif op in ("int.shl.checked", "int.shr.checked"):
                    value, shift = operands
                    assert 0 <= shift < WIDTHS[kind]
                    if name == "ltv_div_nsec_v1":
                        self.division_shifts.append(shift)
                    result = ((value << shift) & ((1 << WIDTHS[kind]) - 1)) if op == "int.shl.checked" else value >> shift
                elif op in ("bit.and", "bit.or"):
                    left, right = operands
                    result = left & right if op == "bit.and" else left | right
                elif op in ("bool.and", "bool.or"):
                    assert all(isinstance(x, bool) for x in operands)
                    result = operands[0] and operands[1] if op == "bool.and" else operands[0] or operands[1]
                elif op.startswith("compare."):
                    left, right = operands
                    operation = op.split(".")[1]
                    table = {"eq": left == right, "lt": left < right, "le": left <= right,
                             "gt": left > right, "ge": left >= right}
                    assert operation in table
                    result = table[operation]
                else:
                    raise AssertionError("unsupported source operation: " + op)
                if target == "_":
                    assert kind is None and result is None
                else:
                    assert target not in env and kind in WIDTHS
                    env[target] = self.value(result, kind)
            assert transferred, (name, label, "missing terminator")

def encoded_args(args):
    return [{"kind": "bytes", "hex": bytes(value).hex()} if isinstance(value, (bytes, bytearray))
            else {"kind": "u64", "decimal": str(value)} for value in args]

def exact_args(args):
    return tuple(bytes(value) if isinstance(value, (bytes, bytearray)) else value for value in args)

def run_vector(source, row):
    cases = CTX["cases"]
    expected_status, expected_args = cases.expected(row)
    actual_args = cases.clone_args(row["args"])
    before = exact_args(actual_args)
    interpreter = HiaText(source)
    actual_status = interpreter.invoke(row["entry"], actual_args)
    after = exact_args(actual_args)
    assert actual_status == expected_status, (row["id"], actual_status, expected_status)
    assert after == exact_args(expected_args), row["id"]
    if actual_status == EINVAL:
        assert before == after, row["id"]
    for index, value in enumerate(actual_args):
        if index != row["output_index"]:
            assert after[index] == before[index], (row["id"], index)
    if row["entry"] == "native_linux_ns_to_timespec64_v1" and actual_status == 0:
        assert interpreter.division_shifts == list(range(62, -1, -1)), row["id"]
    if row["id"].startswith("shape-") or row["id"].startswith("validate-invalid-mode-"):
        assert interpreter.loads == interpreter.stores == 0, row["id"]
    return interpreter, {"id": row["id"], "entry": row["entry"],
                         "before": encoded_args(row["args"]), "after": encoded_args(actual_args),
                         "status_decimal": str(actual_status),
                         "ir_steps": interpreter.steps, "loads": interpreter.loads, "stores": interpreter.stores,
                         "calls": dict(interpreter.calls), "operations": dict(interpreter.operations)}

class SourceControls(unittest.TestCase):
    def test_author_and_complete_helper_inverse(self):
        contract = CTX["authorship"]
        self.assertEqual(contract["status"], "SOURCE_BOUND")
        self.assertEqual(contract["authorship"]["counts"]["functions"], 12)
        self.assertEqual(contract["authorship"]["new_function_count"], 10)
        self.assertEqual(contract["authorship"]["unchanged_helpers_after_name_inverse"], 2)
        self.assertTrue(all(row["full_inverse_equal"] for row in contract["authorship"]["helper_inverse"].values()))
        CTX["authorship"] = contract

    def test_public_abi_matches_actual_source(self):
        abi = json.loads((ROOT / CTX["author"].ABI).read_bytes())
        text = HiaText(CTX["source"])
        self.assertEqual(text.exports, tuple(CTX["reference"].EXPORTS))
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual(abi["imports"], [])
        self.assertEqual([row["scalar_register_words"] for row in abi["exports"]], [3, 4, 3, 6, 6])
        expected = [[("raw", "u64"), ("output", "mutbuf")],
                    [("value", "readbuf"), ("output", "mutbuf")],
                    [("value", "readbuf"), ("mode", "u64")],
                    [("lhs", "readbuf"), ("rhs", "readbuf"), ("output", "mutbuf")],
                    [("lhs", "readbuf"), ("rhs", "readbuf"), ("output", "mutbuf")]]
        for name, params in zip(text.exports, expected):
            self.assertEqual(text.functions[name]["parameters"], params)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")

    def test_actual_hia_against_independent_full_corpus(self):
        names = set()
        per_entry = Counter()
        total_calls = Counter()
        total_operations = Counter()
        ticks = 0
        with (CTX["output"] / "source-observations.jsonl").open("x", encoding="utf-8") as stream:
            for row in CTX["cases"].selected_cases():
                self.assertNotIn(row["id"], names)
                names.add(row["id"])
                interpreter, observation = run_vector(CTX["source"], row)
                per_entry[row["entry"]] += 1
                total_calls.update(interpreter.calls)
                total_operations.update(interpreter.operations)
                ticks += interpreter.steps
                stream.write(json.dumps(observation, sort_keys=True) + "\n")
        self.assertEqual(set(per_entry), set(CTX["reference"].EXPORTS))
        self.assertTrue(all(count > 0 for count in per_entry.values()))
        CTX["corpus"] = {"vectors": len(names), "per_entry": dict(per_entry),
                         "actual_source_ir_steps": ticks, "actual_source_function_calls": dict(total_calls),
                         "actual_source_operations": dict(total_operations),
                         "all_complete_argument_buffers_compared": True,
                         "all_errno_roots_unchanged": True, "all_read_only_roots_unchanged": True,
                         "canonical_ns_divisions_exactly_63_steps": True}

    def test_semantic_ir_counterexamples(self):
        c, r = CTX["cases"], CTX["reference"]
        out8, out16 = bytearray([0xA5] * 8), bytearray([0xA5] * 16)
        mutants = [
            ("negative-floor", "earlier_second:u64 = int.sub.wrap(negated_quotient,negative_one)",
             "earlier_second:u64 = int.add.wrap(negated_quotient,negative_one)",
             c.make_case("negative-floor-witness", r.NS_TO_TS, r.word(-1), out16)),
            ("lost-top-bit", 'bit_count:u64 = const() {"value":63}', 'bit_count:u64 = const() {"value":62}',
             c.make_case("top-bit-witness", r.NS_TO_TS, r.word(r.S64_MAX), out16)),
            ("upper-coarse-saturation", "upper_saturation:bool = compare.ge(positive_seconds,maximum_seconds)",
             "upper_saturation:bool = compare.gt(positive_seconds,maximum_seconds)",
             c.make_case("upper-saturation-witness", r.TS_TO_NS, r.pair(r.KTIME_SEC_MAX, 0), out8)),
            ("lower-coarse-saturation", "lower_saturation:bool = compare.le(negative_seconds,minimum_seconds_bits)",
             "lower_saturation:bool = compare.lt(negative_seconds,minimum_seconds_bits)",
             c.make_case("lower-saturation-witness", r.TS_TO_NS, r.pair(r.KTIME_SEC_MIN, 1), out8)),
            ("strict-equality", "strict_valid:bool = compare.lt(strict_bound_seconds,strict_limit)",
             "strict_valid:bool = compare.le(strict_bound_seconds,strict_limit)",
             c.make_case("strict-equality-witness", r.VALIDATE, r.pair(r.KTIME_SEC_MAX, 0), 1)),
            ("settod-equality", "settod_valid:bool = compare.lt(settod_seconds,settod_limit)",
             "settod_valid:bool = compare.le(settod_seconds,settod_limit)",
             c.make_case("settod-equality-witness", r.VALIDATE, r.pair(r.TIME_SETTOD_SEC_MAX, 0), 2)),
            ("same-second-difference", "difference:u64 = int.sub.wrap(nsec_lhs,nsec_rhs)",
             'difference:u64 = const() {"value":0}',
             c.make_case("same-second-difference-witness", r.COMPARE, r.pair(7, 0), r.pair(7, 22), out8)),
            ("false-add-saturation", "no_overflow:bool = compare.le(finish_seconds,signed_maximum)",
             "no_overflow:bool = compare.lt(finish_seconds,signed_maximum)",
             c.make_case("max-second-plus-one-ns-witness", r.ADD_SAFE, r.pair(r.S64_MAX, 0), r.pair(0, 1), out16)),
            ("wrong-nsec-carry", "carried_nanoseconds:u64 = int.sub.wrap(carry_nanoseconds,carry_billion)",
             "carried_nanoseconds:u64 = int.add.wrap(carry_nanoseconds,carry_billion)",
             c.make_case("nsec-carry-witness", r.ADD_SAFE, r.pair(0, r.NSEC_PER_SEC - 1), r.pair(0, 1), out16)),
        ]
        records = []
        for name, before, after, row in mutants:
            self.assertEqual(CTX["source"].count(before), 1)
            mutated = CTX["source"].replace(before, after)
            actual_args = c.clone_args(row["args"])
            expected_status, expected_args = c.expected(row)
            vm = HiaText(mutated)
            actual_status = vm.invoke(row["entry"], actual_args)
            self.assertNotEqual((actual_status, exact_args(actual_args)),
                                (expected_status, exact_args(expected_args)), name)
            path = CTX["output"] / "ir-counterexamples" / (name + ".hepta")
            path.parent.mkdir(exist_ok=True)
            path.write_text(mutated, encoding="utf-8")
            records.append({"name": name, "source": identity(mutated.encode()),
                            "witness": row["id"], "actual_status_decimal": str(actual_status),
                            "expected_status_decimal": str(expected_status),
                            "actual_args": encoded_args(actual_args), "expected_args": encoded_args(expected_args),
                            "actual_source_ir_steps": vm.steps,
                            "scope": "interpreted ordinary source, not HIA compiler output or native mutant"})
        CTX["ir_counterexamples"] = records

    def test_compare_minus_22_is_success_data(self):
        r, c = CTX["reference"], CTX["cases"]
        row = c.make_case("compare-minus22-data", r.COMPARE, r.pair(-7, 0), r.pair(-7, 22), bytearray(8))
        vm, observation = run_vector(CTX["source"], row)
        self.assertEqual(observation["status_decimal"], "0")
        self.assertEqual(int.from_bytes(bytes.fromhex(observation["after"][2]["hex"]), "little"), EINVAL)
        self.assertEqual(vm.stores, 8)
        CTX["compare_minus_22_control"] = observation

    def test_unknown_instruction_refused(self):
        source = CTX["source"]
        before = "ordered_lhs:u64 = int.add.wrap(lhs,sign_bit)"
        self.assertEqual(source.count(before), 1)
        invalid = source.replace(before, "ordered_lhs:u64 = int.unsupported(lhs,sign_bit)")
        vm = HiaText(invalid)
        with self.assertRaisesRegex(AssertionError, "unsupported source operation"):
            vm.invoke("ltv_signed_compare_v1", (0, 1))
        CTX["unknown_operation_refused"] = True

    def test_pinned_input_byte_change_refused(self):
        author = CTX["author"]
        relative, pin = next(iter(author.LINUX_PINS.items()))
        target_root = CTX["output"] / "pin-refusal"
        target = target_root / relative
        target.parent.mkdir(parents=True)
        original = (ROOT / relative).read_bytes()
        target.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        with self.assertRaises(AssertionError):
            author.pinned(target_root, relative, pin)
        CTX["pin_refusal"] = {"input": relative, "original": identity(original),
                              "changed": identity(target.read_bytes()), "rejected": True}

class SourceAudit:
    def __init__(self, root):
        self.root = root
        self.read_paths = Counter()
        self.forbidden = []
    def hook(self, event, args):
        if event in {"subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system",
                     "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "os.exec",
                     "os.spawn", "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"}:
            self.forbidden.append(event)
            raise RuntimeError("source-only execution refuses " + event)
        if event == "open" and isinstance(args[0], (str, bytes, os.PathLike)):
            path = Path(os.fsdecode(args[0])).absolute()
            if path == self.root or self.root in path.parents:
                flags = args[2]
                if isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                    raise RuntimeError("frozen source write refused")
                self.read_paths[path.relative_to(self.root).as_posix()] += 1

def source_snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_dir():
            assert not path.is_symlink()
            continue
        st = path.lstat()
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        raw = path.read_bytes()
        result[path.relative_to(root).as_posix()] = {**identity(raw), "mode": stat.S_IMODE(st.st_mode)}
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    output = args.output.resolve()
    assert not output.exists() and output != ROOT and ROOT not in output.parents
    output.mkdir(parents=True, mode=0o700)
    audit = SourceAudit(ROOT)
    sys.addaudithook(audit.hook)
    before = source_snapshot(ROOT)
    for relative, row in before.items():
        src = ROOT / relative
        dst = output / "inputs" / relative
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = src.read_bytes()
        assert identity(raw) == {key: row[key] for key in ("bytes", "sha256")}
        dst.write_bytes(raw)
        dst.chmod(row["mode"])
        assert src.read_bytes() == raw == dst.read_bytes()
        assert stat.S_IMODE(src.stat().st_mode) == stat.S_IMODE(dst.stat().st_mode) == row["mode"]
    sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
    for relative, expected_sha in ORACLE_PINS.items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == expected_sha, relative
    author = importlib.import_module("author_linux_time64_values_v1")
    reference = importlib.import_module("linux_time64_values_v1_reference")
    cases = importlib.import_module("linux_time64_values_v1_cases")
    assert cases.evaluate is reference.evaluate
    assert cases.evaluate.__globals__ is reference.__dict__
    source = (ROOT / author.SOURCE).read_text(encoding="utf-8")
    CTX.update(author=author, reference=reference, cases=cases, source=source, output=output)
    CTX["authorship"] = author.check(ROOT)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SourceControls)
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    after = source_snapshot(ROOT)
    assert before == after, "frozen source bytes/modes changed"
    assert not audit.forbidden
    report = {"schema": "heptakernel.linux-time64-values-source-controls.v1",
              "status": "PASS" if result.wasSuccessful() else "FAIL",
              "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
              "source": identity(source.encode()), "source_inputs": before,
              "physical_source_files": len(before), "actual_read_paths": dict(sorted(audit.read_paths.items())),
              "source_bytes_modes_before_after_equal": True,
              "source_read_scope": "All project opens during physical-root snapshots, input copies, pin checks, imports and source interpretation; not a minimal functional dependency closure",
              "corpus": CTX.get("corpus"), "authorship": CTX.get("authorship"),
              "ir_counterexamples": CTX.get("ir_counterexamples", []),
              "compare_minus_22_control": CTX.get("compare_minus_22_control"),
              "unknown_operation_refused": CTX.get("unknown_operation_refused", False),
              "pin_refusal": CTX.get("pin_refusal"),
              "execution": {"scope": "pure Python interpretation of source, not machine code",
                            "hia_compilers": 0, "decoders": 0, "gates": 0, "library_loads": 0,
                            "native_subject_calls": 0, "privileged_operations": 0, "guests": 0,
                            "forbidden_execution_audit_events": audit.forbidden},
              "full_linux_acceptance": "HOLD", "default_runtime_integrated": False}
    (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "tests": report["tests"],
                      "vectors": report["corpus"]["vectors"] if report["corpus"] else 0,
                      "negative_source_controls": len(report["ir_counterexamples"]),
                      "hia_compilers": 0, "native_subject_calls": 0, "guests": 0}, sort_keys=True))
    if not result.wasSuccessful():
        raise SystemExit(1)

if __name__ == "__main__":
    main()
