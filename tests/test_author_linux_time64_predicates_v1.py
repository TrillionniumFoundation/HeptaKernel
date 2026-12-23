#!/usr/bin/env python3
"""Interpret actual predicate HIA with an independent oracle and retained witnesses."""
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_linux_time64_predicates_v1 as author
import linux_time64_predicates_v1_cases as cases
import linux_time64_predicates_v1_reference as reference
from test_author_linux_time64_values_v1 import HiaText, View, encoded_args, exact_args

INTERPRETER = "tests/test_author_linux_time64_values_v1.py"
INTERPRETER_PIN = "622dc52b3257d618d768bee3bbe0e34a4dca71989c624da9eaddfb67289011ab"
CTX = {}


def reset(machine):
    machine.calls.clear()
    machine.operations.clear()
    machine.steps = machine.loads = machine.stores = 0
    machine.division_shifts.clear()


def run_vector(source, case, machine=None):
    expected_status, expected_args = cases.expected(case)
    actual_args = cases.clone_args(case["args"])
    before = exact_args(actual_args)
    machine = HiaText(source) if machine is None else machine
    reset(machine)
    actual_status = machine.invoke(case["entry"], actual_args)
    after = exact_args(actual_args)
    assert case["output_index"] is None, case["id"]
    assert (actual_status, after) == (expected_status, exact_args(expected_args)), case["id"]
    assert after == before and machine.stores == 0, (case["id"], "read-only root changed")
    assert actual_status in (0, 1, reference.EINVAL), case["id"]
    if any(len(value) != 16 for value in actual_args):
        assert actual_status == reference.EINVAL and machine.loads == 0, case["id"]
        assert machine.calls == {case["entry"]: 1}, (case["id"], "shape error called a helper")
        assert machine.operations["buffer.len"] == len(actual_args), case["id"]
    else:
        assert machine.loads == 16 * len(actual_args), (case["id"], "incomplete full-field reads")
        assert machine.calls["ltp_read_word_v1"] == 2 * len(actual_args), case["id"]
    return machine, {
        "id": case["id"], "entry": case["entry"], "output_index": None,
        "before": encoded_args(case["args"]), "after": encoded_args(actual_args),
        "status_decimal": str(actual_status), "ir_steps": machine.steps,
        "loads": machine.loads, "stores": machine.stores,
        "calls": dict(machine.calls), "operations": dict(machine.operations),
    }


def mutate_function(source, function, before, after):
    body = author.functions(source)[function]
    if body.count(before) != 1 or source.count(body) != 1:
        raise AssertionError((function, "mutation must have one exact target"))
    return source.replace(body, body.replace(before, after), 1)


class ReadonlyWindow(View):
    def __init__(self, root, offset, length):
        assert 0 <= offset <= len(root) and 0 <= length <= len(root) - offset
        self.data = memoryview(root)[offset:offset + length].toreadonly()
        self.mutable = False


class NoRead:
    def __init__(self, length):
        self.length = length

    def __len__(self):
        return self.length

    def __getitem__(self, index):
        raise AssertionError("input accessed before all lengths admitted")


class NoReadView(View):
    def __init__(self, length):
        self.data = NoRead(length)
        self.mutable = False


class PredicateSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        author.pinned(ROOT, INTERPRETER, INTERPRETER_PIN)
        cls.source = (ROOT / author.SOURCE).read_text(encoding="utf-8")

    def test_deterministic_author_and_exact_helper_inverse(self):
        receipt = author.check(ROOT)
        self.assertEqual(receipt["counts"], {"functions": 3, "blocks": 14, "instructions": 61})
        generated, proof = author.derive_source(ROOT)
        self.assertEqual(generated.decode("utf-8"), self.source)
        self.assertEqual(author.outputs(ROOT), author.outputs(ROOT))
        self.assertEqual(proof["new_function_count"], 2)
        self.assertEqual(proof["unchanged_helpers_after_name_inverse"], 1)
        original = author.functions((ROOT / author.STORAGE_SOURCE).read_text(encoding="utf-8"))
        actual = author.functions(self.source)
        for before, after in author.STORAGE_RENAMES.items():
            self.assertEqual(actual[after].replace(after, before), original[before])
            self.assertTrue(proof["helper_inverse"][before]["full_inverse_equal"])
        CTX["authorship"] = receipt

    def test_public_abi_matches_readonly_source(self):
        abi = json.loads((ROOT / author.ABI).read_bytes())
        machine = HiaText(self.source)
        self.assertEqual(machine.exports, reference.EXPORTS)
        self.assertEqual(abi["profile"], author.PROFILE)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual(abi["export_count"], 2)
        self.assertEqual(abi["source_identity"], author.identity(self.source.encode("utf-8")))
        self.assertEqual([row["parameter_codes"] for row in abi["exports"]], [[6, 6], [6]])
        self.assertEqual([row["scalar_register_words"] for row in abi["exports"]], [4, 2])
        for row in abi["exports"]:
            self.assertEqual(row["effects"], ["read", "trap"])
            self.assertEqual(row["effect_mask"], 10)
            self.assertEqual(row["result_code"], 1)
            self.assertEqual(row["metadata_contract"], 1)
            fn = machine.functions[row["name"]]
            self.assertEqual([f"{name}:{kind}" for name, kind in fn["parameters"]], row["parameters"])
            self.assertTrue(all(kind == "readbuf" for _, kind in fn["parameters"]))
            self.assertEqual(fn["effects"], row["effects"])
        self.assertNotIn("buffer.store", self.source)
        self.assertNotIn("mutbuf", self.source)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertIs(cases.evaluate, reference.evaluate)
        self.assertIs(cases.evaluate.__globals__, reference.__dict__)

    def test_actual_hia_against_independent_unique_corpus(self):
        machine = HiaText(self.source)
        names, arguments = set(), set()
        per_entry, statuses, calls, operations = Counter(), Counter(), Counter(), Counter()
        ir_steps = 0
        stream = None
        if CTX.get("output"):
            stream = gzip.open(CTX["output"] / "source-observations.jsonl.gz", "xt", encoding="utf-8")
        try:
            for case in cases.selected_cases():
                key = case["entry"], exact_args(case["args"])
                self.assertNotIn(case["id"], names)
                self.assertNotIn(key, arguments)
                names.add(case["id"])
                arguments.add(key)
                machine, observation = run_vector(self.source, case, machine)
                per_entry[case["entry"]] += 1
                statuses[observation["status_decimal"]] += 1
                calls.update(machine.calls)
                operations.update(machine.operations)
                ir_steps += machine.steps
                if stream:
                    stream.write(json.dumps(observation, sort_keys=True) + "\n")
        finally:
            if stream:
                stream.close()
        self.assertEqual(set(per_entry), set(reference.EXPORTS))
        self.assertEqual(set(calls), set(machine.functions))
        self.assertEqual(set(statuses), {"0", "1", str(reference.EINVAL)})
        self.assertEqual(len(names), cases.corpus_summary()["vectors"])
        CTX["corpus"] = {
            "vectors": len(names), "unique_argument_vectors": len(arguments),
            "per_entry": dict(per_entry), "statuses": dict(statuses),
            "actual_source_ir_steps": ir_steps, "actual_source_function_calls": dict(calls),
            "actual_source_operations": dict(operations), "all_complete_argument_buffers_compared": True,
            "all_read_only_roots_unchanged": True, "all_shape_errors_before_memory_access": True,
        }

    def test_every_shape_check_precedes_every_memory_read(self):
        lengths = (0, 1, 7, 8, 15, 16, 17, 31, 32, 63, 64, 255, 4096)
        observations = []
        for lhs_length in lengths:
            for rhs_length in lengths:
                if lhs_length == rhs_length == 16:
                    continue
                machine = HiaText(self.source)
                result = machine.invoke(reference.EQUAL, (NoReadView(lhs_length), NoReadView(rhs_length)))
                self.assertEqual(result, reference.EINVAL)
                self.assertEqual(machine.loads, 0)
                self.assertEqual(machine.stores, 0)
                self.assertEqual(machine.operations["buffer.len"], 2)
                self.assertEqual(machine.calls, {reference.EQUAL: 1})
                observations.append({"entry": reference.EQUAL, "lengths": [lhs_length, rhs_length],
                                     "status_decimal": str(result), "loads": 0, "stores": 0})
        for length in lengths:
            if length == 16:
                continue
            machine = HiaText(self.source)
            result = machine.invoke(reference.IS_EPOCH, (NoReadView(length),))
            self.assertEqual(result, reference.EINVAL)
            self.assertEqual(machine.loads, 0)
            self.assertEqual(machine.stores, 0)
            self.assertEqual(machine.calls, {reference.IS_EPOCH: 1})
            observations.append({"entry": reference.IS_EPOCH, "lengths": [length],
                                 "status_decimal": str(result), "loads": 0, "stores": 0})
        CTX["unreadable_input_controls"] = observations

    def test_full_width_fields_and_noncanonical_values(self):
        vectors = 0
        zero = reference.pair(0, 0)
        for field in range(2):
            for bit in range(64):
                words = [0, 0]
                words[field] = 1 << bit
                value = reference.pair(*words)
                for entry, args in ((reference.IS_EPOCH, (value,)),
                                    (reference.EQUAL, (value, zero)),
                                    (reference.EQUAL, (zero, value)),
                                    (reference.EQUAL, (value, value))):
                    run_vector(self.source, cases.make_case(f"full-width-{field}-{bit}-{vectors}", entry, *args))
                    vectors += 1
        for seconds, nanos in ((-1, -1), (-22, -75), (0, 1000000000),
                               (reference.S64_MIN, reference.S64_MAX),
                               (reference.S64_MAX, reference.S64_MIN), (-1, 1000000000)):
            value = reference.pair(seconds, nanos)
            for entry, args in ((reference.IS_EPOCH, (value,)), (reference.EQUAL, (value, value))):
                _, row = run_vector(self.source, cases.make_case(f"noncanonical-{vectors}", entry, *args))
                self.assertEqual(int(row["status_decimal"]), int(entry == reference.EQUAL))
                vectors += 1
        _, row = run_vector(self.source, cases.make_case("equal-raw-not-duration", reference.EQUAL,
                                                       reference.pair(0, 1000000000), reference.pair(1, 0)))
        self.assertEqual(row["status_decimal"], "0")
        CTX["full_width_controls"] = {"vectors": vectors + 1, "all_128_field_bits_observed": True}

    def test_readonly_complete_and_partial_aliases_keep_entire_root(self):
        observations = []
        for pattern, root in (
            ("zero", bytearray(96)),
            ("ones", bytearray(b"\xff" * 96)),
            ("ramp", bytearray((37 * index + 91) & 255 for index in range(96))),
        ):
            for left, right in ((1, 1), (1, 2), (1, 8), (1, 9), (1, 16), (1, 17), (17, 1)):
                before = bytes(root)
                lhs = ReadonlyWindow(root, left, 16)
                rhs = ReadonlyWindow(root, right, 16)
                wanted = reference.evaluate(reference.EQUAL, bytes(lhs.data), bytes(rhs.data))
                machine = HiaText(self.source)
                actual = machine.invoke(reference.EQUAL, (lhs, rhs))
                self.assertEqual(actual, wanted)
                self.assertEqual(bytes(root), before)
                self.assertEqual(machine.loads, 32)
                self.assertEqual(machine.stores, 0)
                observations.append({"pattern": pattern, "entry": reference.EQUAL,
                                     "root_before_hex": before.hex(), "root_after_hex": bytes(root).hex(),
                                     "views": [[left, 16], [right, 16]], "status_decimal": str(actual),
                                     "loads": machine.loads, "stores": machine.stores})
            for offset in (0, 1, 7, 15, 80):
                before = bytes(root)
                view = ReadonlyWindow(root, offset, 16)
                machine = HiaText(self.source)
                actual = machine.invoke(reference.IS_EPOCH, (view,))
                self.assertEqual(actual, reference.evaluate(reference.IS_EPOCH, bytes(view.data)))
                self.assertEqual(bytes(root), before)
                self.assertEqual(machine.loads, 16)
                self.assertEqual(machine.stores, 0)
                observations.append({"pattern": pattern, "entry": reference.IS_EPOCH,
                                     "root_before_hex": before.hex(), "root_after_hex": bytes(root).hex(),
                                     "views": [[offset, 16]], "status_decimal": str(actual),
                                     "loads": machine.loads, "stores": machine.stores})
        CTX["shared_readonly_root_controls"] = observations

    def test_pinned_read_helper_reads_all_eight_bytes_and_no_neighbors(self):
        vectors = 0
        machine = HiaText(self.source)
        for octet in range(256):
            root = bytearray([91] * 33 + [octet] * 8 + [173] * 33)
            before = bytes(root)
            reset(machine)
            actual = machine.invoke("ltp_read_word_v1", (root, 33, 8))
            self.assertEqual(actual, int.from_bytes(bytes([octet]) * 8, "little"))
            self.assertEqual(bytes(root), before)
            self.assertEqual(machine.loads, 8)
            self.assertEqual(machine.stores, 0)
            vectors += 1
        for offset in range(33):
            root = bytearray((37 * index + 91) & 255 for index in range(40))
            before = bytes(root)
            reset(machine)
            actual = machine.invoke("ltp_read_word_v1", (root, offset, 8))
            self.assertEqual(actual, int.from_bytes(root[offset:offset + 8], "little"))
            self.assertEqual(bytes(root), before)
            self.assertEqual(machine.loads, 8)
            vectors += 1
        CTX["read_helper_controls"] = {"vectors": vectors, "loads_per_vector": 8}

    def test_semantic_source_mutations_have_observable_witnesses(self):
        eq = lambda name, left, right: cases.make_case(name, reference.EQUAL,
                                                       reference.pair(*left), reference.pair(*right))
        ep = lambda name, value: cases.make_case(name, reference.IS_EPOCH, reference.pair(*value))
        invalid_eq = cases.make_case("bad-rhs-length", reference.EQUAL, reference.pair(0, 0), bytearray(17))
        invalid_ep = cases.make_case("bad-epoch-length", reference.IS_EPOCH, bytearray(17))
        mutants = (
            ("equal-ignores-seconds", reference.EQUAL,
             "fields_equal:bool = bool.and(seconds_equal,nanoseconds_equal)",
             "fields_equal:bool = bool.and(nanoseconds_equal,nanoseconds_equal)", eq("different-seconds", (1, 5), (2, 5))),
            ("equal-ignores-nanoseconds", reference.EQUAL,
             "fields_equal:bool = bool.and(seconds_equal,nanoseconds_equal)",
             "fields_equal:bool = bool.and(seconds_equal,seconds_equal)", eq("different-nanos", (5, 1), (5, 2))),
            ("equal-uses-or", reference.EQUAL,
             "fields_equal:bool = bool.and(seconds_equal,nanoseconds_equal)",
             "fields_equal:bool = bool.or(seconds_equal,nanoseconds_equal)", eq("only-one-equal", (5, 1), (5, 2))),
            ("equal-loses-high-seconds", reference.EQUAL,
             'width:u64 = const() {"value":8}', 'width:u64 = const() {"value":4}', eq("high-seconds", (0, 0), (1 << 32, 0))),
            ("equal-loses-high-nanoseconds", reference.EQUAL,
             'width:u64 = const() {"value":8}', 'width:u64 = const() {"value":4}', eq("high-nanos", (0, 0), (0, 1 << 32))),
            ("equal-wrong-field-offset", reference.EQUAL,
             'nsec_offset:u64 = const() {"value":8}', 'nsec_offset:u64 = const() {"value":0}', eq("nanos-offset", (5, 1), (5, 2))),
            ("equal-wrong-rhs-root", reference.EQUAL,
             'rhs_seconds:u64 = call(decode_rhs,sec_offset,width) {"function":"ltp_read_word_v1"}',
             'rhs_seconds:u64 = call(decode_lhs,sec_offset,width) {"function":"ltp_read_word_v1"}', eq("rhs-root", (1, 5), (2, 5))),
            ("equal-content-restriction", reference.EQUAL,
             "fields_equal:bool = bool.and(seconds_equal,nanoseconds_equal)",
             'raw_equal:bool = bool.and(seconds_equal,nanoseconds_equal)\n  limit:u64 = const() {"value":1000000000}\n  canonical:bool = compare.lt(lhs_nanoseconds,limit)\n  fields_equal:bool = bool.and(raw_equal,canonical)',
             eq("negative-nanos-accepted", (-1, -1), (-1, -1))),
            ("equal-misses-second-length", reference.EQUAL,
             "shape_valid:bool = bool.and(lhs_shape,rhs_shape)",
             "shape_valid:bool = bool.and(lhs_shape,lhs_shape)", invalid_eq),
            ("equal-admits-long-second-view", reference.EQUAL,
             "rhs_shape:bool = compare.eq(rhs_length,extent)",
             "rhs_shape:bool = compare.ge(rhs_length,extent)", invalid_eq),
            ("equal-reads-before-second-admission", reference.EQUAL,
             'extent:usize = const() {"value":16}',
             'early_offset:u64 = const() {"value":0}\n  early_width:u64 = const() {"value":8}\n  early_word:u64 = call(lhs,early_offset,early_width) {"function":"ltp_read_word_v1"}\n  extent:usize = const() {"value":16}', invalid_eq),
            ("equal-wrong-errno", reference.EQUAL,
             'invalid_errno:u64 = const() {"value":18446744073709551594}',
             'invalid_errno:u64 = const() {"value":0}', invalid_eq),
            ("epoch-ignores-seconds", reference.IS_EPOCH,
             "fields_zero:bool = bool.and(seconds_zero,nanoseconds_zero)",
             "fields_zero:bool = bool.and(nanoseconds_zero,nanoseconds_zero)", ep("nonzero-seconds", (-1, 0))),
            ("epoch-ignores-nanoseconds", reference.IS_EPOCH,
             "fields_zero:bool = bool.and(seconds_zero,nanoseconds_zero)",
             "fields_zero:bool = bool.and(seconds_zero,seconds_zero)", ep("nonzero-nanoseconds", (0, -1))),
            ("epoch-uses-or", reference.IS_EPOCH,
             "fields_zero:bool = bool.and(seconds_zero,nanoseconds_zero)",
             "fields_zero:bool = bool.or(seconds_zero,nanoseconds_zero)", ep("one-field-zero", (0, 1))),
            ("epoch-loses-high-seconds", reference.IS_EPOCH,
             'width:u64 = const() {"value":8}', 'width:u64 = const() {"value":4}', ep("high-seconds", (1 << 32, 0))),
            ("epoch-loses-high-nanoseconds", reference.IS_EPOCH,
             'width:u64 = const() {"value":8}', 'width:u64 = const() {"value":4}', ep("high-nanos", (0, 1 << 32))),
            ("epoch-wrong-zero", reference.IS_EPOCH,
             'zero:u64 = const() {"value":0}', 'zero:u64 = const() {"value":1}', ep("actual-epoch", (0, 0))),
            ("epoch-admits-long-view", reference.IS_EPOCH,
             "shape_valid:bool = compare.eq(value_length,extent)",
             "shape_valid:bool = compare.ge(value_length,extent)", invalid_ep),
            ("epoch-reads-before-admission", reference.IS_EPOCH,
             'extent:usize = const() {"value":16}',
             'early_offset:u64 = const() {"value":0}\n  early_width:u64 = const() {"value":8}\n  early_word:u64 = call(value,early_offset,early_width) {"function":"ltp_read_word_v1"}\n  extent:usize = const() {"value":16}', invalid_ep),
            ("epoch-wrong-errno", reference.IS_EPOCH,
             'invalid_errno:u64 = const() {"value":18446744073709551594}',
             'invalid_errno:u64 = const() {"value":0}', invalid_ep),
        )
        observations = []
        for name, function, before, after, case in mutants:
            run_vector(self.source, case)
            mutated = mutate_function(self.source, function, before, after)
            expected_status, expected_args = cases.expected(case)
            actual_args = cases.clone_args(case["args"])
            machine = HiaText(mutated)
            actual_status = machine.invoke(case["entry"], actual_args)
            status_mismatch = actual_status != expected_status
            root_mismatch = exact_args(actual_args) != exact_args(expected_args)
            admission_mismatch = expected_status == reference.EINVAL and machine.loads != 0
            self.assertTrue(status_mismatch or root_mismatch or admission_mismatch, name)
            observations.append({
                "name": name, "function": function, "source": author.identity(mutated.encode("utf-8")),
                "witness": case["id"], "inputs": encoded_args(case["args"]),
                "actual_status_decimal": str(actual_status), "expected_status_decimal": str(expected_status),
                "actual_args": encoded_args(actual_args), "expected_args": encoded_args(expected_args),
                "loads": machine.loads, "stores": machine.stores, "ir_steps": machine.steps,
                "status_mismatch": status_mismatch, "root_mismatch": root_mismatch,
                "admission_order_mismatch": admission_mismatch,
                "scope": "source interpretation, not native mutation execution",
            })
            if CTX.get("output"):
                with (CTX["output"] / ("mutant-" + name + ".hepta")).open("x", encoding="utf-8") as stream:
                    stream.write(mutated)
        CTX["semantic_mutations"] = observations

    def test_unknown_operation_and_function_fail_closed(self):
        mutated = mutate_function(self.source, reference.IS_EPOCH,
                                  "seconds_zero:bool = compare.eq(seconds,zero)",
                                  "seconds_zero:bool = compare.unsupported(seconds,zero)")
        with self.assertRaises(AssertionError):
            HiaText(mutated).invoke(reference.IS_EPOCH, (reference.pair(0, 0),))
        with self.assertRaises(AssertionError):
            HiaText(self.source).invoke("unknown_predicate", ())

    def test_author_write_preflights_all_outputs_and_is_idempotent(self):
        with tempfile.TemporaryDirectory(prefix="author-", dir=CTX.get("output")) as directory:
            root = Path(directory)
            for relative in (*author.LINUX_PINS, author.COMPILER_LOCK, author.STORAGE_SOURCE):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            conflict = root / author.ABI
            conflict.write_bytes(b"conflicting ABI\n")
            with self.assertRaisesRegex(ValueError, "refuse overwrite"):
                author.write_outputs(root)
            self.assertFalse((root / author.SOURCE).exists())
            self.assertFalse((root / author.LINUX_LOCK).exists())
            self.assertEqual(conflict.read_bytes(), b"conflicting ABI\n")
            conflict.unlink()
            author.write_outputs(root)
            first = {path: (root / path).read_bytes() for path in author.outputs(root)}
            author.write_outputs(root)
            self.assertEqual(first, {path: (root / path).read_bytes() for path in first})
            self.assertEqual(author.check(root)["status"], "SOURCE_BOUND")

    def test_changed_pinned_inputs_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="pin-", dir=CTX.get("output")) as directory:
            root = Path(directory)
            relatives = (*author.LINUX_PINS, author.COMPILER_LOCK, author.STORAGE_SOURCE)
            for relative in relatives:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            for relative in relatives:
                target = root / relative
                original = target.read_bytes()
                target.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "pinned input changed"):
                    author.derive_source(root)
                target.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "pinned input changed"):
            author.pinned(ROOT, INTERPRETER, "0" * 64)


def source_inputs():
    paths = set(author.LINUX_PINS) | {
        author.SOURCE, author.ABI, author.LINUX_LOCK, author.COMPILER_LOCK, author.STORAGE_SOURCE,
        "tools/author_linux_time64_predicates_v1.py", "tests/test_author_linux_time64_predicates_v1.py",
        "docs/native-linux-time64-predicates-v1.md", "tests/linux_time64_predicates_v1_reference.py",
        "tests/linux_time64_predicates_v1_cases.py", INTERPRETER,
    }
    return {relative: {**author.identity((ROOT / relative).read_bytes()),
                       "mode": stat.S_IMODE((ROOT / relative).stat().st_mode)} for relative in sorted(paths)}


def capture_sources(output, rows):
    for relative, expected in rows.items():
        raw = (ROOT / relative).read_bytes()
        if author.identity(raw) != {key: expected[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("source changed while retaining bytes: " + relative)
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(expected["mode"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        parser.error("run with python3 -I -S -B")
    if not args.output.is_absolute():
        parser.error("--output must be an absolute fresh path")
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    CTX["output"] = output
    before = source_inputs()
    capture_sources(output / "sources-before", before)
    protected = {(ROOT / relative).resolve() for relative in before}
    denied_events = []

    def audit(event, arguments):
        if event in {"subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system",
                     "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "os.exec", "os.spawn"}:
            denied_events.append(event)
            raise RuntimeError("source-only test refuses " + event)
        if event == "open" and isinstance(arguments[0], (str, bytes, os.PathLike)):
            path = Path(os.fsdecode(arguments[0])).resolve()
            flags = arguments[2]
            if path in protected and isinstance(flags, int) and flags & (
                os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
            ):
                raise RuntimeError("source input write refused")

    sys.addaudithook(audit)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PredicateSourceControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    after = source_inputs()
    capture_sources(output / "sources-after", after)
    unchanged = before == after
    success = result.wasSuccessful() and unchanged and not denied_events
    report = {
        "schema": "heptakernel.linux-time64-predicates-source-controls.v1",
        "status": "PASS" if success else "FAIL", "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs": before, "source_inputs_after": after,
        "source_bytes_modes_before_after_equal": unchanged,
        "source_byte_snapshots": ["sources-before", "sources-after"],
        "corpus": CTX.get("corpus"), "authorship": CTX.get("authorship"),
        "unreadable_input_controls": CTX.get("unreadable_input_controls", []),
        "full_width_controls": CTX.get("full_width_controls"),
        "shared_readonly_root_controls": CTX.get("shared_readonly_root_controls", []),
        "read_helper_controls": CTX.get("read_helper_controls"),
        "semantic_mutations": CTX.get("semantic_mutations", []),
        "execution": {"scope": "Python interpretation of actual HIA source, not machine code",
                      "hia_compilers": 0, "native_subject_calls": 0, "guests": 0,
                      "forbidden_execution_events": denied_events},
        "full_linux_acceptance": "HOLD", "default_runtime_integrated": False,
    }
    with (output / "report.json").open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "tests_run": result.testsRun,
                      "vectors": report["corpus"]["vectors"] if report["corpus"] else 0,
                      "semantic_mutations": len(report["semantic_mutations"]),
                      "hia_compilers": 0, "native_subject_calls": 0, "guests": 0,
                      "output": str(output)}, sort_keys=True))
    raise SystemExit(0 if success else 1)


if __name__ == "__main__":
    main()
