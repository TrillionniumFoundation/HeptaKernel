#!/usr/bin/env python3
"""Interpret actual timeval HIA source against the independent value oracle."""
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INTERPRETER = "tests/test_author_linux_time64_values_v1.py"
INTERPRETER_PIN = "622dc52b3257d618d768bee3bbe0e34a4dca71989c624da9eaddfb67289011ab"
if hashlib.sha256((ROOT / INTERPRETER).read_bytes()).hexdigest() != INTERPRETER_PIN:
    raise ValueError("pinned source interpreter changed")
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_linux_timeval64_values_v1 as author
import linux_timeval64_values_v1_cases as cases
import linux_timeval64_values_v1_reference as reference
from test_author_linux_time64_values_v1 import HiaText, encoded_args, exact_args

CTX = {}


def reset_interpreter(machine):
    machine.calls.clear()
    machine.operations.clear()
    machine.steps = machine.loads = machine.stores = 0
    machine.division_shifts.clear()


def run_vector(source, case, machine=None):
    expected_status, expected_args = cases.expected(case)
    actual_args = cases.clone_args(case["args"])
    before = exact_args(actual_args)
    machine = HiaText(source) if machine is None else machine
    reset_interpreter(machine)
    actual_status = machine.invoke(case["entry"], actual_args)
    after = exact_args(actual_args)
    if (actual_status, after) != (expected_status, exact_args(expected_args)):
        raise AssertionError((case["id"], actual_status, expected_status, after, exact_args(expected_args)))
    if actual_args[0] != before[0] or machine.loads:
        raise AssertionError((case["id"], "scalar changed or unexpected memory load"))
    if actual_status != 0:
        if after != before or machine.stores or machine.calls != {case["entry"]: 1}:
            raise AssertionError((case["id"], "shape refusal wrote bytes or called a helper"))
        if machine.operations["int.shr.checked"]:
            raise AssertionError((case["id"], "shape refusal performed conversion"))
    else:
        if machine.stores != 16 or machine.operations["int.shr.checked"] != 109:
            raise AssertionError((case["id"], "incomplete publication or incorrect division bound"))
        if machine.calls != {case["entry"]: 1, "ltv64_div_nsec_v1": 1,
                             "ltv64_div_usec_v1": 1, "ltv64_write_word_v1": 2}:
            raise AssertionError((case["id"], "unexpected source call graph"))
    return machine, {
        "id": case["id"], "entry": case["entry"], "output_index": case["output_index"],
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


class TimevalSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE).read_text(encoding="utf-8")

    def test_deterministic_author_and_complete_storage_inverse(self):
        receipt = author.check(ROOT)
        self.assertEqual(receipt["counts"], {"functions": 4, "blocks": 22, "instructions": 98})
        source, proof = author.derive_source(ROOT)
        self.assertEqual(source.decode("utf-8"), self.source)
        self.assertEqual(author.outputs(ROOT), author.outputs(ROOT))
        self.assertEqual(proof["new_function_count"], 3)
        self.assertEqual(proof["unchanged_helpers_after_name_inverse"], 1)
        self.assertTrue(all(row["full_inverse_equal"] for row in proof["helper_inverse"].values()))
        self.assertEqual(proof["division_iterations"], {"seconds": 63, "microseconds": 30})
        self.assertFalse(proof["new_python_machine_codegen"])
        CTX["authorship"] = receipt

    def test_public_abi_closed_source_and_common_harness_interface(self):
        abi = json.loads((ROOT / author.ABI).read_bytes())
        machine = HiaText(self.source)
        self.assertEqual(machine.exports, reference.EXPORTS)
        self.assertEqual(abi["source"], author.SOURCE)
        self.assertEqual(abi["profile"], author.PROFILE)
        self.assertEqual(abi["source_identity"], author.identity(self.source.encode("utf-8")))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual(abi["export_count"], 1)
        record, = abi["exports"]
        self.assertEqual(record["name"], reference.NS_TO_TIMEVAL)
        self.assertEqual(record["parameter_codes"], [1, 7])
        self.assertEqual(record["scalar_register_words"], 3)
        self.assertEqual(record["effect_mask"], 12)
        self.assertEqual(record["result_code"], 1)
        self.assertEqual(record["metadata_contract"], 1)
        function = machine.functions[record["name"]]
        self.assertEqual(record["parameters"], [f"{name}:{kind}" for name, kind in function["parameters"]])
        self.assertEqual(record["effects"], function["effects"])
        self.assertEqual(record["result"], function["result"])
        self.assertEqual(abi["kernel_old_timeval"]["fields"], {"tv_sec": [0, 8], "tv_usec": [8, 8]})
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertIs(cases.evaluate, reference.evaluate)
        self.assertIs(cases.evaluate.__globals__, reference.__dict__)
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(lock, author.make_linux_lock())
        self.assertEqual(set(lock["files"]), set(author.LINUX_PINS))
        lines = (ROOT / "tests/linux_reference/time64_locked/kernel/time/time.c").read_text().splitlines()
        for name, bounds in lock["source_ranges"]["kernel/time/time.c"].items():
            self.assertIn(name + "(", lines[bounds[0] - 1])
            self.assertEqual(lines[bounds[1] - 1], "EXPORT_SYMBOL(" + name + ");")

    def test_actual_hia_against_independent_full_corpus(self):
        machine = HiaText(self.source)
        vectors, steps, calls, operations, statuses = 0, 0, Counter(), Counter(), Counter()
        minimum_steps, maximum_steps, complete_bytes = None, 0, 0
        observations = None
        if CTX.get("output"):
            observations = gzip.open(CTX["output"] / "source-observations.jsonl.gz", "xt", encoding="utf-8")
        try:
            for case in cases.selected_cases():
                machine, observation = run_vector(self.source, case, machine)
                vectors += 1
                steps += machine.steps
                calls.update(machine.calls)
                operations.update(machine.operations)
                statuses[observation["status_decimal"]] += 1
                minimum_steps = machine.steps if minimum_steps is None else min(minimum_steps, machine.steps)
                maximum_steps = max(maximum_steps, machine.steps)
                complete_bytes += len(case["args"][1])
                if observations:
                    observations.write(json.dumps(observation, sort_keys=True) + "\n")
        finally:
            if observations:
                observations.close()
        self.assertEqual(set(calls), set(machine.functions))
        self.assertEqual(statuses, {"0": 1799, str(reference.EINVAL): 259})
        self.assertEqual(vectors, cases.corpus_summary()["vectors"])
        CTX["corpus"] = {
            "vectors": vectors, "statuses": dict(statuses),
            "per_entry": {reference.NS_TO_TIMEVAL: vectors},
            "actual_source_ir_steps": steps, "minimum_vector_ir_steps": minimum_steps,
            "maximum_vector_ir_steps": maximum_steps, "complete_output_bytes_compared": complete_bytes,
            "actual_source_function_calls": dict(calls), "actual_source_operations": dict(operations),
            "all_complete_argument_buffers_compared": True, "all_errno_roots_unchanged": True,
            "all_shape_errors_before_memory_access_and_conversion": True,
            "all_successes_exactly_16_byte_stores_and_109_shifts": True,
        }

    def test_dividers_full_magnitude_and_exact_fixed_bounds(self):
        generator = random.Random(0x54494D4556444956)
        magnitudes = [0, 1, 999999999, 1000000000, 1000000001, reference.S64_MAX]
        magnitudes.extend(1 << shift for shift in range(63))
        magnitudes.extend(generator.randrange(1 << 63) for _ in range(128))
        nanos = [0, 1, 999, 1000, 1001, 999999999]
        nanos.extend(1 << shift for shift in range(30))
        nanos.extend(generator.randrange(reference.NSEC_PER_SEC) for _ in range(128))
        machine = HiaText(self.source)
        records = {}
        for name, values, divisor, shifts in (
            ("ltv64_div_nsec_v1", magnitudes, 1000000000, 63),
            ("ltv64_div_usec_v1", nanos, 1000, 30),
        ):
            for value in values:
                reset_interpreter(machine)
                self.assertEqual(machine.invoke(name, (value,)), value // divisor)
                self.assertEqual(machine.operations["int.shr.checked"], shifts)
                self.assertEqual(machine.loads, 0)
                self.assertEqual(machine.stores, 0)
            records[name] = {"vectors": len(values), "shifts_per_vector": shifts}
        CTX["division_controls"] = records

    def test_storage_helper_exact_little_endian_and_surrounding_bytes(self):
        generator = random.Random(0x54494D455653544F)
        values = [0, 1, reference.U64_MAX, reference.word(reference.S64_MIN), reference.S64_MAX]
        values.extend(generator.getrandbits(64) for _ in range(8))
        machine = HiaText(self.source)
        vectors = 0
        for offset in (0, 1, 8, 17, 48):
            for value in values:
                output = bytearray((index * 37 + 165) & 255 for index in range(64))
                wanted = bytearray(output)
                wanted[offset:offset + 8] = value.to_bytes(8, "little")
                reset_interpreter(machine)
                self.assertEqual(machine.invoke("ltv64_write_word_v1", (output, offset, value, 8)), 0)
                self.assertEqual(output, wanted)
                self.assertEqual((machine.loads, machine.stores), (0, 8))
                vectors += 1
        CTX["storage_controls"] = {"vectors": vectors, "scope": "source buffers only; no native guard claims"}

    def test_output_content_independence_and_negative_status_data(self):
        vectors = 0
        for value in (reference.S64_MIN, -75000000000, -22000000000, -1, 0, 1001, reference.S64_MAX):
            for pattern in (bytes(16), b"\xff" * 16, bytes(range(16)), b"\x55\xaa" * 8):
                row = cases.make_case(f"initial-output-{vectors}", reference.NS_TO_TIMEVAL,
                                      reference.word(value), bytearray(pattern))
                machine, observation = run_vector(self.source, row)
                self.assertEqual(observation["status_decimal"], "0")
                self.assertEqual(machine.loads, 0)
                vectors += 1
        CTX["output_content_controls"] = vectors

    def test_semantic_source_mutations_have_observable_witnesses(self):
        entry = reference.NS_TO_TIMEVAL
        vector = lambda label, raw, length=16: cases.make_case(
            label, entry, reference.word(raw), bytearray((165 + 37 * index) & 255 for index in range(length)))
        mutants = (
            ("negative-floor", entry,
             "earlier_second:u64 = int.sub.wrap(all_bits,negative_quotient)",
             "earlier_second:u64 = int.add.wrap(all_bits,negative_quotient)", vector("negative-floor", -1000000001)),
            ("negative-remainder", entry,
             "normalized_nanoseconds:u64 = int.sub.wrap(last_nanosecond,negative_remainder)",
             "normalized_nanoseconds:u64 = int.add.wrap(last_nanosecond,negative_remainder)", vector("negative-remainder", -1001)),
            ("negative-last-nanosecond", entry,
             'last_nanosecond:u64 = const() {"value":999999999}',
             'last_nanosecond:u64 = const() {"value":1000000000}', vector("negative-last-nanosecond", -1)),
            ("minimum-signed-input", entry,
             "nonnegative:bool = compare.lt(admitted_raw,sign_bit)",
             "nonnegative:bool = compare.le(admitted_raw,sign_bit)", vector("minimum-signed-input", reference.S64_MIN)),
            ("lost-top-magnitude-bit", "ltv64_div_nsec_v1",
             'bit_count:u64 = const() {"value":63}', 'bit_count:u64 = const() {"value":62}',
             vector("lost-top-magnitude-bit", reference.S64_MAX)),
            ("lost-top-remainder-bit", "ltv64_div_usec_v1",
             'bit_count:u64 = const() {"value":30}', 'bit_count:u64 = const() {"value":29}',
             vector("lost-top-remainder-bit", 999999999)),
            ("second-division-equality", "ltv64_div_nsec_v1",
             "takes_one:bool = compare.ge(remainder_candidate,divisor)",
             "takes_one:bool = compare.gt(remainder_candidate,divisor)", vector("second-division-equality", 1000000000)),
            ("microsecond-division-equality", "ltv64_div_usec_v1",
             "takes_one:bool = compare.ge(remainder_candidate,divisor)",
             "takes_one:bool = compare.gt(remainder_candidate,divisor)", vector("microsecond-division-equality", 1000)),
            ("wrong-microsecond-divisor", "ltv64_div_usec_v1",
             '  divisor:u64 = const() {"value":1000}', '  divisor:u64 = const() {"value":1000000}',
             vector("wrong-microsecond-divisor", 1000)),
            ("wrong-microsecond-input", entry,
             'microseconds:u64 = call(publish_nanoseconds) {"function":"ltv64_div_usec_v1"}',
             'microseconds:u64 = call(publish_seconds) {"function":"ltv64_div_usec_v1"}',
             vector("wrong-microsecond-input", 1000)),
            ("oversized-output", entry,
             "shape_valid:bool = compare.eq(output_length,output_extent)",
             "shape_valid:bool = compare.ge(output_length,output_extent)", vector("oversized-output", -1, 17)),
            ("truncated-fields", entry,
             'word_width:u64 = const() {"value":8}', 'word_width:u64 = const() {"value":4}',
             vector("truncated-fields", -1)),
            ("wrong-field-offset", entry,
             'microseconds_offset:u64 = const() {"value":8}', 'microseconds_offset:u64 = const() {"value":0}',
             vector("wrong-field-offset", 1000001000)),
            ("wrong-errno-encoding", entry,
             'invalid_errno:u64 = const() {"value":18446744073709551594}',
             'invalid_errno:u64 = const() {"value":22}', vector("wrong-errno-encoding", 0, 15)),
            ("seconds-used-as-status", entry, "ret(success)", "ret(publish_seconds)",
             vector("seconds-used-as-status", -22000000000)),
        )
        records = []
        for name, function, before, after, row in mutants:
            mutated = mutate_function(self.source, function, before, after)
            actual_args = cases.clone_args(row["args"])
            wanted_status, wanted_args = cases.expected(row)
            machine = HiaText(mutated)
            actual_status = machine.invoke(row["entry"], actual_args)
            self.assertNotEqual((actual_status, exact_args(actual_args)),
                                (wanted_status, exact_args(wanted_args)), name)
            records.append({
                "name": name, "function": function, "source": author.identity(mutated.encode("utf-8")),
                "witness": row["id"], "before": encoded_args(row["args"]),
                "actual_status_decimal": str(actual_status), "expected_status_decimal": str(wanted_status),
                "actual_args": encoded_args(actual_args), "expected_args": encoded_args(wanted_args),
                "ir_steps": machine.steps, "scope": "source interpretation; no native mutation execution",
            })
            if CTX.get("output"):
                with (CTX["output"] / ("mutant-" + name + ".hepta")).open("x", encoding="utf-8") as stream:
                    stream.write(mutated)
        CTX["semantic_mutations"] = records

    def test_author_creation_idempotence_and_conflict_refusal(self):
        with tempfile.TemporaryDirectory(prefix="hepta-timeval-author-") as temporary:
            root = Path(temporary)
            for relative in (*author.LINUX_PINS, author.COMPILER_LOCK, author.STORAGE_SOURCE):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, target)
            author.write(root)
            self.assertEqual(author.check(root), author.check(ROOT))
            before = {relative: (root / relative).read_bytes() for relative in author.outputs(root)}
            author.write(root)
            self.assertEqual(before, {relative: (root / relative).read_bytes() for relative in before})
            (root / author.ABI).write_bytes(b"conflicting output\n")
            with self.assertRaisesRegex(ValueError, "deterministic output mismatch"):
                author.check(root)
            (root / author.SOURCE).unlink()
            with self.assertRaisesRegex(ValueError, "refuse overwrite"):
                author.write(root)
            self.assertFalse((root / author.SOURCE).exists())
            self.assertEqual((root / author.ABI).read_bytes(), b"conflicting output\n")
            self.assertEqual((root / author.LINUX_LOCK).read_bytes(), before[author.LINUX_LOCK])
        CTX["author_write_controls"] = {"idempotent": True, "all_conflicts_checked_before_first_write": True}

    def test_changed_pins_and_malformed_function_inventory_refused(self):
        for relative in (*author.LINUX_PINS, author.COMPILER_LOCK, author.STORAGE_SOURCE):
            with self.assertRaisesRegex(ValueError, "pinned input changed"):
                author.pinned(ROOT, relative, "0" * 64)
        body = author.functions(self.source)[reference.NS_TO_TIMEVAL]
        with self.assertRaisesRegex(ValueError, "duplicate or incomplete"):
            author.functions(body + body)
        with self.assertRaisesRegex(ValueError, "duplicate or incomplete"):
            author.functions(body.removesuffix("end\n"))

    def test_unknown_operations_and_functions_fail_closed(self):
        mutated = mutate_function(self.source, "ltv64_div_nsec_v1",
                                  "digit:u64 = bit.and(shifted_value,one)",
                                  "digit:u64 = bit.unsupported(shifted_value,one)")
        with self.assertRaisesRegex(AssertionError, "unsupported source operation"):
            HiaText(mutated).invoke("ltv64_div_nsec_v1", (0,))
        with self.assertRaises(AssertionError):
            HiaText(self.source).invoke("unknown_function", ())


def source_inputs():
    paths = set(author.LINUX_PINS) | {
        author.SOURCE, author.ABI, author.LINUX_LOCK, author.COMPILER_LOCK, author.STORAGE_SOURCE,
        INTERPRETER, "tools/author_linux_timeval64_values_v1.py",
        "tests/linux_timeval64_values_v1_reference.py", "tests/linux_timeval64_values_v1_cases.py",
        "tests/test_author_linux_timeval64_values_v1.py", "tests/test_linux_timeval64_values_v1_models.py",
        "docs/native-linux-timeval64-values-v1.md",
    }
    return {relative: {**author.identity((ROOT / relative).read_bytes()),
                       "mode": stat.S_IMODE((ROOT / relative).stat().st_mode)} for relative in sorted(paths)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        parser.error("run with python3 -I -S -B")
    if args.output:
        output = args.output.resolve()
        output.mkdir(parents=True, exist_ok=False)
        CTX["output"] = output
    before = source_inputs()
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
                denied_events.append("protected input write")
                raise RuntimeError("source input write refused")

    sys.addaudithook(audit)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TimevalSourceControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    after = source_inputs()
    unchanged = before == after
    success = result.wasSuccessful() and unchanged and not denied_events
    report = {
        "schema": "heptakernel.linux-timeval64-values-source-controls.v1",
        "status": "PASS" if success else "FAIL", "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs": before, "source_bytes_modes_before_after_equal": unchanged,
        "corpus": CTX.get("corpus"), "authorship": CTX.get("authorship"),
        "division_controls": CTX.get("division_controls"), "storage_controls": CTX.get("storage_controls"),
        "output_content_controls": CTX.get("output_content_controls"),
        "author_write_controls": CTX.get("author_write_controls"),
        "semantic_mutations": CTX.get("semantic_mutations", []),
        "execution": {"scope": "Python interpretation of actual HIA source, not machine code",
                      "hia_compilers": 0, "native_subject_calls": 0, "guests": 0,
                      "forbidden_execution_events": denied_events},
        "full_linux_acceptance": "HOLD", "default_runtime_integrated": False,
    }
    if CTX.get("output"):
        with (CTX["output"] / "report.json").open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "tests_run": result.testsRun,
                      "vectors": report["corpus"]["vectors"] if report["corpus"] else 0,
                      "semantic_mutations": len(report["semantic_mutations"]),
                      "hia_compilers": 0, "native_subject_calls": 0, "guests": 0}, sort_keys=True))
    raise SystemExit(0 if success else 1)


if __name__ == "__main__":
    main()
