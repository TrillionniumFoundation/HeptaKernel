#!/usr/bin/env python3
"""Execute actual arithmetic HIA text with the existing fail-closed interpreter."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import random
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_linux_time64_arithmetic_v1 as author
import linux_time64_arithmetic_v1_cases as cases
import linux_time64_arithmetic_v1_reference as reference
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
    if actual_status != 0 and (after != before or machine.stores != 0):
        raise AssertionError((case["id"], "errno writes"))
    for position, original in enumerate(before):
        if position != case["output_index"] and original != after[position]:
            raise AssertionError((case["id"], "read-only input changed", position))
    if case["id"].startswith("shape-") and (machine.loads or machine.stores):
        raise AssertionError((case["id"], "shape failure accessed memory"))
    if actual_status == 0 and machine.stores != 16:
        raise AssertionError((case["id"], "incomplete publication"))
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


class ArithmeticSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE).read_text(encoding="utf-8")

    def test_deterministic_author_and_complete_helper_inverse(self):
        receipt = author.check(ROOT)
        self.assertEqual(receipt["counts"], {"functions": 9, "blocks": 39, "instructions": 174})
        source, proof = author.derive_source(ROOT)
        self.assertEqual(source.decode("utf-8"), self.source)
        self.assertEqual(author.outputs(ROOT), author.outputs(ROOT))
        self.assertEqual(proof["new_function_count"], 7)
        self.assertEqual(proof["unchanged_helpers_after_name_inverse"], 2)
        self.assertTrue(all(row["full_inverse_equal"] for row in proof["helper_inverse"].values()))
        CTX["authorship"] = receipt

    def test_public_abi_source_and_shared_harness_schema(self):
        abi = json.loads((ROOT / author.ABI).read_bytes())
        machine = HiaText(self.source)
        self.assertEqual(machine.exports, reference.EXPORTS)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual(abi["source_identity"], author.identity(self.source.encode("utf-8")))
        self.assertEqual(abi["profile"], author.PROFILE)
        self.assertEqual([row["parameter_codes"] for row in abi["exports"]], [[1, 1, 7], [6, 6, 7], [6, 6, 7]])
        self.assertEqual([row["scalar_register_words"] for row in abi["exports"]], [4, 6, 6])
        self.assertEqual([row["effect_mask"] for row in abi["exports"]], [12, 14, 14])
        for row in abi["exports"]:
            self.assertEqual(row["result_code"], 1)
            self.assertEqual(row["metadata_contract"], 1)
            observed = [f"{name}:{kind}" for name, kind in machine.functions[row["name"]]["parameters"]]
            self.assertEqual(observed, row["parameters"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertIs(cases.evaluate, reference.evaluate)
        self.assertIs(cases.evaluate.__globals__, reference.__dict__)

    def test_actual_hia_against_independent_full_corpus(self):
        machine = HiaText(self.source)
        vectors, ir_steps, calls, operations = 0, 0, Counter(), Counter()
        per_entry, status_counts = Counter(), Counter()
        observations = None
        if CTX.get("output"):
            observations = (CTX["output"] / "source-observations.jsonl").open("x", encoding="utf-8")
        try:
            for case in cases.selected_cases():
                machine, observation = run_vector(self.source, case, machine)
                vectors += 1
                ir_steps += machine.steps
                calls.update(machine.calls)
                operations.update(machine.operations)
                per_entry[case["entry"]] += 1
                status_counts[observation["status_decimal"]] += 1
                if observations:
                    observations.write(json.dumps(observation, sort_keys=True) + "\n")
        finally:
            if observations:
                observations.close()
        self.assertEqual(set(calls), set(machine.functions))
        self.assertEqual(set(per_entry), set(reference.EXPORTS))
        self.assertEqual(set(status_counts), {str(0), str(reference.EINVAL), str(reference.EOVERFLOW)})
        self.assertEqual(vectors, cases.corpus_summary()["vectors"])
        CTX["corpus"] = {
            "vectors": vectors, "per_entry": dict(per_entry), "statuses": dict(status_counts),
            "actual_source_ir_steps": ir_steps, "actual_source_function_calls": dict(calls),
            "actual_source_operations": dict(operations),
            "all_complete_argument_buffers_compared": True,
            "all_errno_roots_unchanged": True, "all_read_only_roots_unchanged": True,
            "all_shape_errors_before_memory_access": True,
        }

    def test_division_full_magnitude_and_exact_63_iterations(self):
        generator = random.Random(0x4449563633)
        magnitudes = [0, 1, 999999999, 1000000000, 1000000001, reference.S64_MAX]
        magnitudes.extend(1 << shift for shift in range(63))
        magnitudes.extend(generator.randrange(1 << 63) for _ in range(128))
        machine = HiaText(self.source)
        for magnitude in magnitudes:
            reset_interpreter(machine)
            quotient = machine.invoke("lta_div_nsec_v1", (magnitude,))
            self.assertEqual(quotient, magnitude // reference.NSEC_PER_SEC)
            self.assertEqual(machine.operations["int.shr.checked"], 63)
            self.assertEqual(machine.loads, 0)
            self.assertEqual(machine.stores, 0)
        CTX["division_controls"] = {"vectors": len(magnitudes), "shifts_per_vector": 63}

    def test_signed_fit_helpers_cover_extreme_and_random_pairs(self):
        generator = random.Random(0x5349474E3634)
        bounds = (reference.S64_MIN, reference.S64_MIN + 1, -1, 0, 1, reference.S64_MAX - 1, reference.S64_MAX)
        pairs = [(left, right) for left in bounds for right in bounds]
        pairs.extend((reference.signed(generator.getrandbits(64)), reference.signed(generator.getrandbits(64)))
                     for _ in range(256))
        machine = HiaText(self.source)
        for operation in ("add", "sub"):
            for left, right in pairs:
                wide_result = left + right if operation == "add" else left - right
                reset_interpreter(machine)
                actual = machine.invoke(f"lta_{operation}_fits_v1",
                                        (reference.word(left), reference.word(right), wide_result & reference.U64_MAX))
                self.assertEqual(actual, reference.S64_MIN <= wide_result <= reference.S64_MAX)
        CTX["signed_fit_controls"] = {"vectors": 2 * len(pairs)}

    def test_read_only_aliasing_preserves_inputs(self):
        for seconds, nanoseconds in ((0, 1), (-1, -1), (reference.S64_MIN, reference.S64_MIN)):
            for entry in (reference.ADD, reference.SUB):
                shared = bytearray(reference.pair(seconds, nanoseconds))
                output = bytearray(b"\xa5" * 16)
                expected_output = bytearray(output)
                wanted = reference.evaluate(entry, shared, shared, expected_output)
                machine = HiaText(self.source)
                actual = machine.invoke(entry, (shared, shared, output))
                self.assertEqual(actual, wanted)
                self.assertEqual(output, expected_output)
                self.assertEqual(shared, reference.pair(seconds, nanoseconds))
        CTX["shared_read_only_input_controls"] = 6

    def test_return_status_remains_distinct_from_negative_time_data(self):
        for seconds in (-22, -75):
            row = cases.make_case(f"status-data-{seconds}", reference.NORMALIZE,
                                  reference.word(seconds), 0, bytearray(16))
            machine, observation = run_vector(self.source, row)
            self.assertEqual(observation["status_decimal"], "0")
            self.assertEqual(machine.stores, 16)

    def test_semantic_source_mutations_are_observed(self):
        output = bytearray(b"\xa5" * 16)
        normalize = lambda label, seconds, nanoseconds: cases.make_case(
            label, reference.NORMALIZE, reference.word(seconds), reference.word(nanoseconds), output)
        binary = lambda label, entry, left, right: cases.make_case(
            label, entry, reference.pair(*left), reference.pair(*right), output)
        mutants = (
            ("negative-floor", "lta_normalize_v1",
             "earlier_second:u64 = int.sub.wrap(all_bits,negative_quotient)",
             "earlier_second:u64 = int.sub.wrap(negative_quotient,all_bits)", normalize("negative-floor", 0, -1)),
            ("negative-remainder", "lta_normalize_v1",
             "normalized_nanoseconds:u64 = int.sub.wrap(last_nanosecond,negative_remainder)",
             "normalized_nanoseconds:u64 = int.add.wrap(last_nanosecond,negative_remainder)", normalize("negative-remainder", 0, -2)),
            ("minimum-signed-input", "lta_normalize_v1",
             "nonnegative:bool = compare.lt(nanoseconds,sign_bit)",
             "nonnegative:bool = compare.le(nanoseconds,sign_bit)", normalize("minimum-signed-input", 0, reference.S64_MIN)),
            ("lost-top-magnitude-bit", "lta_div_nsec_v1",
             'bit_count:u64 = const() {"value":63}', 'bit_count:u64 = const() {"value":62}',
             normalize("lost-top-magnitude-bit", 0, reference.S64_MAX)),
            ("division-equality", "lta_div_nsec_v1",
             "takes_one:bool = compare.ge(remainder_candidate,billion)",
             "takes_one:bool = compare.gt(remainder_candidate,billion)", normalize("division-equality", 0, 1000000000)),
            ("normalization-overflow", "lta_normalize_v1",
             "branch seconds_fit publish(normalized_seconds,finish_nanoseconds,finish_output) overflow()",
             "branch seconds_fit publish(normalized_seconds,finish_nanoseconds,finish_output) publish(normalized_seconds,finish_nanoseconds,finish_output)",
             normalize("normalization-overflow", reference.S64_MAX, 1000000000)),
            ("add-seconds-overflow", "lta_add_fits_v1",
             "branch same_inputs check_result(lhs_sign,result_sign) valid()", "branch same_inputs valid() valid()",
             binary("add-seconds-overflow", reference.ADD, (reference.S64_MAX, 0), (1, 0))),
            ("sub-seconds-overflow", "lta_sub_fits_v1",
             "branch same_inputs valid() check_result(lhs_sign,result_sign)", "branch same_inputs valid() valid()",
             binary("sub-seconds-overflow", reference.SUB, (reference.S64_MIN, 0), (1, 0))),
            ("add-nsec-overflow", reference.ADD,
             "fields_fit:bool = bool.and(seconds_fit,nanoseconds_fit)", "fields_fit:bool = bool.and(seconds_fit,seconds_fit)",
             binary("add-nsec-overflow", reference.ADD, (0, reference.S64_MAX), (0, 1))),
            ("sub-nsec-overflow", reference.SUB,
             "fields_fit:bool = bool.and(seconds_fit,nanoseconds_fit)", "fields_fit:bool = bool.and(seconds_fit,seconds_fit)",
             binary("sub-nsec-overflow", reference.SUB, (0, reference.S64_MIN), (0, 1))),
            ("sub-nsec-direction", reference.SUB,
             "field_nanoseconds:u64 = int.sub.wrap(lhs_nanoseconds,rhs_nanoseconds)",
             "field_nanoseconds:u64 = int.add.wrap(lhs_nanoseconds,rhs_nanoseconds)",
             binary("sub-nsec-direction", reference.SUB, (0, 0), (0, 1))),
            ("oversized-output", reference.NORMALIZE,
             "shape_valid:bool = compare.eq(output_length,extent)", "shape_valid:bool = compare.ge(output_length,extent)",
             cases.make_case("shape-oversized-output", reference.NORMALIZE, 0, 0, bytearray(17))),
            ("overflow-not-einval", "lta_normalize_v1",
             'overflow_errno:u64 = const() {"value":18446744073709551541}',
             'overflow_errno:u64 = const() {"value":18446744073709551594}',
             normalize("overflow-not-einval", reference.S64_MIN, -1)),
        )
        observations = []
        for name, function, before, after, row in mutants:
            mutated = mutate_function(self.source, function, before, after)
            expected_status, expected_args = cases.expected(row)
            actual_args = cases.clone_args(row["args"])
            machine = HiaText(mutated)
            actual_status = machine.invoke(row["entry"], actual_args)
            self.assertNotEqual((actual_status, exact_args(actual_args)),
                                (expected_status, exact_args(expected_args)), name)
            observations.append({
                "name": name, "function": function, "source": author.identity(mutated.encode("utf-8")),
                "witness": row["id"], "actual_status_decimal": str(actual_status),
                "expected_status_decimal": str(expected_status),
                "actual_args": encoded_args(actual_args), "expected_args": encoded_args(expected_args),
                "ir_steps": machine.steps, "scope": "source interpretation, not native mutation execution",
            })
            if CTX.get("output"):
                path = CTX["output"] / ("mutant-" + name + ".hepta")
                with path.open("x", encoding="utf-8") as stream:
                    stream.write(mutated)
        CTX["semantic_mutations"] = observations

    def test_unknown_operation_and_unknown_function_fail_closed(self):
        mutated = mutate_function(self.source, "lta_div_nsec_v1",
                                  "digit:u64 = bit.and(shifted_value,one)",
                                  "digit:u64 = bit.unsupported(shifted_value,one)")
        with self.assertRaisesRegex(AssertionError, "unsupported source operation"):
            HiaText(mutated).invoke("lta_div_nsec_v1", (0,))
        with self.assertRaises(AssertionError):
            HiaText(self.source).invoke("unknown_function", ())

    def test_changed_pinned_identity_refused(self):
        relative = next(iter(author.LINUX_PINS))
        with self.assertRaisesRegex(ValueError, "pinned input changed"):
            author.pinned(ROOT, relative, "0" * 64)


def source_inputs():
    paths = set(author.LINUX_PINS) | {
        author.SOURCE, author.ABI, author.LINUX_LOCK, author.COMPILER_LOCK, author.STORAGE_SOURCE,
        "tools/author_linux_time64_arithmetic_v1.py", "tests/linux_time64_arithmetic_v1_reference.py",
        "tests/linux_time64_arithmetic_v1_cases.py", "tests/test_author_linux_time64_arithmetic_v1.py",
        "tests/test_linux_time64_arithmetic_v1_models.py", "tests/test_author_linux_time64_values_v1.py",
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
                raise RuntimeError("source input write refused")

    sys.addaudithook(audit)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ArithmeticSourceControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    after = source_inputs()
    unchanged = before == after
    success = result.wasSuccessful() and unchanged and not denied_events
    report = {
        "schema": "heptakernel.linux-time64-arithmetic-source-controls.v1",
        "status": "PASS" if success else "FAIL", "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs": before, "source_bytes_modes_before_after_equal": unchanged,
        "corpus": CTX.get("corpus"), "authorship": CTX.get("authorship"),
        "division_controls": CTX.get("division_controls"), "signed_fit_controls": CTX.get("signed_fit_controls"),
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
