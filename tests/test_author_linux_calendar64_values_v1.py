#!/usr/bin/env python3
"""Interpret the calendar HIA source against an independently authored oracle."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta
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
ORACLE_PINS = {
    "tests/linux_calendar64_values_v1_reference.py": "0b7d372bf20ea0baa0f114a72ca5ddefbb93f8e3c1655e8c2ec8c7269e6d5a07",
    "tests/linux_calendar64_values_v1_cases.py": "2eae304da41b860f4ac1464d5a2ebef125c6d6049eba97dd480563e332389027",
}
for relative, expected_sha in {INTERPRETER: INTERPRETER_PIN, **ORACLE_PINS}.items():
    if hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() != expected_sha:
        raise ValueError("pinned source-test input changed: " + relative)
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_linux_calendar64_values_v1 as author
import linux_calendar64_values_v1_cases as cases
import linux_calendar64_values_v1_reference as reference
from test_author_linux_time64_values_v1 import HiaText, encoded_args, exact_args

U32 = (1 << 32) - 1
U64 = (1 << 64) - 1
ENTRY = "native_linux_mktime64_v1"
CTX = {}


def signed(raw):
    return raw if raw < 1 << 63 else raw - (1 << 64)


def make_case(label, *args):
    return {"id": label, "entry": ENTRY, "args": tuple(args)}


def reset_interpreter(machine):
    machine.calls.clear()
    machine.operations.clear()
    machine.steps = machine.loads = machine.stores = 0
    machine.division_shifts.clear()


def run_vector(source, case, machine=None):
    wanted_result, wanted_args = cases.expected(case)
    actual_args = cases.clone_args(case["args"])
    before = exact_args(actual_args)
    if len(before) != 6 or not all(isinstance(value, int) and 0 <= value <= U64 for value in before):
        raise AssertionError((case["id"], "six raw scalar words required"))
    machine = HiaText(source) if machine is None else machine
    reset_interpreter(machine)
    actual_result = machine.invoke(case["entry"], actual_args)
    after = exact_args(actual_args)
    if (actual_result, after) != (wanted_result, exact_args(wanted_args)):
        raise AssertionError((case["id"], actual_result, wanted_result, after, exact_args(wanted_args)))
    if before != after or machine.loads or machine.stores:
        raise AssertionError((case["id"], "scalar conversion accessed memory or changed arguments"))
    if machine.calls != {case["entry"]: 1, **{name: 1 for name in author.DIVISORS}}:
        raise AssertionError((case["id"], "unexpected source call graph"))
    if machine.operations["int.shr.checked"] != 97:
        raise AssertionError((case["id"], "incorrect fixed division bound"))
    if not -62164713600 <= signed(actual_result) <= 757832059129395:
        raise AssertionError((case["id"], "signed arithmetic bound exceeded"))
    return machine, {
        "id": case["id"], "entry": case["entry"], "before": encoded_args(case["args"]),
        "after": encoded_args(actual_args), "raw_result_decimal": str(actual_result),
        "signed_result_decimal": str(signed(actual_result)), "ir_steps": machine.steps,
        "loads": machine.loads, "stores": machine.stores,
        "calls": dict(machine.calls), "operations": dict(machine.operations),
    }


def mutate_function(source, function, before, after):
    body = author.functions(source)[function]
    if body.count(before) != 1 or source.count(body) != 1:
        raise AssertionError((function, "mutation must have one exact target"))
    return source.replace(body, body.replace(before, after), 1)


def semantic_mutants():
    records = []

    def public(name, before, after, args):
        records.append((name, [(ENTRY, before, after)], ENTRY, args))

    public("lost-input-bit31", 'input_mask:u64 = const() {"value":4294967295}',
           'input_mask:u64 = const() {"value":2147483647}', (1 << 31, 3, 1, 0, 0, 0))
    for index, field in ((0, "year"), (3, "hour"), (4, "minute"), (5, "second")):
        args = [1970, 3, 1, 0, 0, 0]
        args[index] += 1 << 32
        public("high-word-" + field, f"{field}32:u64 = bit.and({field},input_mask)",
               f'{field}32:u64 = int.cast({field}) {{"mode":"wrap"}}', tuple(args))
    public("february-zero-branch", "month_zero:bool = compare.eq(shifted_month,zero)",
           "month_zero:bool = compare.lt(shifted_month,zero)", (2000, 2, 29, 0, 0, 0))
    public("month-sign-boundary", "month_negative:bool = compare.ge(shifted_month,sign_bit32)",
           "month_negative:bool = compare.gt(shifted_month,sign_bit32)", (2000, 0x80000002, 1, 0, 0, 0))
    public("month-branch-conjunction", "adjust_month:bool = bool.or(month_zero,month_negative)",
           "adjust_month:bool = bool.and(month_zero,month_negative)", (1970, 1, 1, 0, 0, 0))
    public("year-decrement-wrap", "earlier_year:u64 = bit.and(earlier_year_raw,adjust_mask)",
           'earlier_year:u64 = int.cast(earlier_year_raw) {"mode":"wrap"}', (0, 1, 1, 0, 0, 0))
    public("quarter-year", 'two:u64 = const() {"value":2}',
           'two:u64 = const() {"value":1}', (2024, 3, 1, 0, 0, 0))
    public("century-subtraction", "leap_difference_raw:u64 = int.sub.wrap(quarter_year,century_year)",
           "leap_difference_raw:u64 = int.add.wrap(quarter_year,century_year)", (1900, 3, 1, 0, 0, 0))
    public("four-century-addition", "leap_sum_raw:u64 = int.add.wrap(leap_difference,cycle_year)",
           "leap_sum_raw:u64 = int.sub.wrap(leap_difference,cycle_year)", (2000, 3, 1, 0, 0, 0))
    public("month-factor", 'month_factor:u64 = const() {"value":367}',
           'month_factor:u64 = const() {"value":366}', (2000, 2, 29, 0, 0, 0))
    public("parenthesized-u32-wrap", "calendar_sum:u64 = bit.and(calendar_sum_raw,calc_mask)",
           'calendar_sum:u64 = int.cast(calendar_sum_raw) {"mode":"wrap"}', (1970, 3, U32, 0, 0, 0))
    public("separate-year-product-u32-wrap", "year_days:u64 = bit.and(year_days_raw,calc_mask)",
           'year_days:u64 = int.cast(year_days_raw) {"mode":"wrap"}', (U32, 3, 1, 0, 0, 0))
    public("widened-sum-must-not-wrap32", "absolute_days:u64 = int.add.wrap(calendar_sum,year_days)",
           "absolute_days_raw:u64 = int.add.wrap(calendar_sum,year_days)\n"
           "  absolute_days:u64 = bit.and(absolute_days_raw,calc_mask)", (U32, 3, 1, 0, 0, 0))
    public("epoch-offset", 'epoch_offset:u64 = const() {"value":719499}',
           'epoch_offset:u64 = const() {"value":719498}', (1970, 1, 1, 0, 0, 0))
    public("hours-per-day", 'hours_per_day:u64 = const() {"value":24}',
           'hours_per_day:u64 = const() {"value":23}', (1970, 1, 2, 0, 0, 0))
    public("minute-units", 'sixty:u64 = const() {"value":60}',
           'sixty:u64 = const() {"value":59}', (1970, 1, 1, 1, 0, 0))
    public("seconds-added-last", "ret(full_seconds)", "ret(minute_seconds)", (1970, 1, 1, 0, 0, 1))
    public("time-data-not-status", "ret(full_seconds)",
           'success:u64 = const() {"value":0}\n  ret(success)', (1969, 12, 31, 23, 59, 38))
    records.append(("month-product-widened-before-division", [
        (ENTRY, "month_product:u64 = bit.and(month_product_raw,calc_mask)",
         'month_product:u64 = int.cast(month_product_raw) {"mode":"wrap"}'),
        ("lcal64_div_12_v1", 'bit_count:u64 = const() {"value":32}',
         'bit_count:u64 = const() {"value":64}'),
    ], ENTRY, (2000, 0x80000003, 1, 0, 0, 0)))
    for function, divisor in author.DIVISORS.items():
        records.append((function + "-top-bit", [(function,
            'bit_count:u64 = const() {"value":32}', 'bit_count:u64 = const() {"value":31}')],
            function, (1 << 31,)))
        records.append((function + "-division-equality", [(function,
            "takes_one:bool = compare.ge(remainder_candidate,divisor)",
            "takes_one:bool = compare.gt(remainder_candidate,divisor)")], function, (divisor,)))
    return records


class CalendarSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE).read_text(encoding="utf-8")

    def test_deterministic_author_and_complete_pin_binding(self):
        receipt = author.check(ROOT)
        self.assertEqual(receipt["counts"], {"functions": 4, "blocks": 21, "instructions": 131})
        source, proof = author.derive_source(ROOT)
        self.assertEqual(source.decode("utf-8"), self.source)
        self.assertEqual(author.outputs(ROOT), author.outputs(ROOT))
        self.assertEqual(proof["new_function_count"], 4)
        self.assertEqual(proof["division_iterations"], {name: 32 for name in author.DIVISORS})
        self.assertEqual(proof["checked_shifts_per_public_call"], 97)
        self.assertEqual(proof["buffer_operations"], 0)
        self.assertFalse(proof["new_python_machine_codegen"])
        CTX["authorship"] = receipt

    def test_public_abi_scalar_data_and_common_harness_interface(self):
        abi = json.loads((ROOT / author.ABI).read_bytes())
        machine = HiaText(self.source)
        self.assertEqual(machine.exports, tuple(reference.EXPORTS))
        self.assertEqual(machine.exports, (ENTRY,))
        self.assertEqual(abi["source_identity"], author.identity(self.source.encode("utf-8")))
        self.assertEqual(abi["profile"], author.PROFILE)
        self.assertEqual(abi["imports"], [])
        self.assertEqual((abi["import_count"], abi["export_count"]), (0, 1))
        record, = abi["exports"]
        self.assertEqual(record["parameter_codes"], [1] * 6)
        self.assertEqual(record["scalar_register_words"], 6)
        self.assertEqual(record["effect_mask"], 8)
        self.assertEqual((record["result_code"], record["metadata_contract"]), (1, 1))
        function = machine.functions[ENTRY]
        self.assertEqual(record["parameters"], [f"{name}:{kind}" for name, kind in function["parameters"]])
        self.assertEqual(record["effects"], function["effects"])
        self.assertEqual(record["effects"], ["trap"])
        self.assertEqual(record["result"], function["result"])
        self.assertFalse(abi["returns"]["is_status"])
        self.assertFalse(abi["returns"]["errno_adapter"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(lock, author.make_linux_lock())
        self.assertEqual(set(lock["files"]), set(author.LINUX_PINS))
        lines = (ROOT / "tests/linux_reference/time64_locked/kernel/time/time.c").read_text().splitlines()
        for name, bounds in lock["source_ranges"]["kernel/time/time.c"].items():
            self.assertIn(name + "(", lines[bounds[0] - 1])
            self.assertEqual(lines[bounds[1] - 1], "EXPORT_SYMBOL(" + name + ");")

    def test_actual_hia_against_independent_full_corpus(self):
        machine = HiaText(self.source)
        names, calls, operations = set(), Counter(), Counter()
        steps = negative = zero = positive = 0
        minimum_steps = maximum_steps = None
        observations = None
        if CTX.get("output"):
            observations = gzip.open(CTX["output"] / "source-observations.jsonl.gz", "xt", encoding="utf-8")
        try:
            for case in cases.selected_cases():
                self.assertNotIn(case["id"], names)
                names.add(case["id"])
                machine, observation = run_vector(self.source, case, machine)
                expected_result, expected_args = cases.expected(case)
                self.assertEqual(expected_result, reference.evaluate(case["entry"], *case["args"]))
                self.assertEqual(exact_args(expected_args), exact_args(case["args"]))
                steps += machine.steps
                calls.update(machine.calls)
                operations.update(machine.operations)
                value = signed(expected_result)
                negative += value < 0
                zero += value == 0
                positive += value > 0
                minimum_steps = machine.steps if minimum_steps is None else min(minimum_steps, machine.steps)
                maximum_steps = machine.steps if maximum_steps is None else max(maximum_steps, machine.steps)
                if observations:
                    observations.write(json.dumps(observation, sort_keys=True) + "\n")
        finally:
            if observations:
                observations.close()
        self.assertEqual(set(calls), set(machine.functions))
        self.assertEqual(len(names), cases.corpus_summary()["vectors"])
        self.assertGreater(min(negative, zero, positive), 0)
        CTX["corpus"] = {
            "vectors": len(names), "negative_results": negative, "zero_results": zero,
            "positive_results": positive, "per_entry": {ENTRY: len(names)},
            "actual_source_ir_steps": steps, "minimum_vector_ir_steps": minimum_steps,
            "maximum_vector_ir_steps": maximum_steps, "actual_source_function_calls": dict(calls),
            "actual_source_operations": dict(operations), "result_is_status": False,
            "all_six_scalar_arguments_unchanged": True, "all_calls_zero_memory_operations": True,
            "all_calls_exactly_97_checked_shifts": True,
            "corpus_summary": cases.corpus_summary(),
        }

    def test_dividers_full_unsigned_domain_and_fixed_bounds(self):
        generator = random.Random(0x43414C454E444956)
        machine = HiaText(self.source)
        records = {}
        for function, divisor in author.DIVISORS.items():
            values = {0, 1, divisor - 1, divisor, divisor + 1, U32 - 1, U32}
            values.update(1 << bit for bit in range(32))
            values.update(U32 ^ (1 << bit) for bit in range(32))
            values.update(generator.getrandbits(32) for _ in range(128))
            for value in sorted(values):
                reset_interpreter(machine)
                self.assertEqual(machine.invoke(function, (value,)), value // divisor)
                self.assertEqual(machine.operations["int.shr.checked"], 32)
                self.assertEqual((machine.loads, machine.stores), (0, 0))
                self.assertEqual(machine.calls, {function: 1})
            records[function] = {"vectors": len(values), "shifts_per_vector": 32, "divisor": divisor}
        CTX["division_controls"] = records

    def test_normal_gregorian_extended_clock_and_direct_negative_data(self):
        dates = (
            (1, 1, 1, 0, 0, 0), (1582, 10, 15, 0, 0, 0), (1870, 1, 1, 0, 0, 0),
            (1900, 2, 28, 23, 59, 59), (1900, 3, 1, 0, 0, 0),
            (1969, 12, 31, 23, 58, 45), (1969, 12, 31, 23, 59, 38),
            (1969, 12, 31, 23, 59, 59), (1970, 1, 1, 0, 0, 0), (1970, 1, 1, 0, 0, 1),
            (2000, 2, 29, 12, 34, 56), (2038, 1, 19, 3, 14, 8),
            (2100, 3, 1, 0, 0, 0), (2400, 2, 29, 0, 0, 0), (9999, 12, 31, 23, 59, 59),
            (2016, 12, 31, 23, 59, 60), (1999, 12, 31, 24, 0, 0),
            (2000, 2, 29, 24, 0, 0), (1900, 2, 28, 24, 0, 0),
        )
        seen = set()
        for index, args in enumerate(dates):
            year, month, day, hour, minute, second = args
            expected_date = datetime(year, month, day) + timedelta(hours=hour, minutes=minute, seconds=second)
            difference = expected_date - datetime(1970, 1, 1)
            expected_seconds = difference.days * 86400 + difference.seconds
            _, observation = run_vector(self.source, make_case(f"gregorian-{index}", *args))
            self.assertEqual(int(observation["signed_result_decimal"]), expected_seconds)
            seen.add(expected_seconds)
        self.assertTrue({-75, -22, -1, 0, 1} <= seen)
        CTX["normal_date_controls"] = {
            "vectors": len(dates), "independent_crosscheck": "Python Gregorian datetime and exact timedeltas",
            "negative_errno_number_values_are_data": [-75, -22, -1],
            "leap_second_60_and_hour_24": True,
        }

    def test_all_six_high_words_are_ignored(self):
        bases = (
            (1970, 1, 1, 0, 0, 0), (2000, 2, 29, 23, 59, 60), (0, 0, 0, 0, 0, 0),
            (U32, U32, U32, U32, U32, U32), (1 << 31, 0x80000002, 1 << 31, 24, 60, 60),
            (11767034, 11702909, U32, 1 << 31, U32, 0),
        )
        records = 0
        for base in bases:
            wanted = reference.evaluate(ENTRY, *base)
            for index in range(6):
                for high in (1, 0x7FFFFFFF, 0x80000000, U32):
                    args = list(base)
                    args[index] |= high << 32
                    _, observation = run_vector(self.source, make_case(f"high-word-{records}", *args))
                    self.assertEqual(int(observation["raw_result_decimal"]), wanted)
                    records += 1
            args = tuple(value | ((U32 - index) << 32) for index, value in enumerate(base))
            _, observation = run_vector(self.source, make_case(f"high-word-{records}", *args))
            self.assertEqual(int(observation["raw_result_decimal"]), wanted)
            records += 1
        CTX["high_word_controls"] = {"vectors": records, "every_scalar_position": True}

    def test_semantic_source_mutations_have_observable_witnesses(self):
        records = []
        for name, edits, entry, args in semantic_mutants():
            mutated = self.source
            for function, before, after in edits:
                mutated = mutate_function(mutated, function, before, after)
            machine = HiaText(mutated)
            actual_result = machine.invoke(entry, args)
            expected_result = reference.evaluate(entry, *args) if entry == ENTRY else args[0] // author.DIVISORS[entry]
            self.assertNotEqual(actual_result, expected_result, name)
            records.append({
                "name": name, "entry": entry, "source": author.identity(mutated.encode("utf-8")),
                "arguments": encoded_args(args), "actual_raw_result_decimal": str(actual_result),
                "expected_raw_result_decimal": str(expected_result), "ir_steps": machine.steps,
                "edited_functions": sorted({edit[0] for edit in edits}),
                "scope": "source interpretation; no native mutation execution",
            })
            if CTX.get("output"):
                with (CTX["output"] / ("mutant-" + name + ".hepta")).open("x", encoding="utf-8") as stream:
                    stream.write(mutated)
        CTX["semantic_mutations"] = records

    def test_author_creation_idempotence_and_conflict_refusal(self):
        with tempfile.TemporaryDirectory(prefix="heptakernel-calendar-author-") as temporary:
            root = Path(temporary)
            for relative in (*author.LINUX_PINS, author.COMPILER_LOCK):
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
        for relative in (*author.LINUX_PINS, author.COMPILER_LOCK):
            with self.assertRaisesRegex(ValueError, "pinned input changed"):
                author.pinned(ROOT, relative, "0" * 64)
        body = author.functions(self.source)[ENTRY]
        with self.assertRaisesRegex(ValueError, "duplicate or incomplete"):
            author.functions(body + body)
        with self.assertRaisesRegex(ValueError, "duplicate or incomplete"):
            author.functions(body.removesuffix("end\n"))

    def test_unknown_operations_and_functions_fail_closed(self):
        mutated = mutate_function(self.source, "lcal64_div_100_v1",
                                  "digit:u64 = bit.and(shifted_value,one)",
                                  "digit:u64 = bit.unsupported(shifted_value,one)")
        with self.assertRaisesRegex(AssertionError, "unsupported source operation"):
            HiaText(mutated).invoke("lcal64_div_100_v1", (0,))
        with self.assertRaises(AssertionError):
            HiaText(self.source).invoke("unknown_function", ())


def source_inputs():
    paths = set(author.LINUX_PINS) | set(ORACLE_PINS) | {
        author.SOURCE, author.ABI, author.LINUX_LOCK, author.COMPILER_LOCK, INTERPRETER,
        "tools/author_linux_calendar64_values_v1.py", "tests/test_author_linux_calendar64_values_v1.py",
        "docs/native-linux-calendar64-values-v1.md",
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
        if output.is_relative_to(ROOT):
            parser.error("source evidence must be outside the checkout")
        output.mkdir(parents=True, exist_ok=False, mode=0o700)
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
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CalendarSourceControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    unchanged = before == source_inputs()
    success = result.wasSuccessful() and unchanged and not denied_events
    report = {
        "schema": "heptakernel.linux-calendar64-values-source-controls.v1",
        "status": "PASS" if success else "FAIL", "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs": before, "source_bytes_modes_before_after_equal": unchanged,
        "corpus": CTX.get("corpus"), "authorship": CTX.get("authorship"),
        "division_controls": CTX.get("division_controls"),
        "normal_date_controls": CTX.get("normal_date_controls"),
        "high_word_controls": CTX.get("high_word_controls"),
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
