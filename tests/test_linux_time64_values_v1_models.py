"""Laws and literal boundary facts for the independent time64 specification."""
from __future__ import annotations
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_time64_values_v1_reference import (
    ADD_SAFE, COMPARE, EINVAL, EXPORTS, KTIME_SEC_MAX, KTIME_SEC_MIN,
    NSEC_PER_SEC as N, NS_TO_TS, S64_MAX, S64_MIN, TIME_SETTOD_SEC_MAX,
    TS_TO_NS, U64_MAX, VALIDATE, evaluate, pair, signed, unpack_pair, word,
)
from linux_time64_values_v1_cases import clone_args, corpus_summary, expected, selected_cases

class Time64Models(unittest.TestCase):
    def test_literal_signed_splits(self):
        facts = [
            (S64_MIN, -9223372037, 145224192),
            (S64_MIN+1, -9223372037, 145224193),
            (S64_MAX, 9223372036, 854775807),
            (-1000000001, -2, 999999999),
            (-1000000000, -1, 0), (-1, -1, 999999999),
            (0, 0, 0), (1, 0, 1), (1000000001, 1, 1),
        ]
        for raw, sec, ns in facts:
            with self.subTest(raw=raw):
                out = bytearray(b"\xa5"*16)
                self.assertEqual(evaluate(NS_TO_TS, word(raw), out), 0)
                self.assertEqual(bytes(out), pair(sec, ns))

    def test_every_scalar_split_reconstructs(self):
        for case in selected_cases():
            if case["entry"] != NS_TO_TS or len(case["args"][1]) != 16:
                continue
            result, args = expected(case)
            sec, ns = unpack_pair(args[1])
            self.assertEqual(result, 0)
            self.assertGreaterEqual(ns, 0)
            self.assertLess(ns, N)
            self.assertEqual(sec*N+ns, signed(args[0]))

    def test_literal_linux_seconds_clamps(self):
        facts = [
            (9223372036, 0, S64_MAX),
            (9223372036, 854775806, S64_MAX),
            (-9223372036, 999999999, S64_MIN),
            (-9223372036, 0, S64_MIN),
            (9223372035, 999999999, 9223372035999999999),
            (-9223372035, 0, -9223372035000000000),
            (-1, 999999999, -1), (0, 0, 0),
            (S64_MIN, 1, S64_MIN), (S64_MAX, 1, S64_MAX),
        ]
        for sec, ns, want in facts:
            out = bytearray(b"\xa5"*8)
            self.assertEqual(evaluate(TS_TO_NS, pair(sec, ns), out), 0)
            self.assertEqual(int.from_bytes(out, "little", signed=True), want)

    def test_roundtrip_is_deliberately_not_global(self):
        raw = 9223372036000000000
        ts, result = bytearray(16), bytearray(8)
        self.assertEqual(evaluate(NS_TO_TS, raw, ts), 0)
        self.assertEqual(evaluate(TS_TO_NS, ts, result), 0)
        self.assertEqual(int.from_bytes(result, "little", signed=True), S64_MAX)
        self.assertNotEqual(int.from_bytes(result, "little", signed=True), raw)
        for sec in (KTIME_SEC_MIN+1, -1, 0, 1, KTIME_SEC_MAX-1):
            for ns in (0, 1, N-1):
                want = sec*N+ns
                self.assertEqual(evaluate(TS_TO_NS, pair(sec, ns), result), 0)
                self.assertEqual(int.from_bytes(result, "little", signed=True), want)

    def test_validation_exact_cutoffs_and_full_modes(self):
        self.assertEqual(KTIME_SEC_MAX, 9223372036)
        self.assertEqual(KTIME_SEC_MIN, -9223372036)
        self.assertEqual(TIME_SETTOD_SEC_MAX, 8277292036)
        facts = [
            ((-1, 0), (0, 0, 0)), ((0, -1), (0, 0, 0)),
            ((0, N), (0, 0, 0)), ((0, 0), (1, 1, 1)),
            ((8277292035, N-1), (1, 1, 1)),
            ((8277292036, 0), (1, 1, 0)),
            ((9223372035, N-1), (1, 1, 0)),
            ((9223372036, 0), (1, 0, 0)),
            ((S64_MAX, N-1), (1, 0, 0)),
        ]
        for fields, truth in facts:
            for mode, want in enumerate(truth):
                self.assertEqual(evaluate(VALIDATE, pair(*fields), mode), want)
        for mode in (3, 1 << 32, (1 << 32)+1, (1 << 32)+2, U64_MAX):
            self.assertEqual(evaluate(VALIDATE, pair(0, 0), mode), EINVAL)

    def test_comparison_signed_seconds_and_exact_difference(self):
        facts = [
            ((S64_MIN, N-1), (S64_MAX, 0), -1),
            ((S64_MAX, 0), (S64_MIN, N-1), 1),
            ((-1, N-1), (0, 0), -1),
            ((0, 0), (0, 22), -22),
            ((0, 22), (0, 0), 22),
            ((-1, N-1), (-1, 0), 999999999),
            ((-1, 0), (-1, N-1), -999999999),
            ((S64_MIN, 1), (S64_MIN, 1), 0),
        ]
        for left, right, want in facts:
            out = bytearray(b"\xa5"*8)
            self.assertEqual(evaluate(COMPARE, pair(*left), pair(*right), out), 0)
            self.assertEqual(int.from_bytes(out, "little", signed=True), want)

    def test_add_literal_carries_and_overflow(self):
        facts = [
            ((0, N-1), (0, 1), (1, 0)),
            ((S64_MAX, 0), (0, 1), (S64_MAX, 1)),
            ((S64_MAX, N-1), (0, 0), (S64_MAX, N-1)),
            ((S64_MAX, N-1), (0, 1), (S64_MAX, 0)),
            ((S64_MAX-1, N-1), (0, 1), (S64_MAX, 0)),
            ((S64_MAX-1, N-1), (1, 1), (S64_MAX, 0)),
            ((S64_MAX, N-1), (S64_MAX, N-1), (S64_MAX, 0)),
        ]
        for left, right, want in facts:
            out = bytearray(b"\xa5"*16)
            self.assertEqual(evaluate(ADD_SAFE, pair(*left), pair(*right), out), 0)
            self.assertEqual(bytes(out), pair(*want))

    def test_add_commutative_with_saturation(self):
        for row in selected_cases():
            if row["entry"] != ADD_SAFE:
                continue
            left, right, output = clone_args(row["args"])
            reverse = bytearray(output)
            forward_result = evaluate(ADD_SAFE, left, right, output)
            reverse_result = evaluate(ADD_SAFE, right, left, reverse)
            self.assertEqual(forward_result, reverse_result)
            self.assertEqual(output, reverse)

    def test_complete_root_preservation_and_case_identity(self):
        ids, entries, refusals = set(), set(), 0
        for row in selected_cases():
            self.assertNotIn(row["id"], ids)
            ids.add(row["id"]); entries.add(row["entry"])
            original = clone_args(row["args"])
            result, observed = expected(row)
            if result == EINVAL:
                refusals += 1
            for index, (before, after) in enumerate(zip(original, observed)):
                if index != row["output_index"] or result == EINVAL:
                    self.assertEqual(before, after, (row["id"], index))
        self.assertEqual(entries, set(EXPORTS))
        self.assertGreater(refusals, 100)
        self.assertGreater(len(ids), 1000)


    def test_independent_error_categories(self):
        prefixes = ("shape-", "validate-invalid-mode-", "compare-invalid-nsec-",
                    "add-invalid-nsec-", "add-negative-seconds-")
        checked = 0
        for row in selected_cases():
            args = clone_args(row["args"])
            refused = row["id"].startswith(prefixes)
            if row["entry"] == TS_TO_NS and len(args[0]) == 16:
                refused |= int.from_bytes(args[0][8:16], "little") >= 1_000_000_000
            result, after = expected(row)
            if refused:
                self.assertEqual(result, EINVAL, row["id"])
                self.assertEqual(after, args, row["id"])
                checked += 1
            elif row["entry"] == VALIDATE:
                sec = int.from_bytes(args[0][:8], "little")
                ns = int.from_bytes(args[0][8:16], "little")
                allowed = sec < (1 << 63) and ns < 1_000_000_000
                cutoff = {0: 1 << 63, 1: 9223372036, 2: 8277292036}[args[1]]
                self.assertEqual(result, int(allowed and sec < cutoff), row["id"])
                self.assertEqual(after, args, row["id"])
        self.assertEqual(checked, 193)

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Time64Models)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"status": "PASS" if result.wasSuccessful() else "FAIL",
                      "tests_run": result.testsRun, **corpus_summary()}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
