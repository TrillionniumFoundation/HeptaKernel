"""Literal facts and independent arithmetic laws for the time64 adapter."""
from __future__ import annotations

import json
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_time64_arithmetic_v1_reference import (
    ADD, EINVAL, EOVERFLOW, EXPORTS, NORMALIZE, NSEC_PER_SEC, S64_MAX,
    S64_MIN, SUB, U64_MAX, evaluate, pair, signed, unpack_pair, word,
)
from linux_time64_arithmetic_v1_cases import clone_args, corpus_summary, expected, selected_cases


class Time64ArithmeticModels(unittest.TestCase):
    def test_literal_normalization_including_full_signed_extremes(self):
        facts = (
            (0, S64_MIN, (-9223372037, 145224192)),
            (0, S64_MIN + 1, (-9223372037, 145224193)),
            (0, S64_MAX, (9223372036, 854775807)),
            (0, -1000000001, (-2, 999999999)),
            (0, -1000000000, (-1, 0)),
            (0, -1, (-1, 999999999)),
            (-1, 1, (-1, 1)),
            (1, -1, (0, 999999999)),
            (S64_MIN, 0, (S64_MIN, 0)),
            (S64_MAX, 999999999, (S64_MAX, 999999999)),
            (S64_MIN + 9223372037, S64_MIN, (S64_MIN, 145224192)),
            (S64_MAX - 9223372036, S64_MAX, (S64_MAX, 854775807)),
            (S64_MAX, -1000000000, (S64_MAX - 1, 0)),
            (S64_MIN, 1000000000, (S64_MIN + 1, 0)),
        )
        for seconds, nanoseconds, result in facts:
            with self.subTest(seconds=seconds, nanoseconds=nanoseconds):
                output = bytearray(b"\xa5" * 16)
                self.assertEqual(evaluate(NORMALIZE, word(seconds), word(nanoseconds), output), 0)
                self.assertEqual(unpack_pair(output), result)

    def test_normalization_overflow_refuses_without_saturation(self):
        for seconds, nanoseconds in (
            (S64_MIN, -1), (S64_MAX, NSEC_PER_SEC), (S64_MIN, S64_MIN),
            (S64_MAX, S64_MAX), (S64_MIN + 9223372036, S64_MIN),
            (S64_MAX - 9223372035, S64_MAX),
        ):
            output = bytearray(range(16))
            self.assertEqual(evaluate(NORMALIZE, word(seconds), word(nanoseconds), output), EOVERFLOW)
            self.assertEqual(output, bytearray(range(16)))

    def test_literal_signed_addition_and_subtraction(self):
        billion = NSEC_PER_SEC
        facts = (
            (ADD, (-1, billion - 1), (0, 1), (0, 0)),
            (ADD, (S64_MAX, 0), (0, 1), (S64_MAX, 1)),
            (ADD, (S64_MIN, 0), (S64_MAX, 0), (-1, 0)),
            (ADD, (S64_MIN, S64_MIN), (S64_MAX, S64_MAX), (-2, billion - 1)),
            (SUB, (S64_MIN, S64_MIN), (S64_MIN, S64_MIN), (0, 0)),
            (SUB, (0, 0), (0, 1), (-1, billion - 1)),
            (SUB, (S64_MIN, billion - 1), (0, billion - 1), (S64_MIN, 0)),
            (SUB, (S64_MAX, 0), (0, 1), (S64_MAX - 1, billion - 1)),
            (SUB, (0, -billion - 1), (0, billion + 1), (-3, billion - 2)),
            (SUB, (S64_MIN, 0), (S64_MIN, 1), (-1, billion - 1)),
        )
        for entry, left, right, result in facts:
            with self.subTest(entry=entry, left=left, right=right):
                output = bytearray(b"\xa5" * 16)
                self.assertEqual(evaluate(entry, pair(*left), pair(*right), output), 0)
                self.assertEqual(unpack_pair(output), result)

    def test_intermediate_overflow_is_not_rescued_by_later_cancellation(self):
        billion = NSEC_PER_SEC
        facts = (
            (ADD, (S64_MAX, -billion), (1, 0)),
            (ADD, (S64_MIN, billion), (-1, 0)),
            (ADD, (0, S64_MAX), (0, 1)),
            (ADD, (0, S64_MIN), (0, -1)),
            (SUB, (S64_MIN, billion), (1, 0)),
            (SUB, (S64_MAX, -billion), (-1, 0)),
            (SUB, (0, S64_MIN), (0, 1)),
            (SUB, (0, S64_MAX), (0, -1)),
        )
        for entry, left, right in facts:
            whole_left = left[0] * billion + left[1]
            whole_right = right[0] * billion + right[1]
            whole_result = whole_left + whole_right if entry == ADD else whole_left - whole_right
            normalized_seconds = whole_result // billion
            self.assertTrue(S64_MIN <= normalized_seconds <= S64_MAX)
            output = bytearray(range(16))
            self.assertEqual(evaluate(entry, pair(*left), pair(*right), output), EOVERFLOW)
            self.assertEqual(output, bytearray(range(16)))

    def test_carry_and_borrow_can_overflow_after_valid_field_operations(self):
        for entry, left, right in (
            (ADD, (S64_MAX, NSEC_PER_SEC - 1), (0, 1)),
            (ADD, (S64_MIN, -1), (0, 0)),
            (SUB, (S64_MIN, 0), (0, 1)),
            (SUB, (S64_MAX, 0), (0, -NSEC_PER_SEC)),
        ):
            output = bytearray(range(16))
            self.assertEqual(evaluate(entry, pair(*left), pair(*right), output), EOVERFLOW)
            self.assertEqual(output, bytearray(range(16)))

    def test_bounded_iterative_normalization_law(self):
        generator = random.Random(0x54494D454C4F4F50)
        for _ in range(512):
            seconds = generator.randrange(-1000, 1001)
            nanoseconds = generator.randrange(-3 * NSEC_PER_SEC, 3 * NSEC_PER_SEC + 1)
            loop_seconds, loop_nanoseconds = seconds, nanoseconds
            while loop_nanoseconds >= NSEC_PER_SEC:
                loop_nanoseconds -= NSEC_PER_SEC
                loop_seconds += 1
            while loop_nanoseconds < 0:
                loop_nanoseconds += NSEC_PER_SEC
                loop_seconds -= 1
            output = bytearray(16)
            self.assertEqual(evaluate(NORMALIZE, word(seconds), word(nanoseconds), output), 0)
            self.assertEqual(unpack_pair(output), (loop_seconds, loop_nanoseconds))

    def test_corpus_duration_law_and_exact_overflow_domain(self):
        for case in selected_cases():
            status, args = expected(case)
            if case["id"].startswith("shape-"):
                self.assertEqual(status, EINVAL, case["id"])
                continue
            if case["entry"] == NORMALIZE:
                seconds, nanoseconds = signed(args[0]), signed(args[1])
            else:
                left_seconds, left_nanoseconds = unpack_pair(args[0])
                right_seconds, right_nanoseconds = unpack_pair(args[1])
                direction = 1 if case["entry"] == ADD else -1
                seconds = left_seconds + direction * right_seconds
                nanoseconds = left_nanoseconds + direction * right_nanoseconds
            fits = (S64_MIN <= seconds <= S64_MAX and S64_MIN <= nanoseconds <= S64_MAX
                    and S64_MIN <= seconds + nanoseconds // NSEC_PER_SEC <= S64_MAX)
            self.assertEqual(status, 0 if fits else EOVERFLOW, case["id"])
            if status == 0:
                result_seconds, result_nanoseconds = unpack_pair(args[2])
                self.assertTrue(0 <= result_nanoseconds < NSEC_PER_SEC, case["id"])
                self.assertEqual(result_seconds * NSEC_PER_SEC + result_nanoseconds,
                                 seconds * NSEC_PER_SEC + nanoseconds, case["id"])

    def test_addition_commutes_and_successful_subtraction_is_antisymmetric(self):
        for case in selected_cases():
            if case["entry"] not in (ADD, SUB):
                continue
            left, right, forward = clone_args(case["args"])
            backward = bytearray(forward)
            forward_status = evaluate(case["entry"], left, right, forward)
            backward_status = evaluate(case["entry"], right, left, backward)
            if case["entry"] == ADD:
                self.assertEqual(forward_status, backward_status, case["id"])
                self.assertEqual(forward, backward, case["id"])
            elif forward_status == backward_status == 0:
                forward_seconds, forward_nanoseconds = unpack_pair(forward)
                backward_seconds, backward_nanoseconds = unpack_pair(backward)
                self.assertEqual(forward_seconds * NSEC_PER_SEC + forward_nanoseconds,
                                 -(backward_seconds * NSEC_PER_SEC + backward_nanoseconds), case["id"])

    def test_case_identity_determinism_and_all_roots_on_refusal(self):
        rows = list(selected_cases())
        self.assertEqual(rows, list(selected_cases()))
        self.assertEqual(len(rows), len({case["id"] for case in rows}))
        self.assertEqual({case["entry"] for case in rows}, set(EXPORTS))
        statuses = set()
        for case in rows:
            original = clone_args(case["args"])
            status, after = expected(case)
            statuses.add(status)
            for position, (before, observed) in enumerate(zip(original, after)):
                if position != case["output_index"] or status != 0:
                    self.assertEqual(observed, before, (case["id"], position))
            self.assertEqual(case["args"], original, case["id"])
        self.assertEqual(statuses, {0, EINVAL, EOVERFLOW})
        self.assertGreater(len(rows), 2000)

    def test_status_is_not_a_time_field(self):
        for seconds in (-22, -75):
            output = bytearray(16)
            self.assertEqual(evaluate(NORMALIZE, word(seconds), 0, output), 0)
            self.assertEqual(unpack_pair(output), (seconds, 0))
            self.assertEqual(int.from_bytes(output[:8], "little"), word(seconds))

    def test_word_domain_and_exact_layout(self):
        for value in (S64_MIN, -1, 0, 1, S64_MAX):
            self.assertEqual(signed(word(value)), value)
        self.assertEqual(signed(U64_MAX), -1)
        self.assertEqual(pair(-1, S64_MIN), b"\xff" * 8 + b"\0" * 7 + b"\x80")
        for value in (S64_MIN - 1, U64_MAX + 1):
            with self.assertRaises(ValueError):
                word(value)
        with self.assertRaises(ValueError):
            signed(-1)
        with self.assertRaises(ValueError):
            unpack_pair(bytes(17))
        with self.assertRaises(ValueError):
            evaluate("unknown", 0, 0, bytearray(16))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Time64ArithmeticModels)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"status": "PASS" if result.wasSuccessful() else "FAIL",
                      "tests_run": result.testsRun, **corpus_summary()}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
