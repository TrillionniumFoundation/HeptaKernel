#!/usr/bin/env python3
"""Literal values and independent laws for the full signed64 timeval model."""
from __future__ import annotations

import json
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_timeval64_values_v1_reference import (
    EINVAL, EXPORTS, NS_TO_TIMEVAL, NSEC_PER_SEC, NSEC_PER_USEC,
    S64_MAX, S64_MIN, U64_MAX, USEC_PER_SEC, evaluate, pair, signed, unpack_pair, word,
)
from linux_timeval64_values_v1_cases import (
    INVALID_LENGTHS, RANDOM_VECTORS, clone_args, corpus_summary, expected, selected_cases,
)


class Timeval64Models(unittest.TestCase):
    def test_literal_negative_floor_and_microsecond_boundaries(self):
        facts = (
            (S64_MIN, (-9223372037, 145224)),
            (S64_MIN + 1, (-9223372037, 145224)),
            (S64_MAX - 1, (9223372036, 854775)),
            (S64_MAX, (9223372036, 854775)),
            (-2000000001, (-3, 999999)),
            (-1000001001, (-2, 999998)),
            (-1000001000, (-2, 999999)),
            (-1000000001, (-2, 999999)),
            (-1000000000, (-1, 0)),
            (-999999999, (-1, 0)),
            (-1001, (-1, 999998)),
            (-1000, (-1, 999999)),
            (-999, (-1, 999999)),
            (-1, (-1, 999999)),
            (0, (0, 0)),
            (1, (0, 0)),
            (999, (0, 0)),
            (1000, (0, 1)),
            (1001, (0, 1)),
            (999999999, (0, 999999)),
            (1000000000, (1, 0)),
            (1000000001, (1, 0)),
            (1000001000, (1, 1)),
            (4294967296, (4, 294967)),
        )
        for raw, wanted in facts:
            with self.subTest(nanoseconds=raw):
                output = bytearray(b"\xa5" * 16)
                self.assertEqual(evaluate(NS_TO_TIMEVAL, word(raw), output), 0)
                self.assertEqual(unpack_pair(output), wanted)

    def test_pinned_normalize_then_truncate_law(self):
        for nanoseconds in range(-10001, 10002):
            output = bytearray(16)
            self.assertEqual(evaluate(NS_TO_TIMEVAL, word(nanoseconds), output), 0)
            seconds, remainder = divmod(nanoseconds, NSEC_PER_SEC)
            self.assertEqual(unpack_pair(output), (seconds, remainder // NSEC_PER_USEC))

    def test_full_corpus_quantization_and_floor_seconds(self):
        residuals = set()
        for case in selected_cases():
            status, after = expected(case)
            if len(case["args"][1]) != 16:
                self.assertEqual(status, EINVAL, case["id"])
                self.assertEqual(after, case["args"], case["id"])
                continue
            self.assertEqual(status, 0, case["id"])
            seconds, microseconds = unpack_pair(after[1])
            nanoseconds = signed(after[0])
            represented = seconds * NSEC_PER_SEC + microseconds * NSEC_PER_USEC
            residual = nanoseconds - represented
            self.assertTrue(0 <= residual < NSEC_PER_USEC, case["id"])
            self.assertTrue(0 <= microseconds < USEC_PER_SEC, case["id"])
            self.assertEqual(seconds, nanoseconds // NSEC_PER_SEC, case["id"])
            self.assertTrue(-9223372037 <= seconds <= 9223372036, case["id"])
            residuals.add(residual)
        self.assertTrue({0, 1, 998, 999} <= residuals)

    def test_invalid_shapes_preserve_every_byte_without_access(self):
        class Untouched(bytearray):
            def __getitem__(self, key):
                raise AssertionError("shape refusal read output")

            def __setitem__(self, key, value):
                raise AssertionError("shape refusal wrote output")

        for length in INVALID_LENGTHS:
            for raw in (0, 1, word(-1), word(S64_MIN), word(S64_MAX)):
                output = Untouched((37 * index + 165) & 255 for index in range(length))
                before = bytes(output)
                self.assertEqual(evaluate(NS_TO_TIMEVAL, raw, output), EINVAL)
                self.assertEqual(bytes(output), before)

    def test_monotonicity_and_one_microsecond_translation(self):
        generator = random.Random(0x54494D45564C4157)
        values = sorted({S64_MIN, S64_MAX, -1001, -1000, -1, 0, 1, 999, 1000}
                        | {signed(generator.getrandbits(64)) for _ in range(1024)})
        previous = None
        for value in values:
            output = bytearray(16)
            self.assertEqual(evaluate(NS_TO_TIMEVAL, word(value), output), 0)
            current = unpack_pair(output)
            if previous is not None:
                self.assertGreaterEqual(current, previous)
            previous = current
            if value <= S64_MAX - NSEC_PER_USEC:
                later = bytearray(16)
                self.assertEqual(evaluate(NS_TO_TIMEVAL, word(value + NSEC_PER_USEC), later), 0)
                next_seconds, next_microseconds = unpack_pair(later)
                self.assertEqual(next_seconds * USEC_PER_SEC + next_microseconds,
                                 current[0] * USEC_PER_SEC + current[1] + 1)

    def test_negative_positive_quantization_relation(self):
        generator = random.Random(0x54494D45564E4547)
        magnitudes = [1, 999, 1000, 1001, 999999999, 1000000000, S64_MAX]
        magnitudes.extend(generator.randrange(1, S64_MAX + 1) for _ in range(512))
        for magnitude in magnitudes:
            positive, negative = bytearray(16), bytearray(16)
            self.assertEqual(evaluate(NS_TO_TIMEVAL, word(magnitude), positive), 0)
            self.assertEqual(evaluate(NS_TO_TIMEVAL, word(-magnitude), negative), 0)
            psec, pusec = unpack_pair(positive)
            nsec, nusec = unpack_pair(negative)
            combined = (psec + nsec) * USEC_PER_SEC + pusec + nusec
            self.assertEqual(combined, 0 if magnitude % 1000 == 0 else -1)

    def test_corpus_identity_determinism_and_complete_roots(self):
        rows = list(selected_cases())
        self.assertEqual(rows, list(selected_cases()))
        self.assertEqual(len(rows), len({row["id"] for row in rows}))
        self.assertEqual({row["entry"] for row in rows}, set(EXPORTS))
        self.assertEqual({row["output_index"] for row in rows}, {1})
        statuses = set()
        for row in rows:
            original = clone_args(row["args"])
            status, after = expected(row)
            statuses.add(status)
            self.assertEqual(after[0], original[0], row["id"])
            if status != 0:
                self.assertEqual(after, original, row["id"])
            self.assertEqual(row["args"], original, row["id"])
        self.assertEqual(statuses, {0, EINVAL})
        summary = corpus_summary()
        self.assertEqual(summary["vectors"], 2058)
        self.assertEqual(summary["exports"][NS_TO_TIMEVAL],
                         {"vectors": 2058, "successes": 1799, "shape_errors": 259})

    def test_full_raw_word_coverage_and_random_high_bits(self):
        rows = list(selected_cases())
        raw_words = {row["args"][0] for row in rows if len(row["args"][1]) == 16}
        for bit in range(64):
            self.assertIn(1 << bit, raw_words)
            self.assertIn(U64_MAX ^ (1 << bit), raw_words)
        random_words = [row["args"][0] for row in rows if row["id"].startswith("random-word-")]
        self.assertEqual(len(random_words), RANDOM_VECTORS)
        self.assertGreater(sum(raw > S64_MAX for raw in random_words), 400)
        self.assertGreater(sum(raw <= S64_MAX for raw in random_words), 400)
        self.assertTrue(all(any(raw & (1 << bit) for raw in random_words) for bit in range(64)))
        low = 1001
        results = set()
        for high in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
            output = bytearray(16)
            self.assertEqual(evaluate(NS_TO_TIMEVAL, (high << 32) | low, output), 0)
            results.add(bytes(output))
        self.assertEqual(len(results), 5)

    def test_status_is_separate_from_negative_seconds_data(self):
        for seconds in (-22, -75):
            output = bytearray(16)
            self.assertEqual(evaluate(NS_TO_TIMEVAL, word(seconds * NSEC_PER_SEC), output), 0)
            self.assertEqual(unpack_pair(output), (seconds, 0))
            self.assertEqual(int.from_bytes(output[:8], "little"), word(seconds))

    def test_exact_x86_64_wire_layout_and_word_domain(self):
        output = bytearray(16)
        self.assertEqual(evaluate(NS_TO_TIMEVAL, U64_MAX, output), 0)
        self.assertEqual(output, b"\xff" * 8 + b"\x3f\x42\x0f" + b"\0" * 5)
        self.assertEqual(pair(1, 2), b"\x01" + b"\0" * 7 + b"\x02" + b"\0" * 7)
        for value in (S64_MIN, -1, 0, 1, S64_MAX):
            self.assertEqual(signed(word(value)), value)
        for value in (S64_MIN - 1, U64_MAX + 1):
            with self.assertRaises(ValueError):
                word(value)
        for value in (-1, U64_MAX + 1):
            with self.assertRaises(ValueError):
                signed(value)
            with self.assertRaises(ValueError):
                evaluate(NS_TO_TIMEVAL, value, bytearray(16))
        with self.assertRaises(ValueError):
            unpack_pair(bytes(8))
        with self.assertRaises(ValueError):
            evaluate("unknown", 0, bytearray(16))


if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("run with python3 -I -S -B")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Timeval64Models)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"status": "PASS" if result.wasSuccessful() else "FAIL",
                      "tests_run": result.testsRun, **corpus_summary()}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
