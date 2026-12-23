"""Deterministic independent full-word boundary/random arithmetic corpus."""
from __future__ import annotations

import random

from linux_time64_arithmetic_v1_reference import (
    ADD, EINVAL, EOVERFLOW, EXPORTS, NORMALIZE, NSEC_PER_SEC, S64_MAX,
    S64_MIN, SUB, evaluate, pair, word,
)

OUTPUT_INDEX = {entry: 2 for entry in EXPORTS}
RANDOM_SEED = 0x54494D4536415249


def clone_args(args):
    return tuple(bytearray(value) if isinstance(value, (bytes, bytearray)) else value for value in args)


def make_case(label, entry, *args):
    return {"id": label, "entry": entry, "args": clone_args(args),
            "output_index": OUTPUT_INDEX[entry]}


def expected(case):
    args = clone_args(case["args"])
    return evaluate(case["entry"], *args), args


def _output(length=16):
    return bytearray((0xA5 + 37 * index) & 255 for index in range(length))


def selected_cases():
    billion = NSEC_PER_SEC
    seconds = (S64_MIN, S64_MIN + 1, S64_MIN + 9223372037, -9223372037,
               -1, 0, 1, 9223372036, S64_MAX - 9223372036, S64_MAX - 1, S64_MAX)
    nanos = (S64_MIN, S64_MIN + 1, -2 * billion - 1, -2 * billion, -billion - 1,
             -billion, -billion + 1, -1, 0, 1, billion - 1, billion, billion + 1,
             2 * billion - 1, 2 * billion, S64_MAX - 1, S64_MAX)
    for sec_index, sec in enumerate(seconds):
        for ns_index, nanosecond in enumerate(nanos):
            yield make_case(f"normalize-boundary-{sec_index}-{ns_index}", NORMALIZE,
                            word(sec), word(nanosecond), _output())
    for ns_index, nanosecond in enumerate(nanos):
        quotient = nanosecond // billion
        for edge_name, edge in (("min", S64_MIN), ("max", S64_MAX)):
            for delta in (-1, 0, 1):
                sec = edge - quotient + delta
                if S64_MIN <= sec <= S64_MAX:
                    yield make_case(f"normalize-limit-{ns_index}-{edge_name}-{delta}", NORMALIZE,
                                    word(sec), word(nanosecond), _output())
    generator = random.Random(RANDOM_SEED)
    for index in range(256):
        yield make_case(f"normalize-random-{index}", NORMALIZE,
                        generator.getrandbits(64), generator.getrandbits(64), _output())
    normalized = [pair(sec, nanosecond)
                  for sec in (S64_MIN, S64_MIN + 1, -1, 0, 1, S64_MAX - 1, S64_MAX)
                  for nanosecond in (0, 1, billion - 1)]
    for entry in (ADD, SUB):
        operation = "add" if entry == ADD else "sub"
        for left_index, left in enumerate(normalized):
            for right_index, right in enumerate(normalized):
                yield make_case(f"{operation}-canonical-{left_index}-{right_index}", entry,
                                left, right, _output())
        for left_index, left_nsec in enumerate(nanos):
            for right_index, right_nsec in enumerate(nanos):
                yield make_case(f"{operation}-noncanonical-{left_index}-{right_index}", entry,
                                pair(-1, left_nsec), pair(1, right_nsec), _output())
        for index in range(128):
            left = pair(generator.getrandbits(64), generator.getrandbits(64))
            right = pair(generator.getrandbits(64), generator.getrandbits(64))
            yield make_case(f"{operation}-random-{index}", entry, left, right, _output())
        for index in range(64):
            left_sec = generator.choice((S64_MIN, S64_MAX))
            right_sec = generator.randrange(-2, 3)
            left_nsec, right_nsec = generator.choice(nanos), generator.choice(nanos)
            yield make_case(f"{operation}-random-edge-{index}", entry,
                            pair(left_sec, left_nsec), pair(right_sec, right_nsec), _output())
    witnesses = (
        ("add-field-seconds-rescue-refused", ADD, (S64_MAX, -billion), (1, 0)),
        ("add-field-nsec-rescue-refused", ADD, (0, S64_MAX), (0, 1)),
        ("add-normalization-overflow", ADD, (S64_MAX, billion - 1), (0, 1)),
        ("add-normalization-underflow", ADD, (S64_MIN, -1), (0, 0)),
        ("sub-field-seconds-rescue-refused", SUB, (S64_MIN, billion), (1, 0)),
        ("sub-field-nsec-rescue-refused", SUB, (0, S64_MIN), (0, 1)),
        ("sub-normalization-overflow", SUB, (S64_MAX, 0), (0, -billion)),
        ("sub-normalization-underflow", SUB, (S64_MIN, 0), (0, 1)),
        ("add-full-word-cancellation", ADD, (S64_MIN, S64_MIN), (S64_MAX, S64_MAX)),
        ("sub-minimum-from-itself", SUB, (S64_MIN, S64_MIN), (S64_MIN, S64_MIN)),
        ("add-minus22-data", ADD, (-22, 0), (0, 0)),
        ("sub-minus75-data", SUB, (-74, 0), (1, 0)),
    )
    for label, entry, left, right in witnesses:
        yield make_case(label, entry, pair(*left), pair(*right), _output())
    prototypes = {
        NORMALIZE: (word(S64_MIN), word(-1), _output()),
        ADD: (pair(S64_MAX, billion - 1), pair(1, 1), _output()),
        SUB: (pair(S64_MIN, 0), pair(1, 1), _output()),
    }
    for entry, args in prototypes.items():
        for position, value in enumerate(args):
            if isinstance(value, int):
                continue
            for length in (0, 1, 7, 8, 15, 17, 31, 32):
                changed = list(args)
                changed[position] = _output(length)
                yield make_case(f"shape-{entry}-{position}-{length}", entry, *changed)


def corpus_summary():
    names = set()
    exports = {entry: {"vectors": 0, "successes": 0, "shape_errors": 0, "overflows": 0}
               for entry in EXPORTS}
    for case in selected_cases():
        if case["id"] in names:
            raise ValueError("duplicate case id: " + case["id"])
        names.add(case["id"])
        status, _ = expected(case)
        if status not in (0, EINVAL, EOVERFLOW):
            raise ValueError("unexpected model status")
        row = exports[case["entry"]]
        row["vectors"] += 1
        row["successes"] += int(status == 0)
        row["shape_errors"] += int(status == EINVAL)
        row["overflows"] += int(status == EOVERFLOW)
    return {"scope": "independent integer/byte oracle only", "vectors": len(names),
            "seed": RANDOM_SEED, "exports": exports}
