"""Deterministic boundary, shape, and full-word random timeval corpus."""
from __future__ import annotations

import random

from linux_timeval64_values_v1_reference import (
    EINVAL, EXPORTS, NS_TO_TIMEVAL, NSEC_PER_SEC, S64_MAX, S64_MIN,
    U64_MAX, evaluate, word,
)

OUTPUT_INDEX = {NS_TO_TIMEVAL: 1}
RANDOM_SEED = 0x54494D4556414C64
RANDOM_VECTORS = 1024
INVALID_LENGTHS = tuple(length for length in range(33) if length != 16) + (63, 64, 255, 256, 4096)


def clone_args(args):
    return tuple(bytearray(value) if isinstance(value, (bytes, bytearray)) else value for value in args)


def make_case(label, entry, *args):
    return {"id": label, "entry": entry, "args": clone_args(args),
            "output_index": OUTPUT_INDEX[entry]}


def expected(case):
    args = clone_args(case["args"])
    return evaluate(case["entry"], *args), args


def _output(length=16, salt=0):
    return bytearray((0xA5 + salt + 37 * index) & 255 for index in range(length))


def selected_cases():
    boundary_values = {S64_MIN, S64_MIN + 1, S64_MAX - 1, S64_MAX, -1, 0, 1}
    seconds = (-9223372036, -4294967296, -2147483648, -75, -22, -2, -1, 0,
               1, 2, 22, 75, 2147483647, 4294967295, 9223372036)
    offsets = (-1001, -1000, -999, -1, 0, 1, 999, 1000, 1001,
               999998999, 999999000, 999999001, 999999999, 1000000000, 1000000001)
    for second in seconds:
        for offset in offsets:
            value = second * NSEC_PER_SEC + offset
            if S64_MIN <= value <= S64_MAX:
                boundary_values.add(value)
    for delta in (0, 1, 2, 191, 192, 193, 807, 808, 809, 999, 1000, 1001, 999999999, 1000000000):
        boundary_values.add(S64_MIN + delta)
        boundary_values.add(S64_MAX - delta)
    for index, value in enumerate(sorted(boundary_values)):
        yield make_case(f"boundary-{index}", NS_TO_TIMEVAL, word(value), _output(salt=index))
    for bit in range(64):
        for label, raw in (("one", 1 << bit), ("zero", U64_MAX ^ (1 << bit))):
            yield make_case(f"bit-{label}-{bit}", NS_TO_TIMEVAL, raw, _output(salt=bit))
    for low in (0, 1, 999, 1000, 1001, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        for high in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
            yield make_case(f"fullword-{high}-{low}", NS_TO_TIMEVAL, (high << 32) | low, _output())
    generator = random.Random(RANDOM_SEED)
    for index in range(RANDOM_VECTORS):
        yield make_case(f"random-word-{index}", NS_TO_TIMEVAL,
                        generator.getrandbits(64), _output(salt=index))
    for index in range(128):
        second = generator.randrange(-9223372036, 9223372036)
        usecond = generator.randrange(1000000)
        for delta in (-1, 0, 1):
            value = second * NSEC_PER_SEC + usecond * 1000 + delta
            yield make_case(f"random-micro-boundary-{index}-{delta}", NS_TO_TIMEVAL,
                            word(value), _output(salt=index))
    for raw_index, raw in enumerate((0, 1, word(-1), word(S64_MIN), word(S64_MAX),
                                     word(-1000000001), 1 << 32)):
        for length in INVALID_LENGTHS:
            yield make_case(f"shape-{raw_index}-{length}", NS_TO_TIMEVAL,
                            raw, _output(length, raw_index))


def corpus_summary():
    names = set()
    exports = {entry: {"vectors": 0, "successes": 0, "shape_errors": 0} for entry in EXPORTS}
    for case in selected_cases():
        if case["id"] in names:
            raise ValueError("duplicate case id: " + case["id"])
        names.add(case["id"])
        status, _ = expected(case)
        if status not in (0, EINVAL):
            raise ValueError("unexpected model status")
        row = exports[case["entry"]]
        row["vectors"] += 1
        row["successes"] += int(status == 0)
        row["shape_errors"] += int(status == EINVAL)
    return {"scope": "independent integer/byte oracle only", "vectors": len(names),
            "seed": RANDOM_SEED, "full_word_random_vectors": RANDOM_VECTORS, "exports": exports}
