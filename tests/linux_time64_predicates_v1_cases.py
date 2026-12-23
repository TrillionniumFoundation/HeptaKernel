"""Unique raw-field and borrowed-view shape vectors for Linux time predicates."""
from __future__ import annotations

import random

from linux_time64_predicates_v1_reference import (
    EINVAL, EQUAL, EXPORTS, IS_EPOCH, S64_MAX, S64_MIN, U64_MAX, evaluate, pair,
)

RANDOM_SEED = 0x54494D4550524544
INVALID_LENGTHS = tuple(length for length in range(33) if length != 16) + (63, 64, 255, 4096)


def clone_args(args):
    return tuple(bytearray(value) for value in args)


def make_case(label, entry, *args):
    return {"id": label, "entry": entry, "args": clone_args(args), "output_index": None}


def expected(case):
    args = clone_args(case["args"])
    return evaluate(case["entry"], *args), args


def _vectors():
    fields = (S64_MIN, S64_MIN + 1, -(1 << 32), -75, -22, -1,
              0, 1, 999999999, 1000000000, (1 << 32) - 1, 1 << 32,
              S64_MAX - 1, S64_MAX)
    for left, seconds in enumerate(fields):
        for right, nanoseconds in enumerate(fields):
            value = pair(seconds, nanoseconds)
            yield make_case(f"epoch-boundary-{left}-{right}", IS_EPOCH, value)
            yield make_case(f"equal-self-{left}-{right}", EQUAL, value, value)
            yield make_case(f"equal-seconds-{left}-{right}", EQUAL, value, pair(seconds ^ 1, nanoseconds))
            yield make_case(f"equal-nanoseconds-{left}-{right}", EQUAL, value, pair(seconds, nanoseconds ^ 1))
    zero = pair(0, 0)
    for field in range(2):
        for bit in range(64):
            for mode, raw in (("single", 1 << bit), ("inverse", U64_MAX ^ (1 << bit))):
                words = [0, 0]
                words[field] = raw
                value = pair(*words)
                label = f"bit-{field}-{bit}-{mode}"
                yield make_case("epoch-" + label, IS_EPOCH, value)
                yield make_case("equal-lhs-" + label, EQUAL, value, zero)
                yield make_case("equal-rhs-" + label, EQUAL, zero, value)
    generator = random.Random(RANDOM_SEED)
    for index in range(256):
        words = (generator.getrandbits(64), generator.getrandbits(64))
        value = pair(*words)
        yield make_case(f"epoch-random-{index}", IS_EPOCH, value)
        if index % 3 == 0:
            other = value
        elif index % 3 == 1:
            other = pair(words[0], words[1] ^ (1 << generator.randrange(64)))
        else:
            other = pair(generator.getrandbits(64), generator.getrandbits(64))
        yield make_case(f"equal-random-{index}", EQUAL, value, other)
    for length in INVALID_LENGTHS:
        invalid = bytearray((index * 37 + 0xA5) & 255 for index in range(length))
        yield make_case(f"epoch-shape-{length}", IS_EPOCH, invalid)
        yield make_case(f"equal-lhs-shape-{length}", EQUAL, invalid, zero)
        yield make_case(f"equal-rhs-shape-{length}", EQUAL, zero, invalid)
        yield make_case(f"equal-both-shape-{length}", EQUAL, invalid, invalid)


def selected_cases():
    seen = set()
    for case in _vectors():
        key = case["entry"], tuple(bytes(value) for value in case["args"])
        if key not in seen:
            seen.add(key)
            yield case


def corpus_summary():
    rows = {entry: {"vectors": 0, "true": 0, "false": 0, "shape_errors": 0} for entry in EXPORTS}
    ids = set()
    for case in selected_cases():
        if case["id"] in ids:
            raise ValueError("duplicate predicate case id")
        ids.add(case["id"])
        result, _ = expected(case)
        if result not in (0, 1, EINVAL):
            raise ValueError("unexpected predicate result")
        row = rows[case["entry"]]
        row["vectors"] += 1
        row[{0: "false", 1: "true", EINVAL: "shape_errors"}[result]] += 1
    return {"scope": "independent signed-field model", "seed": RANDOM_SEED,
            "vectors": len(ids), "exports": rows}
