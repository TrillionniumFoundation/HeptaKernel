"""Distinct six-word inputs for calendar dates and exact unsigned-C boundaries."""
from __future__ import annotations

import calendar
from collections import Counter
import random

from linux_calendar64_values_v1_reference import (
    EXPORTS, MKTIME64, U32_MAX, U32_MODULUS, U64_MAX,
    clone_args, evaluate, signed,
)

OUTPUT_INDEX = {MKTIME64: None}
RANDOM_SEED = 0x43414C454E444152
RANDOM_NORMAL_VECTORS = 48
RANDOM_U32_VECTORS = 64
RANDOM_U64_VECTORS = 64
NORMAL_YEARS = (1, 4, 100, 400, 1600, 1700, 1900, 1969, 1970, 1972,
                1999, 2000, 2038, 2100, 2400, 9999)
MINUS_22_ARGS = (1969, 12, 31, 23, 59, 38)
MINUS_75_ARGS = (1969, 12, 31, 23, 58, 45)


def make_case(label, *args):
    return {"id": label, "entry": MKTIME64, "args": clone_args(args), "output_index": None}


def expected(case):
    args = clone_args(case["args"])
    return evaluate(case["entry"], *args), args


def _candidate_cases():
    named = {
        "epoch": (1970, 1, 1, 0, 0, 0),
        "epoch-plus-one": (1970, 1, 1, 0, 0, 1),
        "epoch-minus-one": (1969, 12, 31, 23, 59, 59),
        "time-data-minus-22": MINUS_22_ARGS,
        "time-data-minus-75": MINUS_75_ARGS,
        "signed32-min-minus-one": (1901, 12, 13, 20, 45, 51),
        "signed32-min": (1901, 12, 13, 20, 45, 52),
        "signed32-max": (2038, 1, 19, 3, 14, 7),
        "signed32-max-plus-one": (2038, 1, 19, 3, 14, 8),
        "unsigned32-max": (2106, 2, 7, 6, 28, 15),
        "unsigned32-max-plus-one": (2106, 2, 7, 6, 28, 16),
        "first-normal-date": (1, 1, 1, 0, 0, 0),
        "last-normal-date": (9999, 12, 31, 23, 59, 59),
    }
    for label, args in named.items():
        yield make_case("named/" + label, *args)
    for year in NORMAL_YEARS:
        dates = [(1, 1, 0, 0, 0), (2, 28, 23, 59, 59), (3, 1, 0, 0, 0)]
        if calendar.isleap(year):
            dates.append((2, 29, 12, 34, 56))
        for month, day, hour, minute, second in dates:
            yield make_case(f"normal/leap-{year}-{month}-{day}", year, month, day, hour, minute, second)
    for month in range(1, 13):
        yield make_case(f"normal/month-start-{month}", 2001, month, 1, 0, 0, 0)
        yield make_case(f"normal/month-end-{month}", 2000, month, calendar.monthrange(2000, month)[1], 23, 59, 59)
    extensions = (
        (1969, 12, 31, 24, 0, 0), (1999, 12, 31, 24, 0, 0),
        (2100, 2, 28, 24, 0, 0), (2400, 2, 29, 24, 0, 0),
        (1970, 1, 1, 0, 0, 60), (1999, 12, 31, 23, 59, 60),
        (2016, 12, 31, 23, 59, 60), (2400, 2, 29, 23, 59, 60),
    )
    for index, args in enumerate(extensions):
        yield make_case(f"extension/{index}", *args)
    for year in (100, 1700, 1900, 2100):
        yield make_case(f"c-date/nonleap-february29-{year}", year, 2, 29, 0, 0, 0)
    for month, day in ((0, 0), (1, 1), (2, 28), (2, 29), (3, 1), (12, 31)):
        yield make_case(f"year-zero/{month}-{day}", 0, month, day, 0, 0, 0)
    for year in (0, 1, 3, 4, 99, 100, 399, 400, 0x7FFFFFFF, 0x80000000, U32_MAX - 1, U32_MAX):
        for month in (1, 2, 3):
            yield make_case(f"year-domain/{year}-{month}", year, month, 1, 0, 0, 0)
    months = (0, 1, 2, 3, 12, 13, 14, 0x7FFFFFFF, 0x80000000, 0x80000001,
              0x80000002, 0x80000003, U32_MODULUS - 11, U32_MODULUS - 10,
              U32_MODULUS - 9, U32_MAX - 1, U32_MAX)
    for month in months:
        yield make_case(f"month-domain/{month}", 2000, month, 1, 0, 0, 0)
    for day in (0, 1, 28, 29, 30, 31, 32, 33, 0x7FFFFFFF, 0x80000000, U32_MAX):
        yield make_case(f"day-domain/{day}", 2000, 2, day, 12, 34, 56)
    for position, values in (
        (3, (23, 24, 25, 0x7FFFFFFF, 0x80000000, U32_MAX)),
        (4, (59, 60, 61, 0x7FFFFFFF, 0x80000000, U32_MAX)),
        (5, (59, 60, 61, 0x7FFFFFFF, 0x80000000, U32_MAX)),
    ):
        for value in values:
            args = [1970, 1, 1, 0, 0, 0]
            args[position] = value
            yield make_case(f"time-domain/{position}-{value}", *args)
    for multiplier in (1, 2, 182, 364):
        threshold = (multiplier * U32_MODULUS + 364) // 365
        for delta in (-1, 0, 1):
            for month in (1, 3):
                year = threshold + delta
                yield make_case(f"year-product-wrap/{multiplier}-{delta}-{month}", year, month, 1, 0, 0, 0)
    for multiplier in (1, 2, 183, 366):
        threshold = (multiplier * U32_MODULUS + 366) // 367
        for delta in (-1, 0, 1):
            adjusted = threshold + delta
            month = adjusted + 2 if adjusted < (1 << 31) else adjusted - 10
            yield make_case(f"month-product-wrap/{multiplier}-{delta}", 2000, month, 1, 0, 0, 0)
    for year, month, adjusted_year, adjusted_month in (
        (1970, 1, 1969, 11), (2000, 3, 2000, 1),
        (0, 1, U32_MAX, 11), (U32_MAX, 3, U32_MAX, 1),
    ):
        carry = adjusted_year // 4 - adjusted_year // 100 + adjusted_year // 400
        carry += ((367 * adjusted_month) % U32_MODULUS) // 12
        for delta in (-1, 0, 1):
            day = (U32_MODULUS - carry + delta) % U32_MODULUS
            yield make_case(f"calendar-sum-wrap/{year}-{month}-{delta}", year, month, day, 0, 0, 0)
    for value in (0, 0x7FFFFFFF, 0x80000000, U32_MAX, U32_MODULUS, 1 << 63, U64_MAX):
        yield make_case(f"word-domain/all-{value}", *((value,) * 6))
    base = (2000, 2, 29, 12, 34, 56)
    for position in range(6):
        for high in (1, 0x80000000, U32_MAX):
            args = list(base)
            args[position] |= high << 32
            yield make_case(f"high32-alias/one-{position}-{high}", *args)
    bases = ((1970, 1, 1, 0, 0, 0), MINUS_22_ARGS, MINUS_75_ARGS,
             (0, 1, 1, 0, 0, 0), (2000, 0x80000002, 1, 0, 0, 0), (U32_MAX,) * 6)
    high_words = (1, 0x80000000, U32_MAX, 0x7FFFFFFF, 0xA5A5A5A5, 0x5A5A5A5A)
    for index, args in enumerate(bases):
        yield make_case(f"high32-alias/all-{index}", *(low | (high << 32) for low, high in zip(args, high_words)))
    generator = random.Random(RANDOM_SEED)
    for index in range(RANDOM_NORMAL_VECTORS):
        year = generator.randrange(1, 10000)
        month = generator.randrange(1, 13)
        day = generator.randrange(1, calendar.monthrange(year, month)[1] + 1)
        args = (year, month, day, generator.randrange(24), generator.randrange(60), generator.randrange(60))
        yield make_case(f"random-normal/{index}", *args)
    for index in range(RANDOM_U32_VECTORS):
        yield make_case(f"random-u32/{index}", *(generator.getrandbits(32) for _ in range(6)))
    for index in range(RANDOM_U64_VECTORS):
        yield make_case(f"random-u64/{index}", *(generator.getrandbits(64) for _ in range(6)))


def selected_cases():
    seen = set()
    for case in _candidate_cases():
        if case["args"] not in seen:
            seen.add(case["args"])
            yield case


def corpus_summary():
    names = set()
    arguments = set()
    groups = Counter()
    rows = {entry: {"vectors": 0, "negative_seconds": 0, "zero_seconds": 0,
                    "positive_seconds": 0, "encoded_minus_22_data": 0,
                    "encoded_minus_75_data": 0} for entry in EXPORTS}
    high32 = 0
    for case in selected_cases():
        if case["id"] in names or case["args"] in arguments:
            raise ValueError("duplicate calendar case identity or six-word argument vector")
        names.add(case["id"])
        arguments.add(case["args"])
        groups[case["id"].split("/", 1)[0]] += 1
        high32 += int(any(value > U32_MAX for value in case["args"]))
        raw, _ = expected(case)
        seconds = signed(raw)
        row = rows[case["entry"]]
        row["vectors"] += 1
        row["negative_seconds"] += int(seconds < 0)
        row["zero_seconds"] += int(seconds == 0)
        row["positive_seconds"] += int(seconds > 0)
        row["encoded_minus_22_data"] += int(seconds == -22)
        row["encoded_minus_75_data"] += int(seconds == -75)
    return {"scope": "exact LP64 unsigned-C calendar expression; scalar time data",
            "vectors": len(names), "unique_argument_vectors": len(arguments),
            "seed": RANDOM_SEED, "groups": dict(sorted(groups.items())),
            "vectors_with_high32_arguments": high32, "exports": rows,
            "result_encoding": "signed64 seconds represented as a u64 word"}
