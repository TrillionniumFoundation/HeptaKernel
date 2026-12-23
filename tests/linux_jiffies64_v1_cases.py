#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic full-width supplied-value fixtures, independent of HIA text."""
from __future__ import annotations

import itertools
import random
import linux_jiffies64_v1_reference as reference

BOUNDARIES = (
    0, 1, 2, 7, (1 << 31) - 1, 1 << 31,
    (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
    (1 << 63) - 2, (1 << 63) - 1, 1 << 63,
    (1 << 63) + 1, (1 << 64) - 3, (1 << 64) - 2, (1 << 64) - 1,
)


def make_case(name: str, operation: str, arguments: tuple[int, ...],
              category: str) -> dict:
    return {
        "name": name, "operation": operation, "arguments": list(arguments),
        "expected": reference.evaluate(operation, *arguments),
        "category": category,
    }


def cases() -> list[dict]:
    rows = []
    for operation in reference.OPERATIONS[:4]:
        for index, arguments in enumerate(itertools.product(BOUNDARIES, repeat=2)):
            rows.append(make_case(f"boundary-{operation}-{index:04d}", operation,
                                  arguments, "full-width-pair-boundary"))
    for index, arguments in enumerate(itertools.product(BOUNDARIES, repeat=3)):
        rows.append(make_case(f"boundary-range-{index:04d}", "time_in_range64",
                              arguments, "full-width-range-boundary"))
    rng = random.Random(0x4A49464649455364)
    for index in range(512):
        pair = (rng.getrandbits(64), rng.getrandbits(64))
        for operation in reference.OPERATIONS[:4]:
            rows.append(make_case(f"seeded-{operation}-{index:04d}", operation,
                                  pair, "seeded-full-width-pair"))
    for index in range(256):
        triple = tuple(rng.getrandbits(64) for _ in range(3))
        rows.append(make_case(f"seeded-range-{index:04d}", "time_in_range64",
                              triple, "seeded-full-width-range"))
    for index, a in enumerate(BOUNDARIES):
        b = (a + reference.HALF) % reference.MODULUS
        for operation in reference.OPERATIONS[:4]:
            rows.append(make_case(f"antipodal-{operation}-{index:02d}", operation,
                                  (a, b), "exact-half-period"))
    assert len({row["name"] for row in rows}) == len(rows)
    return rows


def summary() -> dict:
    rows = cases()
    return {
        "case_count": len(rows),
        "true_cases": sum(row["expected"] is True for row in rows),
        "false_cases": sum(row["expected"] is False for row in rows),
        "operations": {name: sum(row["operation"] == name for row in rows)
                       for name in reference.OPERATIONS},
        "categories": {name: sum(row["category"] == name for row in rows)
                       for name in sorted({row["category"] for row in rows})},
        "native_executions": 0,
    }
