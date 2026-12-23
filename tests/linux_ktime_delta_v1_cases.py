"""Deterministic boundary corpus, authored independently of HIA execution."""
from __future__ import annotations

import linux_ktime_delta_v1_reference as reference

CORPUS_VERSION = "linux-ktime-delta-v1-boundary-r1"
EXPORTS = reference.EXPORTS
MODULUS = reference.MODULUS
HALF = reference.HALF
MASK = reference.MASK
ANCHORS_SIGNED = (
    -HALF, -HALF + 1, -HALF + 999, -HALF + 1000000,
    -1000000001, -1000000000, -1000001, -1000000, -999999,
    -1001, -1000, -999, -1, 0, 1, 999, 1000, 1001,
    999999, 1000000, 1000001, 1000000000, 1000000001,
    HALF - 1 - 1000000, HALF - 1 - 999, HALF - 2, HALF - 1,
)
CRITICAL = (
    ("equal-zero", 0, 0),
    ("equal-min", HALF, HALF),
    ("equal-max", HALF - 1, HALF - 1),
    ("positive-fraction", 999, 0),
    ("negative-fraction", 0, 999),
    ("positive-microsecond", 1000, 0),
    ("negative-microsecond", 0, 1000),
    ("positive-millisecond", 1000000, 0),
    ("negative-millisecond", 0, 1000000),
    ("positive-overflow-to-min", HALF - 1, MASK),
    ("negative-overflow-to-max", HALF, 1),
    ("min-minus-max-wraps-positive-one", HALF, HALF - 1),
    ("max-minus-min-wraps-negative-one", HALF - 1, HALF),
    ("antipode-forward", HALF, 0),
    ("antipode-reverse", 0, HALF),
    ("subtract-before-conversion-positive", 1000, 999),
    ("subtract-before-conversion-negative", 999, 1000),
    ("all-ones-is-negative-one", MASK, 0),
    ("positive-maximum", HALF - 1, 0),
    ("negative-minimum", HALF, 0),
)
RANDOM_PAIR_COUNT = 256
MULTIPLIERS = (-1000001, -1000, -3, -2, -1, 0, 1, 2, 3, 1000, 1000001)
BASES = (0, 1, HALF - 1, HALF, HALF + 1, MASK)
EXPECTED_CASE_COUNT = 2 * (
    len(CRITICAL) + len(ANCHORS_SIGNED) ** 2 + 64 * 4
    + 2 * len(MULTIPLIERS) * 3 * len(BASES) + RANDOM_PAIR_COUNT
)


def deterministic_pairs(count: int = RANDOM_PAIR_COUNT) -> list[tuple[int, int]]:
    if type(count) is not int or not 0 <= count <= 4096:
        raise ValueError("bounded pair count")
    # Fixed non-cryptographic full-word coverage schedule.
    state = 0x9E3779B97F4A7C15
    result = []
    for _ in range(count):
        state = (6364136223846793005 * state + 1442695040888963407) % MODULUS
        later = state
        state = (6364136223846793005 * state + 1442695040888963407) % MODULUS
        result.append((later, state))
    return result


def cases() -> list[dict]:
    rows = []

    def append_pair(name: str, category: str, later: int, earlier: int) -> None:
        for entry in EXPORTS:
            rows.append({"id": name + "/" + entry, "category": category,
                         "entry": entry, "arguments": [later, earlier],
                         "expected": reference.expected(entry, later, earlier)})

    for name, later, earlier in CRITICAL:
        append_pair(name, "explicit-boundary", later, earlier)
    for i, later in enumerate(ANCHORS_SIGNED):
        for j, earlier in enumerate(ANCHORS_SIGNED):
            append_pair(f"anchors-{i:02d}-{j:02d}", "signed-anchor-product",
                        later % MODULUS, earlier % MODULUS)
    for bit in range(64):
        pivot = 1 << bit
        for suffix, later, earlier in (("left", pivot, 0), ("right", 0, pivot),
                                       ("all-left", MASK, pivot), ("all-right", pivot, MASK)):
            append_pair(f"bit-{bit:02d}-{suffix}", "all-bit-positions", later, earlier)
    for divisor in (1000, 1000000):
        for mi, multiple in enumerate(MULTIPLIERS):
            for oi, offset in enumerate((-1, 0, 1)):
                signed_delta = multiple * divisor + offset
                assert -HALF <= signed_delta < HALF
                for bi, base in enumerate(BASES):
                    append_pair(f"cut-{divisor}-{mi:02d}-{oi}-{bi}", "translated-division-cut",
                                (base + signed_delta) % MODULUS, base)
    for index, (later, earlier) in enumerate(deterministic_pairs()):
        append_pair(f"schedule-{index:03d}", "deterministic-full-word-pairs", later, earlier)
    assert len(rows) == EXPECTED_CASE_COUNT == 3314
    assert len({row["id"] for row in rows}) == len(rows)
    return rows


def summary() -> dict:
    rows = cases()
    categories = {}
    for row in rows:
        categories[row["category"]] = categories.get(row["category"], 0) + 1
    return {"corpus": CORPUS_VERSION, "cases": len(rows), "categories": categories,
            "exports": list(EXPORTS), "new_native_calls": 0}
