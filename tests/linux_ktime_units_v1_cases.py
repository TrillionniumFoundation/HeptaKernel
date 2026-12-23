"""Deterministic boundary and full-word corpus for two ktime value leaves."""
from __future__ import annotations

import linux_ktime_units_v1_reference as reference

SEED = 0x6B74696D655F7631
RANDOM_WORDS = 512


def corpus() -> list[dict]:
    labels = {}

    def add_signed(value: int, label: str) -> None:
        if reference.S64_MIN <= value <= reference.S64_MAX:
            word = reference.encode(value)
            labels.setdefault(word, []).append(label)

    for value in (reference.S64_MIN, reference.S64_MIN + 1, reference.S64_MIN + 999,
                  reference.S64_MAX - 999, reference.S64_MAX - 1, reference.S64_MAX,
                  -1, 0, 1):
        add_signed(value, "signed-endpoint")
    for divisor in (1000, 1000000):
        for multiplier in (-1000000, -65536, -1001, -2, -1, 0, 1, 2, 1001, 65536, 1000000):
            for delta in (-1, 0, 1):
                add_signed(multiplier * divisor + delta, "divisor-boundary-" + str(divisor))
        for endpoint in (reference.S64_MIN, reference.S64_MAX):
            nearest = (abs(endpoint) // divisor) * divisor
            if endpoint < 0:
                nearest = -nearest
            for delta in (-1, 0, 1):
                add_signed(nearest + delta, "endpoint-multiple-" + str(divisor))
    for bit in range(64):
        for sign in (-1, 1):
            for delta in (-1, 0, 1):
                add_signed(sign * (1 << bit) + delta, "power-" + str(bit))
    # Fixed LCG is only a reproducible integer test-vector generator. No
    # entropy, random API or machine execution is involved.
    state = SEED
    for index in range(RANDOM_WORDS):
        state = (state * 6364136223846793005 + 1442695040888963407) & reference.MASK
        labels.setdefault(state, []).append("full-word-" + str(index))
    rows = []
    for word in sorted(labels):
        for export, divisor in reference.DIVISORS.items():
            rows.append({
                "name": export + "-" + format(word, "016x"),
                "export": export, "input_raw": word,
                "input_signed": reference.decode(word), "divisor": divisor,
                "expected_raw": reference.expected(export, word),
                "expected_signed": reference.quotient_signed(reference.decode(word), divisor),
                "origins": sorted(set(labels[word])),
            })
    return rows


def literal_boundaries() -> list[tuple[int, int, int]]:
    """Handwritten signed input / microseconds / milliseconds, not HIA output."""
    return [
        (-9223372036854775808, -9223372036854775, -9223372036854),
        (-9223372036854775807, -9223372036854775, -9223372036854),
        (-1000001, -1000, -1),
        (-1000000, -1000, -1),
        (-999999, -999, 0),
        (-1001, -1, 0),
        (-1000, -1, 0),
        (-999, 0, 0),
        (-1, 0, 0),
        (0, 0, 0),
        (1, 0, 0),
        (999, 0, 0),
        (1000, 1, 0),
        (1001, 1, 0),
        (999999, 999, 0),
        (1000000, 1000, 1),
        (1000001, 1000, 1),
        (9223372036854775807, 9223372036854775, 9223372036854),
    ]
