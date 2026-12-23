#!/usr/bin/env python3
"""Deterministic supplied-scalar cases; no HIA or source-derived expected data."""
import linux_ktime_order_v1_reference as reference

BOUNDARY_SIGNED = (
    reference.S64_MIN, reference.S64_MIN + 1, reference.S64_MIN + 2,
    -(1 << 62), -(1 << 32), -(1 << 31), -2, -1,
    0, 1, 2, (1 << 31) - 1, 1 << 31, (1 << 32) - 1,
    1 << 32, 1 << 62, reference.S64_MAX - 2,
    reference.S64_MAX - 1, reference.S64_MAX,
)
ANCHORS = (
    0, 1, reference.SIGN - 1, reference.SIGN,
    reference.SIGN + 1, reference.MASK - 1, reference.MASK,
)
PATTERNS = (
    0x0101010101010101, 0x1010101010101010,
    0x5555555555555555, 0xAAAAAAAAAAAAAAAA,
    0x7F7F7F7F7F7F7F7F, 0x8080808080808080,
    0xFEFEFEFEFEFEFEFE, 0xEFEFEFEFEFEFEFEF,
)


def selected_pairs():
    # Retain all reasons for duplicate stimuli but execute each ordered pair once.
    facts = {}

    def add(lhs, rhs, family):
        reference.raw_u64(lhs)
        reference.raw_u64(rhs)
        facts.setdefault((lhs, rhs), set()).add(family)

    values = tuple(reference.encode_signed(x) for x in BOUNDARY_SIGNED)
    for lhs in values:
        for rhs in values:
            add(lhs, rhs, "signed-boundary-grid")
    for bit in range(64):
        for value in (1 << bit, reference.MASK ^ (1 << bit)):
            add(value, value, "reflexive-bitwalk")
            for anchor in ANCHORS:
                add(value, anchor, "bitwalk-anchor")
                add(anchor, value, "anchor-bitwalk")
            for delta in (-1, 1):
                neighbor = (value + delta) % reference.MODULUS
                add(value, neighbor, "adjacent-raw")
                add(neighbor, value, "adjacent-raw")
    for value in PATTERNS:
        for other in PATTERNS + ANCHORS:
            add(value, other, "alternating-byte-pattern")
            add(other, value, "alternating-byte-pattern")
    return tuple(
        {"arguments": (lhs, rhs), "families": tuple(sorted(families))}
        for (lhs, rhs), families in sorted(facts.items())
    )


def selected_cases():
    rows = []
    for pair in selected_pairs():
        lhs, rhs = pair["arguments"]
        for entry in reference.ENTRIES:
            rows.append({
                "id": "%s:%016x:%016x" % (entry, lhs, rhs),
                "entry": entry,
                "arguments": (lhs, rhs),
                "families": pair["families"],
                "expected_return": reference.oracle(entry, lhs, rhs),
                "expected_encoding": "signed-int-sign-extended-u64"
                    if entry == reference.ENTRIES[0] else "canonical-bool",
            })
    return tuple(rows)


def mathematical_goldens():
    # Literal signed facts independent of the generated corpus and HIA.
    return (
        (reference.S64_MIN, reference.S64_MAX, -1),
        (reference.S64_MAX, reference.S64_MIN, 1),
        (reference.S64_MIN, -1, -1),
        (-1, reference.S64_MIN, 1),
        (-1, 0, -1), (0, -1, 1),
        (reference.S64_MIN, reference.S64_MIN, 0),
        (reference.S64_MAX, reference.S64_MAX, 0),
        (0, 0, 0), (-2, -1, -1), (-1, -2, 1),
        (reference.S64_MAX - 1, reference.S64_MAX, -1),
        (reference.S64_MIN + 1, reference.S64_MIN, 1),
        (1 << 32, 0, 1), (0, 1 << 32, -1),
    )
