"""Deterministic physical buffers; overlapping logical inputs are never patched independently."""
from __future__ import annotations

import linux_time64_values_v1_reference as values
import linux_time64_arithmetic_v1_reference as arithmetic
from linux_time64_readonly_alias_reference import ENTRIES, OUTPUT_BYTES, SCHEMA

DELTAS = (0, 1, 7, 8, 15)
BASE_ALIGNMENTS = (0, 1)
BAD_LENGTHS = (0, 15, 17, 32)
PATTERNS = ("zero", "canonical-sparse", "nsec-carry", "negative-nsec",
            "noncanonical-billion", "nsec-min", "nsec-max", "sec-min",
            "sec-max", "all-ones")
SHORT_NAMES = {values.COMPARE: "compare", values.ADD_SAFE: "add-safe",
               arithmetic.ADD: "add", arithmetic.SUB: "sub"}


def _word(number):
    return (number & ((1 << 64) - 1)).to_bytes(8, "little")


def _payload(pattern, delta):
    data = bytearray(64)
    active = delta + 16
    data[active:] = bytes([0xD3]) * (64 - active)
    if pattern == "canonical-sparse":
        data[:active] = bytes((3 + 11 * index) & 15 for index in range(active))
        for start in (8, delta + 8):
            data[start + 4:start + 8] = bytes(4)
    elif pattern == "nsec-carry":
        data[:8] = _word(1)
        data[8:16] = _word(999_999_871 if delta == 1 else 999_999_999)
        if delta == 7:
            data[15:23] = _word(999_999_744)
        elif delta == 8:
            data[16:24] = _word(999_999_999)
        elif delta == 15:
            data[16] = 2
            data[23:31] = _word(999_999_999)
    elif pattern in ("negative-nsec", "noncanonical-billion", "nsec-min", "nsec-max"):
        number = {"negative-nsec": -1, "noncanonical-billion": 1_000_000_000,
                  "nsec-min": -(1 << 63), "nsec-max": (1 << 63) - 1}[pattern]
        data[8:16] = _word(number)
    elif pattern in ("sec-min", "sec-max"):
        data[:8] = _word(-(1 << 63) if pattern == "sec-min" else (1 << 63) - 1)
    elif pattern == "all-ones":
        data[:active] = bytes([255]) * active
    elif pattern != "zero":
        raise ValueError("unknown physical pattern")
    return bytes(data)


def _guards(length, salt):
    return bytes((salt + 29 * index) & 255 for index in range(length))


def make_case(label, entry, payload, delta, reverse, base_alignment,
              lengths=None, tag=""):
    if len(payload) != 64 or delta not in DELTAS or base_alignment not in BASE_ALIGNMENTS:
        raise ValueError("unsupported case construction")
    if reverse and delta == 0:
        raise ValueError("exact aliases do not have a duplicate reverse orientation")
    left, right = (delta, 0) if reverse else (0, delta)
    lengths = (16, 16, OUTPUT_BYTES[entry]) if lengths is None else tuple(lengths)
    if len(lengths) != 3:
        raise ValueError("three lengths required")
    output_alignment = (base_alignment + 3) % 8
    groups = (
        {"id": "shared-readonly", "mutable": False,
         "base_alignment": base_alignment,
         "prefix": _guards(32 + base_alignment, 0x31),
         "payload": payload, "suffix": _guards(32, 0xC7)},
        {"id": "independent-output", "mutable": True,
         "base_alignment": output_alignment,
         "prefix": _guards(32 + output_alignment, 0x6D),
         "payload": bytes((0xA5 + 37 * index) & 255 for index in range(64)),
         "suffix": _guards(32, 0x19)},
    )
    views = (
        {"group": 0, "offset": left, "length": lengths[0], "access": "read"},
        {"group": 0, "offset": right, "length": lengths[1], "access": "read"},
        {"group": 1, "offset": 8, "length": lengths[2], "access": "write"},
    )
    return {"schema": SCHEMA, "id": label, "entry": entry,
            "family": "values" if entry in (values.COMPARE, values.ADD_SAFE) else "arithmetic",
            "tag": tag, "nominal_delta": right - left, "groups": groups, "views": views}


def selected_cases():
    for entry in ENTRIES:
        name = SHORT_NAMES[entry]
        for delta in DELTAS:
            for reverse in ((False,) if delta == 0 else (False, True)):
                direction = "reverse" if reverse else "forward"
                for alignment in BASE_ALIGNMENTS:
                    stem = f"{name}-delta{delta}-{direction}-base{alignment}"
                    for pattern in PATTERNS:
                        yield make_case(stem + "-" + pattern, entry, _payload(pattern, delta),
                                        delta, reverse, alignment, tag=pattern)
                    for argument in range(3):
                        for length in BAD_LENGTHS:
                            lengths = [16, 16, OUTPUT_BYTES[entry]]
                            lengths[argument] = length
                            yield make_case(f"{stem}-shape{argument}-{length}", entry,
                                            _payload("nsec-max", delta), delta,
                                            reverse, alignment, lengths, tag="shape")
    minimum, maximum, billion = -(1 << 63), (1 << 63) - 1, 1_000_000_000
    # At delta=8 the middle word is literally lhs.nsec and rhs.sec.
    # Three authored words therefore determine both inputs without conflict.
    anchors = (
        ("maximum-second-plus-one-ns", (maximum, 0, 1)),
        ("add-normalization-high", (maximum, 0, billion)),
        ("add-normalization-low", (minimum, 0, -1)),
        ("sub-normalization-high", (maximum, 0, -billion)),
        ("sub-normalization-low", (minimum, 0, 1)),
        ("sub-field-seconds", (minimum, 1, 0)),
        ("sub-field-nanoseconds", (minimum, minimum, 1)),
        ("full-word-cancellation", (minimum, maximum, minimum)),
        ("data-minus-errno", (-22, 0, 0)),
    )
    for tag, words in anchors:
        payload = b"".join(_word(number) for number in words) + bytes([0xD3]) * 40
        for entry in ENTRIES:
            for reverse in (False, True):
                for alignment in BASE_ALIGNMENTS:
                    label = f"{SHORT_NAMES[entry]}-anchor-{tag}-reverse{int(reverse)}-base{alignment}"
                    yield make_case(label, entry, payload, 8, reverse, alignment, tag=tag)


def corpus_summary():
    from linux_time64_readonly_alias_reference import expected, geometry
    seen = set()
    exports = {entry: {"vectors": 0, "successes": 0, "EINVAL": 0, "EOVERFLOW": 0,
                       "full_shape_exact_alias": 0, "full_shape_partial_alias": 0}
               for entry in ENTRIES}
    for case in selected_cases():
        if case["id"] in seen:
            raise ValueError("duplicate case id")
        seen.add(case["id"])
        outcome = expected(case)
        row = exports[case["entry"]]
        row["vectors"] += 1
        result = outcome["return_u64"]
        if result == 0:
            row["successes"] += 1
        elif result == values.EINVAL:
            row["EINVAL"] += 1
        elif result == arithmetic.EOVERFLOW:
            row["EOVERFLOW"] += 1
        else:
            raise ValueError("unexpected model return")
        if tuple(view["length"] for view in case["views"]) == (16, 16, OUTPUT_BYTES[case["entry"]]):
            info = geometry(case)
            row["full_shape_exact_alias" if info["same_logical_view"] else
                "full_shape_partial_alias"] += 1
    return {"scope": "physical buffers plus independent integer models only",
            "vectors": len(seen), "exports": exports,
            "base_alignments": list(BASE_ALIGNMENTS), "deltas": list(DELTAS),
            "native_executions": 0, "ctypes_loads": 0}
