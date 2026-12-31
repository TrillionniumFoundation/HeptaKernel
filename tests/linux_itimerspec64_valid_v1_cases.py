#!/usr/bin/env python3
"""Finite, ordered source fixtures for exact32 Linux itimerspec64 normal validity.

Prepared source only. A future runner must preserve complete physical owners,
genuine C bools, full HIA u64 values and each side's independent retained bytes.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import struct

U64 = (1 << 64) - 1
SIGN = 1 << 63
S64_MAX = SIGN - 1
NSEC_PER_SEC = 1_000_000_000
EINVAL = (-22) & U64
ENTRY = "native_linux_itimerspec64_valid_v1"
EXPORTS = {"valid": ENTRY}
FIELD_NAMES = ("interval_seconds", "interval_nanoseconds", "value_seconds", "value_nanoseconds")
SOURCE = "src/linux_itimerspec64_valid_v1.hepta"


def _u64(value, label):
    if type(value) is not int or not 0 <= value <= U64:
        raise ValueError(label + " must be an actual u64 integer")
    return value


def _small(value, label, maximum=65536):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(label + " is outside the resident fixture bound")
    return value


def words(values):
    if len(values) != 4 or any(type(value) is not int or not -SIGN <= value <= U64 for value in values):
        raise ValueError("four signed64 or raw-u64 words required")
    return struct.pack("<QQQQ", *(value & U64 for value in values))


def case(label, interval_seconds=0, interval_nanoseconds=0, value_seconds=0, value_nanoseconds=0,
         *, view_length=32, offset=0, tail=0, fill=0xA7):
    _small(view_length, "view_length")
    _small(offset, "offset", 64)
    _small(tail, "tail", 64)
    _small(fill, "fill", 255)
    if type(label) is not str or not label:
        raise ValueError("nonempty label required")
    encoded = words((interval_seconds, interval_nanoseconds, value_seconds, value_nanoseconds))
    owner = bytearray([fill] * (offset + view_length + tail))
    count = min(32, view_length)
    owner[offset:offset + count] = encoded[:count]
    return {"id": label, "entry": ENTRY, "roots_hex": [owner.hex()],
            "views": [{"root": 0, "offset": offset, "length": view_length}]}


def admission(length):
    _u64(length, "capture length")
    return {"admitted": length == 32, "required_bytes": 32,
            "return_u64": None if length == 32 else EINVAL}


def _shape(row, roots_override=None):
    if row.get("entry") != ENTRY or row.get("null_pointer") is True:
        raise ValueError("resident fixture requires the one valid entry and a real owner")
    roots = row["roots_hex"] if roots_override is None else roots_override
    if type(roots) is not list or len(roots) != 1 or type(roots[0]) is not str:
        raise ValueError("exactly one complete physical owner required")
    owner = bytes.fromhex(roots[0])
    if owner.hex() != roots[0]:
        raise ValueError("owner hex must be canonical lowercase")
    views = row["views"]
    if type(views) is not list or len(views) != 1 or type(views[0]) is not dict:
        raise ValueError("exactly one readonly captured view required")
    view = views[0]
    if set(view) != {"root", "offset", "length"} or type(view["root"]) is not int or view["root"] != 0:
        raise ValueError("view must name physical root zero")
    offset = _u64(view["offset"], "view offset")
    length = _u64(view["length"], "view length")
    if offset > len(owner) or length > len(owner) - offset:
        raise ValueError("resident view escapes its captured physical owner")
    return owner, offset, length, list(roots)


def _valid_signed(values):
    # Independent of HIA's unsigned byte-reader/comparison formulation.
    isec, ins, vsec, vns = values
    return isec >= 0 and 0 <= ins < NSEC_PER_SEC and vsec >= 0 and 0 <= vns < NSEC_PER_SEC


def model(row, *, variant=None, before_roots_hex=None):
    owner, offset, length, roots = _shape(row, before_roots_hex)
    correct_admitted = admission(length)["admitted"]
    c_value = _valid_signed(struct.unpack_from("<qqqq", owner, offset)) if correct_admitted else None
    admitted = length >= 32 if variant == "accepts-oversize" else correct_admitted
    if not admitted:
        result = EINVAL
    else:
        values = list(struct.unpack_from("<qqqq", owner, offset))
        if variant in IGNORE_FIELDS:
            values[IGNORE_FIELDS[variant]] = 0
        if variant == "nanoseconds-low32":
            values[1] &= 0xFFFFFFFF
            values[3] &= 0xFFFFFFFF
        if variant == "nanoseconds-inclusive":
            good = values[0] >= 0 and 0 <= values[1] <= NSEC_PER_SEC and values[2] >= 0 and 0 <= values[3] <= NSEC_PER_SEC
        elif variant in ("uses-strict-seconds", "uses-settod-seconds"):
            limit = 9_223_372_036 if variant == "uses-strict-seconds" else 8_277_292_036
            good = 0 <= values[0] < limit and 0 <= values[1] < NSEC_PER_SEC and 0 <= values[2] < limit and 0 <= values[3] < NSEC_PER_SEC
        else:
            good = _valid_signed(values)
        result = int(good)
        if variant == "true-returns-zero" and good:
            result = 0
        elif variant == "false-returns-true" and not good:
            result = 1
        elif variant == "true-returns-wide" and good:
            result = 4_294_967_297
    if variant is not None and variant not in VARIANT_NAMES:
        raise ValueError("unknown incorrect implementation")
    return {"return_u64": result, "admitted": correct_admitted,
            "original_c_admitted": correct_admitted, "original_c_return": c_value,
            "roots_after_hex": roots}


def raw_result(row):
    if row.get("entry") != ENTRY or row.get("null_pointer") is not True or row.get("no_access") is not True:
        raise ValueError("raw fixture must explicitly describe NULL/no-access")
    if row.get("roots_hex") != [] or row.get("views") != [] or len(row.get("lengths", [])) != 1:
        raise ValueError("raw NULL fixture must have no allocated owner or view")
    length = _u64(row["lengths"][0], "raw capture length")
    if length == 32:
        raise ValueError("full-length NULL is outside the captured-view contract")
    return {"return_u64": EINVAL, "admitted": False, "original_c_admitted": False,
            "original_c_return": None, "roots_after_hex": []}


def cases():
    """Deterministic ordinary rows, including full four-field interactions."""
    seconds = (-SIGN, -1, 0, 1, 1 << 32, 9_223_372_036, S64_MAX)
    nanos = (-SIGN, -1, 0, 1, NSEC_PER_SEC - 1, NSEC_PER_SEC,
             NSEC_PER_SEC + 1, 1 << 32, (1 << 32) + NSEC_PER_SEC - 1, S64_MAX)
    pairs = tuple((sec, ns) for sec in seconds for ns in nanos)
    for left_index, left in enumerate(pairs):
        for right_index, right in enumerate(pairs):
            yield case("pair-%02d-%02d" % (left_index, right_index), *left, *right)
    for field in range(4):
        for bit in range(64):
            for inverted in (False, True):
                values = [0, 0, 0, 0]
                values[field] = (U64 ^ (1 << bit)) if inverted else (1 << bit)
                yield case("bit-%d-%02d-%d" % (field, bit, inverted), *values)
    for position in (0, 7, 8, 15, 16, 23, 24, 31):
        for octet in range(256):
            raw = bytearray(32)
            raw[position] = octet
            values = struct.unpack("<QQQQ", raw)
            yield case("byte-%02d-%03d" % (position, octet), *values)
    for offset in range(8):
        for tail in (0, 1, 7, 8, 17):
            yield case("unaligned-%d-tail-%d-valid" % (offset, tail),
                       S64_MAX, NSEC_PER_SEC - 1, S64_MAX, 0, offset=offset, tail=tail)
            yield case("unaligned-%d-tail-%d-invalid" % (offset, tail),
                       0, 0, S64_MAX, -1, offset=offset, tail=tail)
    for length in (*range(32), 33, 34, 39, 40, 63, 64, 65, 255, 256, 4095, 4096, 4097):
        yield case("refused-length-%d" % length, -1, -1, -1, -1,
                   view_length=length, offset=3, tail=5)


def protected_cases():
    """All owner ends may be placed against a guard; maps must be readonly."""
    contents = ((0, 0, 0, 0), (S64_MAX, NSEC_PER_SEC - 1, S64_MAX, NSEC_PER_SEC - 1),
                (-1, 0, 0, 0), (0, 0, 0, -1))
    for index, values in enumerate(contents):
        for length in (0, 1, 7, 8, 15, 16, 23, 24, 31, 32, 33, 40):
            row = case("protected-%d-%d" % (index, length), *values, view_length=length)
            row["protected"] = True
            row["readonly_mapping_required"] = True
            yield row


def raw_pointer_cases():
    lengths = (*range(32), 33, 63, 64, 255, 256, 4095, 4096, 65535,
               (1 << 32) - 1, 1 << 32, (1 << 32) + 32,
               SIGN - 1, SIGN, SIGN + 32, U64 - 1, U64)
    for length in lengths:
        yield {"id": "raw-null-length-%d" % length, "entry": ENTRY,
               "roots_hex": [], "views": [], "lengths": [length],
               "null_pointer": True, "no_access": True}


def persistent_cases():
    """Twelve caller-owned steps; calls never change bytes or retain pointers.

    Every step records complete current HIA fixture bytes. A future native runner
    must apply the same explicit caller updates separately to its actual HIA and
    C owners, preserving each side's previous-after bytes and physical address.
    """
    base = case("retained-00", offset=7, tail=9)
    owner = bytearray.fromhex(base["roots_hex"][0])
    prefix = 7
    actions = (
        (32, ()),
        (32, ((prefix + 8, struct.pack("<Q", NSEC_PER_SEC)),)),
        (32, ((prefix + 8, struct.pack("<Q", NSEC_PER_SEC - 1)),)),
        (32, ((prefix + 16, struct.pack("<Q", U64)),)),
        (32, ((prefix + 16, struct.pack("<Q", S64_MAX)),)),
        (31, ()),
        (32, ()),
        (32, ((0, b"\x10\x20\x30"), (len(owner) - 2, b"\x40\x50"))),
        (32, ((prefix + 24, struct.pack("<Q", U64)),)),
        (32, ((prefix + 24, struct.pack("<Q", NSEC_PER_SEC - 1)),)),
        (32, ((prefix, words((S64_MAX, 0, S64_MAX, 0))),)),
        (32, ((prefix, struct.pack("<Q", SIGN)),)),
    )
    for step, (length, updates) in enumerate(actions):
        encoded = []
        for start, raw in updates:
            owner[start:start + len(raw)] = raw
            encoded.append({"root": 0, "offset": start, "data_hex": raw.hex()})
        row = {"id": "retained-%02d" % step, "entry": ENTRY,
               "roots_hex": [owner.hex()], "views": [{"root": 0, "offset": prefix, "length": length}],
               "retained_group": "itimerspec-readonly-owner",
               "retained_step": step, "caller_updates": encoded}
        yield row


IGNORE_FIELDS = {
    "ignores-interval-seconds": 0, "ignores-interval-nanoseconds": 1,
    "ignores-value-seconds": 2, "ignores-value-nanoseconds": 3,
}
VARIANT_NAMES = (*IGNORE_FIELDS, "nanoseconds-inclusive", "nanoseconds-low32",
                 "uses-strict-seconds", "uses-settod-seconds", "true-returns-zero",
                 "false-returns-true", "true-returns-wide", "accepts-oversize")


def _replace_once(text, before, after):
    if text.count(before) != 1:
        raise ValueError("incorrect-control anchor must occur exactly once: " + before)
    return text.replace(before, after)


def variants(source):
    """Twelve returning changes; all original helpers/blocks remain present."""
    ignored = (
        ("ignores-interval-seconds", 0, "interval_seconds_valid", "interval_seconds_word", "interval_seconds_sign"),
        ("ignores-interval-nanoseconds", 1, "interval_nsec_valid", "interval_nsec_word", "interval_nsec_limit"),
        ("ignores-value-seconds", 2, "value_seconds_valid", "value_seconds_word", "value_seconds_sign"),
        ("ignores-value-nanoseconds", 3, "value_nsec_valid", "value_nsec_word", "value_nsec_limit"),
    )
    for name, index, valid, word, bound in ignored:
        anchor = valid + ":bool = compare.lt(" + word + "," + bound + ")"
        changed = _replace_once(source, anchor, valid + ":bool = compare.eq(" + word + "," + word + ")")
        values = [0, 0, 0, 0]
        values[index] = -1
        yield name, changed, case("wrong-" + name, *values)
    changed = source
    for stem in ("interval_nsec", "value_nsec"):
        changed = _replace_once(changed, stem + "_valid:bool = compare.lt(" + stem + "_word," + stem + "_limit)",
                                stem + "_valid:bool = compare.le(" + stem + "_word," + stem + "_limit)")
    yield "nanoseconds-inclusive", changed, case("wrong-nanoseconds-inclusive", 0, NSEC_PER_SEC, 0, 0)
    changed = source
    for stem in ("interval_nsec", "value_nsec"):
        changed = _replace_once(changed, stem + '_width:u64 = const() {"value":8}',
                                stem + '_width:u64 = const() {"value":4}')
    yield "nanoseconds-low32", changed, case("wrong-nanoseconds-low32", 0, 1 << 32, 0, 0)
    for name, limit in (("uses-strict-seconds", 9_223_372_036), ("uses-settod-seconds", 8_277_292_036)):
        changed = source
        for stem in ("interval_seconds", "value_seconds"):
            changed = _replace_once(changed, stem + '_sign:u64 = const() {"value":9223372036854775808}',
                                    stem + '_sign:u64 = const() {"value":' + str(limit) + "}")
        yield name, changed, case("wrong-" + name, limit, 0, 0, 0)
    changed = _replace_once(source, 'true_word:u64 = const() {"value":1}', 'true_word:u64 = const() {"value":0}')
    yield "true-returns-zero", changed, case("wrong-true-returns-zero")
    changed = _replace_once(source, 'false_word:u64 = const() {"value":0}', 'false_word:u64 = const() {"value":1}')
    yield "false-returns-true", changed, case("wrong-false-returns-true", -1, 0, 0, 0)
    changed = _replace_once(source, 'true_word:u64 = const() {"value":1}', 'true_word:u64 = const() {"value":4294967297}')
    yield "true-returns-wide", changed, case("wrong-true-returns-wide")
    changed = _replace_once(source, "shape_valid:bool = compare.eq(value_length,extent)",
                            "shape_valid:bool = compare.ge(value_length,extent)")
    yield "accepts-oversize", changed, case("wrong-accepts-oversize", view_length=33)


def incorrect_outcome(name, witness):
    return model(witness, variant=name)


def canonical_rows(rows):
    return json.dumps(list(rows), sort_keys=True, separators=(",", ":")).encode("ascii")


def plan(source):
    ordinary = list(cases())
    retained = list(persistent_cases())
    protected = list(protected_cases())
    raw = list(raw_pointer_cases())
    wrong = list(variants(source))
    if tuple(name for name, _, _ in wrong) != VARIANT_NAMES:
        raise ValueError("incorrect implementation inventory differs")
    groups = {"ordinary_correct": ordinary, "retained": retained,
              "protected": protected, "raw": raw,
              "incorrect": [witness for _, _, witness in wrong]}
    identities = {name: {"rows": len(rows), "sha256": hashlib.sha256(canonical_rows(rows)).hexdigest()}
                  for name, rows in groups.items()}
    hia = sum(len(rows) for rows in groups.values())
    c_count = sum(model(row)["original_c_admitted"] for name, rows in groups.items()
                  if name != "raw" for row in rows)
    return {"schema": "heptakernel.linux-itimerspec64-valid-v1.case-plan.v1",
            "status": "MODEL_PLAN_ONLY", "groups": identities,
            "planned_HIA_calls": hia, "planned_original_C_calls": c_count,
            "planned_modules": 1 + len(wrong),
            "planned_HIA_compiler_processes": 3 * (1 + len(wrong)),
            "planned_prelinks": 1 + len(wrong),
            "retained_transitions": max(0, len(retained) - 1),
            "caller_update_assignments": sum(len(row["caller_updates"]) for row in retained),
            "execution_claim": "Counts are a source-derived future plan, not native observations."}
