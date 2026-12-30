#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent resident UCS-2 cases and physical-readonly-alias specifications.

No author, source evaluator, native harness or C reference is imported here.
An alias specification describes one physical root; the native harness must
separately observe that physical relationship and preserve each view length.
"""
from __future__ import annotations
import struct
from functools import lru_cache

if not __debug__:
    raise SystemExit("Independent UCS-2 oracle requires assertions")

MASK64 = (1 << 64) - 1
MAX_VIEW = (1 << 63) - 1
BAD_SHAPE = (-256) & MASK64
STRNLEN = "native_linux_ucs2_strnlen_v1"
STRLEN = "native_linux_ucs2_strlen_v1"
STRSIZE = "native_linux_ucs2_strsize_v1"
UTF8SIZE = "native_linux_ucs2_utf8size_v1"
AS_UTF8 = "native_linux_ucs2_as_utf8_v1"
STRNCMP = "native_linux_ucs2_strncmp_v1"
EXPORTS = (STRNLEN, STRLEN, STRSIZE, UTF8SIZE, AS_UTF8, STRNCMP)


def unit_bytes(values):
    return b"".join(struct.pack("<H", value) for value in values)


def _u64(value):
    assert type(value) is int and 0 <= value <= MASK64
    return value


def expected(case):
    """Predict complete roots and original-C admission, without executing C.

    original_entries says whether aligned projections can safely enter the
    unbounded original C operation. It does not describe C read order/count.
    """
    export = case["export"]
    assert export in EXPORTS
    first, second = (bytes.fromhex(case[name + "_hex"]) for name in ("first", "second"))
    assert first.hex() == case["first_hex"] and second.hex() == case["second_hex"]
    a, b = (case[name + "_offset"] for name in ("first", "second"))
    assert type(a) is int and 0 <= a <= len(first)
    assert type(b) is int and 0 <= b <= len(second)
    n, m = (_u64(case[name + "_length"]) for name in ("first", "second"))
    maximum = _u64(case["raw_count" if export == STRNCMP else "raw_maxlength"])
    result = dict(return_code=BAD_SHAPE, first_after_hex=first.hex(),
                  second_after_hex=second.hex(), original_entries=0, ordered_stores=[])
    result["pairs_inspected" if export == STRNCMP else "units_scanned"] = 0
    if export not in (AS_UTF8, STRNCMP):
        assert second == b"" and b == m == 0
    if export in (STRLEN, UTF8SIZE):
        assert maximum == 0
    if n > MAX_VIEW or n & 1:
        return result
    if export == STRNCMP and (m > MAX_VIEW or m & 1):
        return result
    if export == AS_UTF8 and (m > MAX_VIEW or maximum > m):
        return result
    assert n <= len(first) - a, "An admitted source view must be resident"
    if export in (AS_UTF8, STRNCMP):
        assert m <= len(second) - b, "An admitted second view must be resident"
    units = tuple(int.from_bytes(first[i:i + 2], "little") for i in range(a, a + n, 2))
    if export == STRNCMP:
        right = tuple(int.from_bytes(second[i:i + 2], "little") for i in range(b, b + m, 2))
        available = min(maximum, len(units), len(right))
        for index, (left_value, right_value) in enumerate(zip(units[:available], right[:available])):
            result["pairs_inspected"] = index + 1
            if left_value != right_value or left_value == 0:
                result.update(return_code=((left_value > right_value) - (left_value < right_value)) & MASK64,
                              original_entries=1)
                return result
        if maximum <= available:
            result.update(return_code=0, original_entries=1)
        return result
    limit = maximum // 2 if export == STRSIZE else maximum
    if export in (STRLEN, UTF8SIZE):
        limit = MASK64
    available = min(limit, len(units))
    selected = units[:available]
    if 0 in selected:
        count = selected.index(0)
        result["units_scanned"] = count + 1
    else:
        count = available
        result["units_scanned"] = count
        if limit > len(units):
            return result
    result["original_entries"] = 1
    if export in (STRNLEN, STRLEN):
        result["return_code"] = count
    elif export == STRSIZE:
        result["return_code"] = 2 * count
    elif export == UTF8SIZE:
        result["return_code"] = sum(len(chr(value).encode("utf-8", "surrogatepass"))
                                    for value in units[:count])
    else:
        output = bytearray(second)
        pieces, used, index = [], 0, 0
        while used < maximum and index < count:
            piece = chr(units[index]).encode("utf-8", "surrogatepass")
            if len(piece) > maximum - used:
                break
            pieces.append(piece)
            used += len(piece)
            index = (index + 1) & ((1 << 32) - 1)
        payload = b"".join(pieces) + (b"\0" if used < maximum else b"")
        for offset, value in enumerate(payload):
            position = b + offset
            result["ordered_stores"].append(dict(root="second", offset=offset,
                allocation_offset=position, before=output[position], after=value))
            output[position] = value
        result.update(return_code=used, second_after_hex=bytes(output).hex())
    return result


def _case(name, export, first, second=b"", maximum=0, *, a=0, b=0, n=None, m=None):
    result = dict(id="independent/" + name, family="independent-resident-domain", export=export,
                  first_hex=first.hex(), second_hex=second.hex(), first_offset=a, second_offset=b,
                  first_length=len(first) - a if n is None else n,
                  second_length=len(second) - b if m is None else m)
    result["raw_count" if export == STRNCMP else "raw_maxlength"] = maximum
    return result


@lru_cache(maxsize=1)
def extra_cases():
    """All nonzero unsigned16 values in resident roots; seven native-call cases."""
    body = unit_bytes(range(1, 65536)) + b"\0\0"
    first = b"\x31\x42\x53" + body + b"\x91\xc2\xd3"
    rows = []
    for export, maximum in ((STRNLEN, MASK64), (STRLEN, 0), (STRSIZE, MASK64), (UTF8SIZE, 0)):
        rows.append(_case("all-nonzero-units/" + export, export, first, maximum=maximum,
                          a=3, n=len(body)))
    emitted = 127 + 1920 * 2 + 63488 * 3
    capacity = emitted + 1
    second = b"\x98" * 5 + b"\xa7" * (capacity + 7) + b"\x19\x28"
    rows.append(_case("all-nonzero-units/as_utf8", AS_UTF8, first, second, capacity,
                      a=3, b=5, n=len(body), m=capacity + 7))
    changed = body[:-4] + unit_bytes([65534, 0])
    other = b"\x81" * 5 + changed + b"\xe1\xf2\x83"
    rows.append(_case("all-nonzero-units/compare-positive", STRNCMP, first, other, MASK64,
                      a=3, b=5, n=len(body), m=len(changed)))
    rows.append(_case("all-nonzero-units/compare-negative", STRNCMP, other, first, MASK64,
                      a=5, b=3, n=len(changed), m=len(body)))
    assert len(rows) == 7 and len({row["id"] for row in rows}) == 7
    return tuple(rows)


def alias_case(spec):
    result = _case("alias/" + spec["name"], STRNCMP,
        bytes.fromhex(spec["backend_hex"]), bytes.fromhex(spec["backend_hex"]),
        int(spec["count_decimal"]), a=spec["first_offset"], b=spec["second_offset"],
        n=int(spec["first_length_decimal"]), m=int(spec["second_length_decimal"]))
    result["family"] = "independent-readonly-physical-alias"
    return result


@lru_cache(maxsize=1)
def extra_alias_specs():
    """Known-result alias geometry, including different logical view limits."""
    rows = []

    def add(name, backend, a, n, b, m, count, answer, pairs, basis):
        rows.append(dict(name=name, backend_hex=backend.hex(), first_offset=a,
                         first_length_decimal=str(n), second_offset=b,
                         second_length_decimal=str(m), count_decimal=str(count),
                         return_decimal=str(answer & MASK64), pairs_decimal=str(pairs), basis=basis))

    counts = (0, 1, 2, 3, (1 << 32) + 2, MASK64)
    for offset in range(8):
        prefix = b"\x9d" * offset
        backend = prefix + unit_bytes([256, 256, 256, 257, 0, 65535]) + b"\x73\x84\x95"
        for count in counts:
            answer, pairs = (-1, 3) if count >= 3 else (0, count)
            add(f"right-overlap-offset{offset}-count{count}", backend, offset, 10, offset + 2, 8,
                count, answer, pairs, "One physical root; the third pair is 256 < 257.")
            add(f"left-overlap-offset{offset}-count{count}", backend, offset + 2, 8, offset, 10,
                count, -answer, pairs, "Reversing the two overlapping views reverses the sign.")
        for count in (3, MASK64):
            answer = 0 if count == 3 else BAD_SHAPE
            for short_left in (False, True):
                n, m = (6, 10) if short_left else (10, 6)
                add(f"same-base-offset{offset}-shortleft{int(short_left)}-count{count}",
                    backend, offset, n, offset, m, count, answer, 3,
                    "The shorter logical view excludes the physically resident fourth unit.")
        zero_backend = prefix + unit_bytes([0, 65535, 256]) + b"\x71\x82"
        add(f"same-base-zero-offset{offset}", zero_backend, offset, 2, offset, 6,
            MASK64, 0, 1, "The common first zero stops before the unequal view ends.")
        odd_backend = prefix + b"\0\1\0\0\0" + b"\x61\x72"
        for count in (0, 1, MASK64):
            answer, pairs = (1, 1) if count else (0, 0)
            add(f"byte-overlap-positive-offset{offset}-count{count}", odd_backend,
                offset, 4, offset + 1, 4, count, answer, pairs,
                "Offset parity differs: HIA shares bytes; original C uses aligned projections.")
            add(f"byte-overlap-negative-offset{offset}-count{count}", odd_backend,
                offset + 1, 4, offset, 4, count, -answer, pairs,
                "The same byte-overlap decoded in reverse has negative sign when count is nonzero.")
    for bit in range(32, 64):
        add(f"byte-overlap-full-count-bit{bit}", b"\0\1\0\0\0", 0, 4, 1, 4,
            1 << bit, 1, 1, "Every high count bit is retained; low32 truncation would return zero.")
    for count in (0, MASK64):
        add(f"odd-shape-before-count-{count}", b"\0\0\0", 0, 1, 0, 2,
            count, BAD_SHAPE, 0, "Both metadata shapes are checked before count-zero success.")
        add(f"oversized-shape-before-count-{count}", b"", 0, 1 << 63, 0, 0,
            count, BAD_SHAPE, 0, "Oversized metadata is refused before access; no huge residency is claimed.")
    assert len(rows) == 220 and len({row["name"] for row in rows}) == 220
    for spec in rows:
        result = expected(alias_case(spec))
        assert result["return_code"] == int(spec["return_decimal"])
        assert result["pairs_inspected"] == int(spec["pairs_decimal"])
    return tuple(rows)
