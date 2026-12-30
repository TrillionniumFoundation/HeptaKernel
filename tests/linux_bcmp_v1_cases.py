#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-prefix models and allocated-view cases for generic bcmp."""
from __future__ import annotations
MASK = (1 << 64) - 1
MAX_EXTENT = (1 << 63) - 1
BAD = (-256) & MASK
EXPORT = "native_linux_bcmp_v1"


def disjoint(name, left, right, count):
    return dict(id=name, roots_hex=[left.hex(), right.hex()],
                views=[dict(root=0, offset=0, length=len(left)),
                       dict(root=1, offset=0, length=len(right))], count=count)


def shared(name, backing, first, second, count):
    return dict(id=name, roots_hex=[backing.hex()],
                views=[dict(root=0, offset=at, length=len(backing)-at)
                       for at in (first, second)], count=count)


def model(case):
    roots = [bytes.fromhex(raw) for raw in case["roots_hex"]]
    assert len(case["views"]) == 2 and type(case["count"]) is int
    assert 0 <= case["count"] <= MASK
    values = []
    for view in case["views"]:
        assert set(view) == {"root", "offset", "length"}
        assert all(type(value) is int for value in view.values())
        assert 0 <= view["root"] < len(roots)
        root = roots[view["root"]]
        assert 0 <= view["offset"] <= len(root)
        assert 0 <= view["length"] <= len(root) - view["offset"]
        if view["length"] > MAX_EXTENT or case["count"] > view["length"]:
            return BAD
        values.append(root[view["offset"]:view["offset"] + case["count"]])
    differences = (a-b for a, b in zip(*values, strict=True) if a != b)
    return next(differences, 0) & MASK


def cases():
    # Complete unsigned-byte difference domain, including equality.
    for left in range(256):
        for right in range(256):
            yield disjoint(f"byte-pair/{left}/{right}", bytes([left]), bytes([right]), 1)
    for length in (0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 255, 256, 4095, 4096, 65536):
        left = bytes((index * 17 + 39) & 255 for index in range(length))
        variants = [("equal", left)]
        for at in sorted({0, length//2, length-1} & set(range(length))):
            changed = bytearray(left); changed[at] ^= 0xA5
            variants.append((f"difference-{at}", bytes(changed)))
        for label, right in variants:
            for count in sorted({0, length//2, max(0, length-1), length, length+1}):
                yield disjoint(f"long/{length}/{label}/{count}", left, right, count)
    counts = (0, 1, 2, 7, 8, 15, 16, (1 << 32)-1, 1 << 32,
              (1 << 32)+1, MAX_EXTENT, 1 << 63, MASK)
    for left_size in (0, 1, 2, 7, 8, 16):
        for right_size in (0, 1, 2, 7, 8, 16):
            for count in counts:
                yield disjoint(f"extent/{left_size}/{right_size}/{count}",
                               b"\x80"*left_size, b"\x7f"*right_size, count)
    for backing_kind, backing in (("varied", bytes(range(64))), ("same", b"a"*64)):
        for first in (0, 1, 2, 7, 8, 16, 32, 64):
            for second in (0, 1, 2, 7, 8, 16, 32, 64):
                available = 64-max(first, second)
                for count in sorted({0, min(1, available), available, available+1}):
                    yield shared(f"alias/{backing_kind}/{first}/{second}/{count}",
                                 backing, first, second, count)


def persistent_cases():
    left, right = bytearray(b"a"*64), bytearray(b"a"*64)
    states = []
    for index, (role, at, value, count) in enumerate((
        (0, 0, 97, 64), (0, 0, 255, 64), (1, 0, 255, 64),
        (0, 63, 0, 63), (0, 63, 0, 64), (1, 63, 0, 64),
        (1, 1, 128, (1 << 32)+1), (1, 1, 128, 64),
        (0, 1, 128, 64), (0, 0, 255, 0))):
        (left, right)[role][at] = value
        row = disjoint(f"retained/{index}", bytes(left), bytes(right), count)
        row["caller_update"] = dict(root=role, offset=at, value=value)
        states.append(row)
    return states


def protected_cases():
    for length in (0, 1, 2, 7, 8, 16, 63, 64, 255, 4096):
        left = bytes((index * 19 + 11) & 255 for index in range(length))
        variants = [("equal", left)]
        if length:
            wrong = bytearray(left); wrong[-1] ^= 0xFF
            variants.append(("last-difference", bytes(wrong)))
        for name, right in variants:
            for count in sorted({0, max(0, length-1), length, length+1}):
                yield disjoint(f"protected/{length}/{name}/{count}", left, right, count)
    for first, second in ((0, 0), (0, 1), (1, 0), (7, 8), (8, 7)):
        for count in (0, 64-max(first, second), 65-max(first, second)):
            yield shared(f"protected/alias/{first}/{second}/{count}", bytes(range(64)), first, second, count)


def raw_pointer_cases():
    for left, right in ((0, 0), (MAX_EXTENT, 0), (0, MAX_EXTENT),
                        (1 << 63, 0), (0, 1 << 63), (MASK, MASK)):
        for count in (0, 1, 1 << 32, MASK):
            expected = 0 if left <= MAX_EXTENT and right <= MAX_EXTENT and count == 0 else BAD
            yield dict(id=f"raw/{left}/{right}/{count}", left_length=left,
                       right_length=right, count=count, expected=expected)


def variants(source):
    changes = (
        ("ignored-first-byte", '  initial:u64 = const() {"value":0}',
         '  initial:u64 = const() {"value":1}', disjoint("wrong/first", b"a", b"b", 1)),
        ("inverted-byte-equality", "  same:bool = compare.eq(left_byte,right_byte)",
         "  same:bool = compare.ne(left_byte,right_byte)", disjoint("wrong/equality", b"ab", b"ac", 2)),
        ("truncated-count", '  result:u64 = call(left,right,count) {"function":"native_linux_memcmp_v1"}',
         '  narrow:u32 = int.cast(count) {"mode":"wrap"}\n  widened:u64 = int.cast(narrow) {"mode":"wrap"}\n  result:u64 = call(left,right,widened) {"function":"native_linux_memcmp_v1"}',
         disjoint("wrong/count", b"a", b"a", (1 << 32)+1)),
        ("right-extent-ignored", "  right_count_ok:bool = compare.le(count,right_length)",
         "  right_count_ok:bool = compare.le(count,left_length)", disjoint("wrong/extent", b"a", b"b", 2)),
    )
    for name, before, after, witness in changes:
        if name == "right-extent-ignored":
            # Both actual allocations are accessible; only the right declared prefix is short.
            witness = disjoint("wrong/extent", b"ab", b"cd", 2)
            witness["views"][1]["length"] = 1
        assert source.count(before) == 1
        yield name, source.replace(before, after), witness


def incorrect_result(name):
    return {"ignored-first-byte":0, "inverted-byte-equality":0,
            "truncated-count":0, "right-extent-ignored":(-2) & MASK}[name]
