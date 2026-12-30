#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-integer specification and complete-root cases for bitmap_weight_from."""
from __future__ import annotations
from copy import deepcopy

MASK = (1 << 64)-1
U32 = (1 << 32)-1
BAD = (-22) & MASK
EXPORT = "native_linux_bitmap_weight_from64_v1"


def case(name, data, start, end, *, offset=0, length=None):
    data = bytes(data)
    return dict(id=name, start=start, end=end, roots_hex=[data.hex()],
                views=[dict(root=0, offset=offset, length=len(data)-offset if length is None else length)])


def admitted(length, start, end):
    first, last = start & U32, end & U32
    return (length <= 4096 and (first >= last or
            (last <= 32768 and ((last+63)//64)*8 <= length)))


def model(row, *, raw_start=False, raw_end=False, empty_zero=False,
          ignore_start=False, count_padding=False, boolean_weight=False):
    assert all(type(row[k]) is int and 0 <= row[k] <= MASK for k in ("start", "end"))
    roots = [bytes.fromhex(x) for x in row["roots_hex"]]
    assert len(roots) == len(row["views"]) == 1
    view = row["views"][0]
    assert set(view) == {"root", "offset", "length"} and view["root"] == 0
    assert all(type(value) is int for value in view.values())
    assert 0 <= view["offset"] <= len(roots[0])
    assert 0 <= view["length"] <= len(roots[0])-view["offset"]
    first = row["start"] if raw_start else row["start"] & U32
    last = row["end"] if raw_end else row["end"] & U32
    accepted = False
    stage = "capture-refusal"
    value = BAD
    if view["length"] <= 4096:
        if first >= last:
            accepted, stage, value = True, "empty", 0 if empty_zero else last
        elif last > 32768:
            stage = "count-refusal"
        elif ((last+63)//64)*8 > view["length"]:
            stage = "extent-refusal"
        else:
            accepted, stage = True, "counted"
            payload = roots[0][view["offset"]:view["offset"]+view["length"]]
            bits = int.from_bytes(payload, "little")
            lower = 0 if ignore_start else first
            upper = ((last+63)//64)*64 if count_padding else last
            value = ((bits >> lower) & ((1 << (upper-lower))-1)).bit_count()
            if boolean_weight:
                value = int(value != 0)
    return dict(return_u64=value, admitted=accepted, stage=stage,
                roots_after_hex=list(row["roots_hex"]), original_c_admitted=accepted)


def cases():
    for byte in range(256):
        for first in range(9):
            for last in range(9):
                yield case(f"byte-domain/{byte}/{first}/{last}", bytes([byte])+bytes(7), first, last)
    for end in range(1, 130):
        for start in sorted({0, 1, end//2, max(0, end-1), end, end+1}):
            for tag, data in (("zero", bytes(24)), ("ones", b"\xFF"*24),
                              ("alternating", b"\xA5"*24), ("padding", (1 << end).to_bytes(24, "little"))):
                yield case(f"word-boundary/{end}/{start}/{tag}", data, start, end)
    for bit in range(130):
        data = (1 << bit).to_bytes(24, "little")
        for index, (start, end) in enumerate(((0, bit), (0, bit+1), (bit, bit+1), (bit+1, 130))):
            yield case(f"single-bit/{bit}/{index}/{start}/{end}", data, start, end)
    for offset in range(8):
        for length in (0, 1, 7, 8, 9, 15, 16, 17, 24):
            for start, end in ((0, 1), (1, 8), (7, 9), (63, 65), (64, 65), (64, 64), (128, 129)):
                yield case(f"extent/{offset}/{length}/{start}/{end}", b"p"*offset+b"\xA7"*24+b"tail",
                           start, end, offset=offset, length=length)
    carriers = (0, 1, 63, 64, 65, 32767, 32768, 32769, 1 << 31, U32)
    for high in (0, 1 << 32, 1 << 63, MASK ^ U32):
        for start in carriers:
            for end in carriers:
                yield case(f"carriers/{high}/{start}/{end}", b"\x96"*4096, high|start, high|end)
    for start, end in ((0, 32768), (32767, 32768), (64, 32768), (1, 32767),
                       (U32, U32), (U32, 32769), (32769, 32769), (0, 0)):
        for length in (0, 4095, 4096, 4097):
            yield case(f"maximum/{start}/{end}/{length}", b"\xFF"*length, start, end)


def protected_cases():
    for end in (0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128, 129, 32767, 32768):
        required = ((end+63)//64)*8
        for start in sorted({0, max(0, end-1), end}):
            for short in (False, True):
                length = max(0, required-int(short))
                yield case(f"protected/{start}/{end}/{short}", b"\xD3"*length, start, end)


def persistent_cases():
    data = bytearray(b"\xA5"*40)
    steps = ((0, 129, 24, 0), (7, 9, 24, 1), (64, 128, 24, 17),
             (U32, U32, 0, 39), (0, 65, 8, 9), ((1 << 32)+8, (1 << 32)+65, 24, 8),
             (0, 32769, 24, 0), (63, 65, 24, 16), (129, 128, 0, 31), (0, 192, 24, 23))
    for index, (start, end, length, changed) in enumerate(steps):
        data[changed] ^= (index*19+1) & 255
        row = case(f"retained/{index}", data, start, end, length=length)
        row["caller_updates"] = [dict(root=0, offset=changed, value=data[changed])]
        row["sequence"] = "same-readonly-owner"
        yield row


def raw_pointer_cases():
    carriers = (0, 1, 32768, 32769, U32, 1 << 32, (1 << 32)+1, MASK)
    for length in (0, 4096, 4097, MASK):
        for start in carriers:
            for end in carriers:
                first, last = start & U32, end & U32
                if length <= 4096 and first < last and last <= 32768 and ((last+63)//64)*8 <= length:
                    continue
                result = last if length <= 4096 and first >= last else BAD
                yield dict(id=f"raw-null/{length}/{start}/{end}", length=length,
                           start=start, end=end, expected_return=result)


def variants(source):
    items = (
        ("empty-returns-zero", "  branch empty finished(end) extent(normal_map,first,end,normal_length)",
         '  empty_wrong:u64 = const() {"value":0}\n  branch empty finished(empty_wrong) extent(normal_map,first,end,normal_length)',
         case("wrong/empty-returns-zero", b"", U32, U32)),
        ("ignores-start", "  branch enough count_bit(word_map,word_start,word_end,zero) refused()",
         "  branch enough count_bit(word_map,zero,word_end,zero) refused()",
         case("wrong/ignores-start", b"\xFF"*8, 4, 8)),
        ("counts-padding", "  branch enough count_bit(word_map,word_start,word_end,zero) refused()",
         '  padded_end:u64 = int.shl.checked(words,word_shift)\n  branch enough count_bit(word_map,word_start,padded_end,zero) refused()',
         case("wrong/counts-padding", b"\xFF"*8, 1, 3)),
        ("raw-start", "  first:u64 = bit.and(normal_raw_start,u32_mask)",
         '  first:u64 = int.cast(normal_raw_start) {"mode":"wrap"}',
         case("wrong/raw-start", b"\xFF"*8, (1 << 32)+1, 8)),
        ("raw-end", "  end:u64 = bit.and(normal_raw_end,u32_mask)",
         '  end:u64 = int.cast(normal_raw_end) {"mode":"wrap"}',
         case("wrong/raw-end", b"\xFF"*8, 1, (1 << 32)+8)),
        ("returns-boolean", "  branch more count_bit(bit_map,next_index,bit_end,next_sum) finished(next_sum)",
         '  branch more count_bit(bit_map,next_index,bit_end,next_sum) boolean_finish(next_sum)\nblock boolean_finish(boolean_total:u64)\n  boolean_zero:u64 = const() {"value":0}\n  boolean_one:u64 = const() {"value":1}\n  boolean_nonzero:bool = compare.gt(boolean_total,boolean_zero)\n  branch boolean_nonzero finished(boolean_one) finished(boolean_zero)',
         case("wrong/returns-boolean", b"\xFF"*8, 1, 8)),
    )
    for name, before, after, witness in items:
        assert source.count(before) == 1, name
        yield name, source.replace(before, after), witness


def incorrect_outcome(name, witness):
    flags = {"empty-returns-zero": "empty_zero", "ignores-start": "ignore_start",
             "counts-padding": "count_padding", "raw-start": "raw_start",
             "raw-end": "raw_end", "returns-boolean": "boolean_weight"}
    return model(deepcopy(witness), **{flags[name]: True})
