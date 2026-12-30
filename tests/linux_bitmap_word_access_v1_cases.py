#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bit-vector reference and owned-buffer cases for LE64 bitmap field access."""
from __future__ import annotations
from copy import deepcopy

MASK = (1 << 64)-1
MAX_EXTENT = (1 << 63)-1
BAD = (-22) & MASK
EXPORTS = {
    "read": "native_linux_bitmap_read64_v1",
    "write": "native_linux_bitmap_write64_v1",
    "get8": "native_linux_bitmap_get_value8_64_v1",
    "set8": "native_linux_bitmap_set_value8_64_v1",
}
READS = ("read", "get8")


def case(name, operation, bitmap, start=0, nbits=8, value=0, *, result=None,
         map_offset=0, map_length=None, result_offset=0, result_length=None):
    result = bytes([0xD3])*16 if result is None else bytes(result)
    bitmap = bytes(bitmap)
    return dict(id=name, operation=operation, start=start, nbits=nbits, value=value,
                roots_hex=[bitmap.hex(), result.hex()],
                views=[dict(root=0, offset=map_offset,
                            length=len(bitmap)-map_offset if map_length is None else map_length),
                       dict(root=1, offset=result_offset,
                            length=len(result)-result_offset if result_length is None else result_length)])


def width(row):
    return 8 if row["operation"] in ("get8", "set8") else row["nbits"]


def admitted(map_length, result_length, start, nbits, reading):
    """Only integer metadata is inspected; arithmetic uses mathematical integers."""
    assert all(type(x) is int and 0 <= x <= MASK
               for x in (map_length, result_length, start, nbits))
    if map_length > MAX_EXTENT or (reading and
            (result_length > MAX_EXTENT or result_length < 8)):
        return False
    if not 1 <= nbits <= 64:
        return True
    first_word = start // 64
    last_word = first_word + int(start % 64 + nbits > 64)
    return last_word < map_length // 8


def model(row):
    assert row["operation"] in EXPORTS
    assert all(type(row[k]) is int and 0 <= row[k] <= MASK for k in ("start", "nbits", "value"))
    roots = [bytes.fromhex(raw) for raw in row["roots_hex"]]
    assert len(roots) == len(row["views"]) == 2
    for index, view in enumerate(row["views"]):
        assert set(view) == {"root", "offset", "length"} and view["root"] == index
        assert all(type(v) is int for v in view.values())
        assert 0 <= view["offset"] <= len(roots[index])
        assert 0 <= view["length"] <= len(roots[index])-view["offset"]
    reading = row["operation"] in READS
    count = width(row)
    ok = admitted(row["views"][0]["length"], row["views"][1]["length"],
                  row["start"], count, reading)
    after = [bytearray(x) for x in roots]
    output_value = None
    if ok:
        if not 1 <= count <= 64:
            if reading:
                output_value = 0
        else:
            # Mathematical bit arrays are independent of the HIA byte-loop layout.
            origin = row["views"][0]["offset"]
            whole = int.from_bytes(roots[0][origin:], "little")
            selected = (1 << count)-1
            if reading:
                output_value = (whole >> row["start"]) & selected
            else:
                field_mask = selected << row["start"]
                changed = (whole & ~field_mask) | ((row["value"] & selected) << row["start"])
                after[0][origin:] = changed.to_bytes(len(roots[0])-origin, "little")
        if reading:
            at = row["views"][1]["offset"]
            after[1][at:at+8] = output_value.to_bytes(8, "little")
    return dict(status=0 if ok else BAD, roots_after_hex=[bytes(x).hex() for x in after],
                value=output_value, original_c_admitted=ok)


def cases():
    for value in (0, BAD, MASK, 1 << 63):
        yield case(f"full-u64-result/{value}", "read", value.to_bytes(8, "little"), 0, 64)
    for start in range(64):
        bitmap = bytes((i*29 + start*11 + 7) & 255 for i in range(24))
        for count in range(1, 65):
            yield case(f"read-geometry/{start}/{count}", "read", bitmap, start, count)
            for value in (0, MASK):
                yield case(f"write-geometry/{start}/{count}/{value}", "write", bitmap, start, count, value)
    for start in (*range(8), *range(56, 64)):
        for value in range(256):
            yield case(f"set8-domain/{start}/{value}", "set8", b"\xA5"*24, start, value=value)
    for value in range(256):
        bitmap = (value << 63).to_bytes(24, "little")
        yield case(f"get8-domain/{value}", "get8", bitmap, 63)
    for start in (0, 1, 7, 8, 31, 32, 63, 64, 65, 127, 128, 191):
        for count in (1, 7, 8, 9, 31, 32, 33, 63, 64):
            for value in (1, 1 << 63, 0xAAAAAAAAAAAAAAAA, 0x0123456789ABCDEF):
                yield case(f"patterns/{start}/{count}/{value}", "write", bytes(range(32)), start, count, value)
    for operation in EXPORTS:
        for length in (0, 1, 7, 8, 9, 15, 16, 17, 24):
            for start in (0, 1, 7, 63, 64, 127, (1 << 32)+1, 1 << 63, MASK):
                for count in ((0, 1, 8, 64, 65, 1 << 32, MASK) if operation in ("read", "write") else (8,)):
                    yield case(f"extent/{operation}/{length}/{start}/{count}", operation,
                               b"\x96"*length, start, count, MASK)
    for map_offset in range(8):
        for out_offset in range(8):
            for operation in EXPORTS:
                yield case(f"view/{operation}/{map_offset}/{out_offset}", operation,
                           bytes(range(40)), 61, 11, 0x687, map_offset=map_offset,
                           map_length=16, result=bytes([0xA7])*24, result_offset=out_offset,
                           result_length=8)
    for result_length in range(10):
        for operation in READS:
            yield case(f"output/{operation}/{result_length}", operation, b"\xff"*16,
                       63, 64, result=bytes([0x5D])*16, result_length=result_length)


def protected_cases():
    for operation in EXPORTS:
        for length in (0, 7, 8, 15, 16, 24):
            for start, count in ((0, 0), (0, 1), (0, 64), (63, 1), (63, 2),
                                 (63, 64), (64, 64), (127, 1), (MASK, 65)):
                yield case(f"protected/{operation}/{length}/{start}/{count}", operation,
                           bytes([0xB6])*length, start, count, 0x89ABCDEF01234567,
                           result=bytes([0xD5])*8)
    for length in range(8):
        yield case(f"protected/output/{length}", "read", bytes(range(16)), 63, 64,
                   result=bytes([0xC5])*length)


def persistent_cases():
    states = [bytes(range(32)), bytes([0xD3])*16]
    operations = [
        ("write", 63, 64, MASK, 32, 16), ("read", 63, 64, 0, 32, 16),
        ("set8", 127, 8, 0, 32, 16), ("get8", 127, 8, 0, 32, 16),
        ("write", 63, 2, 3, 15, 16), ("read", 63, 2, 0, 16, 7),
        ("read", 63, 2, 0, 16, 16), ("write", MASK, 0, MASK, 0, 16),
        ("read", MASK, 65, 0, 0, 16), ("write", 60, 8, 0x5A, 32, 16),
        ("get8", 60, 8, 0, 32, 16), ("read", 0, 64, 0, 32, 16),
    ]
    result = []
    for index, (operation, start, count, value, map_length, out_length) in enumerate(operations):
        updates = [dict(root=1, offset=15, value=(0x41+index))] if index in (3, 6, 10) else []
        for change in updates:
            raw = bytearray(states[change["root"]]); raw[change["offset"]] = change["value"]
            states[change["root"]] = bytes(raw)
        row = case(f"retained/{index}", operation, states[0], start, count, value,
                   result=states[1], map_length=map_length, result_length=out_length)
        row["caller_updates"] = updates
        result.append(row)
        states = [bytes.fromhex(x) for x in model(row)["roots_after_hex"]]
    return result


def raw_pointer_cases():
    # Bitmap pointer is null. Every admitted row takes the original no-access
    # width branch; valid-width rows must fail before the null pointer is read.
    for operation in ("read", "write"):
        for map_length in (0, MAX_EXTENT, 1 << 63, MASK):
            for result_length in ((0, 7, 8, MAX_EXTENT, 1 << 63, MASK) if operation == "read" else (0,)):
                for count in (0, 65, 1 << 32, MASK, 1):
                    ok = admitted(map_length, result_length, MASK, count, operation == "read")
                    if ok and 1 <= count <= 64:
                        continue
                    yield dict(id=f"raw/{operation}/{map_length}/{result_length}/{count}",
                               operation=operation, map_length=map_length,
                               result_length=result_length, start=MASK, nbits=count, value=MASK,
                               expected_status=0 if ok else BAD,
                               expected_result_hex=(bytes(8) if ok and operation == "read" else bytes([0xD3])*8).hex())


def variants(source):
    changes = [
        ("read-drops-bit-offset", "  base_bit:u64 = bit.and(initial_start,initial_byte_mask)",
         '  base_bit:u64 = const() {"value":0}',
         case("incorrect/read-offset", "read", b"\x02"+bytes(15), 1, 1)),
        ("write-clears-neighbor-bits", "  kept_value:u64 = bit.and(old_value,inverse_mask)",
         '  kept_value:u64 = const() {"value":0}',
         case("incorrect/write-neighbor", "write", b"\xff"*16, 1, 1, 0)),
        ("get8-truncates-start", '  status:u64 = call(bitmap,result,bit_start,width) {"function":"native_linux_bitmap_read64_v1"}',
         '  narrow:u32 = int.cast(bit_start) {"mode":"wrap"}\n  widened:u64 = int.cast(narrow) {"mode":"wrap"}\n  status:u64 = call(bitmap,result,widened,width) {"function":"native_linux_bitmap_read64_v1"}',
         case("incorrect/start-width", "get8", b"\xff"*16, (1 << 32)+1)),
        ("read-admits-partial-word", "  words_available:u64 = int.shr.checked(extent_length,extent_byte_shift)",
         '  words_available:u64 = int.cast(extent_length) {"mode":"wrap"}',
         case("incorrect/partial-word", "read", b"\x01", 0, 1)),
        ("write-truncates-width", "  branch map_canonical width(bitmap,value,bit_start,nbits,map_length) invalid()",
         '  narrow:u32 = int.cast(nbits) {"mode":"wrap"}\n  widened:u64 = int.cast(narrow) {"mode":"wrap"}\n  branch map_canonical width(bitmap,value,bit_start,widened,map_length) invalid()',
         case("incorrect/width", "write", bytes(16), 0, (1 << 32)+1, 1)),
    ]
    read_end = source.index("fn native_linux_bitmap_write64_v1(")
    write_end = source.index("fn native_linux_bitmap_get_value8_64_v1(")
    for name, old, new, witness in changes:
        first, last = ((0, read_end) if name.startswith("read-") else
                       (read_end, write_end) if name.startswith("write-") else (write_end, len(source)))
        region = source[first:last]
        assert region.count(old) == 1, name
        yield name, source[:first]+region.replace(old, new, 1)+source[last:], witness


def incorrect_outcome(name, witness):
    row = deepcopy(witness)
    if name == "read-drops-bit-offset":
        row["start"] &= ~7
    elif name == "get8-truncates-start":
        row["start"] &= (1 << 32)-1
    elif name == "read-admits-partial-word":
        row["roots_hex"][0] += bytes(7).hex()
        row["views"][0]["length"] = 8
        result = model(row)
        result["roots_after_hex"][0] = witness["roots_hex"][0]
        return result
    elif name == "write-truncates-width":
        row["nbits"] &= (1 << 32)-1
    elif name == "write-clears-neighbor-bits":
        result = model(row)
        changed = bytearray.fromhex(result["roots_after_hex"][0]); changed[0] = 0
        result["roots_after_hex"][0] = changed.hex()
        return result
    else:
        raise ValueError(name)
    return model(row)
