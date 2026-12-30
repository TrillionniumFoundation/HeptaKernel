#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer model of full-word stores and logical-bit weights."""
from __future__ import annotations
from copy import deepcopy

MASK = (1 << 64)-1
U32 = (1 << 32)-1
BAD = (-22) & MASK
EXPORTS = {op: f"native_linux_bitmap_weighted_{op}64_v1" for op in ("or", "xor")}


def case(name, operation, pair, nbits=64, right=8, *, output=None,
         pair_offset=0, pair_length=None, output_offset=0, output_length=None):
    pair = bytes(pair)
    output = bytes([0xA5])*16 if output is None else bytes(output)
    return dict(id=name, operation=operation, nbits=nbits, right=right,
                roots_hex=[pair.hex(), output.hex()],
                views=[dict(root=0, offset=pair_offset,
                            length=len(pair)-pair_offset if pair_length is None else pair_length),
                       dict(root=1, offset=output_offset,
                            length=len(output)-output_offset if output_length is None else output_length)])


def admitted(pair_length, output_length, raw_nbits, right):
    assert all(type(x) is int and 0 <= x <= MASK for x in (pair_length, output_length, raw_nbits, right))
    if output_length > 4096 or pair_length > 8192:
        return False
    count = raw_nbits & U32
    if not count:
        return True
    required = ((count+63)//64)*8
    return (count <= 32768 and required <= output_length and required <= pair_length and
            right <= pair_length and required <= pair_length-right)


def model(row):
    assert row["operation"] in EXPORTS
    assert all(type(row[k]) is int and 0 <= row[k] <= MASK for k in ("nbits", "right"))
    roots = [bytes.fromhex(x) for x in row["roots_hex"]]
    assert len(roots) == len(row["views"]) == 2
    for index, view in enumerate(row["views"]):
        assert set(view) == {"root", "offset", "length"} and view["root"] == index
        assert all(type(x) is int for x in view.values())
        assert 0 <= view["offset"] <= len(roots[index])
        assert 0 <= view["length"] <= len(roots[index])-view["offset"]
    pair, output = row["views"]
    ok = admitted(pair["length"], output["length"], row["nbits"], row["right"])
    count = row["nbits"] & U32
    state = bytearray(roots[1])
    required = ((count+63)//64)*8 if ok and count else 0
    weight = 0
    if ok and count:
        start = pair["offset"]
        left = int.from_bytes(roots[0][start:start+required], "little")
        right = int.from_bytes(roots[0][start+row["right"]:start+row["right"]+required], "little")
        combined = left | right if row["operation"] == "or" else left ^ right
        weight = (combined & ((1 << count)-1)).bit_count()
        at = output["offset"]
        state[at:at+required] = combined.to_bytes(required, "little")
    # The original C comparison retains the actual readonly slice aliases.
    # Odd offsets or offsets outside the captured root cannot have this aligned
    # pointer projection and are explicitly excluded, including zero-count rows.
    c_ok = ok and row["right"] <= pair["length"] and row["right"] % 8 == 0
    return dict(return_u64=weight if ok else BAD, weight=weight if ok else None,
                roots_after_hex=[roots[0].hex(), state.hex()], admitted=ok,
                required_bytes=required if ok else None, original_c_admitted=c_ok)


def cases():
    for operation in EXPORTS:
        for left in range(256):
            for right in range(256):
                pair = bytes([left])+bytes(7)+bytes([right])+bytes(7)
                yield case(f"byte-pairs/{operation}/{left}/{right}", operation, pair, 8)
        for bits in range(130):
            required = ((bits+63)//64)*8
            for offset in (0, 1, 7, 8, 15, 16, 24):
                pair = bytes((i*29+bits*13+7) & 255 for i in range(48))
                yield case(f"geometry/{operation}/{bits}/{offset}", operation, pair,
                           bits, offset, output=b"\xB3"*32)
        for bits in (0, 1, 31, 32, 63, 64, 65, 32767, 32768, 32769, U32):
            for value in (0, 0x55, 0xAA, 0xFF):
                pair = bytes([value])*4096+bytes([value ^ 255])*4096
                yield case(f"maximum/{operation}/{bits}/{value}", operation, pair, bits,
                           4096, output=b"\xC5"*4096)
        for pair_length in (0, 1, 7, 8, 9, 15, 16, 17, 24):
            for output_length in (0, 1, 7, 8, 15, 16, 17):
                for bits in (0, 1, 64, 65, (1 << 32)+1, 1 << 32, MASK):
                    yield case(f"extent/{operation}/{pair_length}/{output_length}/{bits}",
                               operation, bytes(range(24)), bits, 8,
                               pair_length=pair_length, output=b"\xA7"*24, output_length=output_length)
        for pair_offset in range(8):
            for output_offset in range(8):
                yield case(f"views/{operation}/{pair_offset}/{output_offset}", operation,
                           bytes(range(40)), 63, 8, pair_offset=pair_offset, pair_length=24,
                           output=b"\xD9"*32, output_offset=output_offset, output_length=16)
        for right in (0, 1, 8, 16, 24, (1 << 32)+8, 1 << 63, MASK):
            for bits in (0, 1, 65, 1 << 32, (1 << 32)+65):
                yield case(f"carriers/{operation}/{right}/{bits}", operation, bytes(range(32)),
                           bits, right, output=b"\xF3"*24)
        for pair_length, output_length in ((8192, 4096), (8193, 4096), (8192, 4097)):
            yield case(f"capture-caps/{operation}/{pair_length}/{output_length}", operation,
                       b"\xFF"*pair_length, 0, MASK, output=b"\xE5"*output_length)
        for bits in (32767, 32768):
            for value in (0, 255):
                yield case(f"maximum-identical/{operation}/{bits}/{value}", operation,
                           bytes([value])*8192, bits, 4096, output=b"\xC3"*4096)


def protected_cases():
    for operation in EXPORTS:
        for bits in (0, 1, 7, 8, 31, 32, 63, 64, 65, 127, 128):
            needed = ((bits+63)//64)*8
            for index, right in enumerate((0, needed)):
                yield case(f"protected/{operation}/{bits}/{index}/{right}", operation,
                           b"\x93"*(needed*2), bits, right, output=b"\xD5"*needed)
            if needed:
                yield case(f"protected/short-output/{operation}/{bits}", operation,
                           b"\x93"*(needed*2), bits, needed, output=b"\xD5"*(needed-1))
                yield case(f"protected/short-pair/{operation}/{bits}", operation,
                           b"\x93"*(needed*2-1), bits, needed, output=b"\xD5"*needed)


def persistent_cases():
    states = [bytes(range(40)), bytes([0xD3])*24]
    plan = (("or", 63, 8, 24), ("xor", 128, 16, 24), ("or", 65, 16, 7),
            ("xor", 1, 0, 24), ("or", 0, MASK, 24), ("xor", 65, MASK, 24),
            ("or", (1 << 32)+65, 8, 24), ("xor", 96, 24, 24),
            ("or", 64, 8, 24), ("xor", 0, 0, 24))
    rows = []
    for index, (operation, bits, right, output_length) in enumerate(plan):
        updates = [dict(root=1, offset=23, value=0x40+index)] if index in (3, 8) else []
        for update in updates:
            raw = bytearray(states[update["root"]]); raw[update["offset"]] = update["value"]
            states[update["root"]] = bytes(raw)
        row = case(f"retained/{index}", operation, states[0], bits, right,
                   output=states[1], output_length=output_length)
        row["caller_updates"] = updates
        rows.append(row); states = [bytes.fromhex(x) for x in model(row)["roots_after_hex"]]
    return rows


def raw_pointer_cases():
    for operation in EXPORTS:
        for pair_length in (0, 8192, 8193, MASK):
            for output_length in (0, 4096, 4097, MASK):
                for count in (0, 1, 1 << 32, (1 << 32)+1, 32769, MASK):
                    right = MASK
                    ok = admitted(pair_length, output_length, count, right)
                    assert not ok or count & U32 == 0
                    yield dict(id=f"raw/{operation}/{pair_length}/{output_length}/{count}",
                               operation=operation, pair_length=pair_length,
                               output_length=output_length, nbits=count, right=right,
                               expected_return=0 if ok else BAD)


def variants(source):
    split = source.index("fn native_linux_bitmap_weighted_xor64_v1(")
    counter = source.index("fn bitmap_weighted_count_after_write_v1(")
    or_provider = source.index("fn native_linux_bitmap_or64_v1(")
    xor_provider = source.index("fn native_linux_bitmap_xor64_v1(")
    both = b"\xFF"*16
    changes = (
        ("or-uses-xor", or_provider, xor_provider, '  wr_value:u64 = bit.or(wr_left,wr_right_value)',
         '  wrong_union:u64 = bit.or(wr_left,wr_right_value)\n  wrong_common:u64 = bit.and(wr_left,wr_right_value)\n  wr_value:u64 = int.sub.wrap(wrong_union,wrong_common)',
         case("incorrect/or", "or", both, 64)),
        ("xor-uses-or", xor_provider, len(source), '  wr_value:u64 = int.sub.wrap(wr_union,wr_common)',
         '  wr_value:u64 = int.cast(wr_union) {"mode":"wrap"}', case("incorrect/xor", "xor", both, 64)),
        ("counts-padding", 0, split, '  normalized_bits:u64 = bit.and(count_raw,u32_mask)',
         '  logical_bits:u64 = bit.and(count_raw,u32_mask)\n  padding:u64 = const() {"value":63}\n  padded:u64 = int.add.wrap(logical_bits,padding)\n  whole_mask:u64 = const() {"value":18446744073709551552}\n  normalized_bits:u64 = bit.and(padded,whole_mask)',
         case("incorrect/padding", "or", both, 1)),
        ("truncates-right-offset", 0, split,
         '  status:u64 = call(pair,raw_nbits,raw_right_offset,destination) {"function":"native_linux_bitmap_or64_v1"}',
         '  narrow:u32 = int.cast(raw_right_offset) {"mode":"wrap"}\n  widened:u64 = int.cast(narrow) {"mode":"wrap"}\n  status:u64 = call(pair,raw_nbits,widened,destination) {"function":"native_linux_bitmap_or64_v1"}',
         case("incorrect/right-carrier", "or", both, 8, (1 << 32)+8)),
        ("returns-boolean-weight", counter, len(source), '  ret(total)',
         '  end_zero:u64 = const() {"value":0}\n  end_one:u64 = const() {"value":1}\n  nonzero_total:bool = compare.ne(total,end_zero)\n  boolean_weight:u64 = select(nonzero_total,end_one,end_zero)\n  ret(boolean_weight)',
         case("incorrect/boolean", "or", b"\x03"+bytes(15), 8)),
    )
    for name, first, last, old, new, witness in changes:
        region = source[first:last]; assert region.count(old) == 1, name
        yield name, source[:first]+region.replace(old, new, 1)+source[last:], witness


def incorrect_outcome(name, witness):
    row = deepcopy(witness)
    if name in ("or-uses-xor", "xor-uses-or"):
        row["operation"] = "xor" if row["operation"] == "or" else "or"
    elif name == "truncates-right-offset":
        row["right"] &= U32
    elif name == "counts-padding":
        row["nbits"] = (((row["nbits"] & U32)+63)//64)*64
    result = model(row)
    if name == "returns-boolean-weight":
        result["return_u64"] = result["weight"] = int(result["weight"] != 0)
    elif name not in ("or-uses-xor", "xor-uses-or", "truncates-right-offset", "counts-padding"):
        raise ValueError(name)
    return result
