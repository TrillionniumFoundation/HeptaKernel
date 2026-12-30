#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-string model and owned-buffer cases for the bounded Linux bitmap parser."""
from __future__ import annotations
from copy import deepcopy

MASK = (1 << 64)-1
U32 = (1 << 32)-1
MAX_EXTENT = (1 << 63)-1
BAD = (-22) & MASK
OVERFLOW = (-75) & MASK
EXPORT = "native_linux_bitmap_parse64_v1"
SEPARATORS = bytes((9, 10, 11, 12, 13, 32, 44, 160))
HEX = b"0123456789abcdefABCDEF"


def case(name, text, nmaskbits=64, *, bitmap=None, buflen=None,
         text_offset=0, text_length=None, map_offset=0, map_length=None):
    text = bytes(text)
    bitmap = bytes([0xA5])*16 if bitmap is None else bytes(bitmap)
    available = len(text)-text_offset if text_length is None else text_length
    return dict(id=name, buflen=available if buflen is None else buflen, nmaskbits=nmaskbits,
                roots_hex=[text.hex(), bitmap.hex()],
                views=[dict(root=0, offset=text_offset, length=available),
                       dict(root=1, offset=map_offset,
                            length=len(bitmap)-map_offset if map_length is None else map_length)])


def metadata_admitted(text_length, map_length, raw_nmaskbits):
    bits = raw_nmaskbits & U32
    return (text_length <= MAX_EXTENT and map_length <= 4096 and
            bits <= 32768 and ((bits+63)//64)*8 <= map_length)


def model(row, *, ascii_space=False, reject_ninth=False, overwrite_first=False,
          ignore_high_bits=False, keep_raw_bits=False, skip_tail_clear=False):
    assert all(type(row[k]) is int and 0 <= row[k] <= MASK for k in ("buflen", "nmaskbits"))
    roots = [bytes.fromhex(x) for x in row["roots_hex"]]
    assert len(roots) == len(row["views"]) == 2
    for index, view in enumerate(row["views"]):
        assert set(view) == {"root", "offset", "length"} and view["root"] == index
        assert all(type(x) is int for x in view.values())
        assert 0 <= view["offset"] <= len(roots[index])
        assert 0 <= view["length"] <= len(roots[index])-view["offset"]
    source, destination = row["views"]
    bits = row["nmaskbits"] if keep_raw_bits else row["nmaskbits"] & U32
    count = row["buflen"] & U32
    state = bytearray(roots[1])
    parsed = 0
    source_end = None
    original_c_admitted = False

    def outcome(status, stage):
        return dict(status=status, roots_after_hex=[roots[0].hex(), state.hex()],
                    parsed_chunks=parsed, source_end=source_end, stage=stage,
                    original_c_admitted=original_c_admitted)

    if not metadata_admitted(source["length"], destination["length"], row["nmaskbits"]) or bits > 32768:
        return outcome(BAD, "metadata-refusal")
    captured = roots[0][source["offset"]:source["offset"]+min(count, source["length"])]
    endings = [at for marker in (b"\0", b"\n") if (at := captured.find(marker)) >= 0]
    if endings:
        source_end = min(endings)
    elif count <= source["length"]:
        source_end = count
    else:
        return outcome(BAD, "source-refusal")
    original_c_admitted = True
    remaining = captured[:source_end]
    separators = SEPARATORS.replace(b"\xA0", b"") if ascii_space else SEPARATORS
    capacity = (bits+31)//32
    last_value = 0
    while True:
        remaining = remaining.rstrip(separators)
        if not remaining:
            break
        if parsed == capacity:
            return outcome(OVERFLOW, "chunk-overflow")
        right = len(remaining)
        left = right
        while left and right-left < 8 and remaining[left-1] not in separators:
            left -= 1
        token = remaining[left:right]
        if not token or any(byte not in HEX for byte in token):
            return outcome(BAD, "invalid-digit")
        if left and remaining[left-1] not in separators:
            if remaining[left-1] in HEX:
                return outcome(OVERFLOW, "ninth-hex-overflow")
            if reject_ninth:
                return outcome(BAD, "invalid-ninth")
            left -= 1
        last_value = int(token, 16)
        offset = destination["offset"] + (0 if overwrite_first else parsed*4)
        state[offset:offset+4] = last_value.to_bytes(4, "little")
        parsed += 1
        remaining = remaining[:left]
    written = parsed*32
    if written < bits and not skip_tail_clear:
        offset = destination["offset"]
        size = destination["length"]
        whole = int.from_bytes(state[offset:offset+size], "little")
        clearing = ((1 << (bits-written))-1) << written
        state[offset:offset+size] = (whole & ~clearing).to_bytes(size, "little")
    elif bits % 32 and not ignore_high_bits and last_value >> (bits % 32):
        return outcome(OVERFLOW, "high-bit-overflow")
    return outcome(0, "success")


def cases():
    strings = (b"", b",", b",,", b" \t\r\v\f\xA0,", b"0", b"1", b"f", b"F",
               b"ffffffff", b"DEADBEEF", b"00000000", b"000000001", b"1,,5", b",44",
               b"1 5", b"1,2,3", b"g", b"1g", b"g12345678", b"g1234567",
               b"1g12345678", b"gg12345678", b"1,g", b"g,1", b"ffffffff,00000001",
               b"1\0garbage", b"1\ngarbage", b"\0f", b"\nf", b"1\xA02", b"0x12345678")
    for index, text in enumerate(strings):
        for bits in (0, 1, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 65, 95, 96, 127, 128):
            yield case(f"grammar/{index}/{bits}", text, bits)
    for byte in range(256):
        value = bytes([byte])
        patterns = (value, value+b"12345678", b"1"+value+b"2",
                    b"1,"+value+b"2", b"1"+value+b"12345678")
        for position, text in enumerate(patterns):
            for bits in (1, 32, 64):
                yield case(f"byte-domain/{byte}/{position}/{bits}", text, bits)
    for bits in range(1, 130):
        chunk_count = (bits+31)//32
        used = bits-(chunk_count-1)*32
        for index, top in enumerate((0, 1, (1 << used)-1, 1 << min(used, 31), U32)):
            tokens = [f"{top:x}".encode()] + [b"01234567"]*(chunk_count-1)
            yield case(f"padding/{bits}/{index}/{top}", b",".join(tokens), bits, bitmap=b"\xD6"*24)
    for bits in (1, 31, 32, 33, 63, 64):
        for bit in range(32):
            top = f"{1 << bit:x}".encode()
            text = top if bits <= 32 else top+b",89abcdef"
            yield case(f"top-single-bit/{bits}/{bit}", text, bits)
    for length in range(18):
        for map_length in (0, 1, 7, 8, 9, 15, 16, 17):
            for index, count in enumerate((0, length, length+1, U32, (1 << 32)+length)):
                yield case(f"extent/{length}/{map_length}/{index}/{count}", b"1,"*12, 64,
                           text_length=length, map_length=map_length,
                           bitmap=b"\xA7"*24, buflen=count)
    for text_offset in range(8):
        for map_offset in range(8):
            yield case(f"offset/{text_offset}/{map_offset}", b"p"*text_offset+b"f,123\0tail",
                       37, buflen=U32, text_offset=text_offset,
                       bitmap=b"q"*map_offset+b"\xA3"*16+b"tail",
                       map_offset=map_offset, map_length=16)
    for high in (0, 1 << 32, 1 << 63, MASK ^ U32):
        for low in (0, 1, 31, 32, 64, 32768, 32769, 1 << 31, U32):
            for count in (0, 1, (1 << 32)+1, MASK):
                yield case(f"carriers/{high}/{low}/{count}", b"1\0ignored", high|low,
                           bitmap=b"\xA9"*4096, buflen=count)
    for bits in (0, 1, 63, 64, 65, 32767, 32768):
        for label, text in (("empty", b""), ("zero", b"0"),
                            ("ones", b",".join([b"ffffffff"]*((bits+31)//32))),
                            ("zeros", b",".join([b"00000000"]*((bits+31)//32)))):
            yield case(f"maximum/{bits}/{label}", text, bits, bitmap=b"\xFF"*4096)
    for length in (4095, 4096, 4097):
        yield case(f"capture-cap/{length}", b"1", 32768, bitmap=b"\xB5"*length)


def protected_cases():
    strings = (b"", b"1", b"1\0", b"1\n", b"g12345678", b"000000001",
               b"g,1", b"1,2,3", b"\xA01\xA0", b"ffffffff", b"1,,5")
    for bits in (0, 1, 31, 32, 33, 63, 64, 65):
        required = ((bits+63)//64)*8
        for index, text in enumerate(strings):
            yield case(f"protected/{bits}/{index}", text, bits, bitmap=b"\xC3"*required)
        if required:
            yield case(f"protected/map-short/{bits}", b"1", bits, bitmap=b"\xC7"*(required-1))
        yield case(f"protected/source-short/{bits}", b"1,2", bits,
                   bitmap=b"\xD3"*required, buflen=4)


def persistent_cases():
    states = [bytes(32), bytes([0xB5])*24]
    specifications = ((b"1,2", 64, 24, 3), (b"g,3", 64, 24, 3),
                      (b"f", 1, 24, 1), (b"g12345678", 32, 24, 9),
                      (b"", 63, 24, 0), (b"1,2", 64, 7, 3),
                      (b"1,2", 64, 24, 33), (b"1\0ignored", 65, 24, MASK),
                      (b"ffffffff,12345678", 64, 24, 17), (b"", 65, 24, 0))
    rows = []
    for index, (text, bits, extent, count) in enumerate(specifications):
        payload = text + bytes(32-len(text))
        updates = [dict(root=0, offset=at, value=value) for at, value in enumerate(payload)]
        if index in (3, 8):
            updates.append(dict(root=1, offset=23, value=0x40+index))
        for update in updates:
            changed = bytearray(states[update["root"]]); changed[update["offset"]] = update["value"]
            states[update["root"]] = bytes(changed)
        row = case(f"retained/{index}", states[0], bits, bitmap=states[1],
                   buflen=count, text_length=(len(text) if index == 6 else 32), map_length=extent)
        row["caller_updates"] = updates
        rows.append(row)
        states = [bytes.fromhex(x) for x in model(row)["roots_after_hex"]]
    return rows


def raw_pointer_cases():
    # Both pointers are NULL. Keep only paths proven to perform no load/store.
    for text_length in (0, 1, MAX_EXTENT, 1 << 63, MASK):
        for map_length in (0, 7, 8, 4096, 4097, MASK):
            for bits in (0, 1, 32768, 32769, U32, 1 << 32):
                for count in (0, 1, 1 << 32):
                    admitted = metadata_admitted(text_length, map_length, bits)
                    if not admitted:
                        status = BAD
                    elif count & U32:
                        if text_length:
                            continue
                        status = BAD
                    elif bits & U32:
                        continue
                    else:
                        status = 0
                    yield dict(id=f"raw/{text_length}/{map_length}/{bits}/{count}",
                               text_length=text_length, map_length=map_length,
                               buflen=count, nmaskbits=bits, expected_status=status)


def variants(source):
    changes = (
        ("ascii-space-only", '  nonbreaking_space:u64 = const() {"value":160}',
         '  nonbreaking_space:u64 = const() {"value":255}',
         case("incorrect/nonbreaking", b"\xA01", 32)),
        ("rejects-ninth-nonhex", '  branch ninth_hex overflow() emit_begin(ninth_text,ninth_map,consumed_end,ninth_bits,ninth_chunk,ninth_limit,ninth_value)',
         '  branch ninth_hex overflow() invalid()',
         case("incorrect/ninth", b"g12345678", 32)),
        ("overwrites-first-chunk", '  store_base:u64 = int.mul.wrap(store_chunk,bytes_per_chunk)',
         '  store_base:u64 = const() {"value":0}',
         case("incorrect/chunk-order", b"2,1", 64)),
        ("ignores-final-high-bits", '  branch no_extra_bits success() overflow()',
         '  branch no_extra_bits success() success()',
         case("incorrect/high-bits", b"2", 1)),
        ("keeps-raw-nmaskbits", '  normalized_bits:u64 = bit.and(normal_raw_bits,u32_mask)',
         '  normalized_bits:u64 = int.cast(normal_raw_bits) {"mode":"wrap"}',
         case("incorrect/normalization", b"1", (1 << 32)+1)),
        ("skips-tail-clear", '  clear_count:u64 = int.sub.wrap(clear_end,clear_start)',
         '  clear_count:u64 = const() {"value":0}',
         case("incorrect/clear", b"1", 64, bitmap=b"\xFF"*16)),
    )
    for name, old, new, witness in changes:
        assert source.count(old) == 1, name
        yield name, source.replace(old, new, 1), witness


def incorrect_outcome(name, witness):
    flag = {"ascii-space-only": "ascii_space", "rejects-ninth-nonhex": "reject_ninth",
            "overwrites-first-chunk": "overwrite_first", "ignores-final-high-bits": "ignore_high_bits",
            "keeps-raw-nmaskbits": "keep_raw_bits", "skips-tail-clear": "skip_tail_clear"}[name]
    return model(deepcopy(witness), **{flag: True})
