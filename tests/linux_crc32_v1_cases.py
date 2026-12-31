#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CRC32 schedules and independent replay over original generated C tables."""
from functools import lru_cache
import author_linux_crc32_v1 as author

MASK, U32 = (1 << 64) - 1, (1 << 32) - 1
REFUSAL = (-22) & MASK
KINDS = tuple(author.OPERATIONS)
SEEDS = tuple(dict.fromkeys((0, MASK, REFUSAL, 0x0123456789ABCDEF, 0xFEDCBA9876543210,
    0xAAAAAAAAAAAAAAAA, 0x5555555555555555, *((1 << bit) for bit in range(64)),
    *((MASK ^ (1 << bit)) for bit in range(64)))))


@lru_cache(maxsize=1)
def tables():
    return author.original_tables()


def checksum(kind, seed, data):
    crc, table = seed & U32, tables()[kind]
    for byte in data:
        crc = (((crc << 8) & U32) ^ table[(crc >> 24) ^ byte]) if kind == "crc32_be" else ((crc >> 8) ^ table[(crc ^ byte) & 255])
    return crc


def case(kind, seed, count, length, **extra):
    return dict(kind=kind, raw_seed=seed, nbytes=count, length=length, offset=32, **extra)


def single_owner(byte):
    return bytes(range(32)) + bytes([byte]) + bytes([0xB7]) * 31


def owner():
    return bytes([0x69]) * 32 + bytes((i * 73 + (i >> 3) * 19) & 255 for i in range(4096)) + bytes([0xB7]) * 32


def byte_cases():
    for kind in KINDS:
        for seed in SEEDS:
            for byte in range(256):
                yield case(kind, seed, 1, 1, id=f"all-byte/{kind}/{seed}/{byte}", byte=byte)
        for shift, byte in ((0, 0x5A), (16, 0xA5)):
            base = 0x6996F00F & (U32 ^ (65535 << shift))
            for state in range(65536):
                seed = 0xA55A3CC300000000 | base | (state << shift)
                yield case(kind, seed, 1, 1, id=f"u16-window/{kind}/{shift}/{state}", byte=byte)


def bulk_cases():
    for kind in KINDS:
        for offset in (0, 1, 7, 31):
            for count in (0, 1, 2, 7, 8, 15, 16, 31, 32, 127, 128, 255, 256, 257, 511, 4096 - offset):
                for seed in SEEDS[:15]:
                    row = case(kind, seed, count, 4096 - offset, id=f"bulk/{kind}/{offset}/{count}/{seed}")
                    row["offset"] += offset; yield row
        for seed in SEEDS:
            for length in (0, 1, 1 << 32, 1 << 63, MASK):
                yield case(kind, seed, 0, length, id=f"empty/{kind}/{seed}/{length}")
        for length in (0, 1, 31, 4096):
            for count in (length + 1, (1 << 32) + length, (1 << 63) + length, MASK):
                yield case(kind, MASK, count, length, id=f"extent-refusal/{kind}/{length}/{count}")


def flows():
    for kind in KINDS:
        for seed in SEEDS[:7]:
            yield dict(id=f"stream/{kind}/{seed}", kind=kind, initial=seed, chunks=[0, 1, 7, 31, 0, 233, 256, 48])


def protected_cases():
    for kind in KINDS:
        for seed in (REFUSAL, 1 << 32):
            for length in (0, 1, 1 << 32, 1 << 63, MASK):
                row = case(kind, seed, 0, length, id=f"none-empty/{kind}/{seed}/{length}", protection="none")
                row["offset"] = 0; yield row
        for length, count in ((0, 1), (1, 2), (32, (1 << 32) + 32), (32, 1 << 63), (32, MASK)):
            row = case(kind, MASK, count, length, id=f"none-refusal/{kind}/{length}/{count}", protection="none")
            row["offset"] = 0; yield row
        for offset, count in ((4095, 1), (4081, 15), (3841, 255), (0, 4096)):
            row = case(kind, MASK, count, count, id=f"readonly-end/{kind}/{count}", protection="readonly")
            row["offset"] = offset; yield row
        for subject in ("hia", "c"):
            row = case(kind, MASK, 1, 1, id=f"fault-witness/{kind}/{subject}", protection="fault", subject=subject)
            row["offset"] = 0; yield row


def variants(source):
    import re
    variants = {}; wrong = source
    for polynomial in author.POLYNOMIALS.values():
        old = 'bit_polynomial:u64 = const() {"value":' + str(polynomial) + '}'
        assert source.count(old) == 1; wrong = wrong.replace(old, old.replace(str(polynomial), str(polynomial ^ 2)))
    variants["wrong-polynomial"] = wrong
    extent = "start_fits:bool = compare.le(nbytes,start_available)"
    assert source.count(extent) == 3
    variants["wrong-extent"] = source.replace(extent, extent.replace("compare.le", "compare.lt"))
    mask = 'start_mask:u64 = const() {"value":4294967295}'
    assert source.count(mask) == 3
    variants["seed-truncated-to-u16"] = source.replace(mask, mask.replace("4294967295", "65535"))
    initial = "  start_crc:u64 = bit.and(raw_seed,start_mask)"; final = "  ret(result_crc)"
    assert source.count(initial) == source.count(final) == 3
    variants["automatic-inversion"] = source.replace(initial,
        "  start_inverted:u64 = bit.xor(raw_seed,start_mask)\n" + initial.replace("raw_seed,", "start_inverted,")).replace(final,
        '  result_mask:u64 = const() {"value":4294967295}\n'
        '  result_inverted:u64 = bit.xor(result_crc,result_mask)\n  ret(result_inverted)')
    pattern = r'read_byte_shift:u64 = const\(\) \{"value":(0|24)\}'
    assert len(re.findall(pattern, source)) == 3
    variants["wrong-byte-alignment"] = re.sub(pattern, lambda match:
        'read_byte_shift:u64 = const() {"value":' + ("24" if match[1] == "0" else "0") + '}', source)
    return variants


def control_cases(name):
    for kind in KINDS:
        yield case(kind, 0xFEDCBA9876543210, 1, 1, id=f"control/{name}/{kind}", byte=0xA5)
