#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CRC7 schedules and an independent recurrence over the exact original table."""
from functools import lru_cache
import author_linux_crc7_v1 as author

MASK = (1 << 64) - 1
REFUSAL = (-22) & MASK
RAW = (0, 1, 127, 128, 255, 256, 257, 65535, 65536, (1 << 32) - 1,
       1 << 32, (1 << 32) + 1, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, MASK)


@lru_cache(maxsize=1)
def table():
    return author.original_table()


def update(crc, byte):
    return table()[(crc ^ byte) & 255]


def checksum(crc, data):
    crc &= 255
    for byte in data: crc = update(crc, byte)
    return crc


def byte_cases():
    for crc in range(256):
        for byte in range(256):
            yield dict(id=f"u8/{crc}/{byte}", raw_crc=crc, raw_byte=byte)
    for crc in RAW:
        for byte in RAW:
            yield dict(id=f"u64/{crc}/{byte}", raw_crc=crc, raw_byte=byte)


def single_owner(byte):
    return bytes(range(15)) + bytes([byte & 255]) + bytes([0xB7]) * 48


def owner():
    return bytes([0x69]) * 32 + bytes((i * 73 + (i >> 3) * 19) & 255 for i in range(576)) + bytes([0xB7]) * 32


def bulk_cases():
    for offset in (0, 1, 7, 31):
        length = 576 - offset
        for count in (0, 1, 2, 7, 8, 15, 16, 31, 32, 127, 128, 255, 256, length):
            for crc in RAW:
                yield dict(id=f"bulk/{offset}/{count}/{crc}", offset=32 + offset, length=length, nbytes=count, raw_crc=crc)
    for crc in range(256):
        for length in (0, 1, 576, 1 << 32, 1 << 63, MASK):
            yield dict(id=f"empty/{crc}/{length}", offset=32, length=length, nbytes=0, raw_crc=crc)
    for length in (0, 1, 31, 576):
        for count in (length + 1, (1 << 32) + length, (1 << 63) + length, MASK):
            yield dict(id=f"refusal/{length}/{count}", offset=32, length=length, nbytes=count, raw_crc=MASK)


def flows():
    for initial in (0, 1, 255, MASK):
        yield dict(id=f"stream/{initial}", initial=initial, chunks=[0, 1, 7, 31, 0, 233, 256, 48])


def protected_cases():
    for crc in (1, MASK):
        for length in (0, 1, 1 << 32, 1 << 63, MASK):
            yield dict(id=f"none-empty/{crc}/{length}", protection="none", length=length, nbytes=0, raw_crc=crc)
    for length, count in ((0, 1), (1, 2), (32, (1 << 32) + 32), (32, 1 << 63), (32, MASK)):
        yield dict(id=f"none-refusal/{length}/{count}", protection="none", length=length, nbytes=count, raw_crc=MASK)
    for count in (1, 15, 255, 4096):
        yield dict(id=f"readonly/{count}", protection="readonly", length=4096, nbytes=count, raw_crc=MASK)
    for subject in ("hia", "c"):
        yield dict(id=f"fault-witness/{subject}", protection="fault", subject=subject, length=1, nbytes=1, raw_crc=1)


def variants(source):
    result = {}
    polynomial = 'bit_polynomial:u64 = const() {"value":18}'
    assert source.count(polynomial) == 2
    result["wrong-polynomial"] = source.replace(polynomial, polynomial.replace('18}', '16}'))
    extent = "extent_fits:bool = compare.le(extent_nbytes,extent_available)"
    assert source.count(extent) == 1
    result["wrong-extent"] = source.replace(extent, extent.replace("compare.le", "compare.lt"))
    mask = 'start_mask:u64 = const() {"value":255}'
    assert source.count(mask) == 2
    result["cleared-initial-low-bit"] = source.replace(mask, mask.replace("255", "254"), 1)
    tail = "  ret(result_crc)"
    assert source.count(tail) == 2
    shifted = '  result_one:u64 = const() {"value":1}\n  result_wrong:u64 = int.shr.checked(result_crc,result_one)\n  ret(result_wrong)'
    result["right-aligned-result"] = source.replace(tail, shifted)
    return result
