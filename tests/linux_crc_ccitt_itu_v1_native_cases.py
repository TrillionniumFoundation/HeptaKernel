#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native checksum schedule and independent original-table recurrence."""
from functools import lru_cache
import struct
import linux_crc_ccitt_itu_v1_reference as reference

MASK = (1 << 64) - 1
REFUSAL = (-22) & MASK
PROFILES = ("ccitt", "itu_t")
RAW_CRCS = (0, 1, 0x1234, 0x8000, 0xFFFF, 0x123456789ABCDEF0, 1 << 63, MASK)


@lru_cache(maxsize=1)
def tables():
    return {name: struct.unpack("<256H", raw) for name, raw in reference.original_table_bytes().items()}


def update(profile, crc, byte):
    crc, byte = crc & 65535, byte & 255
    table = tables()["crc_" + profile + "_table"]
    if profile == "ccitt":
        return (crc >> 8) ^ table[(crc ^ byte) & 255]
    return ((crc << 8) & 65535) ^ table[((crc >> 8) ^ byte) & 255]


def checksum(profile, raw_crc, data):
    crc = raw_crc & 65535
    for byte in data:
        crc = update(profile, crc, byte)
    return crc


def byte_cases():
    for profile in PROFILES:
        for byte in (0, 0x96, 255):
            for crc in range(65536):
                yield dict(id=f"{profile}/all-crcs/{byte}/{crc}", profile=profile,
                           family="all-initial-u16", raw_crc=crc, raw_byte=byte)
        for crc in RAW_CRCS:
            for byte in range(256):
                yield dict(id=f"{profile}/all-bytes/{crc}/{byte}", profile=profile,
                           family="all-byte-values", raw_crc=crc, raw_byte=byte)
        for index, high in enumerate((1 << 8, 1 << 16, 1 << 32, 1 << 63, MASK ^ 255)):
            for byte in (0, 1, 127, 128, 255):
                for crc in RAW_CRCS:
                    yield dict(id=f"{profile}/raw-u64/{index}/{byte}/{crc}", profile=profile,
                               family="full-u64-narrowing", raw_crc=crc, raw_byte=high | byte)


def owner():
    return bytes([0x69]) * 32 + bytes((i * 73 + (i >> 3) * 19) & 255 for i in range(1024)) + bytes([0xB7]) * 32


def bulk_cases():
    for profile in PROFILES:
        for offset in (0, 1, 7, 31):
            length = 1024 - offset
            for nbytes in (0, 1, 2, 7, 8, 15, 16, 31, 32, 255, 256, 257, 511, length):
                for crc in RAW_CRCS:
                    yield dict(id=f"{profile}/bulk/{offset}/{nbytes}/{crc}", profile=profile,
                               offset=32 + offset, length=length, nbytes=nbytes, raw_crc=crc)
        for length in (0, 1, 16, 511, 1024):
            for nbytes in (length + 1, (1 << 32) + length, (1 << 63) + length, MASK):
                yield dict(id=f"{profile}/refusal/{length}/{nbytes}", profile=profile,
                           offset=32, length=length, nbytes=nbytes, raw_crc=MASK)
        for length in (0, 1 << 32, 1 << 63, MASK):
            yield dict(id=f"{profile}/empty-metadata/{length}", profile=profile,
                       offset=32, length=length, nbytes=0, raw_crc=MASK)


def flows():
    for profile in PROFILES:
        for initial in (0, 65535, MASK):
            yield dict(id=f"{profile}/stream/{initial}", profile=profile, initial=initial,
                       chunks=(0, 1, 7, 16, 0, 233, 256, 511))


def protected_cases():
    for profile in PROFILES:
        for length in (0, 1, 1 << 32, 1 << 63, MASK):
            yield dict(id=f"{profile}/none-empty/{length}", profile=profile,
                       protection="none", length=length, nbytes=0, raw_crc=MASK)
        for length, nbytes in ((0, 1), (1, 2), (32, (1 << 32) + 32), (32, 1 << 63), (32, MASK)):
            yield dict(id=f"{profile}/none-refusal/{length}/{nbytes}", profile=profile,
                       protection="none", length=length, nbytes=nbytes, raw_crc=MASK)
        for nbytes in (1, 15, 256, 4096):
            yield dict(id=f"{profile}/readonly/{nbytes}", profile=profile,
                       protection="readonly", length=4096, nbytes=nbytes, raw_crc=MASK)
        yield dict(id=f"{profile}/fault-witness", profile=profile,
                   protection="fault", length=1, nbytes=1, raw_crc=MASK)


def variants(source):
    result = {}
    for profile, polynomial, wrong in (("ccitt", 33800, 40961), ("itu_t", 4129, 32773)):
        old = f'bit_polynomial:u64 = const() {{"value":{polynomial}}}'
        assert source.count(old) == 2
        result[profile + "-wrong-polynomial"] = source.replace(old, old.replace(str(polynomial), str(wrong)))
        start = source.index("fn native_linux_crc_" + profile + "_v1(")
        end = source.index("\nend\n", start) + 5
        body = source[start:end]
        old = "extent_fits:bool = compare.le(extent_nbytes,extent_available)"
        assert body.count(old) == 1
        result[profile + "-wrong-extent"] = source[:start] + body.replace(old, old.replace("compare.le", "compare.lt")) + source[end:]
    return result
