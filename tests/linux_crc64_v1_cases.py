#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite CRC64 schedules and a replay oracle using the original generated tables."""
from functools import lru_cache
import author_linux_crc64_v1 as author

MASK = (1 << 64) - 1
REFUSAL = (-22) & MASK
SEEDS = tuple(dict.fromkeys((0, MASK, REFUSAL, 0x0123456789ABCDEF, 0xFEDCBA9876543210,
    0xAAAAAAAAAAAAAAAA, 0x5555555555555555, *((1 << bit) for bit in range(64)),
    *((MASK ^ (1 << bit)) for bit in range(64)))))
KINDS = tuple(author.OPERATIONS)


@lru_cache(maxsize=1)
def tables():
    return author.original_tables()


def checksum(kind, seed, data):
    crc = seed ^ (MASK if kind == "nvme" else 0)
    table = tables()[kind]
    for byte in data:
        crc = (((crc << 8) & MASK) ^ table[(crc >> 56) ^ byte]) if kind == "be" else ((crc >> 8) ^ table[(crc ^ byte) & 255])
    return crc ^ (MASK if kind == "nvme" else 0)


def case(kind, seed, count, length, **extra):
    return dict(kind=kind, seed=seed, nbytes=count, length=length, offset=32,
                result_length=8, result_offset=13, **extra)


def single_owner(byte):
    return bytes(range(32)) + bytes([byte]) + bytes([0xB7]) * 31


def owner():
    return bytes([0x69]) * 32 + bytes((i * 73 + (i >> 3) * 19) & 255 for i in range(4096)) + bytes([0xB7]) * 32


def result_owner():
    return bytes((i * 17 + 0xA3) & 255 for i in range(48))


def byte_cases():
    for kind in KINDS:
        for seed in SEEDS:
            for byte in range(256):
                yield case(kind, seed, 1, 1, id=f"all-byte/{kind}/{seed}/{byte}", byte=byte)
        for shift, byte in ((0, 0x5A), (48, 0xA5)):
            base = 0xA55A3CC36996F00F & (MASK ^ (65535 << shift))
            for state in range(65536):
                yield case(kind, base | (state << shift), 1, 1,
                           id=f"u16-window/{kind}/{shift}/{state}", byte=byte)


def bulk_cases():
    for kind in KINDS:
        for offset in (0, 1, 7, 31):
            for count in (0, 1, 2, 7, 8, 15, 16, 31, 32, 127, 128, 255, 256, 257, 511, 4096 - offset):
                for seed in SEEDS[:15]:
                    row = case(kind, seed, count, 4096 - offset, id=f"bulk/{kind}/{offset}/{count}/{seed}")
                    row["offset"] += offset; row["result_offset"] = (offset % 7) + 8
                    yield row
        for seed in SEEDS[:7]:
            for length in (0, 1, 1 << 32, 1 << 63, MASK):
                yield case(kind, seed, 0, length, id=f"empty/{kind}/{seed}/{length}")
        for length in (0, 1, 31, 4096):
            for count in (length + 1, (1 << 32) + length, (1 << 63) + length, MASK):
                yield case(kind, MASK, count, length, id=f"extent-refusal/{kind}/{length}/{count}")
        for shape in (0, 1, 7, 9, 16, (1 << 32) + 8, (1 << 63) + 8, MASK):
            for count in (0, 1):
                row = case(kind, MASK, count, 1, id=f"shape-refusal/{kind}/{shape}/{count}")
                row["result_length"] = shape; yield row


def flows():
    for kind in KINDS:
        for seed in SEEDS[:7]:
            yield dict(id=f"stream/{kind}/{seed}", kind=kind, initial=seed, chunks=[0, 1, 7, 31, 0, 233, 256, 48])


def protected_cases():
    for kind in KINDS:
        for length in (0, 1, 1 << 32, 1 << 63, MASK):
            row = case(kind, REFUSAL, 0, length, id=f"protected-empty/{kind}/{length}", protection="none")
            row.update(offset=0, result_offset=4088); yield row
        for length, count in ((0, 1), (1, 2), (32, (1 << 32) + 32), (32, 1 << 63), (32, MASK)):
            row = case(kind, MASK, count, length, id=f"protected-extent/{kind}/{length}/{count}", protection="none")
            row.update(offset=0, result_offset=4088); yield row
        for shape in (0, 7, 9, (1 << 32) + 8, (1 << 63) + 8, MASK):
            row = case(kind, MASK, 1, 1, id=f"protected-shape/{kind}/{shape}", protection="none")
            row.update(offset=0, result_offset=4088, result_length=shape); yield row
        for offset, count in ((4095, 1), (4081, 15), (3841, 255), (0, 4096)):
            row = case(kind, MASK, count, count, id=f"readonly-end/{kind}/{count}", protection="readonly")
            row.update(offset=offset, result_offset=4088); yield row
        for subject in ("hia-input", "c-input", "hia-output"):
            row = case(kind, MASK, 0 if subject == "hia-output" else 1, 1,
                       id=f"fault-witness/{kind}/{subject}", protection="fault", subject=subject)
            row.update(offset=0, result_offset=4088); yield row


def variants(source):
    variants = {}
    wrong = source
    for poly in author.POLYNOMIALS.values():
        old = 'bit_polynomial:u64 = const() {"value":' + str(poly) + '}'
        assert source.count(old) == 1; wrong = wrong.replace(old, old.replace(str(poly), str(poly ^ 2)))
    variants["wrong-polynomial"] = wrong
    extent = "extent_fits:bool = compare.le(extent_nbytes,extent_available)"
    assert source.count(extent) == 2
    variants["wrong-extent"] = source.replace(extent, extent.replace("compare.le", "compare.lt"))
    for stage in ("initial", "final"):
        old = stage + '_xor:u64 = const() {"value":' + str(MASK) + '}'
        assert source.count(old) == 1
        variants["missing-" + stage + "-inversion"] = source.replace(old, old.replace(str(MASK), "0"))
    old = "  initialize_crc:u64 = bit.xor(initialize_seed,initialize_initial_xor)"
    assert source.count(old) == 2
    variants["truncated-seed"] = source.replace(old,
        '  initialize_mask:u64 = const() {"value":4294967295}\n'
        '  initialize_narrow:u64 = bit.and(initialize_seed,initialize_mask)\n' + old.replace("initialize_seed,", "initialize_narrow,"))
    shape = "start_shape:bool = compare.eq(start_length,start_eight)"
    assert source.count(shape) == 2
    variants["wrong-output-shape"] = source.replace(shape, shape.replace("compare.eq", "compare.ge"))
    return variants


def control_cases(name):
    for kind in (("nvme",) if name.startswith("missing-") else KINDS):
        row = case(kind, 0xFEDCBA9876543210, 1, 1, id=f"control/{name}/{kind}", byte=0xA5)
        if name == "wrong-output-shape": row["result_length"] = 9
        yield row
