#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent selected ext2 images for the complete directory linearizer.

These are raw-format model inputs, not mounted Linux or fsck-qualified images.
The image builder assigns logical bytes before choosing physical locations.
"""
from __future__ import annotations
import struct

MASK = (1 << 64) - 1
BLOCK = 1024
LIMIT = 1048576

def negative(code):
    return (-code) & MASK

def directory_block(index):
    raw = bytearray(((index * 19 + i * 7) & 255) for i in range(BLOCK))
    rows = [(2, b".", 2), (2, b"..", 2)] if index == 0 else []
    rows.append((11, ("n%04d" % index).encode("ascii"), 1))
    offset = 0
    for inode, name, kind in rows:
        length = (8 + len(name) + 3) & ~3
        struct.pack_into("<IHBB", raw, offset, inode, length, len(name), kind)
        raw[offset + 8:offset + 8 + len(name)] = name
        offset += length
    struct.pack_into("<IHBB", raw, offset, 0, BLOCK - offset, 0, 0)
    return bytes(raw)

def maximum_image():
    """Author 1 MiB logical bytes with a bijective physical permutation."""
    total_blocks, first, bpg, ipg = 2049, 1, 8192, 32
    image = bytearray(total_blocks * BLOCK)
    for offset, value in {
        0: ipg, 4: total_blocks, 20: first, 24: 0, 28: 0,
        32: bpg, 36: bpg, 40: ipg, 72: 0, 76: 1,
        84: 11, 92: 0, 96: 2, 100: 0,
    }.items():
        struct.pack_into("<I", image, 1024 + offset, value)
    for offset, value in {56: 0xEF53, 58: 1, 88: 128}.items():
        struct.pack_into("<H", image, 1024 + offset, value)
    bitmap, inode_bitmap, table = 3, 4, 5
    struct.pack_into("<III", image, 2 * BLOCK, bitmap, inode_bitmap, table)
    data = [9 + ((index * 73 + 17) % 1024) for index in range(1024)]
    assert len(set(data)) == 1024 and min(data) == 9 and max(data) == 1032
    logical = [directory_block(index) for index in range(1024)]
    for physical, payload in zip(data, logical):
        image[physical * BLOCK:(physical + 1) * BLOCK] = payload
    single, double_root = 1033, 1037
    double_leaves = (1034, 1035, 1036)
    struct.pack_into("<256I", image, single * BLOCK, *data[12:268])
    for index, physical in enumerate(double_leaves):
        values = data[268 + index * 256:268 + (index + 1) * 256]
        struct.pack_into("<" + "I" * len(values), image, physical * BLOCK, *values)
    struct.pack_into("<3I", image, double_root * BLOCK, *double_leaves)
    root = table * BLOCK + 128
    regular = table * BLOCK + 10 * 128
    struct.pack_into("<H", image, root, 0o40755)
    struct.pack_into("<I", image, root + 4, LIMIT)
    struct.pack_into("<H", image, root + 26, 2)
    struct.pack_into("<I", image, root + 28, (1024 + 5) * 2)
    struct.pack_into("<15I", image, root + 40, *(data[:12] + [single, double_root, 0]))
    file_block = 1038
    struct.pack_into("<H", image, regular, 0o100644)
    struct.pack_into("<I", image, regular + 4, 4)
    struct.pack_into("<H", image, regular + 26, 1)
    struct.pack_into("<I", image, regular + 28, 2)
    struct.pack_into("<I", image, regular + 40, file_block)
    image[file_block * BLOCK:file_block * BLOCK + 4] = b"data"
    occupied = set(range(0, 9)) | set(data) | {single, double_root, *double_leaves, file_block}
    for physical in occupied:
        if physical >= first:
            bit = physical - first
            image[bitmap * BLOCK + bit // 8] |= 1 << (bit % 8)
    for inode in range(1, 12):
        bit = inode - 1
        image[inode_bitmap * BLOCK + bit // 8] |= 1 << (bit % 8)
    free_blocks = total_blocks - first - sum(physical >= first for physical in occupied)
    struct.pack_into("<I", image, 1024 + 12, free_blocks)
    struct.pack_into("<I", image, 1024 + 16, ipg - 11)
    struct.pack_into("<HHH", image, 2 * BLOCK + 12, free_blocks, ipg - 11, 1)
    expected = b"".join(logical)
    assert len(expected) == LIMIT
    assert len(set(data) & {single, double_root, *double_leaves, file_block}) == 0
    sites = dict(root=root, regular=regular, bitmap=bitmap, inode_bitmap=inode_bitmap,
        data=data, single=single, double_root=double_root, double_leaves=double_leaves,
        last_data_pointer=double_leaves[-1] * BLOCK + (1024 - 268 - 512 - 1) * 4)
    return bytes(image), expected, sites

def word(image, offset, value, width=4):
    changed = bytearray(image)
    struct.pack_into({2: "<H", 4: "<I", 8: "<Q"}[width], changed, offset, value)
    return bytes(changed)

def clear_block(image, sites, physical):
    changed = bytearray(image)
    bit = physical - 1
    changed[sites["bitmap"] * BLOCK + bit // 8] &= ~(1 << (bit % 8))
    return bytes(changed)

def short_volume_alias(image, sites):
    """All pointers remain allocated/in range; logical length exceeds volume."""
    changed = bytearray(image)
    root = sites["root"]
    struct.pack_into("<I", changed, 1028, 512)
    struct.pack_into("<I", changed, 1036, 0)
    struct.pack_into("<H", changed, 2 * BLOCK + 12, 0)
    changed[9 * BLOCK:10 * BLOCK] = directory_block(1)
    struct.pack_into("<256I", changed, 10 * BLOCK, *([9] * 256))
    struct.pack_into("<256I", changed, 11 * BLOCK, *([12] * 256))
    struct.pack_into("<256I", changed, 12 * BLOCK, *([9] * 256))
    struct.pack_into("<15I", changed, root + 40, *([9] * 12 + [10, 11, 0]))
    # Metadata blocks3/4/5..8 are disjoint from data9 and pointer10/11/12.
    assert all(changed[sites["bitmap"] * BLOCK + (p - 1) // 8] & (1 << ((p - 1) % 8))
               for p in (9, 10, 11, 12))
    return bytes(changed)

def synthetic_cases():
    image, payload, sites = maximum_image()
    request = struct.pack("<Q", 2)
    before = b"\xA7" * (LIMIT + 19)
    def case(name, source=image, req=request, output=before, error=None, expected=payload):
        return dict(name=name, image=source, request=req, output=output,
            expected_return=negative(error) if error is not None else len(expected),
            expected_output=output if error is not None else expected + output[len(expected):],
            kind="independent-raw-format-selected-structure")
    yield case("permuted-maximum-direct-single-double")
    yield case("exact-capacity", output=before[:LIMIT])
    yield case("short-capacity", output=before[:LIMIT - 1], error=22)
    yield case("zero-capacity", output=b"", error=22)
    yield case("request-short", req=request[:7], error=22)
    yield case("request-long", req=request + b"x", error=22)
    for inode in (0, 33, MASK):
        yield case("inode-range-%d" % inode, req=struct.pack("<Q", inode), error=5)
    yield case("regular-inode", req=struct.pack("<Q", 11), error=20)
    for length, error in ((0, 5), (LIMIT - 1, 5), (LIMIT + BLOCK, 95)):
        yield case("directory-length-%d" % length, source=word(image, sites["root"] + 4, length), error=error)
    yield case("directory-high-size", source=word(image, sites["root"] + 108, 1), error=95)
    yield case("bad-magic", source=word(image, 1080, 0, 2), error=5)
    yield case("unclean-filesystem", source=word(image, 1082, 2, 2), error=95)
    yield case("unsupported-feature", source=word(image, 1120, 4), error=95)
    yield case("without-filetype-feature", source=word(image, 1120, 0))
    yield case("empty-image", source=b"", error=5)
    yield case("short-superblock", source=image[:2047], error=5)
    yield case("truncated-volume", source=image[:1024 * 1024], error=5)
    for label, offset in (
        ("first-direct", sites["root"] + 40),
        ("single-root", sites["root"] + 88),
        ("double-root", sites["root"] + 92),
        ("double-leaf", sites["double_root"] * BLOCK),
        ("last-data", sites["last_data_pointer"]),
    ):
        yield case("hole-" + label, source=word(image, offset, 0), error=5)
    yield case("unallocated-direct", source=word(image, sites["root"] + 40, 1900), error=5)
    yield case("outside-volume-direct", source=word(image, sites["root"] + 40, 2049), error=5)
    for label, physical in (
        ("single-pointer", sites["single"]),
        ("double-pointer", sites["double_root"]),
        ("last-data", sites["data"][-1]),
    ):
        yield case("allocation-" + label, source=clear_block(image, sites, physical), error=5)
    changed = bytearray(image)
    changed[sites["inode_bitmap"] * BLOCK] &= ~2
    yield case("unallocated-directory-inode", source=bytes(changed), error=5)
    yield case("directory-exceeds-declared-volume", source=short_volume_alias(image, sites), error=5)

def source_check():
    image, payload, sites = maximum_image()
    count = 0
    names = set()
    for row in synthetic_cases():
        if row["name"] in names:
            raise ValueError("Duplicate fixture name")
        names.add(row["name"])
        if len(row["output"]) != len(row["expected_output"]):
            raise ValueError("Expected output changes a logical root length")
        count += 1
    # These checks qualify the fixture author only; they execute no HIA.
    return dict(schema="heptakernel.ext2-dir-linear-reference-source.v1",
        cases=count, image_bytes=len(image), directory_bytes=len(payload),
        logical_blocks=1024, distinct_data_blocks=len(set(sites["data"])),
        mapping_tiers=["direct", "single", "double"], volume_alias_negative=True,
        filesystem_mounts=0, fsck_verified=False, native_calls=0, guest_executions=0)
