#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent selected-image model for the resident legacy ext2 coordinator.

The model decodes authored disk bytes and computes complete expected owners.
It does not import an HIA interpreter, original Python oracle, native builder,
loader, compiler or test campaign. Its direct-block fixture profile is narrower
than the unchanged ext2 linearizer. Unsupported fixture geometry raises
ValueError instead of pretending to be a complete filesystem implementation.
All sources and prepared cases are distinct from future observed native calls.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "native_ext2_dir_legacy_emit_batch_v1"
SCHEMA = "heptakernel.ext2-dir-legacy-emit-batch-v1.selected-cases.v1"
MASK = (1 << 64) - 1
SIGN = 1 << 63
INT_MAX = (1 << 31) - 1
BLOCK = 1024
VOLUME_BLOCKS = 64
IMAGE_BYTES = VOLUME_BLOCKS * BLOCK
CONTEXT_BYTES = 1312896
DIRECTORY_OFFSET = 128
DIRECTORY_LIMIT = 1048576
SLOTS_OFFSET = 1048704
SLOT_BYTES = 4128
SLOT_COUNT = 64
SLOTS_BYTES = SLOT_BYTES * SLOT_COUNT
ROOT_INODE_OFFSET = 5 * BLOCK + 128
REGULAR_INODE_OFFSET = 5 * BLOCK + 10 * 128
DATA_BLOCKS = tuple(9 + ((index * 5 + 3) % 12) for index in range(12))
DTYPES = (0, 8, 4, 2, 6, 1, 12, 10)
CORE_SOURCE = "src/ext2_dir_legacy_emit_batch_v1.hepta"
CORE_ABI = "compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json"
PINNED_SOURCES = {
    CORE_SOURCE: (13549, "c1ed8147b35a61da134a88288598e7eeb1c7d1f61aeb53a60394fcd7d92b6225",
                  "9ba84bafcded1a8f1b52012e73873b9e322e8305"),
    CORE_ABI: (15251, "f568af32723012f972cab7c857c39ebe2c361addba252327efc391846b60479b",
               "f805fb2a1df7f6d749b2f48488fb409234429027"),
    "src/ext2_dir_linear.hepta": (37782, "28b6e511b40ce7302802f0cb29d1269bcc110111592f139adc7cbb72de8a1b9d",
                                 "944812fc213e6f9d1a2787fd6802076cffc55139"),
    "src/ext2_dir_snapshot.hepta": (21858, "25572e22b489d3b1459099ff4496d39e84c308068a057f3c62c1b0f492f87566",
                                   "b25099026f3b228809f4d1bdd7e35fb5d0032184"),
    "src/linux_dirent_batch_v1.hepta": (15466, "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731",
                                      "69c1b10148a538135c0caf4e2d0c80e302393250"),
    "tests/linux_reference/dirent64_locked/fs/readdir.c": (15649, "6a0ecdcbd99e8ad8336ad73fa2f04d3d0b562eb929263e63131222343bea424f",
                                                          "f2288841337ad10eea121f64db86109aff1ca104"),
    "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/dir.c": (18918, "d7195316f38d2d7ad0c47f95bec609d097c12735fafc9d61302e1fc3dcd29144",
                                                                    "e17bbc7598c143b5562df91b4dfee7e845a6b096"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unsigned(value, width=64):
    require(type(value) is int and 0 <= value < (1 << width),
            "exact unsigned integer outside its declared width")
    return value


def errno(number):
    require(type(number) is int and number > 0, "positive errno required")
    return (-number) & MASK


def word(raw, offset, width):
    require(type(raw) in (bytes, bytearray), "byte owner required")
    require(type(offset) is int and type(width) is int and width in (1, 2, 4, 8),
            "exact word extent required")
    require(offset >= 0 and offset + width <= len(raw), "word outside owner")
    return int.from_bytes(raw[offset:offset + width], "little")


def write_word(raw, offset, value, width=8):
    require(type(raw) is bytearray, "mutable model owner required")
    unsigned(value, width * 8)
    require(type(offset) is int and offset >= 0 and offset + width <= len(raw),
            "write outside owner")
    raw[offset:offset + width] = value.to_bytes(width, "little")


def poison(length, salt=0xAD):
    require(type(length) is int and 0 <= length <= CONTEXT_BYTES + 1,
            "bounded exact owner length required")
    unsigned(salt, 8)
    pattern = bytes((salt + 37 * index) & 255 for index in range(256))
    return (pattern * ((length + 255) // 256))[:length]


def context(inode=2, cursor=0, capacity=4096, *, salt=0xAD):
    raw = bytearray(poison(CONTEXT_BYTES, salt))
    for offset, value in ((0, inode), (8, cursor), (16, capacity)):
        write_word(raw, offset, value)
    return bytes(raw)


def directory_block(records, *, salt=0x71):
    """Encode explicit (inode, raw name, raw type[, rec_len]) rows.

    Earlier implicit lengths use the minimum valid ext2 extent, at least12.
    The last implicit record consumes the remaining block. This function does
    not repair explicitly supplied malformed rec_len values; such fixtures
    should instead use patch_word on a valid block.
    """
    require(type(records) in (list, tuple) and len(records) > 0,
            "nonempty explicit record sequence required")
    raw = bytearray(poison(BLOCK, salt))
    offset = 0
    for index, row in enumerate(records):
        require(type(row) in (tuple, list) and len(row) in (3, 4), "record tuple")
        inode, name, kind = row[:3]
        unsigned(inode, 32); unsigned(kind, 8)
        require(type(name) is bytes and len(name) <= 255, "ext2 raw name domain")
        minimum = max(12, (len(name) + 11) & ~3)
        extent = row[3] if len(row) == 4 else (
            BLOCK - offset if index == len(records) - 1 else minimum)
        require(type(extent) is int and extent >= minimum and extent % 4 == 0
                and offset + extent <= BLOCK, "authored record extent")
        struct.pack_into("<IHBB", raw, offset, inode, extent, len(name), kind)
        raw[offset + 8:offset + 8 + len(name)] = name
        offset += extent
    require(offset == BLOCK, "records must cover one complete block")
    return bytes(raw)


def image(directory, *, feature=1):
    """Construct a small complete one-group, direct-block-only selected image.

    No mount or fsck qualification is claimed. Logical directory bytes are
    chosen first, then placed at a fixed noncontiguous physical permutation.
    """
    require(type(directory) is bytes and 0 < len(directory) <= 12 * BLOCK
            and len(directory) % BLOCK == 0, "selected direct directory extent")
    require(type(feature) is int and feature in (0, 1), "filetype feature")
    raw = bytearray(IMAGE_BYTES)
    super_words = {
        0: 32, 4: VOLUME_BLOCKS, 20: 1, 24: 0, 28: 0,
        32: 8192, 36: 8192, 40: 32, 72: 0, 76: 1,
        84: 11, 92: 0, 96: 2 if feature else 0, 100: 0,
    }
    for offset, value in super_words.items():
        write_word(raw, BLOCK + offset, value, 4)
    for offset, value in ((56, 0xEF53), (58, 1), (88, 128)):
        write_word(raw, BLOCK + offset, value, 2)
    struct.pack_into("<III", raw, 2 * BLOCK, 3, 4, 5)
    count = len(directory) // BLOCK
    physical = DATA_BLOCKS[:count]
    for index, block in enumerate(physical):
        raw[block * BLOCK:(block + 1) * BLOCK] = directory[index * BLOCK:(index + 1) * BLOCK]
    write_word(raw, ROOT_INODE_OFFSET, 0o40755, 2)
    write_word(raw, ROOT_INODE_OFFSET + 4, len(directory), 4)
    write_word(raw, ROOT_INODE_OFFSET + 26, 2, 2)
    write_word(raw, ROOT_INODE_OFFSET + 28, count * 2, 4)
    for index, block in enumerate(physical):
        write_word(raw, ROOT_INODE_OFFSET + 40 + 4 * index, block, 4)
    write_word(raw, REGULAR_INODE_OFFSET, 0o100644, 2)
    write_word(raw, REGULAR_INODE_OFFSET + 4, 4, 4)
    write_word(raw, REGULAR_INODE_OFFSET + 26, 1, 2)
    write_word(raw, REGULAR_INODE_OFFSET + 28, 2, 4)
    write_word(raw, REGULAR_INODE_OFFSET + 40, 22, 4)
    raw[22 * BLOCK:22 * BLOCK + 4] = b"data"
    occupied = set(range(1, 9)) | set(physical) | {22}
    for block in occupied:
        bit = block - 1
        raw[3 * BLOCK + bit // 8] |= 1 << (bit % 8)
    for inode in range(1, 12):
        bit = inode - 1
        raw[4 * BLOCK + bit // 8] |= 1 << (bit % 8)
    free_blocks = VOLUME_BLOCKS - 1 - len(occupied)
    write_word(raw, BLOCK + 12, free_blocks, 4)
    write_word(raw, BLOCK + 16, 21, 4)
    struct.pack_into("<HHH", raw, 2 * BLOCK + 12, free_blocks, 21, 1)
    return bytes(raw)


def patch_word(raw, offset, value, width=4):
    require(type(raw) is bytes, "immutable byte source required")
    changed = bytearray(raw)
    write_word(changed, offset, value, width)
    return bytes(changed)


def _selected_linear(raw, inode):
    """Decode only the documented small direct-image fixture domain.

    Kernel errnos are supplied for the selected corruptions below. A different
    otherwise valid geometry is outside this oracle, rather than being labeled
    invalid by the full original linearizer.
    """
    require(type(raw) is bytes, "image bytes required")
    unsigned(inode)
    if len(raw) < 2048:
        return errno(5), b"", None
    if word(raw, 1080, 2) != 0xEF53:
        return errno(5), b"", None
    revision, log_block, state, creator = (
        word(raw, 1100, 4), word(raw, 1048, 4),
        word(raw, 1082, 2), word(raw, 1096, 4))
    if revision > 1 or log_block > 2 or state != 1 or creator != 0:
        return errno(95), b"", None
    compatible, incompatible, readonly = (
        word(raw, 1116, 4), word(raw, 1120, 4), word(raw, 1124, 4))
    if compatible & ~56 or incompatible & ~2 or readonly & ~3:
        return errno(95), b"", None
    if revision == 0 and (compatible | incompatible | readonly):
        return errno(95), b"", None
    selected_geometry = {
        1024: 32, 1028: VOLUME_BLOCKS, 1044: 1, 1048: 0, 1052: 0,
        1056: 8192, 1060: 8192, 1064: 32, 1100: 1,
    }
    require(all(word(raw, offset, 4) == value
                for offset, value in selected_geometry.items())
            and word(raw, 1112, 2) == 128,
            "image geometry outside the independent selected direct profile")
    if len(raw) < IMAGE_BYTES:
        return errno(5), b"", None
    require(len(raw) == IMAGE_BYTES, "selected image extent differs")
    require(tuple(word(raw, 2 * BLOCK + offset, 4) for offset in (0, 4, 8))
            == (3, 4, 5), "selected group locations differ")
    require(word(raw, 2 * BLOCK + 12, 2) <= 63
            and word(raw, 2 * BLOCK + 14, 2) <= 32
            and word(raw, 2 * BLOCK + 16, 2) <= 32,
            "selected group counts outside supported bounds")
    if not 1 <= inode <= 32:
        return errno(5), b"", None
    bit = inode - 1
    if not (raw[4 * BLOCK + bit // 8] & (1 << (bit % 8))):
        return errno(5), b"", None
    position = 5 * BLOCK + bit * 128
    mode = word(raw, position, 2) & 0o170000
    links = word(raw, position + 26, 2)
    deleted = word(raw, position + 20, 4)
    flags = word(raw, position + 32, 4)
    if links == 0 or deleted != 0:
        return errno(5), b"", None
    if mode == 0o120000:
        return errno(40), b"", None
    if mode not in (0o100000, 0o040000) or flags & ~131320:
        return errno(95), b"", None
    high_size = word(raw, position + 108, 4)
    if mode == 0o040000 and high_size != 0:
        return errno(95), b"", None
    if mode == 0o100000:
        require(high_size == 0 and word(raw, position + 4, 4) < (1 << 31),
                "large regular inode is outside selected fixtures")
        return errno(20), b"", None
    size = word(raw, position + 4, 4)
    if size > DIRECTORY_LIMIT:
        return errno(95), b"", None
    if size == 0 or size % BLOCK or size > IMAGE_BYTES:
        return errno(5), b"", None
    count = size // BLOCK
    require(count <= 12, "indirect mapping is outside selected fixtures")
    blocks = []
    for index in range(count):
        physical = word(raw, position + 40 + 4 * index, 4)
        if not 1 <= physical < VOLUME_BLOCKS:
            return errno(5), b"", None
        allocation_bit = physical - 1
        if not (raw[3 * BLOCK + allocation_bit // 8]
                & (1 << (allocation_bit % 8))):
            return errno(5), b"", None
        blocks.append(physical)
    payload = b"".join(raw[block * BLOCK:(block + 1) * BLOCK] for block in blocks)
    require(len(payload) == size, "selected linear payload extent")
    return size, payload, (BLOCK, 32, int(bool(incompatible & 2)))


def parse_directory(directory, block_bytes, inode_limit, cursor):
    """Return (errno-or-zero, complete record facts) after full preflight."""
    require(type(directory) is bytes and type(block_bytes) is int
            and block_bytes in (1024, 2048, 4096), "directory profile")
    unsigned(inode_limit, 32); unsigned(cursor)
    if not 0 < len(directory) <= DIRECTORY_LIMIT or len(directory) % block_bytes:
        return errno(22), []
    if cursor > len(directory):
        return errno(22), []
    rows, boundaries = [], {len(directory)}
    offset = 0
    while offset < len(directory):
        if len(directory) - offset < 12:
            return errno(5), []
        inode = word(directory, offset, 4)
        extent = word(directory, offset + 4, 2)
        length = directory[offset + 6]
        raw_type = directory[offset + 7]
        minimum = (length + 11) & ~3
        block_remaining = block_bytes - offset % block_bytes
        if (extent < 12 or extent % 4 or extent < minimum
                or extent > block_remaining or inode > inode_limit):
            return errno(5), []
        boundaries.add(offset)
        rows.append({
            "offset": offset, "extent": extent, "inode": inode,
            "name": directory[offset + 8:offset + 8 + length],
            "raw_type": raw_type,
        })
        offset += extent
    require(offset == len(directory), "record parser complete extent")
    if cursor not in boundaries:
        return errno(22), []
    return 0, rows


def legacy_record_length(name_length):
    require(type(name_length) is int and 0 <= name_length < 4096,
            "bounded raw name length")
    return (name_length + 27) & ~7


def _result(raw_image, context_after, output_after, value, facts):
    unsigned(value)
    return {
        "return_u64": value,
        "image_after": raw_image,
        "context_after": bytes(context_after),
        "output_after": bytes(output_after),
        "facts": dict(facts),
    }


def model(row):
    """Compute full owners from raw input bytes; no native observations used."""
    require(type(row) is dict, "case mapping required")
    raw_image, before_context, before_output = (
        row["image"], row["context"], row["output"])
    require(all(type(raw) is bytes for raw in (
        raw_image, before_context, before_output)), "three exact byte owners")
    facts = {
        "scope": "independent selected-image model; not execution observations",
        "stage": "shape", "linear_bytes": None, "snapshot_count": None,
        "snapshot_cursor": None, "first_live": None, "emitted": 0,
        "legacy_emitter_expected": False,
    }
    if len(before_context) != CONTEXT_BYTES:
        return _result(raw_image, before_context, before_output, errno(22), facts)
    inode, cursor, capacity = struct.unpack_from("<QQQ", before_context)
    if capacity > INT_MAX or capacity > len(before_output):
        facts["stage"] = "capacity"
        return _result(raw_image, before_context, before_output, errno(22), facts)
    after = bytearray(before_context)
    write_word(after, 32, inode)
    code, directory, geometry = _selected_linear(raw_image, inode)
    facts["stage"] = "linear"
    if code >= SIGN:
        return _result(raw_image, after, before_output, code, facts)
    facts["linear_bytes"] = code
    after[DIRECTORY_OFFSET:DIRECTORY_OFFSET + code] = directory
    block_bytes, inode_limit, feature = geometry
    after[40:88] = struct.pack("<6Q", block_bytes, cursor, inode_limit, feature, 64, 0)
    facts["stage"] = "snapshot"
    code, rows = parse_directory(directory, block_bytes, inode_limit, cursor)
    if code >= SIGN:
        return _result(raw_image, after, before_output, code, facts)
    live = [entry for entry in rows if entry["inode"] and entry["offset"] >= cursor]
    selected = live[:SLOT_COUNT]
    count = len(selected)
    snapshot_cursor = live[count]["offset"] if count < len(live) else len(directory)
    for index, entry in enumerate(selected):
        offset = SLOTS_OFFSET + SLOT_BYTES * index
        next_cookie = live[index + 1]["offset"] if index + 1 < len(live) else len(directory)
        raw_type = entry["raw_type"]
        dtype = DTYPES[raw_type] if feature and raw_type < len(DTYPES) else 0
        name = entry["name"]
        after[offset:offset + 32] = struct.pack(
            "<QQIIQ", entry["inode"], next_cookie, len(name), dtype, 0)
        after[offset + 32:offset + 32 + len(name)] = name
        after[offset + 32 + len(name)] = 0
    write_word(after, 48, snapshot_cursor)
    write_word(after, 80, count)
    facts.update(snapshot_count=count, snapshot_cursor=snapshot_cursor)
    if count == 0:
        write_word(after, 8, snapshot_cursor)
        facts["stage"] = "eof"
        return _result(raw_image, after, before_output, 0, facts)
    first_live = selected[0]["offset"]
    after[88:120] = struct.pack("<4Q", count, 0, first_live, capacity)
    facts.update(stage="legacy", first_live=first_live, legacy_emitter_expected=True)
    output = bytearray(before_output)
    consumed, used, cookie = 0, 0, first_live
    rejection = None
    for index, entry in enumerate(selected):
        name = entry["name"]
        if not 0 < len(name) < 4096 or b"/" in name:
            rejection = errno(5)
            break
        extent = legacy_record_length(len(name))
        if extent > capacity - used:
            rejection = errno(22)
            break
        next_cookie = live[index + 1]["offset"] if index + 1 < len(live) else len(directory)
        dtype = DTYPES[entry["raw_type"]] if feature and entry["raw_type"] < 8 else 0
        struct.pack_into("<QQH", output, used, entry["inode"], next_cookie, extent)
        output[used + 18:used + 18 + len(name)] = name
        output[used + 18 + len(name)] = 0
        output[used + extent - 1] = dtype & 15
        used += extent
        consumed += 1
        cookie = next_cookie
    write_word(after, 96, consumed)
    write_word(after, 104, cookie)
    write_word(after, 8, cookie)
    facts["emitted"] = consumed
    facts["first_rejection_u64"] = rejection
    value = used if consumed else rejection
    require(value is not None, "nonempty selected batch has an outcome")
    return _result(raw_image, after, output, value, facts)


def case(identifier, directory=None, *, raw_image=None, inode=2, cursor=0,
         capacity=4096, before_context=None, before_output=None, feature=1):
    require(type(identifier) is str and identifier, "nonempty case identifier")
    if raw_image is None:
        raw_image = image(directory, feature=feature)
    require(type(raw_image) is bytes, "captured image bytes")
    if before_context is None:
        before_context = context(inode, cursor, capacity)
    require(type(before_context) is bytes, "captured context bytes")
    if before_output is None:
        unsigned(capacity)
        require(capacity <= 32768, "large capacity needs explicit bounded output")
        before_output = poison(capacity + 17, 0xD3)
    require(type(before_output) is bytes, "captured output bytes")
    return {
        "id": identifier, "label": identifier, "entry": ENTRY,
        "image": raw_image, "context": before_context, "output": before_output,
        "original_c": None,
        "scope": "prepared independent selected-image case; not a native record",
    }


def base_directory():
    return directory_block([
        (0, b"", 0, 12), (11, b"a", 1, 12),
        (0, b"", 0, 12), (12, b"b", 2, 988),
    ])


def _clear_allocation(raw, bitmap_block, bit):
    changed = bytearray(raw)
    changed[bitmap_block * BLOCK + bit // 8] &= ~(1 << (bit % 8))
    return bytes(changed)


def cases():
    """57 focused ordinary definitions; producing one is not target execution."""
    directory = base_directory()
    raw = image(directory)
    for capacity in (0, 23, 24, 47, 48, 4096):
        yield case("base-capacity-" + str(capacity), raw_image=raw, capacity=capacity)
    for cursor in (12, 24, 36, 1024, 1, 1023, 1025, MASK):
        yield case("base-cursor-" + str(cursor), raw_image=raw, cursor=cursor, capacity=48)
    deleted = directory_block([(0, b"/", 255, 12), (0, b"", 0, 1012)])
    deleted_image = image(deleted)
    for cursor, capacity in ((0, 0), (0, 4096), (12, 0), (1024, 0)):
        yield case("deleted-%d-%d" % (cursor, capacity), raw_image=deleted_image,
                   cursor=cursor, capacity=capacity)
    names = (
        ("empty", b""), ("slash", b"/"), ("nul-slash", b"a\0/b"),
        ("nul-preserved", b"a\0b"), ("non-utf8", b"\xff\xfe"),
        ("long255", b"L" * 255),
    )
    for label, name in names:
        payload = directory_block([(0, b"", 0), (11, name, 1), (0, b"tail", 0)])
        yield case("first-name-" + label, payload)
        if label in ("empty", "slash", "nul-slash"):
            payload = directory_block([(11, b"ok", 1), (12, name, 2), (0, b"tail", 0)])
            yield case("prefix-then-name-" + label, payload)
    typed = directory_block(
        [(11, bytes([65 + kind]), kind) for kind in range(8)]
        + [(12, b"unknown", 255), (0, b"", 0)])
    for feature in (0, 1):
        yield case("dtype-feature-" + str(feature), typed, feature=feature)
    first_block = directory_block([(0, b"", 0, 12), (11, b"a", 1, 12),
                                   (0, b"tail", 0, 1000)])
    second_block = directory_block([(0, b"", 0, 12), (12, b"b", 2, 12),
                                    (0, b"tail", 0, 1000)])
    both = first_block + second_block
    yield case("next-live-across-block", both, capacity=24)
    for count in (64, 65):
        many = directory_block([(11, b"x", 1, 12) for _ in range(count)]
                               + [(0, b"", 0, BLOCK - count * 12)])
        yield case("batch-limit-" + str(count), many, capacity=4096)
    malformed = patch_word(both, BLOCK + 4, 0, 2)
    malformed_image = image(malformed)
    for cursor in (0, 1, len(malformed)):
        yield case("late-corruption-cursor-" + str(cursor),
                   raw_image=malformed_image, cursor=cursor, capacity=24)
    for length in (0, 31, CONTEXT_BYTES - 1, CONTEXT_BYTES + 1):
        yield case("context-length-" + str(length), raw_image=b"",
                   before_context=poison(length), before_output=b"")
    for capacity in (33, INT_MAX + 1, MASK):
        yield case("capacity-control-" + str(capacity), raw_image=b"",
                   capacity=capacity, before_output=poison(32, 0xD3))
    yield case("linear-empty-image", raw_image=b"", capacity=24)
    yield case("linear-bad-magic", raw_image=patch_word(raw, 1080, 0, 2), capacity=24)
    yield case("linear-unsupported-feature", raw_image=patch_word(raw, 1120, 4), capacity=24)
    yield case("linear-regular-inode", raw_image=raw, inode=11, capacity=24)
    for inode in (0, 33, MASK):
        yield case("linear-inode-range-" + str(inode), raw_image=raw,
                   inode=inode, capacity=24)
    yield case("linear-empty-directory",
               raw_image=patch_word(raw, ROOT_INODE_OFFSET + 4, 0), capacity=24)
    yield case("linear-unaligned-directory",
               raw_image=patch_word(raw, ROOT_INODE_OFFSET + 4, 1023), capacity=24)
    yield case("linear-high-directory-size",
               raw_image=patch_word(raw, ROOT_INODE_OFFSET + 108, 1), capacity=24)
    yield case("linear-direct-hole",
               raw_image=patch_word(raw, ROOT_INODE_OFFSET + 40, 0), capacity=24)
    yield case("linear-unallocated-data",
               raw_image=_clear_allocation(raw, 3, DATA_BLOCKS[0] - 1), capacity=24)
    yield case("linear-unallocated-inode",
               raw_image=_clear_allocation(raw, 4, 1), capacity=24)
    yield case("linear-truncated-volume", raw_image=raw[:-1], capacity=24)
    yield case("linear-symlink",
               raw_image=patch_word(raw, ROOT_INODE_OFFSET, 0o120777, 2), capacity=24)


def retained_session():
    """A five-step plan whose consumers must carry their own actual owners."""
    return {
        "id": "leading-tombstone-capacity-retry",
        "initial": case("retained-0", base_directory(), capacity=0,
                        before_output=poison(113, 0xD3)),
        "steps": [
            {"id": "retained-0", "capacity": 0, "caller_update": None},
            {"id": "retained-1", "capacity": 24, "caller_update": [16, 8]},
            {"id": "retained-2", "capacity": 0, "caller_update": [16, 8]},
            {"id": "retained-3", "capacity": 24, "caller_update": [16, 8]},
            {"id": "retained-4", "capacity": 0, "caller_update": [16, 8]},
        ],
        "manual_return_u64": [errno(22), 24, errno(22), 24, 0],
        "manual_cursor": [12, 36, 36, 1024, 1024],
        "native_observations": None,
        "scope": "independent prepared history; actual HIA state must never be replaced with model state",
    }


def continue_case(previous_input, returned_context, returned_output, *,
                  capacity, identifier):
    """Form the next input from explicit returned owners, never from model()."""
    require(type(previous_input) is dict and type(returned_context) is bytes
            and type(returned_output) is bytes, "explicit returned byte owners")
    require(len(returned_context) == len(previous_input["context"]) == CONTEXT_BYTES
            and len(returned_output) == len(previous_input["output"]),
            "retained owner extent changed")
    unsigned(capacity)
    changed = bytearray(returned_context)
    write_word(changed, 16, capacity)
    result = dict(previous_input)
    result.update(id=identifier, label=identifier,
                  context=bytes(changed), output=returned_output)
    return result


def verify_retained_input(previous_input, previous_after, next_input, capacity):
    """Compare complete synthetic/saved owners with only the allowed edit."""
    require(type(previous_after) is dict and type(next_input) is dict,
            "retained mappings")
    expected = continue_case(previous_input, previous_after["context_after"],
                             previous_after["output_after"], capacity=capacity,
                             identifier=next_input["id"])
    require(next_input == expected, "retained input differs from actual previous owners")
    require(previous_after["image_after"] == previous_input["image"],
            "immutable image changed across history")
    return True


def source_paths(root=ROOT):
    root = Path(root)
    return [root / name for name in sorted(
        set(PINNED_SOURCES) | {"tests/ext2_dir_legacy_emit_batch_v1_cases.py"})]


def verify_sources(root=ROOT):
    root = Path(root)
    rows = []
    for path, (length, digest, git_blob) in sorted(PINNED_SOURCES.items()):
        raw = (root / path).read_bytes()
        actual = (
            len(raw), hashlib.sha256(raw).hexdigest(),
            hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
        )
        require(actual == (length, digest, git_blob), "pinned source differs: " + path)
        rows.append({"path": path, "bytes": length, "sha256": digest, "git_blob": git_blob})
    return {"schema": SCHEMA, "status": "SOURCE_IDENTITIES_MATCH", "sources": rows,
            "scope": "file bytes only", "native_or_default_runtime_qualified": False}


def manifest_summary():
    """Prepared corpus identities only; this function does not call model."""
    rows = []
    for row in cases():
        rows.append({
            "id": row["id"],
            "owners": {
                name: {"bytes": len(row[name]), "sha256": hashlib.sha256(row[name]).hexdigest()}
                for name in ("image", "context", "output")
            },
        })
    require(len(rows) == 57 and len({row["id"] for row in rows}) == 57,
            "prepared ordinary count/identifiers differ")
    return {
        "schema": SCHEMA, "status": "PREPARED_CORPUS",
        "ordinary_case_definitions": rows, "ordinary_count": 57,
        "retained_steps": 5, "retained_transitions": 4,
        "actual_model_calls": None, "actual_model_calls_status": "NOT_COUNTED",
        "native_calls": 0, "source_VM_calls": 0,
        "scope": "authored bytes and prepared plans, not a qualification result",
    }
