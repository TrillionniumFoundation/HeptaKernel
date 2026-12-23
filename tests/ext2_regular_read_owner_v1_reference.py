#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary typed-regular read/pread64 buffer reference.

This model uses Python integer arithmetic and independently authored block paths.
It reuses the published independent superblock/inode and canonical owner models,
never generated HIA or a native library. The caller retains one immutable complete
ext2 image for each typed binding lifetime. Request word 32 is an opaque value,
not a user pointer. This is not a default syscall, usercopy or physical adoption.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("regular read reference requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_regular_fd_seek_owner_v1_reference as previous

regular = previous.previous
metadata = regular.previous
owner = previous.owner
MASK, CONTEXT, OUTPUT = previous.MASK, previous.CONTEXT, previous.OUTPUT
MAX_POSITION = (1 << 63) - 1
EXPORT = "native_ext2_regular_read_owner_v1"
EXPORTS = (EXPORT,)
READ, PREAD64 = 0, 17
AdmissionError = metadata.AdmissionError
bound = regular.bound
regular_context = regular.regular_context


def request(context, *, nr=READ, fd=0, count=OUTPUT, offset=0, argument=MASK):
    """Request construction only; no interpretation of the opaque argument."""
    raw = bytearray(owner.request(context, nr=nr, fd=fd, argument=argument, count=count))
    owner.put(raw, 48, offset)
    return bytes(raw)


def block_path(logical, block_size):
    """An inode word and zero to three base-n digits, using integer divmod."""
    assert type(logical) is int and logical >= 0
    assert block_size in (1024, 2048, 4096)
    entries = block_size // 4
    if logical < 12:
        return logical, ()
    remainder = logical - 12
    for depth in (1, 2, 3):
        capacity = entries ** depth
        if remainder < capacity:
            digits = []
            for power in range(depth - 1, -1, -1):
                digit, remainder = divmod(remainder, entries ** power)
                digits.append(digit)
            assert remainder == 0 and all(0 <= digit < entries for digit in digits)
            return 11 + depth, tuple(digits)
        remainder -= capacity
    raise AdmissionError(95, "logical-block-capacity")


def allocated_block(image, superblock, number):
    """Zero is a hole; nonzero blocks need the correct group's allocation bit."""
    if number == 0:
        return 0
    metadata.require(superblock["first"] <= number < superblock["blocks"],
                     5, "block-volume")
    group, index = divmod(number - superblock["first"],
                          superblock["blocks_per_group"])
    bitmap = superblock["descriptors"][group][0]
    at = bitmap * superblock["block_size"] + index // 8
    metadata.require(image[at] & (1 << (index % 8)), 5, "block-allocation")
    return number


def mapped_block(image, superblock, inode_at, logical):
    """Validate every nonzero indirect level before reading its next word."""
    block_size = superblock["block_size"]
    inode_word, digits = block_path(logical, block_size)
    number = allocated_block(image, superblock,
                             metadata.u32(image, inode_at + 40 + 4 * inode_word))
    for digit in digits:
        if number == 0:
            return 0
        number = allocated_block(image, superblock,
                                 metadata.u32(image, number * block_size + 4 * digit))
    return number


def mapping_plan(image, superblock, inode_at, position, count):
    """Preflight the complete clamped request before publishing any output.

    The original read-preflight contract tests the final logical capacity before
    walking the first pointer. The returned plan contains only admitted spans.
    """
    assert 0 <= position <= MAX_POSITION and 0 <= count <= OUTPUT
    if count == 0:
        return ()
    block_size = superblock["block_size"]
    entries = block_size // 4
    last = (position + count - 1) // block_size
    metadata.require(last < 12 + entries + entries ** 2 + entries ** 3,
                     95, "read-capacity-before-pointers")
    logical, offset = divmod(position, block_size)
    remaining = count
    spans = []
    while remaining:
        size = min(remaining, block_size - offset)
        block = mapped_block(image, superblock, inode_at, logical)
        spans.append((block, offset, size))
        remaining -= size
        logical += 1
        offset = 0
    assert sum(span[2] for span in spans) == count
    return tuple(spans)


def oracle(image, before_context, before_output):
    """Return unsigned result and the complete two mutable buffers.

    All rejection paths preserve both roots. Shape and complete canonical binding
    precede nr; signed pread offset precedes FD; kind precedes full-width count.
    Empty/EOF returns deliberately do not admit or read the image.
    """
    if len(before_context) != CONTEXT or len(before_output) != OUTPUT:
        return -22 & MASK, before_context, before_output
    if not bound(before_context):
        return -5 & MASK, before_context, before_output
    nr = owner.get(before_context)
    if nr not in (READ, PREAD64):
        return -38 & MASK, before_context, before_output
    offset = owner.get(before_context, 48)
    if nr == PREAD64 and offset > MAX_POSITION:
        return -22 & MASK, before_context, before_output
    fd = owner.get(before_context, 24) & 0xFFFFFFFF
    state = owner.decode(before_context[owner.STATE:owner.STATE + owner.STATE_BYTES])
    if fd >= 8 or state["fd"][fd][1] == 0:
        return -9 & MASK, before_context, before_output
    index = state["fd"][fd][1] - 1
    row_at = owner.ROWS + 64 * index
    kind = owner.get(before_context, row_at)
    if kind == 2:
        return -21 & MASK, before_context, before_output
    if kind != 3:
        assert kind == 1
        return -95 & MASK, before_context, before_output
    count = owner.get(before_context, 40)
    if count > OUTPUT:
        return -22 & MASK, before_context, before_output
    position = state["ofd"][index][2] if nr == READ else offset
    if position + count > MAX_POSITION:
        return -22 & MASK, before_context, before_output
    eof = owner.get(before_context, row_at + 32)
    if count == 0 or position >= eof:
        return 0, before_context, before_output
    try:
        superblock, inode_at, _, image_size = regular.regular_inode(
            image, owner.get(before_context, row_at + 24), type_errno=5)
        metadata.require(image_size == eof, 5, "read-bound-size")
        take = min(count, eof - position)
        spans = mapping_plan(image, superblock, inode_at, position, take)
        if nr == READ:
            metadata.require(state["ofd"][index][0] != MASK, 75,
                             "read-generation-after-mapping")
        # Preflight is complete. Copy from the immutable image only now.
        prefix = b"".join(
            bytes(size) if block == 0
            else image[block * superblock["block_size"] + start:
                       block * superblock["block_size"] + start + size]
            for block, start, size in spans)
        assert len(prefix) == take and 0 < take <= OUTPUT
        after_context = before_context
        if nr == READ:
            raw = bytearray(before_context)
            committed = owner.cursor_commit(raw, state, index, position + take)
            assert committed == position + take
            after_context = bytes(raw)
            assert bound(after_context)
        return take, after_context, prefix + before_output[take:]
    except AdmissionError as error:
        return -error.errno & MASK, before_context, before_output


def expected(row):
    assert row["exported"] == EXPORT
    return oracle(row["image"], row["context"], row["output"])
