#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent typed regular-inode model for the ordinary owner candidate.

No native function is invoked. Kind 3 is established only by the separately
named inode-open operation. Existing kind 1 remains canonical in-memory data;
its carrier is never interpreted as an ext2 inode. Metadata parsing reuses the
published independent superblock/inode admission model, not generated HIA.
The caller keeps one immutable complete image for every ext2 binding lifetime.
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("regular metadata reference requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_dir_fd_stat_owner_v1_reference as previous

owner = previous.owner
MASK, CONTEXT, OUTPUT = previous.MASK, previous.CONTEXT, previous.OUTPUT
MAX_SIZE = (1 << 63) - 1
INIT, OPEN, DISPATCH = previous.EXPORTS
REGULAR_OPEN = "native_ext2_regular_fd_open_v1"
EXPORTS = (*previous.EXPORTS, REGULAR_OPEN)
STAT_BYTES, STAT_LAYOUT = previous.STAT_BYTES, previous.STAT_LAYOUT
AdmissionError = previous.AdmissionError
pack_stat = previous.pack_stat

def regular_inode(image, number, *, type_errno):
    """Full original metadata admission; logical bytes need not be allocated."""
    superblock = previous.admit_super(image)
    at, mode = previous.admit_inode(image, number, superblock)
    previous.require(mode & 0xF000 == 0x8000, type_errno, "regular-type")
    size = previous.u32(image, at + 4) | previous.u32(image, at + 108) << 32
    # admit_inode already proves this; retain an explicit model invariant.
    assert 0 <= size <= MAX_SIZE
    return superblock, at, mode, size

def metadata(image, number, bound_size):
    superblock, at, mode, size = regular_inode(image, number, type_errno=5)
    previous.require(size == bound_size, 5, "regular-bound-size")
    uid = previous.u16(image, at + 2) | previous.u16(image, at + 120) << 16
    gid = previous.u16(image, at + 24) | previous.u16(image, at + 122) << 16
    return dict(st_dev=previous.DEVICE, st_ino=number, st_nlink=previous.u16(image, at + 26),
                st_mode=mode, st_uid=previous.OVERFLOW_ID if uid == 0xFFFFFFFF else uid,
                st_gid=previous.OVERFLOW_ID if gid == 0xFFFFFFFF else gid, st_rdev=0,
                st_size=size, st_blksize=superblock["block_size"],
                st_blocks=previous.u32(image, at + 28),
                st_atime=previous.signed_seconds(image, at + 8),
                st_mtime=previous.signed_seconds(image, at + 16),
                st_ctime=previous.signed_seconds(image, at + 12))

def _memory_projection(raw):
    """Private projection for unchanged canonical lifecycle; no global mutation."""
    projected = bytearray(raw)
    for index in range(8):
        at = owner.ROWS + index * 64
        if owner.get(raw, at) == 3:
            owner.put(projected, at, 1)
            owner.put(projected, at + 24, 0, 0)
    return bytes(projected)

def bound(raw):
    if len(raw) != CONTEXT:
        return False
    state = owner.decode(raw[owner.STATE:owner.STATE + owner.STATE_BYTES])
    for index, ofd in enumerate(state["ofd"]):
        at = owner.ROWS + index * 64
        if owner.get(raw, at) != 3:
            continue
        if not (ofd[1] == 1 and ofd[3] == 1 and ofd[4] == 0
                and 1 <= owner.get(raw, at + 24) <= 0xFFFFFFFF
                and owner.get(raw, at + 32) <= MAX_SIZE):
            return False
    # The old guard still checks every header/mirror/generation/carrier,
    # canonical reference count, free row and reserved word.
    return owner.bound(_memory_projection(raw))

def _restore_ext2_rows(before, after):
    """Restore surviving kinds after one unchanged operation; freed rows stay zero.

    An old operation never frees and reallocates one OFD in a single call.
    Directory-open chooses a previously free OFD. Close/replace may free an
    existing one; otherwise they only change its generation/reference count.
    """
    raw = bytearray(after)
    state = owner.decode(after[owner.STATE:owner.STATE + owner.STATE_BYTES])
    for index, ofd in enumerate(state["ofd"]):
        at = owner.ROWS + index * 64
        if owner.get(before, at) == 3 and ofd[1]:
            assert ofd[1] == 1 and ofd[3] == 1 and ofd[4] == 0
            owner.put(raw, at, 3, ofd[0], ofd[1], owner.get(before, at + 24),
                      owner.get(before, at + 32), 0, 0, 0)
        elif owner.get(before, at) == 3:
            assert raw[at:at + 64] == bytes(64)
    return bytes(raw)

def _open_regular(image, before, output):
    flags = owner.get(before, 32) & 0xFFFFFFFF
    if flags & 3 or flags & ~(65536 | 524288):
        return -95 & MASK, before, output
    if flags & 65536:
        return -20 & MASK, before, output
    state = owner.decode(before[owner.STATE:owner.STATE + owner.STATE_BYTES])
    slot = next((i for i, row in enumerate(state["fd"]) if row[1] == 0), None)
    index = next((i for i, row in enumerate(state["ofd"]) if row[1] == 0), None)
    if slot is None or index is None:
        return -24 & MASK, before, output
    if state["fd"][slot][0] == MASK or state["ofd"][index][0] == MASK:
        return -75 & MASK, before, output
    inode = owner.get(before, 24)
    try:
        _, _, _, size = regular_inode(image, inode, type_errno=21)
    except AdmissionError as error:
        return -error.errno & MASK, before, output
    generation = state["fd"][slot][0] + 1
    state["fd"][slot] = [generation, index + 1, 1, 0]
    state["flags"][slot] = [generation, int(bool(flags & 524288))]
    state["ofd"][index] = [state["ofd"][index][0] + 1, 1, 0, 1, 0, 1]
    raw = bytearray(before)
    owner.put(raw, owner.ROWS + 64 * index, 3, state["ofd"][index][0], 1, inode, size, 0, 0, 0)
    owner.refresh(raw, state)
    assert bound(raw)
    return slot, bytes(raw), output

def oracle(exported, image, before_context, before_output, *,
           linear_return=None, linear_payload=None):
    assert exported in EXPORTS
    if len(before_context) != CONTEXT or len(before_output) != OUTPUT:
        return -22 & MASK, before_context, before_output
    if exported == INIT:
        return previous.oracle(exported, image, before_context, before_output,
                               linear_return=linear_return, linear_payload=linear_payload)
    if not bound(before_context):
        return -5 & MASK, before_context, before_output
    if exported == REGULAR_OPEN:
        return _open_regular(image, before_context, before_output)
    if exported == DISPATCH:
        nr = owner.get(before_context)
        fd = owner.get(before_context, 24) & 0xFFFFFFFF
        state = owner.decode(before_context[owner.STATE:owner.STATE + owner.STATE_BYTES])
        # Only these two operations gain a new branch. Their FD gate still
        # precedes kind/image access exactly as in the original dispatcher.
        if nr in (5, 8) and fd < 8 and state["fd"][fd][1]:
            index = state["fd"][fd][1] - 1
            at = owner.ROWS + 64 * index
            if owner.get(before_context, at) == 3:
                if nr == 8:
                    return -95 & MASK, before_context, before_output
                try:
                    fields = metadata(image, owner.get(before_context, at + 24),
                                      owner.get(before_context, at + 32))
                except AdmissionError as error:
                    return -error.errno & MASK, before_context, before_output
                return 0, before_context, pack_stat(fields) + before_output[STAT_BYTES:]
    code, after, output = previous.oracle(exported, image, _memory_projection(before_context),
        before_output, linear_return=linear_return, linear_payload=linear_payload)
    return code, _restore_ext2_rows(before_context, after), output

def expected(row):
    return oracle(row["exported"], row["image"], row["context"], row["output"],
                  linear_return=row.get("linear_return"), linear_payload=row.get("linear_payload"))

def regular_context(image, inode, *, flags=524288, bindings=(), generation=None,
                    cursor=0, salt=173):
    """Model-established state only; this helper provides no native-open credit."""
    before = owner.request(owner.initialized(owner.canonical(bindings), salt=salt),
                           nr=MASK, fd=inode, argument=flags)
    code, after, _ = oracle(REGULAR_OPEN, image, before, owner.poison(OUTPUT, 211))
    assert code < 8
    raw = bytearray(after)
    state = owner.decode(after[owner.STATE:owner.STATE + owner.STATE_BYTES])
    index = state["fd"][code][1] - 1
    state["ofd"][index][2] = cursor
    if generation is not None:
        state["ofd"][index][0] = generation
    owner.refresh(raw, state)
    assert bound(raw)
    return bytes(raw), code
