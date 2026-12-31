#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Focused pure-Python reference for the isolated nr78 FD owner increment.

The complete tuple-state helpers below are preserved from the pinned original
owner reference. Its import chain is deliberately not imported: that chain
reaches a native ctypes campaign. Only the reviewed selected-image legacy
coordinator model is imported here.

This module models the dispatch entry's common guards, exact unknown-number
refusal and new nr78 branch. Other existing recognized syscall branches are
outside this focused model and raise ValueError after common admission.
Its image domain is the selected coordinator's direct-block fixture domain,
not a complete filesystem or original-C syscall oracle. No native calls occur.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("legacy FD reference requires unoptimized assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import ext2_dir_legacy_emit_batch_v1_cases as coordinator

SCHEMA = "heptakernel.ext2-dir-fd-stat-owner-legacy-v1.focused-reference.v1"
ENTRY = "native_ext2_dir_fd_dispatch"
MASK = (1 << 64) - 1
MAX_POSITION = (1 << 63) - 1
CONTEXT = 1336192
OUTPUT = 4096
HEADER, ROWS, STATE, STATE_BYTES, MIRROR = 128, 192, 704, 8992, 9696
REPLY, STAGE, COORD = 18688, 19200, 23296
MAGIC = int.from_bytes(b"DIROFD01", "little")
LEGACY_NUMBER = 78
PRESERVED_NUMBERS = frozenset((0, 1, 3, 5, 8, 17, 18, 19, 20, 32, 33, 72, 77, 217, 292))
AUTHORITY_START, AUTHORITY_END = 128, 18688

def poison(length, salt=173):
    pattern = bytes((salt + 37 * i) & 255 for i in range(256))
    return (pattern * ((length + 255) // 256))[:length]

def get(raw, at=0):
    return struct.unpack_from('<Q', raw, at)[0]

def put(raw, at, *values):
    struct.pack_into('<' + 'Q' * len(values), raw, at, *(x & MASK for x in values))

def decode(raw):
    assert len(raw) == STATE_BYTES
    return dict(fd=[list(struct.unpack_from('<4Q', raw, i * 32)) for i in range(8)],
                flags=[list(struct.unpack_from('<2Q', raw, 256 + i * 16)) for i in range(8)],
                ofd=[list(struct.unpack_from('<6Q', raw, 384 + i * 48)) for i in range(8)],
                inodes=[(get(raw, 768 + i * 4112), get(raw, 776 + i * 4112),
                         raw[784 + i * 4112:4880 + i * 4112]) for i in range(2)])

def encode(state):
    raw = bytearray(STATE_BYTES)
    for i in range(8):
        put(raw, i * 32, *state['fd'][i])
        put(raw, 256 + i * 16, *state['flags'][i])
        put(raw, 384 + i * 48, *state['ofd'][i])
    for i, (generation, size, payload) in enumerate(state['inodes']):
        assert len(payload) == 4096
        put(raw, 768 + i * 4112, generation, size)
        raw[784 + i * 4112:4880 + i * 4112] = payload
    return bytes(raw)

def valid_state(raw):
    if len(raw) != STATE_BYTES:
        return False
    state = decode(raw)
    counts = [0] * 8
    for fd, flags in zip(state['fd'], state['flags']):
        generation, object_id, mode, reserved = fd
        if object_id > 8 or mode > 3 or reserved or flags[0] != generation or flags[1] > 1:
            return False
        if object_id == 0:
            if mode or flags[1]:
                return False
        else:
            if mode == 0:
                return False
            counts[object_id - 1] += 1
            target = state['ofd'][object_id - 1]
            if not target[1] or target[3] != mode or not target[5]:
                return False
    for index, row in enumerate(state['ofd']):
        generation, inode, cursor, mode, append, references = row
        if references != counts[index]:
            return False
        if inode == 0:
            if any(row[2:]):
                return False
        elif not (generation > 0 and 1 <= inode <= 2 and cursor <= MAX_POSITION
                  and 1 <= mode <= 3 and append in (0, 1024) and references > 0):
            return False
    return all(size <= 4096 for _, size, _ in state['inodes'])

def canonical(bindings=()):
    state = dict(fd=[[10 * (i + 1), 0, 0, 0] for i in range(8)],
                 flags=[[10 * (i + 1), 0] for i in range(8)],
                 ofd=[[100 * (i + 1), 0, 0, 0, 0, 0] for i in range(8)],
                 inodes=[(1000, 6, b'abcdef' + bytes(4090)),
                         (2000, 6, b'UVWXYZ' + bytes(4090))])
    for row in bindings:
        fd, index = row['fd'], row.get('object', row['fd'])
        assert state['fd'][fd][1] == 0
        mode = row.get('mode', 1)
        generation = row.get('fd_generation', state['fd'][fd][0])
        state['fd'][fd] = [generation, index + 1, mode, 0]
        state['flags'][fd] = [generation, row.get('cloexec', 0)]
        target = state['ofd'][index]
        proposed = [row.get('ofd_generation', target[0]), row.get('inode', 1),
                    row.get('cursor', 0), mode, row.get('append', 0)]
        if target[5]:
            assert target[:5] == proposed
        target[:5] = proposed
        target[5] += 1
    raw = encode(state)
    assert valid_state(raw)
    return raw

def context(raw_state=None, *, salt=173):
    raw = bytearray(poison(CONTEXT, salt))
    raw[HEADER:STATE] = bytes(STATE - HEADER)
    raw[MIRROR:MIRROR + STATE_BYTES] = bytes(STATE_BYTES)
    raw[STATE:STATE + STATE_BYTES] = canonical() if raw_state is None else raw_state
    return bytes(raw)

def request(raw, nr=217, fd=0, argument=0, count=4096):
    after = bytearray(raw)
    put(after, 0, nr)
    put(after, 24, fd, argument, count)
    return bytes(after)

def refresh(raw, state):
    packed = encode(state)
    raw[STATE:STATE + STATE_BYTES] = packed
    for i, ofd in enumerate(state['ofd']):
        start = ROWS + 64 * i
        if ofd[1] == 0:
            raw[start:start + 64] = bytes(64)
        else:
            put(raw, start + 8, ofd[0], ofd[1])
    raw[MIRROR:MIRROR + STATE_BYTES] = packed

def bound(raw):
    if raw[HEADER:HEADER + 16] != struct.pack('<QQ', MAGIC, 1) or any(raw[144:192]):
        return False
    packed = raw[STATE:STATE + STATE_BYTES]
    if not valid_state(packed) or packed != raw[MIRROR:MIRROR + STATE_BYTES]:
        return False
    state = decode(packed)
    for index, ofd in enumerate(state['ofd']):
        row = struct.unpack_from('<8Q', raw, ROWS + 64 * index)
        kind, generation, carrier, ext_inode, size, *reserved = row
        if ofd[1] == 0:
            if any(row):
                return False
        elif generation != ofd[0] or carrier != ofd[1] or any(reserved):
            return False
        elif kind == 1:
            if ext_inode or size:
                return False
        elif kind == 2:
            if not (ofd[1] == 1 and ofd[3] == 1 and ofd[4] == 0
                    and 1 <= ext_inode <= 0xffffffff and 1024 <= size <= 1048576 and size % 1024 == 0):
                return False
        else:
            return False
    return True

def cursor_commit(raw, state, index, position):
    target = state['ofd'][index]
    if position == target[2]:
        return position
    if target[0] == MASK:
        return -75
    target[0] += 1
    target[2] = position
    refresh(raw, state)
    return position


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unsigned(value):
    require(type(value) is int and 0 <= value <= MASK,
            "an exact unsigned 64-bit integer is required")
    return value


def initial_owner(*, aliases=(0,), kind="directory", cursor=0,
                  generation=101, inode=2, directory_bytes=1024, salt=173):
    """Construct a fresh admitted owner fixture, without invoking any target.

    All aliases name canonical OFD zero. The header, typed binding, canonical
    state and complete mirror are constructed together. This is an initial
    boundary fixture, not a replay of init/open and never a retained reset.
    """
    require(type(aliases) is tuple and aliases and
            all(type(fd) is int and 0 <= fd < 8 for fd in aliases) and
            len(set(aliases)) == len(aliases), "distinct bounded alias descriptors")
    require(kind in ("directory", "regular"), "focused fixture kind")
    unsigned(cursor); unsigned(generation); unsigned(inode)
    require(cursor <= MAX_POSITION and generation > 0, "admitted OFD controls")
    require(type(directory_bytes) is int and 1024 <= directory_bytes <= 1048576
            and directory_bytes % 1024 == 0 and 1 <= inode <= 0xffffffff,
            "admitted typed directory metadata")
    unsigned(salt)
    require(salt < 256, "byte poison salt")
    bindings = [
        dict(fd=fd, object=0, mode=1, inode=1, cursor=cursor,
             ofd_generation=generation, fd_generation=10 * (fd + 1) + 1)
        for fd in aliases
    ]
    raw = bytearray(context(canonical(bindings), salt=salt))
    state = decode(bytes(raw[STATE:STATE + STATE_BYTES]))
    for index, ofd in enumerate(state["ofd"]):
        if ofd[1]:
            if kind == "directory":
                put(raw, ROWS + 64 * index, 2, ofd[0], ofd[1],
                    inode, directory_bytes, 0, 0, 0)
            else:
                put(raw, ROWS + 64 * index, 1, ofd[0], ofd[1], 0, 0, 0, 0, 0)
    refresh(raw, state)
    put(raw, HEADER, MAGIC, 1)
    require(bound(raw), "initial complete owner is not admitted")
    return bytes(raw)


def case(identifier, raw_image, *, before_context=None, before_output=None,
         number=78, fd=0, argument=0, count=24):
    require(type(identifier) is str and identifier and type(raw_image) is bytes,
            "named byte-image case required")
    for value in (number, fd, argument, count):
        unsigned(value)
    if before_context is None:
        before_context = initial_owner()
    require(type(before_context) is bytes, "exact context owner")
    if len(before_context) == CONTEXT:
        before_context = request(before_context, nr=number, fd=fd,
                                 argument=argument, count=count)
    if before_output is None:
        before_output = poison(OUTPUT, 211)
    require(type(before_output) is bytes, "exact output owner")
    return {
        "id": identifier, "entry": ENTRY, "image": raw_image,
        "context": before_context, "output": before_output,
        "scope": "prepared focused model fixture, not a native observation",
    }


def model(row):
    """Return complete expected owners for the focused dispatch domain."""
    require(type(row) is dict and row.get("entry") == ENTRY,
            "only the focused dispatch export is modeled")
    image, before, output = row["image"], row["context"], row["output"]
    require(all(type(value) is bytes for value in (image, before, output)),
            "three exact immutable input-byte owners are required")
    facts = {
        "scope": "focused pure tuple/selected-image model",
        "stage": "shape", "provider_called": False,
        "provider_return_u64": None, "provider_cursor": None,
        "generation_before": None, "generation_after": None,
    }

    def result(value, after=before, out=output):
        unsigned(value)
        return {
            "return_u64": value, "image_after": image,
            "context_after": bytes(after), "output_after": bytes(out),
            "facts": dict(facts),
        }

    if len(before) != CONTEXT or len(output) != OUTPUT:
        return result((-22) & MASK)
    facts["stage"] = "common"
    if not bound(before):
        return result((-5) & MASK)
    number = get(before)
    facts["stage"] = "number"
    if number != LEGACY_NUMBER:
        require(number not in PRESERVED_NUMBERS,
                "preserved recognized branch is outside this focused model")
        return result((-38) & MASK)
    fd, count = get(before, 24) & 0xffffffff, get(before, 40) & 0xffffffff
    state = decode(before[STATE:STATE + STATE_BYTES])
    facts["stage"] = "fd"
    if fd >= 8 or state["fd"][fd][1] == 0:
        return result((-9) & MASK)
    index = state["fd"][fd][1] - 1
    facts["stage"] = "kind"
    if get(before, ROWS + 64 * index) != 2:
        return result((-20) & MASK)
    facts["stage"] = "capacity"
    if count > OUTPUT:
        return result((-22) & MASK)
    raw = bytearray(before)
    put(raw, COORD, get(raw, ROWS + 64 * index + 24),
        state["ofd"][index][2], count, 0)
    raw[STAGE:STAGE + OUTPUT] = output
    facts["stage"] = "provider"
    facts["provider_called"] = True
    observed = coordinator.model({
        "image": image, "context": bytes(raw[COORD:]), "output": output,
    })
    require(observed["image_after"] == image and
            len(observed["context_after"]) == CONTEXT - COORD and
            len(observed["output_after"]) == OUTPUT,
            "selected provider owner shape or image changed")
    raw[COORD:] = observed["context_after"]
    raw[STAGE:STAGE + OUTPUT] = observed["output_after"]
    position = get(observed["context_after"], 8)
    facts.update(provider_return_u64=observed["return_u64"],
                 provider_cursor=position,
                 generation_before=state["ofd"][index][0])
    committed = cursor_commit(raw, state, index, position)
    facts["generation_after"] = state["ofd"][index][0]
    if committed < 0:
        facts["stage"] = "generation-refusal"
        return result(committed & MASK, raw, output)
    facts["stage"] = "committed"
    return result(observed["return_u64"], raw, observed["output_after"])


def continue_case(previous_input, returned_context, returned_output, *,
                  identifier, count, fd=None):
    """Carry explicit returned owners with only the declared request edits.

    A native consumer must supply actual native-returned owners. This helper
    never calls model(), initializes a new owner, or refreshes authoritative
    state. Count occupies [40,48); optional descriptor occupies [24,32).
    """
    require(type(previous_input) is dict and previous_input.get("entry") == ENTRY,
            "previous focused input")
    require(type(returned_context) is bytes and len(returned_context) == CONTEXT
            and type(returned_output) is bytes and len(returned_output) == OUTPUT,
            "complete explicit returned owners")
    require(len(previous_input["context"]) == CONTEXT and
            len(previous_input["output"]) == OUTPUT, "retained input extents")
    require(type(identifier) is str and identifier, "next case identifier")
    unsigned(count)
    changed = bytearray(returned_context)
    put(changed, 40, count)
    if fd is not None:
        unsigned(fd)
        put(changed, 24, fd)
    following = dict(previous_input)
    following.update(id=identifier, context=bytes(changed), output=returned_output)
    return following


def verify_retained_input(previous_input, previous_result, following, *, count, fd=None):
    require(type(previous_result) is dict and type(following) is dict,
            "retained result and next input mappings")
    require(previous_result["image_after"] == previous_input["image"],
            "immutable image changed across retained history")
    expected = continue_case(
        previous_input, previous_result["context_after"], previous_result["output_after"],
        identifier=following["id"], count=count, fd=fd)
    require(following == expected, "retained input differs from actual returned owners")
    return True
