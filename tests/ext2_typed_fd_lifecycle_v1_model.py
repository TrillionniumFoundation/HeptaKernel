# SPDX-License-Identifier: GPL-2.0-only
"""Independent descriptor-set/aggregate-reference model for typed close_range."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_fd_flags_v1_model as previous

MASK, CONTEXT, OUTPUT = previous.MASK, previous.CONTEXT, previous.OUTPUT
INIT, OPEN, DISPATCH, REGULAR_OPEN = previous.EXPORTS
EXPORTS = previous.EXPORTS
STATE, MIRROR, REPLY, ROWS = previous.STATE, previous.MIRROR, previous.REPLY, previous.ROWS
STATE_BYTES, U32 = 8992, (1 << 32) - 1
OUTPUT_POISON = previous.OUTPUT_POISON
word, put, request = previous.word, previous.put, previous.request
apply_request = previous.apply_request
owner = previous.owner


def oracle(exported, image, context, output, **provider):
    if (exported != DISPATCH or len(context) != CONTEXT or len(output) != OUTPUT
            or not previous.previous.bound(context) or word(context) != 436):
        return previous.oracle(exported, image, context, output, **provider)
    first, last, flags = (word(context, at) & U32 for at in (24, 32, 40))
    after = bytearray(context)
    result = 0
    if first > last or flags & ~6:
        result = -22
    elif flags & 2:
        result = -95
    else:
        state = owner.decode(context[STATE:STATE + STATE_BYTES])
        chosen = [index for index, descriptor in enumerate(state["fd"])
                  if first <= index <= last and descriptor[1]]
        removed = Counter(state["fd"][index][1] - 1 for index in chosen)
        if flags == 4:
            for index in chosen:
                state["flags"][index][1] = 1
        elif (any(state["fd"][index][0] == MASK for index in chosen)
              or any(count > MASK - state["ofd"][index][0]
                     for index, count in removed.items())):
            result = -75
        else:
            for index in chosen:
                generation = state["fd"][index][0] + 1
                state["fd"][index] = [generation, 0, 0, 0]
                state["flags"][index] = [generation, 0]
            for index, count in removed.items():
                row = state["ofd"][index]
                row[0] += count
                row[5] -= count
                assert row[5] >= 0
                if row[5] == 0:
                    row[1:] = [0] * 5
        if result == 0:
            packed = owner.encode(state)
            after[STATE:STATE + STATE_BYTES] = packed
            after[MIRROR:MIRROR + STATE_BYTES] = packed
            for index, obj in enumerate(state["ofd"]):
                start = ROWS + 64 * index
                if obj[1] == 0:
                    after[start:start + 64] = bytes(64)
                else:
                    put(after, start + 8, obj[0])
                    put(after, start + 16, obj[1])
    after[REPLY:REPLY + 96] = bytes(96)
    put(after, REPLY, result)
    return result & MASK, bytes(after), output


def range_request(context, first, last, flags=0, *, number=436):
    return request(context, nr=number, fd=first, command=last, argument=flags)


def mask_context(kind, mask, split=False, *, fd_generations=None, ofd_generations=None):
    assert kind in (1, 2, 3) and 0 <= mask < 256
    fd_generations, ofd_generations = fd_generations or {}, ofd_generations or {}
    bindings = []
    for fd in range(8):
        if mask & (1 << fd):
            obj = fd % 2 if split else 0
            bindings.append(dict(fd=fd, object=obj, fd_generation=fd_generations.get(fd, 10 * (fd + 1)),
                                 ofd_generation=ofd_generations.get(obj, 100 * (obj + 1)),
                                 cloexec=fd & 1))
    raw = bytearray(owner.initialized(owner.canonical(bindings)))
    for index in range(8):
        if word(raw, STATE + 384 + 48 * index + 8):
            put(raw, ROWS + 64 * index, kind)
            if kind != 1:
                put(raw, ROWS + 64 * index + 24, 2 + index)
                put(raw, ROWS + 64 * index + 32, 1024 if kind == 2 else 17)
    for fd, generation in fd_generations.items():
        if not mask & (1 << fd):
            for base in (STATE, MIRROR):
                put(raw, base + 32 * fd, generation)
                put(raw, base + 256 + 16 * fd, generation)
    assert previous.previous.bound(raw)
    return bytes(raw)


def row(name, context, *, output=OUTPUT_POISON, category="range", image=b"", entry=DISPATCH):
    return dict(name=name, entry=entry, inputs=(image, context, output), category=category)


def isolated_cases():
    for kind in (1, 2, 3):
        for mask in (0, 1, 0x55, 0xAA, 0xFF):
            for split in ((False,) if mask in (0, 1) else (False, True)):
                context = mask_context(kind, mask, split)
                for first in range(9):
                    for last in range(first, 9):
                        for flags in (0, 4):
                            yield row(f"kind{kind}-mask{mask:x}-split{int(split)}-{first}-{last}-flags{flags}",
                                      range_request(context, first, last, flags))
                for first, last, flags in ((0, U32, 0), (0, U32, 4), (8, U32, 0),
                        (U32, U32, 4), (4, 3, 0), (1, 0, 2), (0, U32, 1),
                        (0, U32, 8), (0, U32, MASK), (0, U32, 2), (0, U32, 6),
                        ((1 << 61) | 1, (1 << 59) | 5, (1 << 57) | 4)):
                    yield row(f"boundary-kind{kind}-mask{mask:x}-split{int(split)}-{first:x}-{last:x}-{flags:x}",
                              range_request(context, first, last, flags), category="range-boundary")
        for label, context, first, last, flags in (
                ("fd-terminal-close", mask_context(kind, 3, fd_generations={0: MASK}), 0, 1, 0),
                ("fd-terminal-cloexec", mask_context(kind, 3, fd_generations={0: MASK}), 0, 1, 4),
                ("fd-terminal-unselected", mask_context(kind, 3, fd_generations={0: MASK}), 1, 1, 0),
                ("ofd-aggregate-overflow", mask_context(kind, 3, ofd_generations={0: MASK - 1}), 0, 1, 0),
                ("ofd-final-single", mask_context(kind, 3, ofd_generations={0: MASK - 1}), 0, 0, 0),
                ("ofd-terminal-cloexec", mask_context(kind, 3, ofd_generations={0: MASK}), 0, 1, 4),
                ("ofd-terminal-close", mask_context(kind, 3, ofd_generations={0: MASK}), 0, 1, 0),
                ("split-aggregate-overflow", mask_context(kind, 255, True, ofd_generations={1: MASK - 3}), 0, 7, 0),
                ("split-final-exact", mask_context(kind, 255, True, ofd_generations={1: MASK - 4}), 0, 7, 0),
                ("empty-terminal-slot", mask_context(kind, 0, fd_generations={0: MASK}), 0, 7, 0)):
            yield row(f"generation-kind{kind}-{label}", range_request(context, first, last, flags),
                      category="generation")
    context = mask_context(3, 255, True)
    valid = range_request(context, 1, 5, 0)
    for length in (0, 1, 127, CONTEXT - 1, CONTEXT + 1):
        raw = valid[:length] if length < CONTEXT else valid + b"\x5a"
        yield row(f"context-size-{length}", raw, category="shape")
    for length in (0, 1, OUTPUT - 1, OUTPUT + 1):
        out = OUTPUT_POISON[:length] if length < OUTPUT else OUTPUT_POISON + b"\x5a"
        yield row(f"output-size-{length}", valid, output=out, category="shape")
    for name, at, value in (("header-version", 136, 2), ("header-reserved", 144, 1),
            ("typed-reserved", ROWS + 40, 1), ("typed-generation", ROWS + 8, 0),
            ("mirror-mismatch", MIRROR + 256 + 8, 1), ("fd-object", STATE + 8, 9),
            ("flag-generation", STATE + 256, 0), ("bad-flag", STATE + 256 + 8, 2)):
        raw = bytearray(range_request(context, 7, 1, 8))
        put(raw, at, value)
        assert not previous.previous.bound(raw)
        yield row("corrupt-" + name, bytes(raw), category="owner-refusal")
    for number in (0x1000001B4, 0x400001B4, MASK):
        yield row(f"full-number-{number:x}", range_request(context, 0, U32, 0, number=number),
                  category="number")


def lifecycle(block_size):
    fix = previous.read_cases.fixture(block_size)
    inode = fix["inode"]
    steps = [
        ("init", INIT, None),
        ("open", REGULAR_OPEN, dict(nr=MASK, fd=inode, command=0)),
        ("dup", DISPATCH, dict(nr=32)),
        ("independent-open", REGULAR_OPEN, dict(nr=MASK, fd=inode, command=0)),
        ("dup2-replaces-independent", DISPATCH, dict(nr=33, fd=0, command=2)),
        ("dup3-high-cloexec", DISPATCH, dict(nr=292, fd=0, command=7, argument=524288)),
        ("mark-middle", DISPATCH, dict(nr=436, fd=1, command=2, argument=4)),
        ("get-first-unchanged", DISPATCH, dict(fd=0, command=1)),
        ("get-middle-marked", DISPATCH, dict(fd=1, command=1)),
        ("read-shared", DISPATCH, dict(nr=0, fd=0, argument=5)),
        ("pread-middle", DISPATCH, dict(nr=17, fd=1, argument=7, offset=1)),
        ("close-middle", DISPATCH, dict(nr=436, fd=1, command=2, argument=0)),
        ("closed-middle-flags", DISPATCH, dict(fd=1, command=1)),
        ("read-survivor", DISPATCH, dict(nr=0, fd=0, argument=3)),
        ("mark-all", DISPATCH, dict(nr=436, fd=0, command=U32, argument=4)),
        ("high-marked", DISPATCH, dict(fd=7, command=1)),
        ("close-below-high", DISPATCH, dict(nr=436, fd=0, command=6, argument=0)),
        ("read-high-survivor", DISPATCH, dict(nr=0, fd=7, argument=11)),
        ("unknown-flags", DISPATCH, dict(nr=436, fd=0, command=U32, argument=8)),
        ("unshare-refusal", DISPATCH, dict(nr=436, fd=0, command=U32, argument=2)),
        ("reversed-refusal", DISPATCH, dict(nr=436, fd=2, command=1, argument=0)),
        ("full-width-selector", DISPATCH, dict(nr=0x1000001B4, fd=0, command=U32, argument=0)),
        ("low32-mark-high", DISPATCH, dict(nr=436, fd=(1 << 61) | 7, command=MASK, argument=(1 << 57) | 4)),
        ("high-still-marked", DISPATCH, dict(fd=7, command=1)),
        ("close-final-high", DISPATCH, dict(nr=436, fd=7, command=U32, argument=0)),
        ("reopen", REGULAR_OPEN, dict(nr=MASK, fd=inode, command=0)),
        ("read-reused-at-zero", DISPATCH, dict(nr=0, fd=0, argument=9)),
        ("dup-reused", DISPATCH, dict(nr=32)),
        ("close-final-all", DISPATCH, dict(nr=436, fd=0, command=U32, argument=0)),
        ("close-empty-all", DISPATCH, dict(nr=436, fd=0, command=U32, argument=0)),
    ]
    return fix["image"], owner.context(), OUTPUT_POISON, steps
