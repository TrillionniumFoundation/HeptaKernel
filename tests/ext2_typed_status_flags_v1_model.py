# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-state expectations for the typed owner's status flags.

The status operation is specified from the documented state layout, without
importing its author or implementation. Existing models are used only for
unchanged operations and for constructing admitted initial state.
"""
from __future__ import annotations
from pathlib import Path
import struct
import sys
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_fd_lifecycle_v1_model as previous
import ext2_regular_fd_read_dispatch_v1_reference as binding

MASK, CONTEXT, OUTPUT = previous.MASK, previous.CONTEXT, previous.OUTPUT
INIT, OPEN, DISPATCH, REGULAR_OPEN = previous.EXPORTS
EXPORTS = previous.EXPORTS
STATE, MIRROR, REPLY, ROWS = 704, 9696, 18688, 192
STATE_BYTES, U32 = 8992, (1 << 32) - 1
APPEND, LARGEFILE, UNSUPPORTED = 1024, 32768, 2048 | 16384 | 262144
OUTPUT_POISON = previous.OUTPUT_POISON
word, put, request = previous.word, previous.put, previous.request
apply_request = previous.apply_request
owner = binding.owner


def oracle(exported, image, context, output, **provider):
    if (exported != DISPATCH or len(context) != CONTEXT or len(output) != OUTPUT
            or not binding.bound(context) or word(context) != 72
            or (word(context, 32) & U32) not in (3, 4)):
        return previous.oracle(exported, image, context, output, **provider)
    fd, command, argument = (word(context, at) & U32 for at in (24, 32, 40))
    if fd >= 8 or word(context, STATE + 32 * fd + 8) == 0:
        return -9 & MASK, context, output
    index = word(context, STATE + 32 * fd + 8) - 1
    base, typed = STATE + 384 + 48 * index, ROWS + 64 * index
    kind = word(context, typed)
    if command == 4 and kind != 1 and argument & APPEND:
        # Immutable ext2 readers require status zero; refusal precedes the
        # canonical provider and preserves even the private reply bytes.
        return -95 & MASK, context, output
    after = bytearray(context)
    current, epoch = word(context, base + 32), word(context, base)
    if command == 3:
        result = (word(context, base + 24) - 1) | LARGEFILE | current
    elif argument & UNSUPPORTED:
        result = -95
    elif (argument & APPEND) == current:
        result = 0
    elif epoch == MASK:
        result = -75
    else:
        result = 0
        put(after, base, epoch + 1)
        put(after, base + 32, argument & APPEND)
        put(after, typed + 8, epoch + 1)
    after[MIRROR:MIRROR + STATE_BYTES] = after[STATE:STATE + STATE_BYTES]
    after[REPLY:REPLY + 96] = struct.pack("<Q", result & MASK) + bytes(88)
    assert binding.bound(after), "Setter must preserve the typed owner contract"
    return result & MASK, bytes(after), output


def kind_context(kind, fd=0, *, mode=1, append=0, epoch=100, descriptor_epoch=20):
    assert kind in (1, 2, 3) and 0 <= fd < 8
    assert kind == 1 or mode == 1 and append == 0
    alias, independent = (fd + 1) % 8, (fd + 2) % 8
    selected, separate = (fd + 3) % 8, (fd + 4) % 8
    common = dict(object=selected, mode=mode, append=append, ofd_generation=epoch,
                  cursor=3, inode=1)
    packed = owner.canonical([
        dict(fd=fd, fd_generation=descriptor_epoch, cloexec=1, **common),
        dict(fd=alias, fd_generation=30, cloexec=0, **common),
        dict(fd=independent, object=separate, mode=mode, append=0, cursor=2,
             ofd_generation=50, inode=1, cloexec=1),
    ])
    raw = bytearray(owner.initialized(packed))
    at = ROWS + selected * 64
    if kind != 1:
        put(raw, at, kind)
        put(raw, at + 24, 2)
        put(raw, at + 32, 1024 if kind == 2 else 17)
    assert binding.bound(raw)
    return bytes(raw), alias, independent, selected


def row(name, context, *, output=OUTPUT_POISON, category="status", image=b"", entry=DISPATCH):
    return dict(name=name, entry=entry, inputs=(image, context, output), category=category)


def isolated_cases():
    arguments = (0, APPEND, APPEND | 3 | 524288, 8192, 2048, 16384, 262144,
                 APPEND | 2048, (1 << 63) | APPEND)
    for kind in (1, 2, 3):
        for mode in ((1, 2, 3) if kind == 1 else (1,)):
            for fd in (0, 3, 7):
                for append in ((0, APPEND) if kind == 1 else (0,)):
                    context, alias, independent, _ = kind_context(kind, fd, mode=mode, append=append)
                    stem = f"kind{kind}-mode{mode}-fd{fd}-append{append}"
                    for selected in (fd, alias, independent):
                        yield row(stem + f"-get{selected}",
                                  request(context, fd=selected, command=3, argument=MASK))
                    for argument in arguments:
                        yield row(stem + f"-set{argument}",
                                  request(context, fd=fd, command=4, argument=argument))
    context, alias, _, _ = kind_context(1, 7, mode=3)
    for bit in range(32, 64):
        upper = 1 << bit
        yield row(f"fd-upper-{bit}", request(context, fd=7 | upper, command=4, argument=APPEND),
                  category="normalization")
        yield row(f"command-upper-{bit}", request(context, fd=alias, command=3 | upper, argument=MASK),
                  category="normalization")
    for bit in range(64):
        yield row(f"argument-bit-{bit}", request(context, fd=7, command=4, argument=1 << bit),
                  category="argument-bit")
    for kind in (1, 2, 3):
        for epoch in (MASK - 1, MASK):
            context, _, _, _ = kind_context(kind, epoch=epoch, descriptor_epoch=MASK)
            for command, argument in ((3, MASK), (4, 0), (4, APPEND), (4, 2048), (4, MASK)):
                yield row(f"epoch-kind{kind}-{epoch}-{command}-{argument}",
                          request(context, command=command, argument=argument), category="epoch")
    context, _, _, _ = kind_context(1)
    for fd in (6, 8, U32, 1 << 31, MASK):
        for command in (3, 4, MASK):
            yield row(f"invalid-fd-{fd}-{command}",
                      request(context, fd=fd, command=command, argument=MASK), category="fd-precedence")
    for command in (0, 5, U32, MASK):
        yield row(f"unsupported-command-{command}",
                  request(context, command=command, argument=MASK), category="command")
    for number in ((1 << 32) | 72, (1 << 63) | 72, MASK):
        yield row(f"full-number-{number}",
                  request(context, nr=number, command=4, argument=APPEND), category="number")
    for name, at, value in (("header", 136, 2), ("reserved", 144, 1),
                            ("mirror", MIRROR + 200, 1), ("descriptor", STATE + 8, 9),
                            ("sidecar", STATE + 256, 0), ("typed", ROWS + 3 * 64 + 8, 0)):
        damaged = bytearray(context)
        put(damaged, at, value)
        assert not binding.bound(damaged)
        for fd, command, number in ((0, 4, 72), (8, 4, 72), (0, 5, 72), (0, 4, MASK)):
            yield row(f"corrupt-{name}-{fd}-{command}-{number}",
                      request(damaged, nr=number, fd=fd, command=command, argument=MASK),
                      category="owner-refusal")
    valid = request(context, command=4, argument=APPEND)
    for length in (0, 127, CONTEXT - 1, CONTEXT + 1):
        body = valid[:length] if length < CONTEXT else valid + b"x"
        yield row(f"context-size-{length}", body, category="shape")
    for length in (0, OUTPUT - 1, OUTPUT + 1):
        output = OUTPUT_POISON[:length] if length < OUTPUT else OUTPUT_POISON + b"x"
        yield row(f"output-size-{length}", valid, output=output, category="shape")


def lifecycle(block_size):
    image, context, output, old_steps = previous.lifecycle(block_size)
    # A real INIT consumes this canonical resident state. Existing lifecycle
    # operations then retire it before actual ext2 opens, reads and closes.
    canonical = owner.canonical([
        dict(fd=0, object=4, mode=3, cloexec=1, cursor=2),
        dict(fd=1, object=4, mode=3, cloexec=0, cursor=2),
        dict(fd=2, object=5, mode=1, cloexec=1),
    ])
    context = owner.context(canonical)
    steps = [("resident-init", INIT, None)]
    for name, fd, cmd, arg in (
        ("resident-get", 0, 3, 0), ("resident-set-append", 0, 4, APPEND),
        ("resident-get-alias", 1, 3, MASK), ("resident-independent", 2, 3, 0),
        ("resident-fd-local", 1, 2, 1), ("resident-original-fd-bit", 0, 1, 0),
        ("resident-alias-noop", 1, 4, APPEND), ("resident-clear-alias", 1, 4, 0),
        ("resident-clear-visible", 0, 3, 0), ("resident-back-to-append", 1, 4, APPEND),
        ("resident-unrepresented", 0, 4, 2048), ("resident-preserved-after-refusal", 1, 3, 0),
    ):
        steps.append((name, DISPATCH, dict(fd=fd, command=cmd, argument=arg)))
    steps.append(("resident-close-all", DISPATCH, dict(nr=436, fd=0, command=U32, argument=0)))
    for name, entry, patch in old_steps[1:]:
        steps.append((name, entry, patch))
        if name in ("open", "reopen"):
            for suffix, command, argument in (("getfl", 3, MASK), ("noop", 4, 8192),
                                               ("append-refusal", 4, APPEND),
                                               ("getfl-after-refusal", 3, 0)):
                steps.append((name + "-" + suffix, DISPATCH,
                              dict(fd=0, command=command, argument=argument)))
        if name == "dup":
            steps.append(("typed-alias-getfl", DISPATCH, dict(fd=1, command=3, argument=MASK)))
            steps.append(("typed-alias-append-refusal", DISPATCH,
                          dict(fd=1, command=4, argument=APPEND)))
        if name == "closed-middle-flags":
            steps.append(("closed-middle-status", DISPATCH, dict(fd=1, command=3)))
    return image, context, output, steps

