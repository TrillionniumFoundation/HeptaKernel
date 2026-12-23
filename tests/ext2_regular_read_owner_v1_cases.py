#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent raw-format fixtures and whole-buffer goldens for typed reads.

The tiny physical images contain sparse files with large logical offsets. Data
bytes are authored by logical block before a separate recursive pointer-tree
serializer assigns non-contiguous physical blocks. Expected reads use that
logical byte dictionary, never the reference mapper. These are synthetic byte
fixtures, not mounted/fsck/e2fsprogs qualification or native-open evidence.
"""
from __future__ import annotations

import functools
import hashlib
import struct
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit("regular read cases require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_regular_read_owner_v1_reference as reference
import ext2_regular_fd_stat_owner_v1_cases as regular_cases

owner = reference.owner
previous = reference.previous
MASK, CONTEXT, OUTPUT = reference.MASK, reference.CONTEXT, reference.OUTPUT
MAX_POSITION = reference.MAX_POSITION
EXPORT = reference.EXPORT
POISON = bytes((index * 73 + 211) & 255 for index in range(OUTPUT))
ORIGIN = "pure-byte authored logical data; no native/guest/filesystem process"


def put32(raw, offset, value):
    struct.pack_into("<I", raw, offset, value)


def replace_word(raw, offset, value, width=8):
    result = bytearray(raw)
    struct.pack_into({1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[width], result, offset, value)
    return bytes(result)


def logical_payload(logical, block_size):
    pattern = hashlib.sha256(("logical-file-block:" + str(logical)).encode()).digest()
    raw = bytearray((pattern * ((block_size + 31) // 32))[:block_size])
    struct.pack_into("<Q", raw, 0, logical)
    struct.pack_into("<Q", raw, block_size - 8, logical ^ MASK)
    return bytes(raw)


@functools.lru_cache(maxsize=3)
def fixture(block_size):
    assert block_size in (1024, 2048, 4096)
    n = block_size // 4
    double = 12 + n
    triple = double + n * n
    capacity = triple + n ** 3
    eof = min(previous.maximum_size(block_size), capacity * block_size) - 73
    last = (eof - 1) // block_size
    selected = {0, 1, 2, 3, 10, 11, 12, 13, double - 1, double,
                double + 1, double + n - 1, double + n, triple - 1,
                triple, triple + 1, triple + n - 1, triple + n,
                triple + n * n - 1, triple + n * n, last,
                (1 << 32) // block_size - 1, (1 << 32) // block_size,
                (1 << 32) // block_size + 1}
    selected = sorted(index for index in selected if index <= last)
    base = regular_cases.regular_image(eof, block_size=block_size,
        groups=2, blocks_per_group=128, selected_group=1)
    raw = bytearray(base["image"])
    at = base["inode_at"]
    raw[at + 40:at + 100] = bytes(60)
    authored = {index: logical_payload(index, block_size) for index in selected}
    first, bpg = int(block_size == 1024), 128
    free = []
    per_group = []
    for group, record in enumerate(base["records"]):
        available = []
        for number in range(first + (group + 1) * bpg - 1, first + group * bpg - 1, -1):
            bit = number - first - group * bpg
            if not raw[record["block_bitmap"] + bit // 8] & (1 << (bit % 8)):
                available.append(number)
        per_group.append(available)
    # Reverse physical order, interleaving two allocation groups.
    for index in range(max(map(len, per_group))):
        for group in (1, 0):
            if index < len(per_group[group]):
                free.append(per_group[group][index])
    used = []
    def allocate():
        number = free.pop(0)
        group, bit = divmod(number - first, bpg)
        record = base["records"][group]
        raw[record["block_bitmap"] + bit // 8] |= 1 << (bit % 8)
        used.append(number)
        return number
    physical = {}
    for logical in selected:
        number = allocate()
        physical[logical] = number
        raw[number * block_size:(number + 1) * block_size] = authored[logical]
    sites = {logical: [] for logical in selected}
    pointer_blocks = []

    def node(logicals, depth, logical_base):
        assert depth > 0 and logicals
        number = allocate()
        pointer_blocks.append(number)
        width = n ** (depth - 1)
        partitions = {}
        for logical in logicals:
            digit = (logical - logical_base) // width
            assert 0 <= digit < n
            partitions.setdefault(digit, []).append(logical)
        for digit, subset in sorted(partitions.items()):
            position = number * block_size + 4 * digit
            for logical in subset:
                sites[logical].append(position)
            if depth == 1:
                assert len(subset) == 1
                target = physical[subset[0]]
            else:
                target = node(subset, depth - 1, logical_base + digit * width)
            put32(raw, position, target)
        return number

    for logical in selected:
        if logical < 12:
            position = at + 40 + 4 * logical
            sites[logical].append(position)
            put32(raw, position, physical[logical])
    start = 12
    for depth in (1, 2, 3):
        end = start + n ** depth
        subset = [logical for logical in selected if start <= logical < end]
        position = at + 40 + 4 * (11 + depth)
        if subset:
            for logical in subset:
                sites[logical].append(position)
            put32(raw, position, node(subset, depth, start))
        start = end
    assert start == capacity
    put32(raw, at + 28, len(used) * (block_size // 512))
    free_total = 0
    for group, record in enumerate(base["records"]):
        allocated = sum(bool(raw[record["block_bitmap"] + bit // 8] & (1 << (bit % 8)))
                        for bit in range(bpg))
        free_total += bpg - allocated
        struct.pack_into("<HH", raw, record["descriptor"] + 12, bpg - allocated, 15)
    put32(raw, 1036, free_total)
    put32(raw, 1040, 30)
    image = bytes(raw)
    context, fd = reference.regular_context(image, base["inode"])
    assert fd == 0
    return dict(base, image=image, logical_size=eof, entries=n, double=double,
                triple=triple, capacity=capacity, authored=authored, physical=physical,
                pointer_sites={index: tuple(value) for index, value in sites.items()},
                pointer_blocks=tuple(pointer_blocks), unused_block=free[0],
                context=context, fd=fd, origin=ORIGIN)


def data(fix, position, count):
    """Golden payload from the authored logical file, not serialized pointers."""
    take = min(count, max(0, fix["logical_size"] - position))
    block_size = fix["block_size"]
    result = bytearray()
    while len(result) < take:
        logical, start = divmod(position + len(result), block_size)
        size = min(take - len(result), block_size - start)
        raw = fix["authored"].get(logical, bytes(block_size))
        result.extend(raw[start:start + size])
    return bytes(result)


def positioned(context, fd, position, generation=None):
    raw = bytearray(context)
    state = owner.decode(raw[owner.STATE:owner.STATE + owner.STATE_BYTES])
    index = state["fd"][fd & 0xFFFFFFFF][1] - 1
    assert index >= 0
    state["ofd"][index][2] = position
    if generation is not None:
        state["ofd"][index][0] = generation
    owner.refresh(raw, state)
    assert reference.bound(raw)
    return bytes(raw)


def expected_advance(context, result):
    """Independent five-word publication golden; no refresh/cursor_commit call."""
    assert 0 < result <= OUTPUT and owner.get(context) == reference.READ
    fd = owner.get(context, 24) & 0xFFFFFFFF
    index = owner.get(context, owner.STATE + fd * 32 + 8) - 1
    generation = owner.get(context, owner.STATE + 384 + index * 48)
    cursor = owner.get(context, owner.STATE + 400 + index * 48)
    assert generation < MASK and cursor + result <= MAX_POSITION
    raw = bytearray(context)
    for base in (owner.STATE, owner.MIRROR):
        owner.put(raw, base + 384 + index * 48, generation + 1)
        owner.put(raw, base + 400 + index * 48, cursor + result)
    owner.put(raw, owner.ROWS + index * 64 + 8, generation + 1)
    return bytes(raw)


def case(name, image, context, *, category, errno=None, prefix=b"", output=POISON,
         origin=ORIGIN):
    assert errno is None or prefix == b""
    result = len(prefix) if errno is None else -errno & MASK
    after = (expected_advance(context, result)
             if 0 < result <= OUTPUT and owner.get(context) == reference.READ else context)
    return dict(name=name, exported=EXPORT, image=image, context=context, output=output,
                expected_result=result, expected_context=after,
                expected_output=prefix + output[len(prefix):] if errno is None else output,
                category=category, origin=origin)


def read_case(fix, name, *, position, count, nr=0, generation=None, fd=None,
              image=None, prefix=None, errno=None, category="mapped",
              argument=MASK, read_offset=MASK):
    target = fix["fd"] if fd is None else fd
    cursor = position if nr == reference.READ else 73
    before = positioned(fix["context"], target, cursor, generation)
    before = reference.request(before, nr=nr, fd=target, count=count,
        offset=position if nr == reference.PREAD64 else read_offset, argument=argument)
    if prefix is None:
        prefix = b"" if errno is not None else data(fix, position, count)
    return case(name, fix["image"] if image is None else image, before,
                category=category, errno=errno, prefix=prefix)


def assert_result(row, actual):
    assert isinstance(actual, tuple) and len(actual) == 3, row["name"]
    want = (row["expected_result"], row["expected_context"], row["expected_output"])
    assert actual == want, (
        row["name"], row["category"], actual[0], want[0],
        actual[1] == want[1], actual[2] == want[2])


def check_case(row):
    before_image = hashlib.sha256(row["image"]).digest()
    actual = reference.expected(row)
    assert_result(row, actual)
    assert hashlib.sha256(row["image"]).digest() == before_image
    if actual[0] >= 1 << 63 or actual[0] == 0:
        assert actual[1:] == (row["context"], row["output"]), row["name"]
    elif owner.get(row["context"]) == reference.PREAD64:
        assert actual[1] == row["context"], row["name"]
    return actual


def selected_cases():
    """Streaming complete roots: no hundreds-of-megabytes case list required."""
    for block_size in (1024, 2048, 4096):
        fix = fixture(block_size)
        tag = str(block_size)
        for nr in (reference.READ, reference.PREAD64):
            mode = "read" if nr == 0 else "pread"
            for logical in sorted(fix["authored"]):
                position = logical * block_size
                yield read_case(fix, f"{tag}-{mode}-block-{logical}", position=position,
                    count=block_size, nr=nr, category="mapped-tier")
                yield read_case(fix, f"{tag}-{mode}-inner-{logical}", position=position + 31,
                    count=43, nr=nr, category="mapped-partial")
            for boundary in (1, 12, fix["double"], fix["double"] + fix["entries"],
                             fix["triple"], fix["triple"] + fix["entries"],
                             fix["triple"] + fix["entries"] ** 2, (1 << 32) // block_size):
                yield read_case(fix, f"{tag}-{mode}-cross-{boundary}",
                    position=boundary * block_size - 17, count=211, nr=nr,
                    category="cross-block")
            yield read_case(fix, f"{tag}-{mode}-max-unaligned", position=3, count=4096,
                            nr=nr, category="five-block-preflight")
            for label, logical in (
                ("direct", 5), ("single-leaf", 20),
                ("double-subtree", fix["double"] + 3 * fix["entries"] + 11),
                ("triple-leaf", fix["triple"] + 7),
                ("triple-middle", fix["triple"] + 3 * fix["entries"] + 7),
                ("triple-top", fix["triple"] + 3 * fix["entries"] ** 2 + 7)):
                assert logical not in fix["authored"] and logical * block_size < fix["logical_size"]
                yield read_case(fix, f"{tag}-{mode}-hole-{label}", position=logical * block_size + 3,
                                count=99, nr=nr, category="sparse-" + label)
            for word, position in ((12, 12), (13, fix["double"]), (14, fix["triple"])):
                changed = replace_word(fix["image"], fix["inode_at"] + 40 + word * 4, 0, 4)
                yield read_case(fix, f"{tag}-{mode}-hole-root-{word}",
                    position=position * block_size + 5, count=151, nr=nr, image=changed,
                    prefix=bytes(151), category="sparse-zero-root")
            for position, count in ((fix["logical_size"] - 5, 4096),
                                    (fix["logical_size"], 17),
                                    (fix["logical_size"] + 1, 4096),
                                    (fix["logical_size"] - 1, 0)):
                yield read_case(fix, f"{tag}-{mode}-eof-{position}-{count}",
                                position=position, count=count, nr=nr, category="eof")
        # Invalid/nonallocated data and all intermediate levels.
        for logical in (0, 12, fix["double"], fix["triple"]):
            for depth, site in enumerate(fix["pointer_sites"][logical]):
                for kind, target in (("range", len(fix["image"]) // block_size),
                                     ("unallocated", fix["unused_block"])):
                    changed = replace_word(fix["image"], site, target, 4)
                    for nr in (0, 17):
                        yield read_case(fix, f"{tag}-bad-{logical}-{depth}-{kind}-{nr}",
                            position=logical * block_size + 9, count=37, nr=nr,
                            image=changed, errno=5, category="mapping-refusal-" + kind)
        for boundary in (1, 13, fix["double"] + 1, fix["triple"] + 1):
            site = fix["pointer_sites"][boundary][-1]
            changed = replace_word(fix["image"], site, len(fix["image"]) // block_size, 4)
            yield read_case(fix, f"{tag}-second-bad-{boundary}",
                position=boundary * block_size - 17, count=34, image=changed,
                errno=5, category="complete-preflight-no-prefix-leak")
        # Terminal generation is checked only after complete pointer preflight.
        yield read_case(fix, f"{tag}-terminal-read", position=0, count=41,
                        generation=MASK, errno=75, category="generation")
        yield read_case(fix, f"{tag}-terminal-pread", position=0, count=41,
                        generation=MASK, nr=17, category="generation")
        yield read_case(fix, f"{tag}-last-generation", position=0, count=41,
                        generation=MASK - 1, category="generation")
        changed = replace_word(fix["image"], fix["pointer_sites"][0][-1],
                               len(fix["image"]) // block_size, 4)
        yield read_case(fix, f"{tag}-mapping-before-generation", position=0, count=41,
                        generation=MASK, image=changed, errno=5, category="error-priority")
        yield read_case(fix, f"{tag}-metadata-before-generation", position=0, count=41,
                        generation=MASK, image=b"", errno=5, category="error-priority")
        for position, count in ((0, 0), (fix["logical_size"], 31)):
            for nr in (0, 17):
                yield read_case(fix, f"{tag}-terminal-empty-{nr}-{position}", position=position,
                    count=count, nr=nr, generation=MASK, image=b"", prefix=b"",
                    category="empty-without-image-admission")

    fix = fixture(1024)
    base = fix["context"]
    good = reference.request(base, count=31)
    # Shape, canonical state, complete mirror, bound sidecar, and request priority.
    for label, context, output in (
        ("context-short", good[:-1], POISON),
        ("context-long", good + b"x", POISON),
        ("output-short", good, POISON[:-1]),
        ("output-long", good, POISON + b"x")):
        yield case(label, b"", context, output=output, errno=22, category="shape")
    for label, at, value in (
        ("magic", owner.HEADER, 0), ("version", owner.HEADER + 8, 2),
        ("header-reserved", owner.HEADER + 16, 1),
        ("mirror", owner.MIRROR + 3 * 8, 1),
        ("sidecar-generation", owner.ROWS + 8, 0),
        ("sidecar-carrier", owner.ROWS + 16, 2),
        ("sidecar-inode-zero", owner.ROWS + 24, 0),
        ("sidecar-inode-wide", owner.ROWS + 24, 1 << 32),
        ("sidecar-size", owner.ROWS + 32, 1 << 63),
        ("sidecar-reserved", owner.ROWS + 40, 1),
        ("free-sidecar", owner.ROWS + 64, 3),
        ("fd-reserved", owner.STATE + 24, 1),
        ("references", owner.STATE + 384 + 40, 99)):
        bad = replace_word(good, at, value)
        yield case("bound-" + label, b"", bad, errno=5, category="complete-bound")
        bad = reference.request(bad, nr=MASK, fd=MASK, count=MASK, offset=MASK)
        yield case("bound-priority-" + label, b"", bad, errno=5, category="error-priority")
    for nr in (1, 18, 8, 1 << 32, (1 << 32) | 17, MASK):
        yield case("unknown-nr-" + str(nr), b"",
            reference.request(base, nr=nr, fd=MASK, count=MASK, offset=MASK),
            errno=38, category="full-width-nr")
    for offset in (1 << 63, MASK):
        for fd in (0, 7, MASK):
            yield case(f"negative-pread-before-fd-{offset}-{fd}", b"",
                reference.request(base, nr=17, fd=fd, count=MASK, offset=offset),
                errno=22, category="error-priority")
    for fd in (7, 8, MASK, (7 << 32) | 8):
        yield case("bad-fd-" + str(fd), b"",
            reference.request(base, fd=fd, count=MASK), errno=9, category="fd")
    for fd in (1 << 32, 0xFFFFFFFF00000000):
        yield read_case(fix, "fd-low32-" + str(fd), position=0, count=97, fd=fd,
                        category="fd-low32")
    for count in (4097, 1 << 32, (1 << 32) + 17, MASK):
        yield case("full-count-" + str(count), b"",
            reference.request(base, count=count), errno=22, category="full-width-count")
    for argument in (0, 1, 0x40000000, MASK):
        yield read_case(fix, "opaque-argument-" + str(argument), position=7, count=41,
                        argument=argument, category="no-pointer-interpretation")

    # Live directory and memory kind admission precedes count/image.
    directory, fd_dir = owner.directory_context(fix["image"], fix["records"][0]["directory"], inode=2)
    memory = owner.initialized(owner.canonical((dict(fd=0),)))
    for label, context, fd, errno in (("directory", directory, fd_dir, 21), ("memory", memory, 0, 95)):
        for nr in (0, 17):
            for count in (0, 31, MASK):
                yield case(f"{label}-before-count-{nr}-{count}", b"",
                    reference.request(context, nr=nr, fd=fd, count=count), errno=errno,
                    category="kind-before-count")

    for nr in (0, 17):
        for position, count, errno in (
            (MAX_POSITION - 3, 4, 22), (MAX_POSITION - 3, 3, None),
            (MAX_POSITION, 1, 22), (MAX_POSITION, 0, None)):
            yield read_case(fix, f"sum-before-eof-{nr}-{position}-{count}",
                position=position, count=count, nr=nr, image=b"", prefix=b"",
                errno=errno, category="requested-count-overflow")
    for nr in (0, 17):
        yield read_case(fix, "zero-before-image-" + str(nr), position=0, count=0,
                        nr=nr, image=b"", prefix=b"", category="empty-without-image-admission")
        yield read_case(fix, "eof-before-image-" + str(nr), position=fix["logical_size"],
                        count=4096, nr=nr, image=b"", prefix=b"",
                        category="empty-without-image-admission")
    # Full original metadata gate, then regular identity/size.
    at = fix["inode_at"]
    variants = [
        ("extent", b"", 5), ("short-volume", fix["image"][:-1], 5),
        ("magic", replace_word(fix["image"], 1080, 0, 2), 5),
        ("feature", replace_word(fix["image"], 1120, 0x40, 4), 95),
        ("inode-unallocated", replace_word(fix["image"], fix["bitmap"], 0, 1), 5),
        ("links", replace_word(fix["image"], at + 26, 0, 2), 5),
        ("deleted", replace_word(fix["image"], at + 20, 1, 4), 5),
        ("symlink", replace_word(fix["image"], at, 0o120777, 2), 40),
        ("special-type", replace_word(fix["image"], at, 0o020600, 2), 95),
        ("inode-flags", replace_word(fix["image"], at + 32, 0x40000000, 4), 95),
        ("size-mismatch", replace_word(fix["image"], at + 4,
                                      (fix["logical_size"] - 1) & 0xFFFFFFFF, 4), 5),
        ("high-invalid", replace_word(fix["image"], at + 108, 0x80000000, 4), 5),
    ]
    directory_image = replace_word(fix["image"], at, 0o040755, 2)
    directory_image = replace_word(directory_image, at + 108, 0, 4)
    variants.append(("directory-inode", directory_image, 5))
    for label, image, errno in variants:
        for nr in (0, 17):
            yield read_case(fix, f"metadata-{label}-{nr}", position=0, count=31, nr=nr,
                            image=image, errno=errno, category="metadata-admission")

    # A separate oversized raw-format negative fixture tests the original
    # tree-capacity gate. It is not a Linux ext2_max_size admission claim.
    capacity = fix["capacity"]
    enlarged_size = (capacity + 1) * fix["block_size"]
    enlarged = replace_word(fix["image"], at + 4, enlarged_size & 0xFFFFFFFF, 4)
    enlarged = replace_word(enlarged, at + 108, enlarged_size >> 32, 4)
    context = replace_word(base, owner.ROWS + 32, enlarged_size)
    position = capacity * fix["block_size"] - 17
    context = positioned(context, 0, position)
    site = fix["pointer_sites"][capacity - 1][-1]
    enlarged = replace_word(enlarged, site, len(enlarged) // fix["block_size"], 4)
    for count, errno in ((34, 95), (17, 5)):
        yield case("capacity-priority-" + str(count), enlarged,
            reference.request(context, count=count), errno=errno, category="capacity-before-pointers")

    # Empty regular file: count and signed-position gates still run first.
    empty = regular_cases.regular_image(0)
    context, _ = reference.regular_context(empty["image"], empty["inode"])
    for nr in (0, 17):
        yield case("empty-file-" + str(nr), b"",
                   reference.request(context, nr=nr, count=4096), category="empty-file")


def lifecycle_traces():
    """Two retained-operation flows with independent new-read goldens.

    Setup/dup/close/seek use the frozen previous Python owner model. No native
    setup is claimed. Every step retains complete before/after buffers.
    """
    fix = fixture(1024)
    for mixed in (False, True):
        name = "mixed-kinds" if mixed else "shared-independent-reuse"
        context = owner.context(owner.canonical((dict(fd=5),) if mixed else ()))
        output = POISON
        steps = []

        def old_step(label, exported, *, nr=0, fd=0, argument=0, count=0,
                     linear_return=None, linear_payload=None, want=None):
            nonlocal context, output
            before = owner.request(context, nr=nr, fd=fd, argument=argument, count=count)
            result = previous.oracle(exported, fix["image"], before, output,
                                     linear_return=linear_return, linear_payload=linear_payload)
            if want is not None:
                assert result[0] == want & MASK, (name, label, result[0], want)
            steps.append(dict(name=name + "/" + label, exported=exported,
                image=fix["image"], context=before, output=output,
                expected_result=result[0], expected_context=result[1],
                expected_output=result[2], linear_return=linear_return,
                linear_payload=linear_payload, category="retained-model-setup",
                origin="frozen prior model; no native setup credit"))
            context, output = result[1:]

        def new_step(label, *, nr=0, fd=0, count=31, offset=0, errno=None):
            nonlocal context, output
            before = reference.request(context, nr=nr, fd=fd, count=count, offset=offset)
            prefix = b""
            if errno is None:
                state = owner.decode(before[owner.STATE:owner.STATE + owner.STATE_BYTES])
                index = state["fd"][fd & 0xFFFFFFFF][1] - 1
                position = state["ofd"][index][2] if nr == 0 else offset
                prefix = data(fix, position, count)
            row = case(name + "/" + label, fix["image"], before, category="continuous-read",
                       errno=errno, prefix=prefix, output=output)
            # The progression uses the independently authored goldens.
            context, output = row["expected_context"], row["expected_output"]
            steps.append(row)

        old_step("init", previous.INIT, want=0)
        if mixed:
            old_step("directory-open", previous.OPEN, fd=2, argument=524288,
                     linear_return=1024, linear_payload=fix["records"][0]["directory"], want=0)
            old_step("regular-open", previous.REGULAR_OPEN, fd=fix["inode"], argument=524288, want=1)
            new_step("directory-read", fd=0, errno=21)
            new_step("memory-read", fd=5, errno=95)
            old_step("dup-regular", previous.DISPATCH, nr=32, fd=1, want=2)
            new_step("read-original", fd=1, count=19)
            new_step("pread-alias", nr=17, fd=2, count=13, offset=2)
            new_step("read-alias", fd=2, count=23)
            old_step("replace-directory", previous.DISPATCH, nr=33, fd=1, argument=0, want=0)
            new_step("read-replaced", fd=0, count=7)
            old_step("close-original", previous.DISPATCH, nr=3, fd=1, want=0)
            old_step("independent-open", previous.REGULAR_OPEN, fd=fix["inode"], argument=524288, want=1)
            new_step("read-independent", fd=1, count=11)
            new_step("read-old-alias", fd=2, count=5)
            old_step("close-replacement", previous.DISPATCH, nr=3, fd=0, want=0)
            old_step("close-alias", previous.DISPATCH, nr=3, fd=2, want=0)
            new_step("closed-reject", fd=2, errno=9)
            old_step("reuse-open", previous.REGULAR_OPEN, fd=fix["inode"], argument=524288, want=0)
            new_step("reuse-starts-zero", fd=0, count=9)
            old_step("memory-close", previous.DISPATCH, nr=3, fd=5, want=0)
        else:
            old_step("regular-open", previous.REGULAR_OPEN, fd=fix["inode"], argument=524288, want=0)
            new_step("read-7", count=7)
            old_step("dup", previous.DISPATCH, nr=32, fd=0, want=1)
            new_step("alias-read-13", fd=1, count=13)
            new_step("pread-does-not-seek", nr=17, fd=1, count=9, offset=2)
            old_step("tell-20", previous.DISPATCH, nr=8, fd=0, argument=0, count=1, want=20)
            old_step("independent-open", previous.REGULAR_OPEN, fd=fix["inode"], argument=524288, want=2)
            new_step("independent-read-5", fd=2, count=5)
            new_step("shared-read-11", count=11)
            old_step("dup2-replace-independent", previous.DISPATCH, nr=33, fd=1, argument=2, want=2)
            old_step("close-original", previous.DISPATCH, nr=3, fd=0, want=0)
            new_step("alias-after-close", fd=1, count=17)
            old_step("close-first-alias", previous.DISPATCH, nr=3, fd=1, want=0)
            new_step("remaining-alias", fd=2, count=19)
            old_step("close-final-alias", previous.DISPATCH, nr=3, fd=2, want=0)
            new_step("closed-reject", fd=2, errno=9)
            old_step("reuse-open", previous.REGULAR_OPEN, fd=fix["inode"], argument=524288, want=0)
            new_step("reuse-starts-zero", count=31)
            new_step("pread-last-5", nr=17, count=4096, offset=fix["logical_size"] - 5)
            old_step("tell-after-pread", previous.DISPATCH, nr=8, fd=0, argument=0, count=1, want=31)
            old_step("seek-eof", previous.DISPATCH, nr=8, fd=0, argument=0, count=2,
                     want=fix["logical_size"])
            new_step("eof", count=4096)
            old_step("seek-zero", previous.DISPATCH, nr=8, fd=0, argument=0, count=0, want=0)
            new_step("read-4096", count=4096)
            new_step("read-hole", count=4096)
            old_step("close", previous.DISPATCH, nr=3, fd=0, want=0)
        yield dict(name=name, steps=steps, final_context=context, final_output=output,
                   origin="pure model transition chain; no native calls")


def check_trace(trace):
    for row in trace["steps"]:
        if row["exported"] == EXPORT:
            check_case(row)
        else:
            result = previous.expected(row)
            assert_result(row, result)
    assert trace["steps"][-1]["expected_context"] == trace["final_context"]
    assert trace["steps"][-1]["expected_output"] == trace["final_output"]
    return len(trace["steps"])
