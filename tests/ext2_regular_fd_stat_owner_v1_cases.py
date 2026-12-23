#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent golden cases for explicit regular-inode descriptors.

Every context established here is a pure-model fixture. No case grants native
open, allocation, physical-image, default-runtime or compiled-stack credit.
The previous complete directory/memory matrices remain available unchanged.
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("regular metadata cases require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_regular_fd_stat_owner_v1_reference as reference
import ext2_dir_fd_stat_owner_v1_cases as previous_cases

owner = reference.owner
MASK, CONTEXT, OUTPUT = reference.MASK, reference.CONTEXT, reference.OUTPUT
MAX_SIZE = reference.MAX_SIZE
INIT, OPEN, DISPATCH, REGULAR_OPEN = reference.EXPORTS
patched = previous_cases.patched

def regular_image(size=513, *, large_file=None, **options):
    fixture = previous_cases.synthetic_image(**options)
    raw, at = fixture["image"], fixture["inode_at"]
    raw = patched(raw, at, 0o100640, 2)
    raw = patched(raw, at + 4, size & 0xFFFFFFFF)
    raw = patched(raw, at + 108, size >> 32)
    if large_file is None:
        large_file = size >= 1 << 31 and fixture["revision"] == 1
    raw = patched(raw, 1124, 2 if large_file else 0)
    raw = patched(raw, fixture["descriptor"] + 16, 0, 2)
    # No block pointer is needed to admit metadata, even for sparse large size.
    raw = patched(raw, at + 40, 0)
    return dict(fixture, image=raw, logical_size=size)

def fields(fixture):
    return dict(st_dev=1, st_ino=fixture["inode"], st_nlink=3, st_mode=0o100640,
                st_uid=0x1234ABCD, st_gid=0x98761234, st_rdev=0,
                st_size=fixture["logical_size"], st_blksize=fixture["block_size"],
                st_blocks=37, st_atime=2147483647, st_mtime=-2147483648, st_ctime=-1)

def stat_context(fixture, **kwargs):
    raw, fd = reference.regular_context(fixture["image"], fixture["inode"], **kwargs)
    return owner.request(raw, nr=5, fd=fd, argument=MASK, count=MASK), fd

def case(name, fixture, *, exported=DISPATCH, image=None, context=None, output=None,
         errno=0, result=None, metadata=None, **extra):
    if context is None:
        if exported == REGULAR_OPEN:
            context = owner.request(owner.initialized(), nr=MASK, fd=fixture["inode"], argument=0)
        else:
            context, _ = stat_context(fixture)
    row = owner.case(name, exported, fixture["image"] if image is None else image,
                     before_context=context, output=output,
                     origin="model-established-explicit-ext2-regular-binding")
    row.update(expected_return=(-errno & MASK) if result is None else result,
               expected_metadata=metadata, **extra)
    return row

def check_case(row):
    result = reference.expected(row)
    assert result[0] == row["expected_return"], (row["name"], result[0], row["expected_return"])
    if row.get("expected_metadata") is not None:
        expected_output = reference.pack_stat(row["expected_metadata"]) + row["output"][144:]
        assert result[0] == 0 and result[2] == expected_output, row["name"]
    if row["exported"] == REGULAR_OPEN:
        assert result[2] == row["output"], row["name"]
        if result[0] >= 1 << 63:
            assert result[1] == row["context"], row["name"]
        else:
            assert reference.bound(result[1]), row["name"]
            state = owner.decode(result[1][owner.STATE:owner.STATE + owner.STATE_BYTES])
            index = state["fd"][result[0]][1] - 1
            at = owner.ROWS + 64 * index
            assert owner.get(result[1], at) == 3
            assert owner.get(result[1], at + 24) == owner.get(row["context"], 24)
            assert owner.get(result[1], at + 32) == row["expected_size"]
            # No metadata-open write may escape canonical/mirror/selected row.
            restored = bytearray(result[1])
            for start, end in ((owner.STATE, owner.STATE + owner.STATE_BYTES),
                               (owner.MIRROR, owner.MIRROR + owner.STATE_BYTES),
                               (at, at + 64)):
                restored[start:end] = row["context"][start:end]
            assert bytes(restored) == row["context"], row["name"]
            assert state["inodes"] == owner.decode(row["context"][owner.STATE:
                owner.STATE + owner.STATE_BYTES])["inodes"], row["name"]
    if (row["exported"] == DISPATCH and len(row["context"]) == CONTEXT
            and owner.get(row["context"]) == 5):
        assert result[1] == row["context"], row["name"]
        assert result[2][144:] == row["output"][144:], row["name"]
        if result[0]:
            assert result[2] == row["output"], row["name"]
    return result

def selected_cases():
    base = regular_image()
    before, fd = stat_context(base)
    assert fd == 0
    expected_fields = fields(base)
    at = base["inode_at"]
    sizes = (0, 1, 511, 513, 1023, 1025, 65536, len(base["image"]) + 1,
             (1 << 20) + 1, (1 << 31) - 1, 1 << 31, (1 << 32) - 1,
             1 << 32, (1 << 32) + 513, MAX_SIZE)
    for size in sizes:
        fixture = regular_image(size)
        yield case("regular-open-size-%d" % size, fixture, exported=REGULAR_OPEN,
                   result=0, expected_size=size)
        yield case("regular-stat-size-%d" % size, fixture, metadata=fields(fixture))
    for block_size, inode_size in ((2048, 256), (4096, 4096), (1024, 1024)):
        fixture = regular_image(17, block_size=block_size, inode_size=inode_size)
        yield case("regular-stat-geometry-%d-%d" % (block_size, inode_size), fixture,
                   metadata=fields(fixture))
    rev0 = regular_image(777, revision=0)
    yield case("regular-stat-revision-zero", rev0, metadata=fields(rev0))
    second = regular_image(3, groups=2, selected_group=1)
    yield case("regular-stat-second-group-inode", second, metadata=fields(second))
    for flags, error in ((0, 0), (524288, 0), (1 << 32, 0), ((1 << 32) | 524288, 0),
                         (1, 95), (2, 95), (3, 95), (4, 95), (1024, 95),
                         (65536, 20), (65536 | 524288, 20), (65536 | 1, 95),
                         (65536 | 4, 95), (MASK, 95)):
        empty = owner.request(owner.initialized(), nr=MASK, fd=base["inode"], argument=flags)
        yield case("regular-open-flags-%x" % flags, base, exported=REGULAR_OPEN,
                   context=empty, errno=error, expected_size=base["logical_size"])
    for inode in (0, 17, (1 << 32) | 2, MASK):
        yield case("regular-open-full-inode-%x" % inode, base, exported=REGULAR_OPEN,
            context=owner.request(owner.initialized(), fd=inode), errno=5)
    directory = previous_cases.synthetic_image()
    yield case("regular-open-rejects-directory", base, exported=REGULAR_OPEN,
               image=directory["image"], errno=21)
    yield case("regular-stat-bound-inode-becomes-directory", base,
               image=directory["image"], context=before, errno=5)
    for name, uid, gid in (("zero", 0, 0), ("last-valid", 0xFFFFFFFE, 0xFFFFFFFE),
                           ("invalid", 0xFFFFFFFF, 0xFFFFFFFF), ("mixed", 0xFFFFFFFF, 65536)):
        image = base["image"]
        for offset, value in ((2, uid & 65535), (120, uid >> 16),
                              (24, gid & 65535), (122, gid >> 16)):
            image = patched(image, at + offset, value, 2)
        yield case("regular-stat-ids-" + name, base, image=image, context=before,
                   metadata=dict(expected_fields, st_uid=65534 if uid == 0xFFFFFFFF else uid,
                                 st_gid=65534 if gid == 0xFFFFFFFF else gid))
    for bits in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        image = base["image"]
        for offset in (8, 12, 16):
            image = patched(image, at + offset, bits)
        signed = bits if bits < 1 << 31 else bits - (1 << 32)
        yield case("regular-stat-times-%x" % bits, base, image=image, context=before,
                   metadata=dict(expected_fields, st_atime=signed, st_mtime=signed, st_ctime=signed))
    for blocks in (0, 1, 0x80000000, 0xFFFFFFFF):
        yield case("regular-stat-blocks-%x" % blocks, base, context=before,
            image=patched(base["image"], at + 28, blocks),
            metadata=dict(expected_fields, st_blocks=blocks))
    for mode in (0o100000, 0o100777, 0o107777):
        yield case("regular-stat-permissions-%o" % mode, base, context=before,
            image=patched(base["image"], at, mode, 2), metadata=dict(expected_fields, st_mode=mode))
    yield case("regular-stat-data-pointer-ignored", base, context=before,
               image=patched(base["image"], at + 40, 0xFFFFFFFF), metadata=expected_fields)
    for pointer in (0, 1, MASK, 0x600000):
        yield case("regular-stat-raw-pointer-%x" % pointer, base,
            context=owner.request(before, nr=5, fd=0, argument=pointer, count=MASK),
            metadata=expected_fields)
    yield case("regular-stat-fd-low32", base,
        context=owner.request(before, nr=5, fd=(1 << 32)), metadata=expected_fields)
    for fd in (8, 0xFFFFFFFF, MASK):
        yield case("regular-stat-badfd-before-image-%x" % fd, base, image=b"",
                   context=owner.request(before, nr=5, fd=fd), errno=9)
    yield case("regular-stat-syscall-not-low32", base, image=b"",
               context=owner.request(before, nr=(1 << 32) | 5, fd=MASK), errno=38)
    memory = owner.initialized(owner.canonical([dict(fd=0, mode=3)]))
    yield case("memory-kind1-stat-stays-unsupported", base, image=b"",
               context=owner.request(memory, nr=5), errno=95)
    yield case("memory-kind1-seek-still-uses-canonical-size", base, image=b"",
               context=owner.request(memory, nr=8, argument=0, count=2), result=6)
    yield case("kind3-reinitialization-refused", base, exported=INIT, image=b"",
               context=before, errno=22)
    for nr in (0, 1, 17, 18, 19, 20, 77):
        yield case("kind3-unsupported-io-%d" % nr, base, image=b"",
                   context=owner.request(before, nr=nr, fd=0, argument=MASK, count=MASK), errno=95)
    yield case("kind3-getdents-is-not-directory", base, image=b"",
               context=owner.request(before, nr=217, count=MASK), errno=20)
    for offset, whence in ((0, 0), (0, 1), (0, 2), (0, 3), (0, 4), (1, 0), (MASK, 5)):
        yield case("kind3-seek-%d-%d" % (offset, whence), base, image=b"",
            context=owner.request(before, nr=8, argument=offset, count=whence), errno=95)
    for argument, error in ((1, 0), ((1 << 32) | 1, 0), (0, 95), (MASK, 95)):
        yield case("kind3-fcntl-%x" % argument, base, image=b"",
            context=owner.request(before, nr=72, argument=argument), errno=error,
            result=1 if error == 0 else None)
    terminal, _ = stat_context(base, generation=MASK, cursor=owner.MAX_POSITION)
    terminal = owner.changed_state(terminal, lambda state:
        (state["fd"][0].__setitem__(0, MASK), state["flags"][0].__setitem__(0, MASK)))
    yield case("kind3-terminal-stat-readonly", base, context=terminal, metadata=expected_fields)
    yield case("kind3-terminal-seek-refused-before-generation", base, image=b"",
               context=owner.request(terminal, nr=8), errno=95)
    for nr in (3, 32):
        yield case("kind3-terminal-lifecycle-%d" % nr, base, image=b"",
                   context=owner.request(terminal, nr=nr), errno=75)
    yield case("kind3-terminal-dup2-self-noop", base, image=b"",
               context=owner.request(terminal, nr=33, argument=0), result=0)
    for length, capacity in ((0, 0), (CONTEXT - 1, OUTPUT), (CONTEXT + 1, OUTPUT),
                             (CONTEXT, 144), (CONTEXT, OUTPUT - 1), (CONTEXT, OUTPUT + 1)):
        for exported in (DISPATCH, REGULAR_OPEN):
            raw = before if length == CONTEXT else owner.poison(length)
            yield case("regular-shape-%s-%d-%d" % (exported, length, capacity), base,
                exported=exported, image=b"", context=raw, output=owner.poison(capacity), errno=22)
    for name, offset, value in (
        ("header", owner.HEADER, owner.MAGIC ^ 1), ("header-tail", 184, 1),
        ("mirror", owner.MIRROR + owner.STATE_BYTES - 8, 1),
        ("generation", owner.ROWS + 8, 999), ("carrier", owner.ROWS + 16, 2),
        ("inode-zero", owner.ROWS + 24, 0), ("inode-wide", owner.ROWS + 24, 1 << 32),
        ("negative-size", owner.ROWS + 32, 1 << 63), ("reserved", owner.ROWS + 56, 1),
        ("free-row", owner.ROWS + 7 * 64, 3)):
        broken = owner.changed_word(before, offset, value)
        for exported in (DISPATCH, REGULAR_OPEN):
            yield case("regular-guard-%s-%s" % (name, exported), base, exported=exported,
                image=b"", context=owner.request(broken, nr=5, fd=MASK, argument=MASK), errno=5)
    for name, change in (
        ("canonical-carrier", lambda state: state["ofd"][0].__setitem__(1, 2)),
        ("canonical-mode", lambda state: (state["fd"][0].__setitem__(2, 3),
                                         state["ofd"][0].__setitem__(3, 3))),
        ("canonical-append", lambda state: state["ofd"][0].__setitem__(4, 1024))):
        broken = owner.changed_state(before, change)
        yield case("regular-guard-" + name, base, image=b"", context=broken, errno=5)
    full = owner.initialized(owner.canonical([dict(fd=i, object=0) for i in range(8)]))
    yield case("regular-capacity-before-image", base, exported=REGULAR_OPEN, image=b"",
        context=owner.request(full, fd=2, argument=0), errno=24)
    for flags, error in ((1, 95), (65536, 20), (65536 | 1, 95)):
        yield case("regular-flags-before-capacity-%d" % flags, base, exported=REGULAR_OPEN,
            image=b"", context=owner.request(full, fd=2, argument=flags), errno=error)
    for table in ("fd", "ofd"):
        for value in (MASK, MASK - 1):
            def change(state, table=table, value=value):
                state[table][0][0] = value
                if table == "fd":
                    state["flags"][0][0] = value
            empty = owner.changed_state(owner.initialized(), change)
            yield case("regular-open-generation-%s-%d" % (table, value), base,
                exported=REGULAR_OPEN, context=owner.request(empty, fd=2, argument=0),
                image=b"" if value == MASK else base["image"], errno=75 if value == MASK else 0,
                expected_size=base["logical_size"])
    errors = (
        ("short-image", base["image"][:2047], 5),
        ("super-magic", patched(base["image"], 1080, 0, 2), 5),
        ("unsupported-revision", patched(base["image"], 1100, 2), 95),
        ("inode-unallocated", patched(base["image"], base["bitmap"], 0, 1), 5),
        ("links-zero", patched(base["image"], at + 26, 0, 2), 5),
        ("deleted", patched(base["image"], at + 20, 1), 5),
        ("symlink", patched(base["image"], at, 0o120777, 2), 40),
        ("fifo", patched(base["image"], at, 0o10700, 2), 95),
        ("unknown-flags", patched(base["image"], at + 32, 1), 95),
        ("large-low-without-feature", regular_image(1 << 31, large_file=False)["image"], 5),
        ("large-high-without-feature", regular_image(1 << 32, large_file=False)["image"], 5),
        ("signed-size-overflow", regular_image(1 << 63, large_file=True)["image"], 5),
        ("u64-size-overflow", regular_image(MASK, large_file=True)["image"], 5),
        ("revision-zero-large", regular_image(1 << 31, revision=0, large_file=False)["image"], 5),
    )
    for name, image, error in errors:
        yield case("regular-open-parser-" + name, base, exported=REGULAR_OPEN, image=image, errno=error)
        yield case("regular-stat-parser-" + name, base, image=image, context=before, errno=error)
    yield case("regular-stat-bound-size-mismatch", base, context=before,
               image=patched(base["image"], at + 4, 514), errno=5)
    for name, mode, links, flags, error in (
        ("live-before-type", 0o120777, 0, 1, 5),
        ("symlink-before-flags", 0o120777, 1, 1, 40),
        ("flags-before-directory", 0o40700, 1, 1, 95)):
        image = patched(patched(patched(base["image"], at, mode, 2), at + 26, links, 2), at + 32, flags)
        for exported in (DISPATCH, REGULAR_OPEN):
            yield case("regular-precedence-%s-%s" % (name, exported), base, exported=exported,
                       image=image, context=before if exported == DISPATCH else None, errno=error)
    for salt in (0, 37, 255):
        yield case("regular-stat-padding-suffix-%d" % salt, base, context=before,
                   output=owner.poison(OUTPUT, salt), metadata=expected_fields)

def legacy_cases():
    yield from previous_cases.legacy_cases()
    yield from previous_cases.selected_cases()

def lifecycle_traces():
    """Two immutable-image pure-model flows, retaining each result as next input."""
    regular = regular_image(513)
    yield from _trace("regular-alias-reuse", regular, (), [
        (INIT, 0, 0, 0, 0, 0), (REGULAR_OPEN, MASK, 2, 524288, 0, 0),
        (DISPATCH, 5, 0, 0, 0, 0), (DISPATCH, 32, 0, 0, 0, 1),
        (DISPATCH, 5, 1, 0, 0, 0), (DISPATCH, 8, 0, 0, 0, -95),
        (DISPATCH, 217, 1, 0, 4096, -20), (REGULAR_OPEN, 0, 2, 0, 0, 2),
        (DISPATCH, 5, 2, 0, 0, 0), (DISPATCH, 33, 1, 2, 0, 2),
        (DISPATCH, 72, 2, 1, 0, 0), (DISPATCH, 3, 0, 0, 0, 0),
        (DISPATCH, 5, 1, 0, 0, 0), (DISPATCH, 3, 1, 0, 0, 0),
        (DISPATCH, 5, 2, 0, 0, 0), (DISPATCH, 3, 2, 0, 0, 0),
        (DISPATCH, 5, 2, 0, 0, -9), (REGULAR_OPEN, 0, 2, 0, 0, 0),
        (DISPATCH, 5, 0, 0, 0, 0),
    ])
    mixed = regular_image((1 << 32) + 513, groups=2, selected_group=1)
    yield from _trace("directory-memory-regular-cross-kind", mixed, (dict(fd=5, mode=3),), [
        (INIT, 0, 0, 0, 0, 0), (OPEN, 0, 2, 65536, 0, 0),
        (REGULAR_OPEN, 0, 18, 0, 0, 1), (DISPATCH, 5, 1, 0, 0, 0),
        (DISPATCH, 5, 0, 0, 0, 0), (DISPATCH, 32, 1, 0, 0, 2),
        (DISPATCH, 33, 0, 1, 0, 1), (DISPATCH, 5, 1, 0, 0, 0),
        (DISPATCH, 3, 2, 0, 0, 0), (REGULAR_OPEN, 0, 18, 524288, 0, 2),
        (DISPATCH, 33, 2, 0, 0, 0), (DISPATCH, 5, 0, 0, 0, 0),
        (DISPATCH, 5, 1, 0, 0, 0), (DISPATCH, 217, 1, 0, 4096, 48),
        (DISPATCH, 8, 1, 0, 0, 0), (DISPATCH, 5, 1, 0, 0, 0),
        (DISPATCH, 5, 5, 0, 0, -95), (DISPATCH, 8, 5, 0, 2, 6),
        (DISPATCH, 3, 0, 0, 0, 0), (DISPATCH, 3, 2, 0, 0, 0),
        (DISPATCH, 3, 1, 0, 0, 0), (REGULAR_OPEN, 0, 18, 0, 0, 0),
        (DISPATCH, 5, 0, 0, 0, 0),
    ])

def _trace(name, fixture, bindings, program):
    raw = owner.context(owner.canonical(bindings))
    output = owner.poison(OUTPUT, 211)
    image = fixture["image"]
    directory = fixture["records"][0]["directory"]
    for number, (exported, nr, fd, argument, count, golden) in enumerate(program):
        before = raw
        requested = owner.request(raw, nr=nr, fd=fd, argument=argument, count=count)
        result = reference.oracle(exported, image, requested, output,
                                  linear_return=len(directory), linear_payload=directory)
        assert result[0] == (golden & MASK), (name, number, result[0], golden)
        assert image == fixture["image"]
        if exported != INIT or result[0] == 0:
            assert reference.bound(result[1])
        row = dict(name="%s-%02d" % (name, number), flow=name, exported=exported,
                   image=image, before_context=before, context=requested, output=output,
                   linear_return=len(directory), linear_payload=directory,
                   expected_return=result[0], expected_context=result[1], expected_output=result[2],
                   origin="pure-model-continuous-state-no-native-call")
        raw, output = result[1], result[2]
        yield row
