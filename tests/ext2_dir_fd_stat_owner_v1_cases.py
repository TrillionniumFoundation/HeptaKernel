#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic cases for the ordinary directory fstat owner increment.

The old 215-case owner matrix is exposed unchanged. New cases are small images
authored independently of HIA and include a metadata-only 1 MiB directory whose
data pointers deliberately do not describe a readable full directory payload.
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("directory fstat cases require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_dir_fd_stat_owner_v1_reference as reference
owner = reference.owner
MASK, OUTPUT, CONTEXT = reference.MASK, reference.OUTPUT, reference.CONTEXT

def patched(raw, offset, value, width=4):
    result = bytearray(raw)
    struct.pack_into({1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[width], result, offset, value)
    return bytes(result)

def synthetic_image(*, block_size=1024, inode_size=128, revision=1,
                    groups=1, blocks_per_group=64, selected_group=0):
    """Small mathematically laid-out complete image, with original profile."""
    assert block_size in (1024, 2048, 4096)
    assert revision in (0, 1) and 0 <= selected_group < groups
    assert 128 <= inode_size <= block_size and inode_size & (inode_size - 1) == 0
    assert revision != 0 or inode_size == 128
    first, ipg = int(block_size == 1024), 16
    blocks = first + groups * blocks_per_group
    raw = bytearray(blocks * block_size)
    log = block_size.bit_length() - 11
    def w32(at, value):
        struct.pack_into("<I", raw, at, value)
    def w16(at, value):
        struct.pack_into("<H", raw, at, value)
    for at, value in ((1024, groups * ipg), (1028, blocks), (1044, first),
                      (1048, log), (1052, log), (1056, blocks_per_group),
                      (1060, blocks_per_group), (1064, ipg), (1096, 0), (1100, revision),
                      (1116, 0), (1120, 2 if revision else 0), (1124, 0)):
        w32(at, value)
    w16(1080, 0xEF53); w16(1082, 1); w16(1112, inode_size)
    table_blocks = (ipg * inode_size + block_size - 1) // block_size
    records = []
    for group in range(groups):
        low = first + group * blocks_per_group
        bb, ib, table = low + 2, low + 3, low + 4
        data = table + table_blocks
        assert data < low + blocks_per_group
        gdt = (first + 1) * block_size + 32 * group
        struct.pack_into("<IIIHHH", raw, gdt, bb, ib, table, 0, 0, 1)
        for block in range(low, data + 1):
            bit = block - low
            raw[bb * block_size + bit // 8] |= 1 << (bit % 8)
        raw[ib * block_size] |= 2
        inode = group * ipg + 2
        at = table * block_size + inode_size
        w16(at, 0o40751); w16(at + 2, 0xABCD); w32(at + 4, block_size)
        w32(at + 8, 0x7FFFFFFF); w32(at + 12, 0xFFFFFFFF); w32(at + 16, 0x80000000)
        w32(at + 20, 0); w16(at + 24, 0x1234); w16(at + 26, 3)
        w32(at + 28, 37); w32(at + 32, 0); w32(at + 40, data)
        w32(at + 108, 0); w16(at + 120, 0x1234); w16(at + 122, 0x9876)
        if inode_size > 128:
            raw[at + 128:at + inode_size] = bytes([0xD7]) * (inode_size - 128)
        directory = bytearray(block_size)
        struct.pack_into("<IHBB", directory, 0, inode, 12, 1, 2 if revision else 0)
        directory[8:9] = b"."
        struct.pack_into("<IHBB", directory, 12, inode, block_size - 12, 2, 2 if revision else 0)
        directory[20:22] = b".."
        raw[data * block_size:(data + 1) * block_size] = directory
        records.append(dict(inode=inode, inode_at=at, bitmap=ib * block_size,
                            block_bitmap=bb * block_size, data_block=data,
                            descriptor=gdt, directory=bytes(directory)))
    selected = records[selected_group]
    return dict(image=bytes(raw), block_size=block_size, inode_size=inode_size,
                revision=revision, records=records, **selected)

def expected_fields(fixture):
    return dict(st_dev=1, st_ino=fixture["inode"], st_nlink=3, st_mode=0o40751,
                st_uid=0x1234ABCD, st_gid=0x98761234, st_rdev=0,
                st_size=fixture["block_size"], st_blksize=fixture["block_size"],
                st_blocks=37, st_atime=2147483647, st_mtime=-2147483648, st_ctime=-1)

def stat_context(fixture, *, cursor=0, generation=None, bindings=(), salt=173):
    state, fd = owner.directory_context(fixture["image"], fixture["directory"],
        inode=fixture["inode"], cursor=cursor, generation=generation,
        bindings=bindings, salt=salt)
    return owner.request(state, nr=5, fd=fd, argument=0xFEDCBA9876543210, count=MASK), fd

def case(name, fixture, *, image=None, context=None, output=None, errno=0, fields=None):
    if context is None:
        context, _ = stat_context(fixture)
    if output is None:
        output = owner.poison(OUTPUT, 211)
    result = owner.case(name, owner.DISPATCH,
        fixture["image"] if image is None else image, fixture["directory"],
        before_context=context, output=output,
        origin="independent-ext2-directory-metadata-image")
    result["expected_return"] = -errno & MASK
    result["expected_metadata"] = fields
    return result

def legacy_cases():
    """No prior scenario is dropped; only nr5 directory oracle results change."""
    yield from owner.selected_cases()

def selected_cases():
    base = synthetic_image()
    before, fd = stat_context(base)
    assert fd == 0
    fields = expected_fields(base)
    at = base["inode_at"]
    yield case("stat-default-complete-fields", base, context=before, fields=fields)
    for block_size, inode_size in ((2048, 256), (4096, 4096), (1024, 1024)):
        fixture = synthetic_image(block_size=block_size, inode_size=inode_size)
        yield case("stat-block-inode-size-%d-%d" % (block_size, inode_size), fixture,
                   fields=expected_fields(fixture))
    revision0 = synthetic_image(revision=0)
    revision0["image"] = patched(revision0["image"], 1112, 4096, 2)
    yield case("stat-revision-zero-fixed-inode-size", revision0, fields=expected_fields(revision0))
    second = synthetic_image(groups=2, selected_group=1)
    yield case("stat-second-group-inode", second, fields=expected_fields(second))
    for name, uid, gid in (("zero", 0, 0), ("u16max", 65535, 65535),
                           ("first-high", 65536, 65536), ("high", 0x80000001, 0xF1234567),
                           ("last-valid", 0xFFFFFFFE, 0xFFFFFFFE),
                           ("invalid", 0xFFFFFFFF, 0xFFFFFFFF),
                           ("uid-invalid", 0xFFFFFFFF, 0x1234),
                           ("gid-invalid", 0x4321, 0xFFFFFFFF)):
        raw = base["image"]
        for offset, value in ((2, uid & 65535), (120, uid >> 16),
                              (24, gid & 65535), (122, gid >> 16)):
            raw = patched(raw, at + offset, value, 2)
        expected = dict(fields, st_uid=65534 if uid == 0xFFFFFFFF else uid,
                        st_gid=65534 if gid == 0xFFFFFFFF else gid)
        yield case("stat-uid-gid-" + name, base, image=raw, context=before, fields=expected)
    for bits in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        raw = base["image"]
        for offset in (8, 12, 16):
            raw = patched(raw, at + offset, bits)
        seconds = bits if bits < 1 << 31 else bits - (1 << 32)
        expected = dict(fields, st_atime=seconds, st_mtime=seconds, st_ctime=seconds)
        yield case("stat-signed-times-%08x" % bits, base, image=raw, context=before, fields=expected)
    for blocks in (0, 1, 0x80000000, 0xFFFFFFFF):
        yield case("stat-i-blocks-raw-%d" % blocks, base,
            image=patched(base["image"], at + 28, blocks), context=before,
            fields=dict(fields, st_blocks=blocks))
    for mode in (0o40000, 0o40777, 0o47777):
        yield case("stat-full-permission-mode-%o" % mode, base,
            image=patched(base["image"], at, mode, 2), context=before, fields=dict(fields, st_mode=mode))
    for links in (1, 65535):
        yield case("stat-links-%d" % links, base,
            image=patched(base["image"], at + 26, links, 2), context=before,
            fields=dict(fields, st_nlink=links))
    yield case("stat-all-supported-inode-flags", base,
        image=patched(base["image"], at + 32, 131320), context=before, fields=fields)
    for value in (0, 0xFFFFFFFF):
        yield case("stat-data-block-unreadable-%d" % value, base,
            image=patched(base["image"], at + 40, value), context=before, fields=fields)
    data_bad = bytearray(base["image"])
    start = base["data_block"] * base["block_size"]
    data_bad[start:start + base["block_size"]] = bytes([0xEF]) * base["block_size"]
    yield case("stat-data-block-malformed-records-ignored", base, image=bytes(data_bad),
               context=before, fields=fields)
    for pointer in (0, 1, MASK, 0x600000, 0xFFFFFFFF80000000):
        yield case("stat-host-buffer-ignores-raw-pointer-%x" % pointer, base,
            context=owner.request(before, nr=5, fd=0, argument=pointer, count=MASK), fields=fields)
    yield case("stat-fd-low32", base,
        context=owner.request(before, nr=5, fd=0xDEADBEEF00000000), fields=fields)
    for rawfd in (8, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
        yield case("stat-invalid-fd-%x" % rawfd, base, image=b"",
            context=owner.request(before, nr=5, fd=rawfd), errno=9)
    yield case("stat-closed-fd-before-image", base, image=b"",
        context=owner.request(owner.initialized(), nr=5, fd=0), errno=9)
    yield case("stat-number-not-truncated-to-low32", base, image=b"",
        context=owner.request(before, nr=(1 << 32) | 5, fd=MASK), errno=38)
    regular = owner.initialized(owner.canonical([dict(fd=0, mode=3)]))
    yield case("stat-regular-stays-unsupported-before-image", base, image=b"",
        context=owner.request(regular, nr=5), errno=95)
    terminal, _ = stat_context(base, cursor=owner.MAX_POSITION, generation=MASK)
    terminal = owner.changed_state(terminal, lambda state:
        (state["fd"][0].__setitem__(0, MASK), state["flags"][0].__setitem__(0, MASK)))
    yield case("stat-terminal-generations-and-cursor-readonly", base, context=terminal, fields=fields)
    state = owner.decode(before[owner.STATE:owner.STATE + owner.STATE_BYTES])
    assert owner.close_or_dup(state, 32, 0) == 1
    shared = bytearray(before); owner.refresh(shared, state)
    for alias in (0, 1):
        yield case("stat-alias-%d-same-inode" % alias, base,
            context=owner.request(bytes(shared), nr=5, fd=alias), fields=fields)
    last, lastfd = stat_context(base, bindings=tuple(dict(fd=i) for i in range(7)))
    assert lastfd == 7
    yield case("stat-last-fd-last-ofd", base, context=last, fields=fields)
    for length, capacity in ((0, 0), (CONTEXT - 1, OUTPUT), (CONTEXT + 1, OUTPUT),
                             (CONTEXT, 0), (CONTEXT, 144), (CONTEXT, OUTPUT - 1),
                             (CONTEXT, OUTPUT + 1)):
        context = before if length == CONTEXT else owner.poison(length)
        yield case("stat-root-shape-%d-%d" % (length, capacity), base, image=b"",
                   context=context, output=owner.poison(capacity), errno=22)
    for name, offset, value in (
        ("header", owner.HEADER, owner.MAGIC ^ 1),
        ("header-tail", 184, 1),
        ("mirror-last", owner.MIRROR + owner.STATE_BYTES - 8, 1),
        ("sidecar-generation", owner.ROWS + 8, 19),
        ("sidecar-reserved", owner.ROWS + 56, 1),
        ("canonical-unselected-reserved", owner.STATE + 7 * 32 + 24, 1)):
        broken = owner.changed_word(before, offset, value)
        yield case("stat-common-" + name, base, image=b"",
                   context=owner.request(broken, nr=5, fd=MASK), errno=5)
    yield case("stat-short-image", base, image=base["image"][:2047], context=before, errno=5)
    super_changes = (
        ("magic", 1080, 0, 2, 5), ("revision", 1100, 2, 4, 95),
        ("block-log", 1048, 3, 4, 95), ("dirty-state", 1082, 2, 2, 95),
        ("creator-os", 1096, 1, 4, 95), ("compat", 1116, 1, 4, 95),
        ("incompat", 1120, 4, 4, 95), ("rocompat", 1124, 4, 4, 95),
        ("first-data", 1044, 0, 4, 5), ("blocks-too-short", 1028, 1, 4, 5),
        ("inode-count", 1024, 1, 4, 5), ("bpg-zero", 1056, 0, 4, 5),
        ("ipg-zero", 1064, 0, 4, 5), ("bpg-unaligned", 1056, 63, 4, 5),
        ("ipg-unaligned", 1064, 15, 4, 5), ("bpg-large", 1056, 8200, 4, 5),
        ("ipg-large", 1064, 8200, 4, 5), ("inode-small", 1112, 64, 2, 5),
        ("inode-large", 1112, 2048, 2, 5), ("inode-nonpower", 1112, 192, 2, 5),
        ("fragment-log", 1052, 1, 4, 5), ("fragments-per-group", 1060, 32, 4, 5),
        ("volume-outside-image", 1028, 66, 4, 5),
        ("inode-group-count", 1024, 17, 4, 5),
    )
    for name, offset, value, width, error in super_changes:
        yield case("stat-super-" + name, base, context=before,
            image=patched(base["image"], offset, value, width), errno=error)
    rev0bad = patched(base["image"], 1100, 0)
    yield case("stat-revision0-features-rejected", base, image=rev0bad, context=before, errno=95)
    for name, delta, value, width in (
        ("block-bitmap-outside", 0, 65, 4), ("inode-bitmap-outside", 4, 65, 4),
        ("table-end-outside", 8, 64, 4), ("bitmap-alias", 4, 3, 4),
        ("block-bitmap-in-table", 0, 5, 4), ("inode-bitmap-in-table", 4, 5, 4),
        ("free-blocks", 12, 65, 2), ("free-inodes", 14, 17, 2),
        ("used-directories", 16, 17, 2)):
        yield case("stat-group-" + name, base, context=before,
            image=patched(base["image"], base["descriptor"] + delta, value, width), errno=5)
    two = synthetic_image(groups=2)
    two_before, _ = stat_context(two)
    yield case("stat-unselected-group-corruption-preflight", two, context=two_before,
        image=patched(two["image"], two["records"][1]["descriptor"] + 8, 129), errno=5)
    yield case("stat-inode-unallocated", base, context=before,
        image=patched(base["image"], base["bitmap"], 0, 1), errno=5)
    too_high = owner.changed_word(before, owner.ROWS + 24, 17)
    yield case("stat-inode-beyond-super-count", base, context=too_high, errno=5)
    inode_changes = (
        ("links-zero", 26, 0, 2, 5), ("deleted", 20, 1, 4, 5),
        ("symlink", 0, 0o120777, 2, 40), ("fifo", 0, 0o10700, 2, 95),
        ("unknown-flags", 32, 1, 4, 95), ("directory-high-size", 108, 1, 4, 95),
        ("regular-type", 0, 0o100640, 2, 20),
        ("size-zero", 4, 0, 4, 5), ("size-unaligned", 4, 1025, 4, 5),
        ("size-above-limit", 4, 1049600, 4, 95),
        ("size-outside-volume", 4, 131072, 4, 5), ("size-binding", 4, 2048, 4, 5),
    )
    for name, delta, value, width, error in inode_changes:
        yield case("stat-inode-" + name, base, context=before,
            image=patched(base["image"], at + delta, value, width), errno=error)
    for name, mode, links, flags, expected_errno in (
        ("live-before-symlink", 0o120777, 0, 1, 5),
        ("symlink-before-flags", 0o120777, 1, 1, 40),
        ("flags-before-regular-notdir", 0o100640, 1, 1, 95)):
        raw = patched(patched(patched(base["image"], at, mode, 2), at + 26, links, 2), at + 32, flags)
        yield case("stat-precedence-" + name, base, context=before, image=raw, errno=expected_errno)
    regular_large = patched(patched(base["image"], at, 0o100640, 2), at + 4, 0x80000000)
    yield case("stat-regular-size-gate-before-notdir", base, context=before, image=regular_large, errno=5)
    regular_large = patched(regular_large, 1124, 2)
    yield case("stat-regular-admitted-before-notdir", base, context=before, image=regular_large, errno=20)
    maxdir = synthetic_image(blocks_per_group=1024)
    max_before, _ = stat_context(maxdir)
    max_before = owner.changed_word(max_before, owner.ROWS + 32, 1 << 20)
    maximage = patched(maxdir["image"], maxdir["inode_at"] + 4, 1 << 20)
    maximage = patched(maximage, maxdir["inode_at"] + 40, 0)
    yield case("stat-maximum-directory-metadata-with-unmapped-data", maxdir, context=max_before,
               image=maximage, fields=dict(expected_fields(maxdir), st_size=1 << 20))
    for salt in (0, 37, 255):
        yield case("stat-output-suffix-canary-%d" % salt, base, context=before,
                   output=owner.poison(OUTPUT, salt), fields=fields)

def real_cases(fixtures):
    """Consume original complete e2fsprogs images; no mount or kernel stat claim."""
    for fixture in fixtures:
        row = dict(fixture)
        before, fd = owner.directory_context(row["image"], row["directory"], inode=row["inode"])
        yield owner.case("stat-real-image-" + row["name"], owner.DISPATCH,
            row["image"], row["directory"], before_context=owner.request(before, nr=5, fd=fd,
            argument=MASK, count=MASK), origin="retained-e2fsprogs-complete-image-metadata")

def check_case(row):
    actual = reference.expected(row)
    if "expected_return" in row:
        assert actual[0] == row["expected_return"], (row["name"], actual[0], row["expected_return"])
    if row.get("expected_metadata") is not None:
        expected = reference.pack_stat(row["expected_metadata"]) + row["output"][144:]
        assert actual[0] == 0 and actual[2] == expected, row["name"]
    if row["exported"] == owner.DISPATCH and len(row["context"]) == CONTEXT and owner.get(row["context"]) == 5:
        assert actual[1] == row["context"], row["name"]
        if actual[0] == 0:
            assert actual[2][144:] == row["output"][144:], row["name"]
        else:
            assert actual[2] == row["output"], row["name"]
    return actual

def check_selected():
    names, failures, successes = [], 0, 0
    for row in selected_cases():
        result = check_case(row)
        names.append(row["name"])
        if result[0] == 0:
            successes += 1
        else:
            failures += 1
    assert len(names) == len(set(names))
    return dict(cases=len(names), success=successes, refusal=failures, names=names)
