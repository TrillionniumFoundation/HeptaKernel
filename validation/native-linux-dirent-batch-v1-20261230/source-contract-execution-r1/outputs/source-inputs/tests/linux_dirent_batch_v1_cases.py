#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Hand-specified LP64 legacy-getdents fixtures and an independent byte model.

SOURCE ONLY: this module contains no native loader, compiler, subprocess,
source interpreter, host syscall reference or automatic execution.
Expected roots come from literal patches, never from model().
"""
from __future__ import annotations
import copy
import re
import struct

ENTRY = "native_linux_dirent_batch_v1"
U64 = (1 << 64) - 1
EINVAL = U64 - 21
EIO = U64 - 4
SLOT_BYTES = 4128
MAX_ENTRIES = 64
MAX_NAME = 4095
MAX_CAPACITY = (1 << 31) - 1
HIA_GIT_BLOB = "69c1b10148a538135c0caf4e2d0c80e302393250"
HIA_SHA256 = "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731"

def need(value, message):
    if not value:
        raise ValueError(message)

def uint(value, bits=64):
    need(type(value) is int and 0 <= value < (1 << bits), "exact unsigned integer required")
    return value

def slot(inode, cookie, name, type_flags=8, *, declared_length=None,
         reserved=0xB4B4B4B4B4B4B4B4):
    """Input assembly only; it does not compute any expected output."""
    uint(inode); uint(cookie); uint(type_flags, 32); uint(reserved)
    need(type(name) is bytes and len(name) <= 4096, "bounded name storage")
    length = len(name) if declared_length is None else uint(declared_length, 32)
    row = bytearray([0xD6]) * SLOT_BYTES
    struct.pack_into("<QQIIQ", row, 0, inode, cookie, length, type_flags, reserved)
    row[32:32 + len(name)] = name
    return bytes(row)

def request(count, cursor=0, cookie=0, capacity=0):
    return struct.pack("<QQQQ", *(uint(x) for x in (count, cursor, cookie, capacity)))

def progress(cursor, cookie):
    """Independent expected request patch; caller provides literal progress."""
    return [(1, 8, struct.pack("<QQ", uint(cursor), uint(cookie)))]

def record_patches(at, reclen, inode, cookie, name, dtype):
    """Hand-vector writer: reclen and the final masked dtype are explicit inputs.

    This helper never chooses a record length, selects an entry, scans a name,
    applies capacity/error rules, or calls model(). Header/name/type offsets
    are separately checked against literal hex in the pure contract.
    """
    uint(at); uint(reclen, 16); uint(inode); uint(cookie); uint(dtype, 8)
    need(type(name) is bytes and reclen >= 18 + len(name) + 2 and reclen % 8 == 0,
         "literal record geometry")
    need(dtype <= 15, "expected dtype is already the explicitly selected low nibble")
    return [
        (2, at, struct.pack("<QQH", inode, cookie, reclen)),
        (2, at + 18, name + b"\0"),
        (2, at + reclen - 1, bytes([dtype])),
    ]

def fixture(label, snapshot, wire_request, output, expected_return, patches=(), *,
            lengths=None, offsets=(3, 5, 7), tails=(9, 11, 13),
            category="ordinary", no_read=(2,)):
    need(type(label) is str and label, "nonempty label")
    payloads = (snapshot, wire_request, output)
    need(all(type(x) is bytes for x in payloads), "byte payloads")
    lengths = tuple(map(len, payloads)) if lengths is None else tuple(lengths)
    need(len(lengths) == len(offsets) == len(tails) == 3, "three views")
    roots = []
    views = []
    for role, (payload, length, offset, tail) in enumerate(zip(payloads, lengths, offsets, tails)):
        uint(length); uint(offset); uint(tail)
        need(length <= 300000 and offset <= 128 and tail <= 128, "fixture allocation bound")
        adjusted = payload[:length] + bytes([0xA7]) * max(0, length - len(payload))
        roots.append(bytes([0xC1 + role * 11]) * offset + adjusted +
                     bytes([0xE9 - role * 7]) * tail)
        views.append(dict(root=role, offset=offset, length=length))
    after = [bytearray(root) for root in roots]
    allowed = []
    for role, offset, data in patches:
        need(type(role) is int and role in (1, 2), "expected snapshot is immutable")
        uint(offset)
        need(type(data) is bytes and offset + len(data) <= lengths[role], "expected patch in view")
        absolute = views[role]["offset"] + offset
        after[role][absolute:absolute + len(data)] = data
        allowed.append([role, offset, len(data)])
    return {
        "id": None, "label": label, "entry": ENTRY, "category": category,
        "lengths": list(lengths), "views": views,
        "roots_hex": [root.hex() for root in roots],
        "expected_return_u64": uint(expected_return),
        "expected_roots_after_hex": [bytes(root).hex() for root in after],
        "expected_write_spans": allowed,
        "expected_no_payload_read_views": sorted(set(no_read) | {2}),
        "original_c": None,
    }

def _hex(value):
    need(type(value) is str and len(value) % 2 == 0 and
         re.fullmatch("[0-9a-f]*", value) is not None, "canonical complete owner hex")
    return bytes.fromhex(value)

def model(row, *, before_roots_hex=None):
    """Independent integer/struct model. Never reads any expected_* field.

    semantic_reads/writes describe this model's logical accesses only. They
    are not observed native or HIA-text accesses.
    """
    need(type(row) is dict and row.get("entry") == ENTRY, "entry")
    values = row["roots_hex"] if before_roots_hex is None else before_roots_hex
    need(type(values) is list and len(values) == 3, "three complete owners")
    roots = [_hex(value) for value in values]
    views = row["views"]
    need(type(views) is list and len(views) == 3, "three views")
    for role, view in enumerate(views):
        need(type(view) is dict and set(view) == {"root", "offset", "length"}, "view shape")
        need(type(view["root"]) is int and view["root"] == role, "independent root identity")
        uint(view["offset"]); uint(view["length"])
        need(view["offset"] + view["length"] <= len(roots[role]), "view owner extent")
    need(type(row["lengths"]) is list and len(row["lengths"]) == 3 and
         all(type(x) is int and x == view["length"] for x, view in zip(row["lengths"], views)),
         "length metadata")
    after = [bytearray(root) for root in roots]
    reads, writes = [], []

    def read(role, at, size):
        need(0 <= at <= at + size <= views[role]["length"], "model read bound")
        reads.append([role, at, size])
        base = views[role]["offset"] + at
        return roots[role][base:base + size]

    def write(role, at, data):
        need(role in (1, 2) and 0 <= at <= at + len(data) <= views[role]["length"],
             "model write bound")
        base = views[role]["offset"] + at
        after[role][base:base + len(data)] = data
        writes.append([role, at, len(data)])

    def result(value):
        return dict(return_u64=uint(value), roots_after_hex=[bytes(x).hex() for x in after],
                    semantic_reads=reads, semantic_writes=writes, original_c=None)

    if views[1]["length"] != 32:
        return result(EINVAL)
    count, cursor, cookie, capacity = struct.unpack("<QQQQ", read(1, 0, 32))
    if count > 64 or cursor > count or capacity > 2147483647:
        return result(EINVAL)
    if views[0]["length"] != count * 4128 or capacity > views[2]["length"]:
        return result(EINVAL)
    written = 0
    error = 0
    while cursor < count:
        base = cursor * 4128
        n = struct.unpack("<I", read(0, base + 16, 4))[0]
        if n < 1 or n >= 4096:
            error = EIO
            break
        name = read(0, base + 32, n)
        if b"/" in name:
            error = EIO
            break
        record_bytes = ((18 + n + 2 + 7) // 8) * 8
        if record_bytes > capacity - written:
            error = EINVAL
            break
        inode, cookie = struct.unpack("<QQ", read(0, base, 16))
        dtype = struct.unpack("<I", read(0, base + 20, 4))[0] % 16
        write(2, written, struct.pack("<QQH", inode, cookie, record_bytes))
        write(2, written + 18, name + bytes(1))
        write(2, written + record_bytes - 1, bytes([dtype]))
        written += record_bytes
        cursor += 1
    if written:
        write(1, 8, struct.pack("<QQ", cursor, cookie))
        return result(written)
    return result(error)


def cases():
    """Forty-eight ordinary hand vectors; no model-generated expected values."""
    rows = []
    fill = lambda n: bytes([0xA5]) * n
    a = slot(1, 9, b"a", 8)
    b = slot(2, 5, b"bc", 4)
    five = slot(3, U64, b"12345", 10)
    def add(label, snapshot, wire, output, value, patches=(), **kwargs):
        row = fixture(label, snapshot, wire, output, value, patches, **kwargs)
        row["id"] = len(rows)
        rows.append(row)

    add("empty-zero-views", b"", request(0, cookie=U64), b"", 0,
        no_read=(0, 2))
    add("empty-preserves-output-and-cookie", b"", request(0, cookie=17, capacity=16),
        fill(24), 0, no_read=(0, 2))
    add("exhausted-does-not-inspect-invalid-slot", slot(7, 4, b"/"),
        request(1, cursor=1, cookie=U64, capacity=0), b"", 0, no_read=(0, 2))
    add("single-a", a, request(1, cookie=0x11223344, capacity=24), fill(32), 24,
        record_patches(0, 24, 1, 9, b"a", 8) + progress(1, 9))
    add("name4-no-padding", slot(2, 17, b"ABCD"), request(1, capacity=24), fill(32), 24,
        record_patches(0, 24, 2, 17, b"ABCD", 8) + progress(1, 17))
    add("name5-rounds-to32", five, request(1, capacity=32), fill(40), 32,
        record_patches(0, 32, 3, U64, b"12345", 10) + progress(1, U64))
    add("name12-no-padding", slot(4, 18, b"abcdefghijkl"), request(1, capacity=32), fill(40), 32,
        record_patches(0, 32, 4, 18, b"abcdefghijkl", 8) + progress(1, 18))
    add("name13-rounds-to40", slot(4, 19, b"abcdefghijklm"), request(1, capacity=40), fill(48), 40,
        record_patches(0, 40, 4, 19, b"abcdefghijklm", 8) + progress(1, 19))
    add("unaligned-all-three-views", a, request(1, capacity=24), fill(31), 24,
        record_patches(0, 24, 1, 9, b"a", 8) + progress(1, 9),
        offsets=(1, 3, 5), tails=(17, 19, 23))
    add("inode-cookie-all64", slot(U64, 1 << 63, b"z", 15),
        request(1, cookie=U64, capacity=24), fill(24), 24,
        record_patches(0, 24, U64, 1 << 63, b"z", 15) + progress(1, 1 << 63))
    add("embedded-nul-is-data", slot(6, 27, b"a\0b"), request(1, capacity=24), fill(32), 24,
        record_patches(0, 24, 6, 27, b"a\0b", 8) + progress(1, 27))
    add("non-utf8-is-data", slot(7, 28, b"\xff\x80"), request(1, capacity=24), fill(32), 24,
        record_patches(0, 24, 7, 28, b"\xff\x80", 8) + progress(1, 28))
    add("type-high32-mask", slot(8, 29, b"q", 0xFFFFFFFF),
        request(1, capacity=24), fill(32), 24,
        record_patches(0, 24, 8, 29, b"q", 15) + progress(1, 29))
    add("type-nointr-highbit-mask", slot(8, 30, b"r", 0x1008),
        request(1, capacity=24), fill(32), 24,
        record_patches(0, 24, 8, 30, b"r", 8) + progress(1, 30))
    add("first-name-slash", slot(1, 2, b"a/b"), request(1, capacity=64), fill(64), EIO)
    add("slash-beyond-nul-before-zero-capacity", slot(1, 2, b"a\0/b"),
        request(1, capacity=0), fill(64), EIO)
    add("empty-name-before-zero-capacity", slot(1, 2, b""),
        request(1, capacity=0), fill(64), EIO)
    add("name-length4096-before-capacity", slot(1, 2, b"x", declared_length=4096),
        request(1, capacity=0), fill(64), EIO)
    add("name-length-highbit-before-capacity", slot(1, 2, b"x", declared_length=0x80000000),
        request(1, capacity=0), fill(64), EIO)
    add("name-length-all32-before-capacity", slot(1, 2, b"x", declared_length=0xFFFFFFFF),
        request(1, capacity=0), fill(64), EIO)
    add("valid-first-record-one-byte-short", a, request(1, capacity=23), fill(40), EINVAL)
    add("valid-name-zero-capacity", a, request(1, capacity=0), fill(64), EINVAL)
    add("complete-prefix-before-capacity-refusal", a + five,
        request(2, cookie=70, capacity=55), fill(64), 24,
        record_patches(0, 24, 1, 9, b"a", 8) + progress(1, 9))
    add("complete-prefix-before-later-slash", a + slot(2, 4, b"/"),
        request(2, cookie=71, capacity=128), fill(128), 24,
        record_patches(0, 24, 1, 9, b"a", 8) + progress(1, 9))

    add("complete-prefix-before-later-empty-name", a + slot(2, 4, b""),
        request(2, cookie=72, capacity=128), fill(128), 24,
        record_patches(0, 24, 1, 9, b"a", 8) + progress(1, 9))
    add("two-complete-records", a + b, request(2, cookie=73, capacity=48), fill(64), 48,
        record_patches(0, 24, 1, 9, b"a", 8) +
        record_patches(24, 24, 2, 5, b"bc", 4) + progress(2, 5))
    add("cursor-skips-invalid-first-slot", slot(19, 20, b"/") + b + five,
        request(3, cursor=1, cookie=U64, capacity=24), fill(40), 24,
        record_patches(0, 24, 2, 5, b"bc", 4) + progress(2, 5))
    longest = b"M" * 4095
    add("maximum-name4095", slot(U64, U64, longest, 14),
        request(1, capacity=4120), fill(4128), 4120,
        record_patches(0, 4120, U64, U64, longest, 14) + progress(1, U64))
    add("maximum-name-one-byte-short", slot(1, 2, longest),
        request(1, capacity=4119), fill(4120), EINVAL)
    short_patches = []
    for i in range(64):
        short_patches.extend(record_patches(i * 24, 24, 1, 9, b"a", 8))
    add("maximum64-short-records", a * 64, request(64, capacity=1536), fill(1544), 1536,
        short_patches + progress(64, 9))
    long_patches = []
    for i in range(64):
        long_patches.extend(record_patches(i * 4120, 4120, U64, U64, longest, 14))
    add("maximum64-maximum-names", slot(U64, U64, longest, 14) * 64,
        request(64, cookie=19, capacity=263680), fill(263688), 263680,
        long_patches + progress(64, U64))
    add("count65-before-snapshot", b"", request(65), b"", EINVAL, no_read=(0, 2))
    add("count-all64-before-multiplication", b"", request(U64), b"", EINVAL,
        no_read=(0, 2))
    add("cursor-exceeds-count-before-extents", b"", request(1, cursor=2), b"", EINVAL,
        no_read=(0, 2))
    add("cursor-all64-before-extents", b"", request(0, cursor=U64), b"", EINVAL,
        no_read=(0, 2))
    add("capacity-intmax-plus-one-before-extents", b"", request(0, capacity=1 << 31),
        b"", EINVAL, no_read=(0, 2))
    add("capacity-all64-before-extents", b"", request(0, capacity=U64),
        b"", EINVAL, no_read=(0, 2))
    add("request31-before-any-payload", a, request(1, capacity=24), fill(24), EINVAL,
        lengths=(4128, 31, 24), no_read=(0, 1, 2))
    add("request33-before-any-payload", a, request(1, capacity=24), fill(24), EINVAL,
        lengths=(4128, 33, 24), no_read=(0, 1, 2))
    add("snapshot-one-byte-short", a, request(1, capacity=24), fill(24), EINVAL,
        lengths=(4127, 32, 24), no_read=(0, 2))
    add("snapshot-one-byte-long", a, request(1, capacity=24), fill(24), EINVAL,
        lengths=(4129, 32, 24), no_read=(0, 2))
    add("capacity-exceeds-output-before-name", slot(1, 9, b"/"),
        request(1, capacity=24), fill(23), EINVAL, no_read=(0, 2))
    add("empty-count-requires-empty-snapshot", b"x", request(0), b"", EINVAL,
        no_read=(0, 2))
    add("request-shape-precedes-invalid-name", slot(1, 9, b"/"),
        request(1, capacity=0), b"", EINVAL,
        lengths=(4128, 31, 0), no_read=(0, 1, 2))
    add("reserved-and-unused-name-bytes-ignored", slot(1, 9, b"a", reserved=U64),
        request(1, capacity=24), fill(32), 24,
        record_patches(0, 24, 1, 9, b"a", 8) + progress(1, 9))
    add("zero-inode-cookie-and-type", slot(0, 0, b"0", 0),
        request(1, cookie=U64, capacity=24), fill(32), 24,
        record_patches(0, 24, 0, 0, b"0", 0) + progress(1, 0))
    add("dot-and-dotdot", slot(2, 4, b".", 4) + slot(2, 8, b"..", 4),
        request(2, capacity=48), fill(56), 48,
        record_patches(0, 24, 2, 4, b".", 4) +
        record_patches(24, 24, 2, 8, b"..", 4) + progress(2, 8))
    add("nonmonotonic-full64-cookies", slot(9, 10, b"x") + slot(9, 5, b"y") +
        slot(9, U64, b"z"), request(3, cookie=1 << 63, capacity=72), fill(80), 72,
        record_patches(0, 24, 9, 10, b"x", 8) +
        record_patches(24, 24, 9, 5, b"y", 8) +
        record_patches(48, 24, 9, U64, b"z", 8) + progress(3, U64))
    need(len(rows) == 48, "fixed hand-vector inventory")
    return rows

def persistent_cases():
    """Five declared transitions of one retained three-owner allocation.

    Future native verification must carry actual after owners forward, then
    apply only caller_updates. These literal expected owners are comparison
    values and may never replace the actual retained allocations.
    """
    snap = slot(1, 9, b"a", 8) + slot(2, 5, b"bc", 4) + slot(3, U64, b"12345", 10)
    initial = fixture("retained-initial", snap, request(3, cookie=27, capacity=24),
                      bytes([0xA5]) * 40, 0, category="retained")
    current = list(initial["roots_hex"])
    steps = []

    def step(label, value, patches=(), updates=()):
        nonlocal current
        before = [bytearray.fromhex(item) for item in current]
        update_rows = []
        for role, at, data in updates:
            absolute = initial["views"][role]["offset"] + at
            before[role][absolute:absolute + len(data)] = data
            update_rows.append(dict(root=role, offset=absolute, data_hex=data.hex()))
        expected = [bytearray(item) for item in before]
        for role, at, data in patches:
            absolute = initial["views"][role]["offset"] + at
            expected[role][absolute:absolute + len(data)] = data
        row = copy.deepcopy(initial)
        row.update(id=len(steps), label=label, expected_return_u64=value,
                   roots_hex=[bytes(item).hex() for item in before],
                   expected_roots_after_hex=[bytes(item).hex() for item in expected],
                   expected_write_spans=[[role, at, len(data)] for role, at, data in patches],
                   expected_no_payload_read_views=[2], caller_updates=update_rows)
        steps.append(row)
        current = list(row["expected_roots_after_hex"])

    step("retained-first-complete-prefix", 24,
         record_patches(0, 24, 1, 9, b"a", 8) + progress(1, 9))
    step("retained-second-complete-prefix", 24,
         record_patches(0, 24, 2, 5, b"bc", 4) + progress(2, 5))
    step("retained-too-small-retry-preserves-owners", EINVAL)
    step("retained-caller-capacity-update", 32,
         record_patches(0, 32, 3, U64, b"12345", 10) + progress(3, U64),
         updates=[(1, 24, struct.pack("<Q", 32))])
    step("retained-eof-preserves-last-output", 0)
    steps[-1]["expected_no_payload_read_views"] = [0, 2]
    return [dict(id="retained-three-entry-iterator", entry=ENTRY,
                 initial_roots_hex=initial["roots_hex"], views=initial["views"],
                 steps=steps)]

def plan():
    return dict(schema="heptakernel.linux-dirent-batch-v1-source-plan.v1",
                status="DECLARED_NOT_EXECUTED", ordinary_cases=48,
                retained_groups=1, retained_steps=5,
                source_model_comparisons=53, source_vm_calls=0,
                native_calls=0, compiler_processes=0, original_c_calls=0,
                guest_executions=0, default_runtime_integrated=False)
