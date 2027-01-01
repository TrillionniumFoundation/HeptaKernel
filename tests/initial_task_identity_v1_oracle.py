#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for the bounded initial-task identity component."""
from __future__ import annotations
import struct

MASK = (1 << 64) - 1
INVALID = (-22) & MASK
BUSY = (-16) & MASK
INACTIVE = 17
UNSELECTED = (-38) & MASK
NAMES = ("boot", "current", "select", "frame")
SIZES = {"boot": (512, 32, 256), "current": (256, 32, 32),
         "select": (160,), "frame": (160, 32, 256)}
RECORD = b"HIAID001" + struct.pack("<7Q", 1, 1, 1, 0, 1, 1, 0)
SAVED_OFFSETS = (112, 104, 64, 72, 80, 88, 56, 48, 40, 24, 16, 8, 0, 96, 32, 144)


def word(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def put(raw, offset, value):
    struct.pack_into("<Q", raw, offset, value & MASK)


def runtime():
    raw = bytearray([0xA7] * 512)
    raw[:8] = b"HDKINIT1"
    for offset, value in ((8, 1), (16, 11), (32, 0), (104, 1)):
        put(raw, offset, value)
    return bytes(raw)


def owner(scratch=0):
    return RECORD + bytes([scratch]) * 144 + bytes(48)


def frame(number=39, salt=0):
    raw = bytearray(160)
    for i in range(20):
        put(raw, i * 8, ((i + 1) * 0x010305070B0D1113 + salt) & MASK)
    for offset, value in ((32, 0x202), (96, 0x40000080), (112, number),
                          (120, 0x40000080), (128, 0x43), (136, 0x202),
                          (144, 0x40002F10), (152, 0x3B)):
        put(raw, offset, value)
    return bytes(raw)


def owner_valid(raw):
    return raw[:64] == RECORD and raw[208:256] == bytes(48)


def adapter_status(raw):
    if word(raw, 128) != 0x43 or word(raw, 152) != 0x3B:
        return 3
    if not all(4096 <= word(raw, at) < (1 << 47) for at in (120, 144)):
        return 4
    flags = word(raw, 136)
    if flags & 514 != 514 or flags & 2428887 != flags:
        return 5
    if word(raw, 96) != word(raw, 120) or word(raw, 32) != flags:
        return 6
    return 0


def predict(name, roots, declared=None):
    assert name in NAMES
    roots = tuple(bytes(root) for root in roots)
    declared = tuple(len(root) for root in roots) if declared is None else tuple(declared)
    assert len(roots) == len(SIZES[name]) == len(declared)
    if declared != SIZES[name]:
        return INVALID, roots
    assert all(len(root) >= size for root, size in zip(roots, declared, strict=True))
    after = [bytearray(root) for root in roots]
    if name == "select":
        return int(word(roots[0], 112) & 0xFFFFFFFF in (39, 110, 186)), roots
    if name == "boot":
        state, process, destination = roots
        ready = state[:8] == b"HDKINIT1" and all(word(state, at) == expected for at, expected in
                                               ((8, 1), (16, 11), (32, 0), (104, 1)))
        if not ready:
            return INVALID, roots
        if process[:32] != bytes(32):
            return INACTIVE, roots
        if destination[:256] != bytes(256):
            return BUSY, roots
        after[2][:64] = RECORD
    elif name == "current":
        identity, process, output = roots
        if process[:32] != bytes(32):
            return INACTIVE, roots
        if not owner_valid(identity):
            return INVALID, roots
        for index, at in enumerate((16, 24, 32, 40)):
            put(after[2], index * 8, word(identity, at))
    else:
        raw, process, identity = roots
        if process[:32] != bytes(32):
            return INACTIVE, roots
        if not owner_valid(identity):
            return INVALID, roots
        after[2][64:80] = bytes(16)
        status = adapter_status(raw)
        if status:
            return status, tuple(bytes(root) for root in after)
        after[2][80:208] = b"".join(raw[at:at+8] for at in SAVED_OFFSETS)
        number = word(raw, 112) & 0xFFFFFFFF
        if number not in (39, 110, 186):
            return UNSELECTED, tuple(bytes(root) for root in after)
        value = word(identity, {39: 24, 110: 32, 186: 16}[number])
        put(after[2], 64, 1)
        put(after[2], 72, value)
        put(after[0], 112, value)
    return 0, tuple(bytes(root) for root in after)


def cases():
    rows = []
    def add(label, name, roots, declared=None):
        sizes = SIZES[name] if declared is None else tuple(declared)
        assert len(roots) == len(sizes)
        rows.append(dict(label=label, entry=name, roots=tuple(bytes(root) for root in roots), declared=sizes))
    active = bytes(32)
    state = runtime()
    owned = owner(0xB6)
    output = bytes([0xD3] * 32)
    add("boot-first", "boot", (state, active, bytes(256)))
    add("boot-repeat", "boot", (state, active, owner()))
    for at in range(256):
        dirty = bytearray(256); dirty[at] = 0x5A
        add("boot-dirty-byte-" + str(at), "boot", (state, active, dirty))
    for at in (0, 8, 16, 32, 104):
        for value in (0, 1, 11, 1 << 32, MASK):
            changed = bytearray(state); put(changed, at, value)
            if changed != state:
                add("boot-runtime-" + str(at) + "-" + str(value), "boot", (changed, active, bytes(256)))
    for at in range(32):
        inactive = bytearray(active); inactive[at] = 0x80
        add("boot-inactive-byte-" + str(at), "boot", (state, inactive, bytes(256)))
        add("current-inactive-byte-" + str(at), "current", (owned, inactive, output))
        add("frame-inactive-byte-" + str(at), "frame", (frame(), inactive, owned))
    for at in (*range(64), *range(208, 256)):
        corrupted = bytearray(owned); corrupted[at] ^= 0x80
        add("current-owner-byte-" + str(at), "current", (corrupted, active, output))
        add("frame-owner-byte-" + str(at), "frame", (frame(), active, corrupted))
    add("current-valid", "current", (owned, active, output))
    add("current-scratch-independent", "current", (owner(0xFF), active, output))
    for number in (39, 110, 186):
        for high in (0, 1 << 32, 0x8000000000000000, 0xFFFFFFFF00000000):
            for salt in (0, 1, 0xFEDCBA9876543210):
                raw = frame(number | high, salt)
                tag = str(number) + "-" + str(high) + "-" + str(salt)
                add("identity-" + tag, "frame", (raw, active, owned))
                add("selector-" + tag, "select", (raw,))
    for number in (0, 1, 60, 98, 100, 102, 104, 107, 108, 109, 231, 435, MASK):
        for high in (0, 0xFFFFFFFF00000000):
            raw = frame(number | high)
            tag = str(number) + "-" + str(high)
            add("delegate-" + tag, "select", (raw,))
            add("unselected-" + tag, "frame", (raw, active, owned))
    for at, values in ((128, (0, 3, 0x33, 0x100000043)),
                       (152, (0, 3, 0x33, 0x10000003B)),
                       (120, (0, 4095, 1 << 47, MASK)),
                       (144, (0, 4095, 1 << 47, MASK)),
                       (136, (0, 2, 512, 0x3202, 1 << 32, MASK)),
                       (96, (0, 0x40000081, MASK)), (32, (0, 0x203, MASK))):
        for value in values:
            raw = bytearray(frame()); put(raw, at, value)
            add("frame-shape-" + str(at) + "-" + str(value), "frame", (raw, active, owned))
    roots = {"boot": (state, active, bytes(256)), "current": (owned, active, output),
             "select": (frame(),), "frame": (frame(), active, owned)}
    for name, sizes in SIZES.items():
        for index, exact in enumerate(sizes):
            for wrong in (0, exact-1, exact+1, MASK):
                declared = list(sizes); declared[index] = wrong
                add("shape-" + name + "-" + str(index) + "-" + str(wrong), name, roots[name], declared)
    assert len({row["label"] for row in rows}) == len(rows)
    return rows


def protected_cases():
    rows = []
    for name, sizes in SIZES.items():
        for index, exact in enumerate(sizes):
            for wrong in (0, (1 << 64)-1):
                declared = list(sizes); declared[index] = wrong
                rows.append(dict(label="protected-" + name + "-" + str(index) + "-" + str(wrong),
                                 entry=name, declared=declared))
    return rows


def history():
    initial = dict(runtime=runtime(), process=bytes(32), owner=bytes(256),
                   raw=frame(), output=bytes([0xC9] * 32))
    forged = bytearray(frame(0xFEDCBA9800000027, 0x123456789))
    for offset, value in ((72, 987654321), (80, 0xFFFFFFFFFFFFFFFF), (88, 0x123400000001)):
        put(forged, offset, value)
    terminal = struct.pack("<4Q", 1, 42, 60, 0)
    steps = [
        ("history-boot", "boot", ("runtime", "process", "owner"), {}),
        ("history-repeat-boot", "boot", ("runtime", "process", "owner"), {}),
        ("history-current-before", "current", ("owner", "process", "output"), {}),
        ("history-getpid", "frame", ("raw", "process", "owner"), {"raw": frame(39)}),
        ("history-gettid", "frame", ("raw", "process", "owner"), {"raw": frame(0xFFFFFFFF000000BA, 1)}),
        ("history-getppid", "frame", ("raw", "process", "owner"), {"raw": frame(0x800000000000006E, 2)}),
        ("history-ignore-user-identities", "frame", ("raw", "process", "owner"), {"raw": bytes(forged)}),
        ("history-current-after", "current", ("owner", "process", "output"), {}),
        ("history-terminal-current", "current", ("owner", "process", "output"), {"process": terminal}),
        ("history-terminal-frame", "frame", ("raw", "process", "owner"), {"raw": frame(39)}),
    ]
    return initial, steps
