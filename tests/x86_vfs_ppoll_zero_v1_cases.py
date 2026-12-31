#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent hand vectors and model for the bounded native ppoll-zero leaf.

Prepared as source only. This module has not been imported or executed by its
author. It is not a Linux C syscall oracle or a native observation. Expectations
are literal hand values; model() is a separately written bounded projection.
The shared-state fixture and relational validator are retained from the fixed
poll0 catalog, whose source identity is recorded in PROVIDER_MODEL.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "native_vfs_ppoll_zero_v1"
U64 = (1 << 64) - 1
U32 = (1 << 32) - 1
S64_MAX = (1 << 63) - 1
EIO = 18446744073709551611
ENOSYS = 18446744073709551578
EFAULT = 18446744073709551602
EINVAL = 18446744073709551594
USER_BASE = 0x600000
USER_SIZE = 4096
STATE_SIZE = 8992
REQUEST_SIZE = 128
NFDS_CAPACITY = 512
POLLNVAL = 0x20
DEFAULT_POLLMASK = 0x145
SOURCE = "src/x86_vfs_ppoll_zero_v1.hepta"
SOURCE_GIT_BLOB = "f342712a6d1b67f8285f48bbf17809b6d6ff59da"
SOURCE_SHA256 = "cfc920aecd863e3b1606f55bf453e5536e95cc91b269e804a06d85b511d01044"
SOURCE_BYTES = 23455
LOCK = "compatibility/native-x86-vfs-ppoll-zero-v1-linux-source-lock.json"
LOCK_GIT_BLOB = "25a095e4e8b3c94293a51625a475251045d2ff35"
LOCK_SHA256 = "37fe0d800bbb670f5515890563468fcfb349f29ffdcd5809dbab90a0bda4df13"
BASE_COMMIT = "0dea86b53cc54d9827ccad09a6e79514a98be7e2"
UPSTREAM_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
VIEW_NAMES = ("request", "user", "state")
PROVIDER_MODEL = {"path": "tests/x86_vfs_poll_zero_v1_cases.py",
                  "git_blob": "3a81dde0349f015e7cb902d3445db4469d3269a2",
                  "bytes": 33031,
                  "sha256": "fd567e1c64e6e3087fd554b36ecba92e28299e969aa86383a9bda74d5bc1deac"}

def _word(data: bytes | bytearray, at: int) -> int:
    return int.from_bytes(data[at:at + 8], "little")


def _put(data: bytearray, at: int, value: int, width: int = 8) -> None:
    data[at:at + width] = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")


def state_image() -> bytes:
    """Four live FDs, three OFDs, two ordinary-file objects."""
    data = bytearray(STATE_SIZE)
    active = {0: (11, 1, 1, 0), 1: (21, 2, 2, 1),
              4: (41, 1, 1, 1), 7: (71, 3, 3, 0)}
    for fd in range(8):
        generation, object_id, mode, flags = active.get(fd, (100 + fd, 0, 0, 0))
        for field, value in enumerate((generation, object_id, mode, 0)):
            _put(data, 32 * fd + 8 * field, value)
        _put(data, 256 + 16 * fd, generation)
        _put(data, 256 + 16 * fd + 8, flags)
    ofds = {
        1: (101, 1, 0, 1, 0, 2),
        2: (201, 2, 128, 2, 0, 1),       # At EOF, write-only.
        3: (301, 2, 1000, 3, 1024, 1),  # Past EOF, append, read/write.
    }
    for object_id in range(1, 9):
        fields = ofds.get(object_id, (400 + object_id, 0, 0, 0, 0, 0))
        for field, value in enumerate(fields):
            _put(data, 384 + 48 * (object_id - 1) + 8 * field, value)
    _put(data, 768, 17)
    _put(data, 776, 64)
    _put(data, 4880, 29)
    _put(data, 4888, 128)
    data[784:4880] = bytes((i * 13 + 0x31) & 255 for i in range(4096))
    data[4896:8992] = bytes((i * 29 + 0x53) & 255 for i in range(4096))
    return bytes(data)


def state_with(*changes: tuple[int, int], base: bytes | None = None) -> bytes:
    data = bytearray(state_image() if base is None else base)
    for at, value in changes:
        if at < 0 or at + 8 > STATE_SIZE:
            raise ValueError("word outside state")
        _put(data, at, value)
    return bytes(data)


def _valid_state(data: bytes) -> bool:
    """Relational model independent of HIA/author-generated predicates."""
    if len(data) != STATE_SIZE:
        return False
    fds = [tuple(_word(data, 32 * i + 8 * j) for j in range(4)) for i in range(8)]
    side = [tuple(_word(data, 256 + 16 * i + 8 * j) for j in range(2)) for i in range(8)]
    ofds = [tuple(_word(data, 384 + 48 * i + 8 * j) for j in range(6)) for i in range(8)]
    usage = [0] * 8
    for (generation, object_id, mode, reserved), (tag, descriptor_flags) in zip(fds, side):
        if object_id > 8 or mode > 3 or reserved != 0:
            return False
        if tag != generation or descriptor_flags > 1:
            return False
        if bool(object_id) != bool(mode):
            return False
        if not object_id:
            if descriptor_flags:
                return False
            continue
        usage[object_id - 1] += 1
        _, inode, _, access, _, refs = ofds[object_id - 1]
        if inode == 0 or access != mode or refs == 0:
            return False
    for index, (generation, inode, cursor, access, status, refs) in enumerate(ofds):
        if refs != usage[index]:
            return False
        if inode == 0:
            if (cursor, access, status, refs) != (0, 0, 0, 0):
                return False
        elif not (generation > 0 and inode <= 2 and cursor <= S64_MAX
                  and 1 <= access <= 3 and status in (0, 1024) and refs > 0):
            return False
    return _word(data, 776) <= 4096 and _word(data, 4888) <= 4096


def _view_bytes(roots: list[bytearray], view: dict) -> bytes:
    root, start, length = view["root"], view["offset"], view["length"]
    if root < 0 or root >= len(roots) or start < 0 or length < 0:
        raise ValueError("invalid caller-owned view")
    if start + length > len(roots[root]):
        raise ValueError("view exceeds owner; not a syscall test case")
    return bytes(roots[root][start:start + length])


def model(row: dict, *, before_roots_hex: list[str] | None = None) -> dict:
    """No writes until all accepted-domain gates and complete-state validation."""
    roots = [bytearray.fromhex(x) for x in
             (row["roots_hex"] if before_roots_hex is None else before_roots_hex)]
    views = row["views"]

    def result(value: int, gate: str, supported: bool) -> dict:
        return {"return_u64": value & U64, "gate": gate, "supported": supported,
                "roots_after_hex": [x.hex() for x in roots],
                "model_only": True, "native_subject_calls": 0}

    if len(views) != 3:
        raise ValueError("exactly three physical views required")
    if tuple(v["length"] for v in views) != (REQUEST_SIZE, USER_SIZE, STATE_SIZE):
        return result(EIO, "shape", False)
    request = _view_bytes(roots, views[0])
    if _word(request, 0) != 271:
        return result(ENOSYS, "number", False)
    tsp = _word(request, 40)
    if tsp == 0:
        return result(ENOSYS, "infinite-timeout", False)
    # This bounded usercopy checks all16 bytes before touching either field.
    if not USER_BASE <= tsp <= USER_BASE + USER_SIZE - 16:
        return result(EFAULT, "timespec-span", True)
    user = _view_bytes(roots, views[1])
    offset = tsp - USER_BASE
    sec = int.from_bytes(user[offset:offset + 8], "little", signed=True)
    nsec = int.from_bytes(user[offset + 8:offset + 16], "little", signed=True)
    if sec < 0 or not 0 <= nsec < 1000000000:
        return result(EINVAL, "timespec-invalid", True)
    if sec != 0 or nsec != 0:
        return result(ENOSYS, "blocking-timeout", False)
    # R10 is request64. R8/request48 sigsetsize is ignored for a NULL mask.
    if _word(request, 64) != 0:
        return result(ENOSYS, "signal-mask", False)
    nfds = _word(request, 32) & U32
    if nfds > NFDS_CAPACITY:
        return result(ENOSYS, "capacity", False)
    if nfds == 0:
        return result(0, "empty", True)
    pointer = _word(request, 24)
    if pointer < USER_BASE or pointer > USER_BASE + USER_SIZE:
        return result(EFAULT, "pollfd-span", True)
    relative = pointer - USER_BASE
    if 8 * nfds > USER_SIZE - relative:
        return result(EFAULT, "pollfd-span", True)
    state = _view_bytes(roots, views[2])
    if not _valid_state(state):
        return result(EIO, "owner", False)
    ready = []
    # Snapshot every original record before publishing; HIA may scan in-place
    # because record revents never overlaps another record's fd/events.
    for index in range(nfds):
        at = relative + 8 * index
        fd = int.from_bytes(user[at:at + 4], "little", signed=True)
        events = int.from_bytes(user[at + 4:at + 6], "little")
        if fd < 0:
            bits = 0
        elif fd >= 8 or _word(state, 32 * fd + 8) == 0:
            bits = POLLNVAL
        else:
            bits = events & DEFAULT_POLLMASK
        ready.append(bits)
    owner = roots[views[1]["root"]]
    for index, bits in enumerate(ready):
        _put(owner, views[1]["offset"] + relative + 8 * index + 6, bits, 2)
    # There is no timeout writeback. An overlapping timespec may consequently
    # contain a new revents byte; zero-timeout finish must not clear it.
    return result(sum(bits != 0 for bits in ready), "scan", True)


def case(label: str, entries=(), *, expected_return: int,
         expected_revents=None, nfds: int | None = None,
         tsp: int = USER_BASE + 4000, timespec=(0, 0), sigmask: int = 0,
         sigsetsize: int = 8, pointer: int | None = None, number: int = 271,
         state: bytes | None = None, array_offset: int | None = None,
         lengths=(128, 4096, 8992), offsets=(17, 23, 31), tails=(19, 29, 37),
         no_read=(), category="semantics", linux_domain=True) -> dict:
    """Build full owners from manually specified inputs and expected values."""
    entries = tuple(entries)
    count_word = len(entries) if nfds is None else nfds
    pointer_word = USER_BASE if pointer is None else pointer
    if array_offset is None:
        array_offset = pointer_word - USER_BASE if USER_BASE <= pointer_word <= USER_BASE + USER_SIZE else 0
    if array_offset < 0 or array_offset + 8 * len(entries) > USER_SIZE:
        raise ValueError("hand fixture array outside captured page")
    request = bytearray([0xD3] * REQUEST_SIZE)
    for at, value in ((0, number), (8, 0xDEAD0000AABBCCDD),
                      (16, 0xF00D000000000001), (24, pointer_word),
                      (32, count_word), (40, tsp), (48, sigsetsize),
                      (56, 0xABCD123400000007), (64, sigmask)):
        _put(request, at, value)
    user = bytearray([0xA7] * USER_SIZE)
    for index, (fd, events, revents) in enumerate(entries):
        at = array_offset + 8 * index
        _put(user, at, fd, 4)
        _put(user, at + 4, events, 2)
        _put(user, at + 6, revents, 2)
    # Explicitly ordered caller construction supports known overlap fixtures.
    # The expected masks remain literal and must describe these actual bytes.
    if USER_BASE <= tsp <= USER_BASE + USER_SIZE - 16:
        _put(user, tsp - USER_BASE, timespec[0])
        _put(user, tsp - USER_BASE + 8, timespec[1])
    state_bytes = state_image() if state is None else bytes(state)
    if len(state_bytes) != STATE_SIZE:
        raise ValueError("state content must retain exact8992 bytes")
    roots, views = [], []
    for index, (payload, length, offset, tail) in enumerate(
            zip((bytes(request), bytes(user), state_bytes), lengths, offsets, tails)):
        if not (0 <= length <= 20000 and offset >= 0 and tail >= 0):
            raise ValueError("use raw metadata cases for huge lengths")
        root = bytearray([0xB1 + index] * (offset + max(len(payload), length) + tail))
        root[offset:offset + len(payload)] = payload
        roots.append(root)
        views.append({"root": index, "offset": offset, "length": length})
    expected = [bytearray(root) for root in roots]
    revents = None if expected_revents is None else tuple(expected_revents)
    if revents is not None:
        if len(revents) != (count_word & U32):
            raise ValueError("hand revents count does not equal admitted nfds")
        if not USER_BASE <= pointer_word <= USER_BASE + USER_SIZE:
            raise ValueError("manual output pointer outside page")
        relative = pointer_word - USER_BASE
        if relative + 8 * len(revents) > USER_SIZE:
            raise ValueError("manual output extent outside page")
        for index, value in enumerate(revents):
            if type(value) is not int or not 0 <= value <= 65535:
                raise ValueError("revents must be exact unsigned16")
            _put(expected[1], views[1]["offset"] + relative + 8 * index + 6, value, 2)
    return {"label": label, "entry": ENTRY, "category": category,
            "roots_hex": [root.hex() for root in roots], "views": views,
            "lengths": list(lengths), "expected_return_u64": expected_return & U64,
            "expected_revents_u16": None if revents is None else list(revents),
            "expected_roots_after_hex": [root.hex() for root in expected],
            "expected_no_payload_read_views": list(no_read),
            "linux_reference_domain": bool(linux_domain),
            "linux_reference_conditions": "native x86-64; quiescent ordinary files; no pending or restore signal; RLIMIT_NOFILE>=nfds; captured memory",
            "expect_state_stores": 0,
            "oracle": "literal hand vectors and separate bounded model; no original C"}


def cases() -> list[dict]:
    rows = []
    poison = state_with((24, 1))
    for name, pointer in (("null", 0), ("ones", U64), ("base", USER_BASE),
                          ("end", USER_BASE + USER_SIZE), ("unaligned", USER_BASE + 1)):
        rows.append(case("empty-" + name, expected_return=0, nfds=0,
                         pointer=pointer, state=poison, no_read=("state",),
                         category="empty"))
    rows.append(case("empty-nfds-high32-ignored", expected_return=0,
                     nfds=0xFFFFFFFF00000000, pointer=U64, state=poison,
                     no_read=("state",), category="width"))
    for size in (0, 1, 7, 8, 16, 0x100000008, 1 << 63, U64):
        rows.append(case("null-mask-size-ignored-" + hex(size),
                         [(0, 1, 0xFFFF)], expected_return=1, expected_revents=[1],
                         sigsetsize=size, category="abi"))
    for number in (0, 7, 228, 270, 272, 0x10000010F, 0xFFFFFFFF0000010F):
        rows.append(case("wrong-number-" + hex(number), expected_return=ENOSYS,
                         number=number, tsp=U64, nfds=U32, sigmask=U64,
                         state=poison, no_read=("user", "state"),
                         category="number", linux_domain=False))
    rows.append(case("null-timespec-is-infinite", expected_return=ENOSYS,
                     tsp=0, nfds=0, sigmask=U64, sigsetsize=0,
                     state=poison, no_read=("user", "state"),
                     category="timeout", linux_domain=False))
    for which, exact in enumerate((REQUEST_SIZE, USER_SIZE, STATE_SIZE)):
        for wrong in (0, exact - 1, exact + 1):
            lengths = [REQUEST_SIZE, USER_SIZE, STATE_SIZE]
            lengths[which] = wrong
            rows.append(case("shape-" + VIEW_NAMES[which] + "-" + str(wrong),
                             expected_return=EIO, number=7, tsp=U64, nfds=U32,
                             sigmask=U64, state=poison, lengths=tuple(lengths),
                             no_read=VIEW_NAMES, category="shape", linux_domain=False))
    for tsp in (USER_BASE - 1, USER_BASE + USER_SIZE - 15, USER_BASE + USER_SIZE,
                USER_BASE + USER_SIZE + 1, USER_BASE + (1 << 32), 1 << 63, U64):
        rows.append(case("timespec-span-" + hex(tsp), expected_return=EFAULT,
                         tsp=tsp, nfds=0, sigmask=U64, sigsetsize=0,
                         state=poison, no_read=("user", "state"),
                         category="timespec-span", linux_domain=False))
    for sec, nsec in ((-1, 0), (-(1 << 63), 0), (-1, -1),
                      (0, -1), (0, 1000000000), (0, 0x100000000),
                      (0, 0x100000001), (0, (1 << 63)), (0, U64),
                      (1, 1000000000), (S64_MAX, U64)):
        rows.append(case("invalid-timespec-" + str(sec) + "-" + str(nsec),
                         expected_return=EINVAL, timespec=(sec, nsec), nfds=513,
                         sigmask=U64, sigsetsize=0, state=poison,
                         no_read=("state",), category="timespec-invalid"))
    for sec, nsec in ((0, 1), (0, 999999999), (1, 0),
                      (1 << 32, 0), (S64_MAX, 999999999)):
        rows.append(case("unsupported-positive-timeout-" + str(sec) + "-" + str(nsec),
                         expected_return=ENOSYS, timespec=(sec, nsec), nfds=0,
                         sigmask=0, state=poison, no_read=("state",),
                         category="timeout", linux_domain=False))
    for mask in (1, USER_BASE, USER_BASE + USER_SIZE, 1 << 32, 1 << 63, U64):
        rows.append(case("unsupported-mask-" + hex(mask), expected_return=ENOSYS,
                         sigmask=mask, sigsetsize=0, nfds=0, pointer=U64,
                         state=poison, no_read=("state",),
                         category="signal", linux_domain=False))
    for nfds in (513, 0xFFFFFFFF, 0x100000201, U64):
        rows.append(case("unsupported-capacity-" + hex(nfds), expected_return=ENOSYS,
                         nfds=nfds, pointer=U64, state=poison, no_read=("state",),
                         category="capacity", linux_domain=False))
    for pointer, count in ((0, 1), (USER_BASE - 1, 1),
                           (USER_BASE + USER_SIZE, 1),
                           (USER_BASE + USER_SIZE - 7, 1), (U64, 1),
                           (1 << 63, 1), (USER_BASE + (1 << 32), 1),
                           (USER_BASE + 1, 512)):
        rows.append(case("pollfd-span-" + hex(pointer) + "-" + str(count),
                         [(0, 1, 0xFFFF)], expected_return=EFAULT,
                         pointer=pointer, nfds=count, array_offset=0,
                         state=poison, no_read=("state",),
                         category="pollfd-span", linux_domain=False))
    for name, fd, events, expected in (
        ("negative-one", -1, 0xFFFF, 0),
        ("negative-min", 0x80000000, 0xFFFF, 0),
        ("invalid-eight", 8, 0, 0x20),
        ("invalid-intmax", 0x7FFFFFFF, 0xFFFF, 0x20),
        ("closed-two", 2, 0, 0x20),
        ("closed-six", 6, 0x145, 0x20),
        ("readonly-read", 0, 1, 1),
        ("readonly-write-request", 0, 4, 4),
        ("writeonly-read-at-eof", 1, 1, 1),
        ("writeonly-write-at-eof", 1, 4, 4),
        ("past-eof-append-all", 7, 0xFFFF, 0x145),
        ("all-default-bits", 0, 0x145, 0x145),
        ("unreported-bits", 0, 0xFEBA, 0),
        ("zero-events", 0, 0, 0),
        ("signed-short-all", 4, -1, 0x145),
    ):
        rows.append(case("record-" + name, [(fd, events, 0xA55A)],
                         expected_return=int(expected != 0), expected_revents=[expected],
                         category="records"))
    rows.append(case("nfds-low32-one", [(0, 1, 0xFFFF)], expected_return=1,
                     expected_revents=[1], nfds=0xABCDEF0100000001, category="width"))
    rows.append(case("duplicates-count-per-entry",
                     [(0, 1, 0xFFFF), (0, 1, 0xAAAA), (4, 4, 0xBBBB),
                      (-1, 0xFFFF, 0xCCCC), (2, 0, 0xDDDD)],
                     expected_return=4, expected_revents=[1, 1, 4, 0, 0x20],
                     category="records"))
    for offset in (0, 1, 7, 8, 128, 4079, 4080):
        rows.append(case("timespec-placement-" + str(offset),
                         [(0, 1, 0xFFFF)], expected_return=1, expected_revents=[1],
                         tsp=USER_BASE + offset, pointer=USER_BASE + 256,
                         array_offset=256, category="geometry"))
    rows.append(case("pollfd-exact-tail", [(7, 0x145, 0xFFFF)],
                     expected_return=1, expected_revents=[0x145],
                     pointer=USER_BASE + 4088, tsp=USER_BASE + 4000,
                     category="geometry"))
    rows.append(case("pollfd-unaligned", [(1, 4, 0xFFFF)],
                     expected_return=1, expected_revents=[4],
                     pointer=USER_BASE + 3, category="geometry"))
    rows.append(case("overlap-timespec-start",
                     [(0, 0, 0), (0, 0, 0), (7, 0x145, 0xFFFF)],
                     expected_return=1, expected_revents=[0, 0, 0x145],
                     tsp=USER_BASE, category="overlap"))
    rows.append(case("overlap-timeout-first-byte-becomes-revents",
                     [(0, 1, 0), (0, 0, 0), (0, 0, 0xABCD)],
                     expected_return=1, expected_revents=[1, 0, 0],
                     tsp=USER_BASE + 6, category="overlap"))
    rows.append(case("full-page-count512",
                     [(0, 1, 0xFFFF)] * 510 + [(0, 0, 0), (0, 0, 0)],
                     expected_return=510, expected_revents=[1] * 510 + [0, 0],
                     tsp=USER_BASE + 4080, category="capacity"))
    for label, changes in (
        ("fd-reserved", ((24, 1),)),
        ("fd-object-range", ((8, 9),)),
        ("fd-mode-range", ((16, 4),)),
        ("side-generation", ((256, 999),)),
        ("side-flags", ((264, 2),)),
        ("fd-ofd-mode", ((16, 2),)),
        ("refcount", ((424, 1),)),
        ("inode-one-length", ((776, 4097),)),
        ("inode-two-length", ((4888, 4097),)),
    ):
        rows.append(case("invalid-owner-" + label, [(0, 1, 0xFFFF)],
                         expected_return=EIO, state=state_with(*changes),
                         category="owner", linux_domain=False))
    return rows


def raw_result(lengths) -> dict:
    values = tuple(lengths)
    if len(values) != 3 or any(type(x) is not int or not 0 <= x <= U64 for x in values):
        raise ValueError("three full-u64 metadata lengths required")
    if values == (REQUEST_SIZE, USER_SIZE, STATE_SIZE):
        raise ValueError("inaccessible valid-shape pointers have no promised result")
    return {"return_u64": EIO, "no_payload_access": True, "model_only": True}


def raw_pointer_cases() -> list[dict]:
    rows = []
    exacts = (REQUEST_SIZE, USER_SIZE, STATE_SIZE)
    for which, exact in enumerate(exacts):
        for wrong in (0, 1, exact - 1, exact + 1, 1 << 63, U64):
            lengths = list(exacts)
            lengths[which] = wrong
            rows.append({
                "label": "raw-shape-" + VIEW_NAMES[which] + "-" + str(wrong),
                "entry": ENTRY, "raw_pointers": [0, 0, 0],
                "lengths": lengths, "roots_hex": [], "views": [],
                "expected_return_u64": EIO, "no_payload_access": True,
                "linux_reference_domain": False,
                "scope": "future native protected child only; not Python len() or source-VM evidence",
            })
    return rows


def protected_cases() -> list[dict]:
    result = []
    for row in cases():
        if row["expected_no_payload_read_views"]:
            copy = dict(row)
            copy["protection_contract"] = {
                "views_with_inaccessible_payload": list(row["expected_no_payload_read_views"]),
                "expected_only": True,
                "executed": False,
            }
            result.append(copy)
    return result


def apply_caller_updates(roots_hex: list[str], updates: list[dict]) -> list[str]:
    roots = [bytearray.fromhex(value) for value in roots_hex]
    for update in updates:
        root, at = update["root"], update["offset"]
        data = bytes.fromhex(update["data_hex"])
        if root < 0 or root >= len(roots) or at < 0 or at + len(data) > len(roots[root]):
            raise ValueError("caller update exceeds retained owner")
        roots[root][at:at + len(data)] = data
    return [value.hex() for value in roots]


def persistent_cases() -> list[dict]:
    """One retained owner sequence; all state changes belong to the caller."""
    initial = case("retained-initial", [(0, 1, 0xFFFF), (4, 4, 0xFFFF)],
                   expected_return=2, expected_revents=[1, 4], category="retained")
    initial["caller_updates"] = []
    steps = [initial]
    expected_after = initial["expected_roots_after_hex"]
    state_root_at = initial["views"][2]["offset"]

    def step(label, changes, revents):
        nonlocal expected_after
        updates = [{"root": 2, "offset": state_root_at + at,
                    "data_hex": (value & U64).to_bytes(8, "little").hex()}
                   for at, value in changes]
        before = apply_caller_updates(expected_after, updates)
        row = dict(initial)
        row["label"] = label
        row["roots_hex"] = before
        row["caller_updates"] = updates
        row["expected_revents_u16"] = list(revents)
        row["expected_return_u64"] = 2
        after = [bytearray.fromhex(value) for value in before]
        user_start = row["views"][1]["offset"]
        for index, value in enumerate(revents):
            _put(after[1], user_start + 8 * index + 6, value, 2)
        expected_after = [value.hex() for value in after]
        row["expected_roots_after_hex"] = expected_after
        steps.append(row)

    step("retained-repeat-no-caller-update", (), [1, 4])
    step("retained-close-shared-alias",
         ((128, 42), (136, 0), (144, 0), (320, 42), (328, 0), (424, 1)),
         [1, 0x20])
    step("retained-close-final-reference",
         ((0, 12), (8, 0), (16, 0), (256, 12), (264, 0),
          (392, 0), (400, 0), (408, 0), (416, 0), (424, 0)),
         [0x20, 0x20])
    step("retained-reissue-alias-to-other-ofd",
         ((128, 43), (136, 2), (144, 2), (320, 43), (328, 0), (472, 2)),
         [0x20, 4])
    user_base = initial["views"][1]["offset"]
    request_base = initial["views"][0]["offset"]

    def boundary_step(label, changes, expected_return, revents):
        nonlocal expected_after
        updates = [{"root": root, "offset": at,
                    "data_hex": (value & U64).to_bytes(8, "little").hex()}
                   for root, at, value in changes]
        before = apply_caller_updates(expected_after, updates)
        row = dict(initial)
        row["label"] = label
        row["roots_hex"] = before
        row["caller_updates"] = updates
        row["expected_return_u64"] = expected_return
        row["expected_revents_u16"] = revents
        row["expected_no_payload_read_views"] = ["state"] if revents is None else []
        row["linux_reference_domain"] = expected_return != ENOSYS
        after = [bytearray.fromhex(value) for value in before]
        if revents is not None:
            for index, bits in enumerate(revents):
                _put(after[1], user_base + 8 * index + 6, bits, 2)
        expected_after = [value.hex() for value in after]
        row["expected_roots_after_hex"] = expected_after
        steps.append(row)

    boundary_step("retained-change-timeout-to-positive",
                  ((1, user_base + 4008, 1),), ENOSYS, None)
    boundary_step("retained-invalid-timeout-before-mask",
                  ((1, user_base + 4000, U64), (1, user_base + 4008, 0),
                   (0, request_base + 64, U64)), EINVAL, None)
    boundary_step("retained-zero-timeout-nonnull-mask",
                  ((1, user_base + 4000, 0),), ENOSYS, None)
    boundary_step("retained-null-mask-arbitrary-size",
                  ((0, request_base + 64, 0), (0, request_base + 48, U64)),
                  2, [0x20, 4])
    return [{"label": "retained-owner-and-timeout-nine-step-sequence",
             "entry": ENTRY, "roots_hex": initial["roots_hex"],
             "views": initial["views"], "steps": steps,
             "caller_changes_are_separate": True, "executed": False}]


def _git_blob(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def _read(root: Path, name: str) -> bytes:
    path = root / name
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("ordinary source file required: " + name)
    if stat.S_IMODE(path.lstat().st_mode) != 0o644:
        raise ValueError("source mode changed: " + name)
    return path.read_bytes()


def _match(data: bytes, row: dict) -> bool:
    return (len(data) == row["bytes"] and _git_blob(data) == row["git_blob"]
            and hashlib.sha256(data).hexdigest() == row["sha256"])


def source_paths(root: Path = ROOT) -> list[Path]:
    root = Path(root)
    lock = json.loads(_read(root, LOCK))
    return sorted({root / SOURCE, root / LOCK, root / PROVIDER_MODEL["path"],
                   root / "tests/x86_vfs_ppoll_zero_v1_cases.py",
                   *(root / row["retained_path"] for row in lock["originals"]),
                   *(root / row["path"] for row in lock["project_contract_sources"])})


def verify_sources(root: Path = ROOT) -> dict:
    """Ordinary file/provenance check; no candidate imports or target execution."""
    root = Path(root)
    source = _read(root, SOURCE)
    lock_bytes = _read(root, LOCK)
    if not _match(source, {"bytes": SOURCE_BYTES, "git_blob": SOURCE_GIT_BLOB,
                           "sha256": SOURCE_SHA256}):
        raise ValueError("standalone HIA identity changed")
    if _git_blob(lock_bytes) != LOCK_GIT_BLOB or hashlib.sha256(lock_bytes).hexdigest() != LOCK_SHA256:
        raise ValueError("Linux source lock changed")
    if not _match(_read(root, PROVIDER_MODEL["path"]), PROVIDER_MODEL):
        raise ValueError("fixed shared state model source changed")
    lock = json.loads(lock_bytes)
    if lock["upstream"]["commit"] != UPSTREAM_COMMIT or len(lock["originals"]) != 19:
        raise ValueError("unexpected original source set")
    originals = {}
    for row in lock["originals"]:
        data = _read(root, row["retained_path"])
        if not _match(data, row):
            raise ValueError("original identity changed: " + row["upstream_path"])
        originals[row["upstream_path"]] = data
    if len(lock["regions"]) != 30:
        raise ValueError("unexpected exact source-region set")
    for region in lock["regions"]:
        data = originals[region["source_path"]]
        lines = data.splitlines(keepends=True)
        first, last = region["first_line"], region["last_line"]
        offset = sum(map(len, lines[:first - 1]))
        selected = b"".join(lines[first - 1:last])
        if offset != region["byte_offset"] or len(selected) != region["bytes"]:
            raise ValueError("source-region geometry changed: " + region["id"])
        if hashlib.sha256(selected).hexdigest() != region["sha256"]:
            raise ValueError("source-region hash changed: " + region["id"])
        if data[offset:offset + len(selected)] != selected:
            raise ValueError("source-region original mismatch: " + region["id"])
    for row in lock["project_contract_sources"]:
        if not _match(_read(root, row["path"]), row):
            raise ValueError("fixed request-layout source changed: " + row["path"])
    return {"status": "SOURCE_IDENTITIES_MATCH", "original_files": len(originals),
            "original_bytes": sum(map(len, originals.values())), "mapped_regions": 30,
            "request_layout_sources": len(lock["project_contract_sources"]),
            "project_imports": 0, "source_vm_calls": 0, "native_subject_calls": 0,
            "original_c_calls": 0, "guest_executions": 0}


def _compare(row: dict, observed: dict) -> None:
    if type(observed["return_u64"]) is not int or observed["return_u64"] != row["expected_return_u64"]:
        raise AssertionError((row["label"], "full return", observed["return_u64"],
                              row["expected_return_u64"]))
    if observed["roots_after_hex"] != row["expected_roots_after_hex"]:
        raise AssertionError((row["label"], "complete owner bytes"))


def selfcheck() -> dict:
    """Independent manual/model comparison, never an HIA/C native qualification."""
    ordinary = cases()
    labels = [row["label"] for row in ordinary]
    if len(set(labels)) != len(labels):
        raise AssertionError("duplicate manual fixture names")
    for row in ordinary:
        _compare(row, model(row))
    raw = raw_pointer_cases()
    for row in raw:
        projected = raw_result(row["lengths"])
        if projected["return_u64"] != row["expected_return_u64"] or not projected["no_payload_access"]:
            raise AssertionError((row["label"], "raw metadata"))
    retained = 0
    for sequence in persistent_cases():
        actual = sequence["roots_hex"]
        for row in sequence["steps"]:
            before = apply_caller_updates(actual, row["caller_updates"])
            if before != row["roots_hex"]:
                raise AssertionError((row["label"], "manual caller updates"))
            projected = model(row, before_roots_hex=before)
            _compare(row, projected)
            actual = projected["roots_after_hex"]
            retained += 1
    return {"schema": "heptakernel.x86-vfs-ppoll-zero-v1.independent-model-check.v1",
            "status": "MODEL_ONLY_PASS",
            "ordinary_model_observations": len(ordinary),
            "raw_metadata_model_observations": len(raw),
            "retained_model_observations": retained,
            "total_model_observations": len(ordinary) + len(raw) + retained,
            "protected_case_definitions": len(protected_cases()),
            "source_vm_calls": 0, "native_subject_calls": 0, "original_c_calls": 0,
            "compilers": 0, "decoders": 0, "guest_executions": 0,
            "default_runtime_adopted": False, "full_linux_acceptance": "HOLD"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check-sources", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    report = {}
    if args.check_sources:
        report["source_identities"] = verify_sources(args.root)
    report.update(selfcheck())
    text = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            stream.write(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
