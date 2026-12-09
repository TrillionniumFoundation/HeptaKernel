#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent full-storage observations for the three-root VFS dispatcher."""
from __future__ import annotations

import ctypes as C
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_linux_vfs_dispatch as build
from hia_link_scalar_support import elf
from test_guest_open_native import namespace
from test_guest_open_otrunc_native import Model as OriginalModel
from vfs_dupfd_model import Model as DuplicateModel
from test_x86_vfs_open_syscalls import expected_open
from test_x86_vfs_exec_io_syscalls import state_of
from vfs_linked_io_support import core_provider
from vfs_close_range_support import model_range

BASE = 0x600000
U64 = (1 << 64) - 1
HIGH = 0x13579bdf00000000
ROOT_SIZES = (224, 4192, 9024)
PAGE = bytes((i * 29 + 17) % 256 for i in range(4096))
REPLY = bytes((i * 43 + 113) % 256 for i in range(96))


class Model(OriginalModel):
    """Object graph model with a dense, fully materialized RAM-file extent."""

    dupfd = DuplicateModel.dupfd

    def description_query(self, descriptor, target):
        descriptor, target = descriptor & 0xffffffff, target & 0xffffffff
        if descriptor >= 8 or self.fds[descriptor][1] is None:
            return -9
        if target >= 8 or self.fds[target][1] is None:
            return -9
        return int(self.fds[descriptor][1] == self.fds[target][1])

    def operate(self, op, arg, extra=0, append=0, clo=0, user=b""):
        origin = append & 0xffffffff
        if op != 7 or origin not in (3, 4):
            return super().operate(op, arg, extra, append, clo, user)
        descriptor = arg & 0xffffffff
        if descriptor >= 8 or self.fds[descriptor][1] is None:
            return -9, user
        description = self.ofds[self.fds[descriptor][1]]
        size = self.inodes[description[1]][1]
        offset = extra & U64
        if offset >= size:
            return -6, user
        position = offset if origin == 3 else size
        if position != description[2]:
            if description[0] == U64:
                return -75, user
            description[0] += 1
            description[2] = position
        return position, user

    def status_flags(self, descriptor, command, argument):
        descriptor &= 0xffffffff
        if descriptor >= 8 or self.fds[descriptor][1] is None:
            return -9
        description = self.ofds[self.fds[descriptor][1]]
        if command == 3:
            return 32768 | (description[3] - 1) | description[4]
        if argument & (2048 | 16384 | 262144):
            return -95
        new_flags = argument & 1024
        if new_flags != description[4]:
            if description[0] == U64:
                return -75
            description[0] += 1
            description[4] = new_flags
        return 0


def get(raw, at=0):
    return struct.unpack_from("<Q", raw, at)[0]


def signed(value):
    value &= U64
    return value - (1 << 64) if value & (1 << 63) else value


def canonical(request):
    low = int.from_bytes(request[:4], "little", signed=True)
    return (low & U64).to_bytes(8, "little") + request[8:]


def request(nr, fd=0, second=BASE + 512, third=3, fourth=0, *, catalog=None, seed=0):
    rng = random.Random(seed)
    registers = [rng.getrandbits(64) for _ in range(16)]
    registers[0], registers[3], registers[4], registers[5], registers[8] = nr, fd, second, third, fourth
    return struct.pack("<16Q", *(value & U64 for value in registers)) + (namespace() if catalog is None else catalog)


class Root:
    """One independent allocation with checked canaries on both sides."""

    def __init__(self, raw, tag):
        self.length = len(raw)
        self.prefix = bytes((tag + 7 * i) % 256 for i in range(64))
        self.suffix = bytes((tag + 151 + 11 * i) % 256 for i in range(64))
        all_bytes = self.prefix + bytes(raw) + self.suffix
        self.memory = C.create_string_buffer(all_bytes, len(all_bytes))
        self.pointer = C.addressof(self.memory) + 64

    def read(self):
        raw = self.memory.raw
        assert raw[:64] == self.prefix and raw[-64:] == self.suffix, "external root canary changed"
        return raw[64:64 + self.length]

    def write(self, raw):
        assert len(raw) == self.length
        C.memmove(self.pointer, bytes(raw), self.length)


def load_checked(path, exported=build.EXPORT):
    path = Path(path).resolve()
    payload = path.read_bytes()
    parsed = elf(payload)
    library = C.CDLL(str(path))
    function = getattr(library, exported)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64
    section = parsed["sections"][".text"]
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][exported]["value"]
    assert C.string_at(base + section["address"], section["size"]) == section["data"]
    return library, function, dict(path=str(path), exported=exported, result_bits=64,
                                    shared_sha256=build.sha(payload), full_loaded_text_sha256=build.sha(section["data"]),
                                    full_loaded_text_unchanged=True)


def invoke(function, request_bytes, arena, state):
    roots = [Root(raw, 31 + index * 59) for index, raw in enumerate((request_bytes, arena, state))]
    spans = [(root.pointer - 64, root.pointer + root.length + 64) for root in roots]
    assert all(a[1] <= b[0] or b[1] <= a[0] for i, a in enumerate(spans) for b in spans[i + 1:])
    args = [item for root in roots for item in (root.pointer, root.length)]
    value = int(function(*args))
    assert 0 <= value <= U64
    return value, *(root.read() for root in roots)


def originals(core_compiler, output):
    functions, receipts, libraries = {}, {}, []
    selected = {"sequential": build.strict.sequential.SOURCE,
                "positional": build.strict.positional.SOURCE,
                **{name: module.SOURCE for name, (module, _) in build.PROVIDERS.items()}}
    for name, path in selected.items():
        library, function, receipt = core_provider(core_compiler, output / name, name, path.read_bytes())
        functions[name], receipts[name] = function, receipt
        libraries.append(library)
    return functions, receipts, libraries


def baseline(functions, request_bytes, arena, state):
    """Separate Core objects, full-size owned backing stores, Python routing.

    The original providers receive their exact declared views. The surrounding
    full 224/4192/9024-byte storage is observed even when their view is shorter.
    """
    if tuple(map(len, (request_bytes, arena, state))) != ROOT_SIZES:
        return (-5) & U64, request_bytes, arena, state
    normalized = canonical(request_bytes)
    nr = signed(get(normalized))
    if nr not in (0, 1, 2, 17, 18, 257, 8, 72, 3, 32, 33, 77, 292, 436):
        return (-38) & U64, normalized, arena, state
    q, a, s = [Root(raw, 47 + i * 67) for i, raw in enumerate((normalized, arena, state))]
    if nr == 2:
        translated = bytearray(normalized)
        struct.pack_into("<Q", translated, 0, 257)
        for at, value in ((24, (-100) & U64), (32, get(normalized, 24)),
                          (40, get(normalized, 32)), (64, get(normalized, 40))):
            struct.pack_into("<Q", translated, at, value)
        q.write(translated)
        value = int(functions["opening"](q.pointer, 224, a.pointer, 4096, s.pointer, 9024))
        value = int.from_bytes(value.to_bytes(4, "little"), "little", signed=True) & U64
        q.write(normalized)
    elif nr in (0, 1, 17, 18, 257):
        name = "opening" if nr == 257 else "sequential" if nr < 2 else "positional"
        value = int(functions[name](q.pointer, 224 if nr == 257 else 128, a.pointer, 4096, s.pointer, 9024))
        value = int.from_bytes(value.to_bytes(4, "little"), "little", signed=True) & U64
    else:
        name = ("closing_range" if nr == 436 else "truncation" if nr == 77 else "replacement" if nr in (33, 292)
                else "seeking" if nr == 8
                else "status_flags" if nr == 72 and get(normalized, 32) & 0xffffffff in (3, 4)
                else "description_query" if nr == 72 and get(normalized, 32) & 0xffffffff == 1027
                else "scalar" if nr == 72 else "lifecycle")
        status = int(functions[name](q.pointer, 128, a.pointer + 4096, 96, s.pointer, 9024 if nr == 77 else 8992))
        value = get(a.read(), 4096) if status == 0 else (-5) & U64
    assert q.read() == normalized, "original provider changed the immutable request"
    assert s.read()[8992:] == state[8992:], "original provider changed the executable pin"
    return value, q.read(), a.read(), s.read()


class Persistent:
    """The same three real addresses survive the complete cross-route history."""

    def __init__(self, function, state, arena=PAGE + REPLY):
        self.function = function
        self.roots = [Root(raw, 19 + i * 83) for i, raw in enumerate((bytes(224), arena, state))]
        self.addresses = tuple(root.pointer for root in self.roots)

    def call(self, request_bytes, user=None):
        q, a, s = self.roots
        q.write(request_bytes)
        if user is not None:
            a.write(bytes(user) + a.read()[4096:])
        value = int(self.function(q.pointer, 224, a.pointer, 4192, s.pointer, 9024))
        assert self.addresses == tuple(root.pointer for root in self.roots)
        return value, q.read(), a.read(), s.read()


def model_result(model, request_bytes, arena, state):
    """Independent object model for valid pinned graphs and admitted addresses."""
    normalized = canonical(request_bytes)
    nr, fd, second, third, fourth = (get(normalized, at) for at in (0, 24, 32, 40, 64))
    user = arena[:4096]
    if nr in (2, 257):
        at = (fd if nr == 2 else second) - BASE
        assert 0 <= at < 4096
        name = user[at:].split(b"\0", 1)[0]
        assert name in (b"alpha", b"beta", b"/alpha", b"/beta")
        inode = 1 if name.endswith(b"alpha") else 2
        value = expected_open(model, inode, second if nr == 2 else third, active=get(state, 9008))
    elif nr == 436:
        value, updated = model_range(model, fd, second, third)
        model.fds, model.ofds, model.inodes = updated.fds, updated.ofds, updated.inodes
    elif nr in (0, 1, 17, 18):
        at = second - BASE if third else 0
        assert 0 <= at <= at + third <= 4096
        op = nr + 3 if nr < 2 else nr - 12
        value, data = model.operate(op, fd, third, fourth if nr >= 17 else 0,
                                   user=user[at:at + third])
        user = user[:at] + data + user[at + third:]
    elif nr == 8:
        value, _ = model.operate(7, fd, second, third)
    elif nr in (3, 32):
        value, _ = model.operate(2 if nr == 3 else 1, fd)
    elif nr == 77:
        value, _ = model.operate(8, fd, second)
    elif nr in (33, 292):
        value, _ = model.operate(9 if nr == 33 else 10, fd, second, third)
    elif nr == 72:
        command, lowfd = second & 0xffffffff, fd & 0xffffffff
        if command in (0, 1030):
            value = model.dupfd(fd, third, command == 1030)
        elif command in (3, 4):
            value = Model.status_flags(model, fd, command, third)
        elif command == 1027:
            value = Model.description_query(model, fd, third)
        elif command not in (1, 2):
            value = -95
        elif lowfd >= 8 or model.fds[lowfd][1] is None:
            value = -9
        elif command == 1:
            value = int(model.fds[lowfd][2])
        else:
            model.fds[lowfd][2] = bool(third & 1)
            value = 0
    else:
        value = -38
    reply = ((value & U64).to_bytes(8, "little") + bytes(88)
             if nr in (8, 72, 3, 32, 33, 77, 292, 436) else arena[4096:])
    return value & U64, normalized, user + reply, model.encode() + state[8992:]
