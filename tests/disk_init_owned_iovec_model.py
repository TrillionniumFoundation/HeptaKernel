#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent owned-memory readv/writev semantics for the resident-file profile.

The model imports each length word before its base word, retains an immutable
vector tuple, and only then touches payloads. It does not parse native plans or
copy the HIA chunking algorithm. The ordinary one-page iovec model remains a
differential reference for its original domain.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct

PAGE = 4096
U64 = (1 << 64) - 1
USER_MAX = (1 << 47) - PAGE
SIGNED_MAX = (1 << 63) - 1
RW_MAX = 0x7ffff000
IOV_MAX = 1024


def address_ok(address, length):
    return 0 <= address <= USER_MAX and 0 <= length <= USER_MAX - address


class Pages:
    """Small independent virtual-memory map, including noncontiguous backing."""
    def __init__(self):
        self.pages = {}
        self.rights = {}
        self.reads = []
        self.writes = []

    def map(self, address, data, *, readable=True, writable=True):
        assert address % PAGE == 0 and len(data) % PAGE == 0
        for offset in range(0, len(data), PAGE):
            self.pages[address + offset] = bytearray(data[offset:offset + PAGE])
            self.rights[address + offset] = (readable, writable)

    def read_prefix(self, address, count):
        self.reads.append((address, count))
        result = bytearray()
        while len(result) < count:
            current = address + len(result)
            base, offset = current // PAGE * PAGE, current % PAGE
            if base not in self.pages or not self.rights[base][0]:
                break
            amount = min(count - len(result), PAGE - offset)
            result.extend(self.pages[base][offset:offset + amount])
        return bytes(result)

    def write_prefix(self, address, data):
        self.writes.append((address, len(data)))
        done = 0
        while done < len(data):
            current = address + done
            base, offset = current // PAGE * PAGE, current % PAGE
            if base not in self.pages or not self.rights[base][1]:
                break
            amount = min(len(data) - done, PAGE - offset)
            self.pages[base][offset:offset + amount] = data[done:done + amount]
            done += amount
        return done


@dataclass(frozen=True)
class Import:
    total: int
    vectors: tuple


def import_vectors(memory, address, count):
    count &= 0xffffffff
    if count > IOV_MAX:
        return Import(-22, ())
    if not count:
        return Import(0, ())
    if not address_ok(address, count * 16):
        return Import(-14, ())
    vectors = []
    for index in range(count):
        row = address + index * 16
        length = memory.read_prefix(row + 8, 8)
        if len(length) != 8:
            return Import(-14, ())
        base = memory.read_prefix(row, 8)
        if len(base) != 8:
            return Import(-14, ())
        length, base = struct.unpack('<Q', length)[0], struct.unpack('<Q', base)[0]
        if length > SIGNED_MAX:
            return Import(-22, ())
        vectors.append((base, length))
    total = 0
    for base, length in vectors:
        checked = min(length, RW_MAX) if count == 1 else length
        if not address_ok(base, checked):
            return Import(-14, ())
        total += min(length, RW_MAX - total)
    return Import(total, tuple(vectors))


def operate(model, writing, fd, memory, pointer, count):
    """Return a signed result and explicit import/transfer facts; mutate once."""
    fd &= 0xffffffff
    facts = dict(imported=None, target=0, copied=0, fragments=[], sparse_fault=False)
    if fd >= 8 or model.fds[fd][1] is None:
        return -9, facts
    descriptor = model.ofds[model.fds[fd][1]]
    if not descriptor[3] & (2 if writing else 1):
        return -9, facts
    imported = import_vectors(memory, pointer, count)
    facts['imported'] = imported
    if imported.total <= 0:
        return imported.total, facts
    if descriptor[2] > SIGNED_MAX or imported.total > SIGNED_MAX - descriptor[2]:
        return -22, facts
    inode = model.inodes[descriptor[1]]
    position = inode[1] if writing and descriptor[4] else descriptor[2]
    limit = PAGE if writing else inode[1]
    target = min(imported.total, max(0, limit - position))
    facts['target'] = target
    if not target:
        return (-28 if writing else 0), facts
    # A read stages the complete admitted file prefix before any user writes.
    staged = bytes(inode[2][position:position + target]) if not writing else b''
    gathered = bytearray()
    copied = 0
    for base, length in imported.vectors:
        needed = min(length, target - copied)
        if not needed:
            continue
        if writing:
            part = memory.read_prefix(base, needed)
            gathered.extend(part)
            actual = len(part)
        else:
            actual = memory.write_prefix(base, staged[copied:copied + needed])
        facts['fragments'].append((base, needed, actual))
        copied += actual
        if actual != needed or copied == target:
            break
    facts['copied'] = copied
    if not copied:
        # The retained scalar write owner matches Linux's sparse fault effect:
        # an admitted write may zero the gap up to f_pos before returning EFAULT.
        if writing and position > inode[1]:
            inode[2][inode[1]:position] = bytes(position - inode[1])
            inode[0] += 1
            inode[1] = position
            facts['sparse_fault'] = True
        return -14, facts
    result, _ = model.operate(4 if writing else 3, fd, copied,
                              user=bytes(gathered) if writing else b'?' * copied)
    assert result == copied
    return result, facts
