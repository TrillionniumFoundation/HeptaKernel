# SPDX-License-Identifier: GPL-2.0-only
"""Independent x86 descriptor encoding oracle for the fixed disk-init boot."""
from __future__ import annotations

import struct

ROOT_BYTES = (2128, 4200, 72)
MASK = (1 << 64) - 1
BOOT_GDT = (0, 0x00cf9a000000ffff, 0x00cf92000000ffff,
            0x00af9a000000ffff, 0, 0, 0,
            0x00cff2000000ffff, 0x00affa000000ffff)


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(v & MASK for v in values))


def request(gdt=0x200000, idt=0x210000, stack=0x220000,
            targets=None, image_end=0x3ff000, irq_stack=0x280000):
    if targets is None:
        targets = [0x101000 + index * 17 for index in range(256)]
    assert len(targets) == 256
    return words(2, 0x100000, image_end, gdt, idt, idt + 4096,
                 stack, stack + 16384, irq_stack, irq_stack + 262144, *targets)


def bootstrap_gdt(accessed=0):
    values = list(BOOT_GDT)
    for index in (1, 2, 3):
        if accessed & (1 << (index - 1)):
            values[index] |= 1 << 40
    return words(*values)


def expected_roots(query, initial_gdt):
    """Pack the architectural fields directly; do not emulate native code."""
    fields = struct.unpack('<266Q', query)
    tss_address, stack_top, irq_top = fields[5], fields[7], fields[9]
    idt = b''.join(struct.pack('<HHBBHII', address & 0xffff, 0x18, 0 if index == 32 else 1, 0x8e,
                              (address >> 16) & 0xffff, address >> 32, 0)
                   for index, address in enumerate(fields[10:]))
    tss = bytearray(104)
    struct.pack_into('<Q', tss, 4, irq_top)
    struct.pack_into('<Q', tss, 36, stack_top)
    struct.pack_into('<H', tss, 102, 104)
    gdt = bytearray(initial_gdt)
    struct.pack_into('<Q', gdt, 8, 0x00af9a000000ffff)
    # The TSS descriptor has limit 103, available 64-bit type 9 and Present.
    descriptor = struct.pack('<HHBBBBII', 103, tss_address & 0xffff,
                             (tss_address >> 16) & 255, 0x89, 0,
                             (tss_address >> 24) & 255,
                             tss_address >> 32, 0)
    gdt[32:48] = descriptor
    return query, idt + bytes(tss), bytes(gdt)


def assert_descriptor_fields(query, tables, gdt):
    """Decode all 256 gates independently of the byte-packing oracle."""
    fields = struct.unpack('<266Q', query)
    for index, address in enumerate(fields[10:]):
        gate = tables[index * 16:(index + 1) * 16]
        observed = int.from_bytes(gate[0:2], 'little')
        observed |= int.from_bytes(gate[6:8], 'little') << 16
        observed |= int.from_bytes(gate[8:12], 'little') << 32
        assert observed == address
        assert int.from_bytes(gate[2:4], 'little') == 0x18
        assert gate[4] == (0 if index == 32 else 1)
        assert gate[5] == 0x8e and gate[12:] == bytes(4)
    tss = tables[4096:]
    assert len(tss) == 104
    assert int.from_bytes(tss[4:12], 'little') == fields[9]
    assert int.from_bytes(tss[36:44], 'little') == fields[7]
    assert int.from_bytes(tss[102:], 'little') == 104
    descriptor = gdt[32:48]
    base = int.from_bytes(descriptor[2:4], 'little')
    base |= descriptor[4] << 16 | descriptor[7] << 24
    base |= int.from_bytes(descriptor[8:12], 'little') << 32
    assert base == fields[5]
    assert int.from_bytes(descriptor[:2], 'little') == 103
    assert descriptor[5:7] == b'\x89\x00' and descriptor[12:] == bytes(4)
