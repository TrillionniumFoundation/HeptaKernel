#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded host checks for the native IDT encoder and publication preconditions."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_idt_publish_qemu import gate, idt


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'table.so',
        folder / 'idtgate.o', folder / 'idtpub.o')
    provider = ct.CDLL(str(folder / 'table.so'))
    encode, publish = provider.hia_owner_idt_gate, provider.hia_owner_idt_check
    encode.argtypes = publish.argtypes = [ct.c_uint64]*6
    encode.restype, publish.restype = ct.c_uint32, ct.c_uint64
    names = symbols(folder / 'guest.elf')
    idt.layout(names)
    accepted = refused = 0

    def at(key):
        return names[key]-names['idt']

    def invoke(fn, args, before, code, after=None):
        nonlocal accepted, refused
        ct.memmove(base, bytes(before), SIZE)
        result = fn(*args)
        expected = before if after is None else after
        require(result == code and ct.string_at(base, SIZE) == bytes(expected),
                f'{fn.__name__} return or complete mapping differs for {args}')
        if (code == 0) == (fn is encode):
            accepted += 1
        else:
            refused += 1

    def install(data, vector, entry, slot, status=0, ist=0):
        request = struct.pack('<5Q', vector, entry, 0, 0, ist)
        buf = ct.create_string_buffer(request)
        reply = at(slot)
        args = (ct.addressof(buf), 40, base+reply, 16, base, PAGE)
        expected = data.copy()
        if status == 0:
            descriptor = gate(entry)
            expected[vector*16:vector*16+16] = descriptor
            expected[reply:reply+16] = bytes(8)+descriptor[:8]
        else:
            struct.pack_into('<2Q', expected, reply, status, 0)
        invoke(encode, args, data, status, expected)
        require(buf.raw == request + b'\0', 'changed request')
        return expected

    data = bytearray(SIZE)
    irq = names['hia_irq_entry']
    ud = names['frame_ud_handler']
    callback = names['irq_dispatch']
    args = (base, irq, ud, callback, 0x46, 0)
    for vector, address, ist in ((256, irq, 0), (81, 0, 0), (6, ud, 8), (81, 1 << 48, 0)):
        install(data, vector, address, 'owner_irq_reply', 6, ist)
    invoke(publish, args, data, 0)
    for vector, target, reply in ((81, irq, 'owner_irq_reply'), (6, ud, 'owner_ud_reply')):
        data = install(data, vector, target, reply)
        install(data, vector, target, reply, 9)
        if vector == 81:
            invoke(publish, args, data, 0)
    for index, value in ((0, 0), (0, MAX), (0, base+8), (0, 1 << 30), (1, ud), (1, base),
                         (2, irq), (2, callback), (3, 1 << 20), (3, ud), (4, 0), (4, 0x202),
                         (4, 0x402), (5, 1), (5, MAX)):
        bad = list(args)
        bad[index] = value
        invoke(publish, bad, data, 0)
    fields = (*range(0, PAGE, 8), at('irq_dispatch_slot'), at('saved_gs_base'),
              *range(at('owner_irq_reply'), at('owner_idtr')+16, 8))
    for offset in fields:
        for bit in (0, 32, 63):
            damaged = data.copy()
            damaged[offset+bit//8] ^= 1 << (bit%8)
            invoke(publish, args, damaged, 0)
    complete = data.copy()
    struct.pack_into('<HQ6x', complete, at('owner_idtr'), 4095, base)
    struct.pack_into('<Q', complete, at('irq_dispatch_slot'), callback)
    invoke(publish, args, data, base+at('owner_idtr'), complete)
    invoke(publish, args, complete, 0)
    return {'accepted': accepted, 'refused': refused, 'idt_words': PAGE//8, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    idt.build(options.compiler, options.core, options.output)
    with guarded() as address:
        result = exercise(options.output.resolve(), address)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
