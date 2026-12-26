#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native temporary-stack gates with guarded, byte-exact host memory."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_pt_regs_qemu import pt_regs
import build_x86_owner_live_stack as temporary


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'live.so', folder / 'live.o')
    provider = ct.CDLL(str(folder / 'live.so'))
    arm, check, scrub = [getattr(provider, name) for name in temporary.EXPORTS]
    for gate, count in ((arm, 5), (check, 4), (scrub, 6)):
        gate.argtypes = [ct.c_uint64] * count
        gate.restype = ct.c_uint64
    names = symbols(folder / 'guest.elf')
    temporary.layout(names)
    root = SIZE - (names['owner_pmm_end'] - names['owner_pmm_state'])
    state, reg = base+root, SIZE-PAGE
    page, top = base+reg, base+SIZE
    accepted = refused = partial = 0

    def put(blob, offset, *words):
        struct.pack_into(f'<{len(words)}Q', blob, offset, *words)

    def call(gate, args, before, result=0, after=None):
        nonlocal accepted, refused, partial
        ct.memmove(base, bytes(before), SIZE)
        actual = gate(*args)
        expected = before if after is None else after
        require(actual == result and ct.string_at(base, SIZE) == bytes(expected),
                f'{gate.__name__} result or mapping differs for {args}')
        if result:
            accepted += 1
        else:
            refused += 1
            if expected != before:
                partial += 1

    def mutate(gate, args, data, changes, fields):
        for index, value in changes:
            bad = list(args)
            bad[index] = value
            call(gate, bad, data)
        for offset in fields:
            for bit in (0, 32, 63):
                damaged = data.copy()
                damaged[offset+bit//8] ^= 1 << (bit%8)
                call(gate, args, damaged)

    data = bytearray(SIZE)
    for task, token in enumerate((5, 7)):
        ip = names[f'task{task}_loop']
        old = root - (17152 if not task else 752)
        sp = base+old
        ret = names['owner_live_checked']
        put(data, root-88, token)
        put(data, root-64, token, token+3)
        put(data, root+48, 2, page-PAGE, 0, 0)
        put(data, root+104, 3, 0, page-PAGE)
        put(data, root+160, 4*task+2)
        put(data, root+256, page)
        put(data, root+320, 4*task+1)
        put(data, old, *[(task+1)*0x1000000000000000+j for j in range(15)], ip, 24, 0x10246, sp+160, 16)
        data[reg-PAGE:reg-PAGE+160] = data[old:old+160]
        put(data, reg-PAGE+160, 12, token)
        data[reg:reg+176] = pt_regs(data[old:old+160])
        shared = [root+i for i in (-280, -88, -64, -56, -48, 48, 56, 72, 104, 120, 160, 256, 320, 680, 7608)]
        invalid = ((0, 0), (0, MAX), (0, state+1), (0, (1 << 30)+752), (1, 3), (1, 12-token),
                   (2, top), (2, sp+8), (2, 0), (3, 0), (3, 0x202), (3, 0x246))
        before = (state, token, sp, 0x46, page)
        mutate(arm, before, data, (*invalid, (4, top), (4, page-PAGE)),
               (*shared, reg+176, reg+184, reg+240, reg+248, reg+256, SIZE-8))
        armed = data.copy()
        put(armed, root+680, 4*task+1)
        put(armed, reg+176, 0x76543210)
        put(armed, reg+248, 0x11223344)
        call(arm, before, data, top, armed)
        call(arm, before, armed)

        active = armed.copy()
        # The guest verifies a real switch. Here arbitrary stack contents
        # include the first byte above the upper canary and the return PC.
        active[reg+256:SIZE] = b'\x5a'*(PAGE-256)
        put(active, SIZE-8, ret)
        params = (page, top, sp, 0x46)
        call(check, params, active, ip)
        mutate(check, params, active, ((0, 0), (0, MAX), (0, page+1), (1, top+8),
               (2, sp+8), (2, top), (3, 0), (3, 0x202), (3, 0x246)),
               [reg+i for i in (120, 136, 152, 160, 168, 176, 248)])
        for index, field in ((128, 0), (128, page), (144, 2), (144, 512), (144, 0x602), (144, 0x3202)):
            bad = active.copy()
            put(bad, reg+index, field)
            call(check, params, bad)

        args = (state, token, sp, 0x46, ip, ret)
        mutate(scrub, args, active, (*invalid, (4, 0), (4, ip+1), (5, 0), (5, ret+1)),
               (*shared, old+120, reg+128, *range(reg+176, reg+256, 8), SIZE-8))
        used = data.copy()
        put(used, root+680, 4*task+4)
        put(used, root+688+task*8, ip)
        call(scrub, args, active, page, used)
        call(scrub, args, used)
        collision = active.copy()
        put(collision, root+688+task*8, MAX)
        stopped = collision.copy()
        stopped[reg+176:SIZE] = bytes(PAGE-176)
        call(scrub, args, collision, 0, stopped)
        data = used
    return {'accepted': accepted, 'refused': refused, 'partial_scrubs': partial, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    temporary.build(options.compiler, options.core, options.output)
    with guarded() as address:
        result = exercise(options.output.resolve(), address)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
