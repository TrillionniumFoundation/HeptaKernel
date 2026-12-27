#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare two HIA lowerings of the native VFS providers on canonical and malformed requests."""
import argparse
import ctypes as C
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_owner_edges as edge
from disk_init_owner_edges import require
import vfs_native_preadv2_support as rwf
import test_x86_vfs_open_syscalls as opening


def pair(root, compiler, i):
    functions, abis, sizes = [], [], []
    for dense in (False, True):
        obj = root / f"{i}-{int(dense)}.o"
        raw = edge.emit(compiler, i, edge=dense)
        require(raw == edge.emit(compiler, i, edge=dense), "inconsistent output")
        obj.write_bytes(raw)
        for section in (".hia.abi", ".text"):
            data = obj.with_suffix(section)
            subprocess.run(["objcopy", "-O", "binary", "--only-section=" + section,
                            "--set-section-flags", section + "=alloc,load,readonly,data,contents",
                            obj, data], check=True)
            if section == ".text":
                sizes.append(data.stat().st_size)
            else:
                abis.append(data.read_bytes())
        so = obj.with_suffix(".so")
        subprocess.run(["ld", "-shared", "-z", "noexecstack", "-z", "defs", "-o", so, obj], check=True)
        fn = getattr(C.CDLL(str(so)), edge.SYMBOLS[i])
        fn.argtypes = [C.c_void_p, C.c_size_t] * 3
        fn.restype = C.c_uint32
        functions.append(fn)
    require(abis[0] == abis[1] and len(abis[0]) == 352, "external ABI changed")
    require(sizes == ([141807, 115263], [149490, 121784], [60816, 50120],
                      [70885, 57921], [86528, 70974], [33281, 26505],
                      [35073, 28731],
                      [34024, 28816],
                      [22434, 18262],
                      [30710, 26020],
                      [17762, 14584],
                      [15911, 13195],
                      [24308, 20248],
                      [14136, 11798])[i], "unexpected owner text size")
    return functions, sizes


def call(fn, *data):
    guard = bytes(range(32))
    blocks = [C.create_string_buffer(guard + x + guard, len(x) + 64) for x in data]
    args = [a for b, x in zip(blocks, data) for a in (C.byref(b, 32), len(x))]
    code = fn(*args)
    require(all(b.raw[:32] == b.raw[-32:] == guard for b in blocks), "owner boundary changed")
    require(blocks[0].raw[32:-32] == data[0], "request changed")
    return code, blocks[1].raw[32:-32], blocks[2].raw[32:-32]


def run(compiler, root):
    totals = []
    samples = rwf.cases()
    states = [rwf.spec_case(s)[-1][:8992] for s in samples[:32]]
    require(all(len(state) == 8992 for state in states), "open state length")
    for i in range(2):
        pair_fns, sizes = pair(root, compiler, i)
        rng = random.Random(120139 + i)
        accepted = changed = 0
        for n in range(2048):
            state = states[n % len(states)]
            fd = (0, 1, 2, 3, 64, (1 << 64) - 1)[(n // 4) % 6]
            value = (0, 1, 5, 4096)[(n // 24) % 4]
            op = (5 + n % 2) if i else n % 8
            q = struct.pack("<6Q", 0, op, fd, value, n % 7, (n // 96) % 4 if i else 0)
            out = rng.randbytes(4232 if i else 96)
            if n >= 1024:
                phase = n % 8
                size = (48, 344, 8392, 48, 48, 48, 48, 8)[phase] if not i else (8408 if phase == 2 else 48)
                q = (struct.pack("<Q", phase) + q[8:]).ljust(size, b"\x00")
                if n % 11 == 0:
                    state = state[:-1]
                if n % 13 == 0:
                    out = out[:-1]
                if n % 17 == 0:
                    q = q[:n % 9]
            a, b = [call(fn, q, out, state) for fn in pair_fns]
            require(a == b, f"owner differential case {i}/{n}")
            accepted += int(a[0] == 0)
            changed += int(a[1] != out)
        require(accepted and changed, "no successful owner operations")
        totals.append(dict(name=edge.SYMBOLS[i], text_bytes=sizes, accepted=accepted, result_writes=changed,
                           comparisons=2048))
    full = [rwf.spec_case(s)[-1] for s in samples[:32]]
    for i in range(2, 6):
        pair_fns, sizes = pair(root, compiler, i)
        rng = random.Random(119719 + i)
        accepted = changed = 0
        for n in range(2048):
            fd = (0, 1, 2, 64, (1 << 64) - 1)[(n // 8) % 5]
            amount = (0, 1, 5, 63, 4096, 4097)[(n // 40) % 6]
            q = bytearray(128)
            if i < 4:
                struct.pack_into("<Q", q, 0, (17 if i == 3 else 0) + n % 2)
                struct.pack_into("<3Q", q, 24, fd, 0x600000 + n % 3, amount)
                if i == 3:
                    struct.pack_into("<Q", q, 64, n % 19)
                state = full[n % len(full)]
                out = rng.randbytes(4096)
            else:
                cmd = (0, 1, 2, 1030)[n % 4] if i == 4 else amount
                struct.pack_into("<Q", q, 0, 72 if i == 4 else 8)
                struct.pack_into("<3Q", q, 24, fd, cmd, amount if i == 4 else n % 5)
                state = states[n % len(states)]
                out = rng.randbytes(96)
            if n >= 1536:
                if n % 3 == 0:
                    state = state[:-1]
                if n % 5 == 0:
                    out = out[:-1]
                if n % 7 == 0:
                    q = q[:n % 127]
            a, b = [call(fn, bytes(q), out, state) for fn in pair_fns]
            require(a == b, f"VFS differential case {i}/{n}")
            accepted += int(a[0] == 0)
            changed += int(a[1] != out or a[2] != state)
        require(accepted and changed, f"no successful VFS operations for {i}")
        totals.append(dict(name=edge.SYMBOLS[i], text_bytes=sizes, accepted=accepted, writes=changed,
                           comparisons=2048))
    graphs = [opening.occupied(mask, shared) for mask in (0, 1, 3, 5, 14, 127, 254, 255)
              for shared in (False, True)]
    require(len(edge.metadata(scalar=True, descriptors=True)) == 14, "VFS descriptor inventory")
    for i, slot in enumerate(edge.DESCRIPTOR_SLOTS[6:], 6):
        pair_fns, sizes = pair(root, compiler, i)
        rng = random.Random(79051 + slot)
        accepted = changed = truncated = 0
        for n in range(2048):
            fd = rng.choice((0, 1, 2, 3, 7, 8, 64, (1 << 64) - 1))
            other = rng.choice((0, 1, 2, 5, 7, 8, 4096, 0xffffffff))
            model = graphs[n % len(graphs)]
            active = rng.choice((None, 0, 1, 2)) if slot in (3, 6) else None
            state = opening.state(model, active)
            if slot == 3:
                q, out = opening.request(name=rng.choice((b"alpha\0", b"beta\0", b"absent\0")),
                                         flags=rng.choice((0, 1, 2, 514, 524288, 3)),
                                         pointer=rng.choice((None, None, 0x601000)), seed=n)
            else:
                q = bytearray(128)
                out = rng.randbytes(4096 if slot == 12 else 96)
                nr, second, third = {
                    5: (rng.choice((3, 32)), 0, 0),
                    6: (77, rng.choice((0, 1, 128, 4096, 4097, (1 << 64) - 1)), 0),
                    7: (rng.choice((33, 292)), other, rng.choice((0, 524288, 7))),
                    9: (72, rng.choice((3, 4)), rng.choice((0, 1024, 2048, 0xffffffff))),
                    10: (72, 1027, other),
                    11: (436, other, rng.choice((0, 2, 4, 6, 7))),
                    12: (16, 21531, rng.choice((0x600000, 0x600fff, 0x600ffc, 0))),
                }[slot]
                struct.pack_into("<Q", q, 0, nr)
                struct.pack_into("<3Q", q, 24, fd, second, third)
            if n >= 1536:
                if n % 3 == 0:
                    state = state[:-1]
                elif n % 3 == 1:
                    out = out[:-1]
                else:
                    q = q[:rng.randrange(len(q))]
                truncated += 1
            a, b = [call(fn, bytes(q), out, state) for fn in pair_fns]
            require(a == b, f"descriptor differential case {slot}/{n}")
            if n >= 1536:
                require(a[1:] == (out, state), f"short input wrote buffers {slot}/{n}")
            else:
                accepted += int(a[0] < 8 if slot == 3 else a[0] == 0)
                changed += int(a[1] != out or a[2] != state)
        require(accepted and changed and truncated == 512, f"no descriptor coverage for {slot}")
        totals.append(dict(name=edge.SYMBOLS[i], text_bytes=sizes, accepted=accepted, writes=changed,
                           comparisons=2048, truncated=truncated))
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(run(args.edge_compiler, Path(folder)), sort_keys=True))
