#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare both native VFS owner emitters on canonical and malformed requests."""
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
    require(sizes == ([141807, 115263], [149490, 121784])[i], "unexpected owner text size")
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
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(run(args.edge_compiler, Path(folder)), sort_keys=True))
