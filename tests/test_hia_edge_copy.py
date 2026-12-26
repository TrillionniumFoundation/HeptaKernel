#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test conditional direct copies, cyclic fallback and the borrowed-view ABI."""
import argparse
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from rebuild_disk_init_edge import COMPILER, PRODUCER, checked, require

FIXTURE = ROOT / "tests/fixtures/hia_edge_copy.hepta"
OLD = "9cb012d7d783bd4a13d3523e40601d7e2e15d7b8ac07214d3c5ac0e3020e499d"
NEW = "5475242d8eacc542c3632c9597a7d2b26d5da7835260e23a02c86cb813c64c99"


def compile_object(binary, source, directory, expected=None):
    result = subprocess.run([binary], input=source, capture_output=True,
                            env={"PATH": ""}, cwd=directory, timeout=30)
    if expected is None:
        require(result.returncode != 0 and not result.stdout.startswith(b"\x7fELF"),
                "invalid source accepted")
        return
    require(result.returncode == 0 and not result.stderr
            and sha256(result.stdout).hexdigest() == expected, "object drift")
    return result.stdout


def load(folder, name, data):
    path = folder / (name + ".o")
    path.write_bytes(data)
    shared = path.with_suffix(".so")
    subprocess.run(["cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack",
                    path, "-o", shared], check=True, timeout=30)
    lib = C.CDLL(str(shared))
    lib.rotate.argtypes = [C.c_uint64] * 4
    lib.rotate.restype = C.c_uint64
    lib.view_probe.argtypes = [C.c_void_p, C.c_size_t]
    lib.view_probe.restype = C.c_uint64
    return lib


def suite(compiler, disjoint, work):
    checked(compiler, COMPILER)
    checked(disjoint, PRODUCER)
    wire = FIXTURE.read_bytes()
    previous = wire.replace(b"program.edge.v1", b"program.disjoint.v1", 1)
    old = compile_object(disjoint, previous, work, OLD)
    new = compile_object(compiler, wire, work, NEW)
    require(compile_object(compiler, previous, work, OLD) == old, "legacy header changed")
    require(compile_object(compiler, wire, work, NEW) == new, "unstable edge build")
    compile_object(disjoint, wire, work)
    negatives = [(b"edge.v1", b"edge.v2"), (b"again(y,z,x,prev)", b"again(y,z,x)"),
                 (b"finish(x,y,z,x)", b"finish(x,y,z,done)"),
                 (b"read_last(v,n)", b"read_last(n,v)"),
                 (b"jump again(a,b,c,n)", b"jump nowhere(a,b,c,n)")]
    for source, change in negatives:
        require(wire.count(source) == 1, "negative control anchor")
        compile_object(compiler, wire.replace(source, change), work)
    versions = (load(work, "old", old), load(work, "new", new))
    rng = random.Random(73)
    mask = (1 << 64) - 1
    for i in range(4096):
        abc = [rng.getrandbits(64) for _ in range(3)]
        if i < 8:
            abc = [mask if i & (1 << k) else 0 for k in range(3)]
        n = i % 65
        j = n % 3
        a, b, c = abc[j:] + abc[:j]
        expected = ((((a * 257) + b) * 257 + c) & mask) ^ a
        for lib in versions:
            require(lib.rotate(*abc, n) == expected, "cyclic parallel transfer")
    for length in range(1025):
        raw = rng.randbytes(length)
        original = b"prefix" + raw + b"suffix"
        area = C.create_string_buffer(original, len(original))
        for lib in versions:
            got = lib.view_probe(C.addressof(area) + 6, length)
            require(got == (length + raw[-1] if length else 765) and area.raw == original,
                    "view pointer, length or contents changed")
    return dict(status="PASS", legacy_object=OLD, edge_object=NEW,
                rotations=4096, borrowed_views=1025, compilers=2, refusals=len(negatives) + 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.compiler.resolve(), args.disjoint_compiler.resolve(), Path(tmp)),
                         sort_keys=True))
