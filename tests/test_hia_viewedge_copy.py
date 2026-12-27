#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test conditional direct copies, cyclic fallback and the user-view ABI."""
import argparse
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from rebuild_disk_init_viewedge import COMPILER, PRODUCER, checked, require

FIXTURE = ROOT / "tests/fixtures/hia_edge_copy.hepta"
OLD = "3e7fd8a948320e8ea3f3180abdfbe4ccf7cd5b1740fee6cec9824ae83ad2df3f"
NEW = "92f9ae8cc3a0030623c4123625035079baaeebdefef425bd5e57d9f76a92d089"


sys.path.insert(0, str(ROOT / "tests"))
from test_hia_edge_copy import compile_object, load


def suite(compiler, userviews, work):
    checked(compiler, COMPILER)
    checked(userviews, PRODUCER)
    from disk_init_signal_files import frame
    base = frame("semaphore")
    dense = base.replace(b"program.userviews.v1", b"program.viewedge.v1", 1)
    require(sha256(dense).hexdigest() == "9c4a3679ab6ed2b4475313c38d0107ab528e73eaaf74736633eecf46b8754fad",
            "reference user frame drift")
    prior = "9430c49dee67b3b8e784d32c3f39296446527808685b481e53cb1c4b7d7b0847"
    candidate = "18a0017713c23174cfb1044579e25f8bc24c85070f38e8e987649731ffa0d0a1"
    require(compile_object(userviews, base, work, prior) == compile_object(compiler, base, work, prior),
            "legacy user frame bytes differ")
    compile_object(compiler, dense, work, candidate)
    compile_object(userviews, dense, work)
    name = b"native_disk_init_vm_frame"
    require(dense.count(name) >= 2, "missing VM frame declaration or call")
    compile_object(compiler, dense.replace(name, b"native_disk_init_vm_framx"), work)
    terminal = b"vm_frame(mutbuf,mutbuf,mutbuf) -> (u32) effects(privilege,read,write,trap)"
    require(dense.count(terminal) == 1, "unexpected VM signature")
    for bad in (terminal.replace(b"u32", b"u64"), terminal.replace(b"mutbuf", b"readbuf", 1),
                terminal.replace(b"privilege,", b"")):
        compile_object(compiler, dense.replace(terminal, bad), work)
    wire = FIXTURE.read_bytes().replace(b"program.edge.v1", b"program.viewedge.v1", 1)
    previous = wire.replace(b"program.viewedge.v1", b"program.userviews.v1", 1)
    old = compile_object(userviews, previous, work, OLD)
    new = compile_object(compiler, wire, work, NEW)
    require(compile_object(compiler, previous, work, OLD) == old, "legacy header changed")
    require(compile_object(compiler, wire, work, NEW) == new, "unstable edge build")
    compile_object(userviews, wire, work)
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
                rotations=4096, borrowed_views=1025, compilers=2, frame_sha256=candidate, refusals=len(negatives) + 6)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--userviews-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.compiler.resolve(), args.userviews_compiler.resolve(), Path(tmp)),
                         sort_keys=True))
