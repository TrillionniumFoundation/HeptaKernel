#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute both HIA loader claim predicates without enabling privileged table operations."""
import argparse
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require, run
import disk_init_loader_claim as claim
import test_disk_init_loader_alias_retire_reference as oracle
from test_disk_init_loader_alias_retire_start import check_no_privileged_instructions

HOST = ("6f86dbf03e167032f516e13625815fea1863cb5fbaf4f76971cb9e13ed45a56d",
        "ea02a722e4dafd16bdeb7190fafdd1d3662a85e533a850248311a1997b9a976a")


def host(output, compiler, current, production):
    source = claim.claim_source(current)
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == HOST[current], "unexpected host predicate")
    obj = claim.loader.alias(output, raw, "claim-" + str(current), claim.loader.VIEWS)
    ordinary = claim.inventory(source, obj.read_bytes(), claim.loader.VIEWS)[0]
    deployed = claim.source() if current else claim.loader.source(True)
    full = claim.inventory(deployed, production.read_bytes(), claim.loader.VIEWS)[0]
    names = {claim.CHECK, *claim.HELPERS}
    if current:
        names.update(claim.GROUPS)
    require(set(ordinary) == names | {"f0", "wrapper"} and
            all(ordinary[name] == full[name] for name in names), "host loader predicate differs from guest")
    library = obj.with_suffix(".so")
    run("ld", "-shared", "-z", "noexecstack", "-o", library, obj)
    check_no_privileged_instructions(library)
    text = claim.elf(library.read_bytes())["sections"][".text"]
    require(text["data"] == claim.elf(raw)["sections"][".text"]["data"], "linked host text differs")
    handle = C.CDLL(str(library.resolve()))
    predicate = getattr(handle, claim.loader.VIEWS)
    predicate.argtypes = (C.c_void_p,)
    predicate.restype = C.c_uint64
    entry = claim.elf(library.read_bytes())["symbols"][claim.loader.VIEWS]["value"]
    address = C.cast(predicate, C.c_void_p).value - entry + text["address"]
    require(C.string_at(address, len(text["data"])) == text["data"], "mapped claim text differs")
    return predicate


def examples():
    words = list(struct.unpack("<32Q", oracle.fixture()["request"][64:]))
    yield words
    for i in range(32):
        for bit in range(64):
            altered = words.copy()
            altered[i] ^= 1 << bit
            yield altered
    for i in range(16, 22):
        for j in range(i + 1, 22):
            altered = words.copy()
            altered[i] = words[j]
            yield altered
    rng = random.Random(0x11aa)
    for _ in range(256):
        altered = words.copy()
        altered[4] = rng.choice((105, 106, 4095, 4096))
        arenas = altered[5] = rng.choice((1, 2, 31, 32))
        before = altered[6] = rng.choice((6, 7, 13310, 13311))
        altered[7] = before - 6
        pool = range(oracle.POOL_LOW, oracle.POOL_HIGH, oracle.PAGE)
        altered[16:22] = rng.sample(pool, 6)
        altered[22:28] = [rng.randrange(arenas) for _ in range(6)]
        yield altered
        for i, invalid in ((4, 104), (4, 4097), (5, 0), (5, 33), (6, 5), (6, 13312),
                           (rng.randrange(16, 22), rng.choice((pool[0] - 4096, pool[-1] + 4096))),
                           (rng.randrange(22, 28), arenas)):
            bad = altered.copy()
            bad[i] = invalid
            if i == 6:
                bad[7] = (invalid - 6) & ((1 << 64) - 1)
            yield bad


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True, help="build with Load-call views")
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    compiler = args.compiler.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp)
        prior = output / "loader-context.o"
        prior.write_bytes((args.build / prior.name).read_bytes())
        obj = claim.compile_owner(output, compiler, prior)
        _, proof = claim.verified(output, claim.evidence())
        compare = [host(output, compiler, False, prior), host(output, compiler, True, obj)]
        accepted = refused = negatives = 0
        for values in examples():
            expected = int(oracle._claim_valid(values))
            before = b"\xa5" * 96 + struct.pack("<32Q", *values) + b"\x5a" * 32
            root = C.create_string_buffer(before, len(before))
            for fn in compare:
                require(fn(C.addressof(root) + 32) == expected and root.raw == before, "native claim mismatch")
            accepted += expected
            refused += 1 - expected
        for key in claim.evidence():
            try:
                claim.verified(output, {**claim.evidence(), key: "0" * 64})
            except ValueError:
                negatives += 1
            else:
                raise ValueError("changed claim evidence accepted")
        require(accepted >= 257 and refused >= 2048, "missing positive or negative claims")
        print(json.dumps(dict(status="PASS", accepted=accepted, refused=refused, negatives=negatives,
                              native_calls=(accepted + refused) * 2, **proof), sort_keys=True))


if __name__ == "__main__":
    main()
