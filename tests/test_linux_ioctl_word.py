#!/usr/bin/env python3
"""Run the actual freestanding HIA ioctl codec against pinned Linux macros."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_ioctl_word.hepta"
COMPILER = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
HEADER = "8629514cdd724a7100fc6eea84d93db5fbc3285431a1631a77c7f8006b70bce0"
BLOB = "e3290a5824c901a43c0332e0d7e06dbda6428f9d"
INVALID = (1 << 64) - 1
WORD_MASK = (1 << 32) - 1
U64 = ctypes.c_uint64


def digest(data):
    return hashlib.sha256(data).hexdigest()


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def run(*argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=30, **kwargs)


def compile_hia(compiler, data, directory, name):
    obj = directory / (name + ".o")
    lib = directory / (name + ".so")
    with obj.open("xb") as stream:
        run(compiler, input=data, stdout=stream, env={"PATH": ""})
    need(obj.read_bytes().startswith(b"\x7fELF"), "compiler did not emit ELF")
    need(not run("nm", "-u", obj, capture_output=True).stdout, "unresolved native symbols")
    run("ld", "-shared", "-z", "noexecstack", "-o", lib, obj)
    text = []
    for artifact in (obj, lib):
        raw = directory / (artifact.name + ".text")
        run("objcopy", "--dump-section", f".text={raw}", artifact)
        text.append(raw.read_bytes())
    need(text[0] and text[0] == text[1], "linked text differs from native HIA object")
    return lib, obj.read_bytes(), text[0]


def functions(path, pack, unpack):
    lib = ctypes.CDLL(str(path))
    p, u = getattr(lib, pack), getattr(lib, unpack)
    p.argtypes, p.restype = [U64] * 4, U64
    u.argtypes, u.restype = [U64], U64
    return p, u


ORACLE = r'''
#include <stdint.h>
#include "ioctl.h"
_Static_assert(_IOC_NRBITS == 8 && _IOC_TYPEBITS == 8, "unexpected lower field width");
_Static_assert(_IOC_SIZEBITS == 14 && _IOC_DIRBITS == 2, "unexpected upper field width");
_Static_assert(_IOC_NONE == 0 && _IOC_WRITE == 1 && _IOC_READ == 2, "unexpected direction");
uint64_t pack(uint64_t d, uint64_t t, uint64_t n, uint64_t s)
{
    if (d > _IOC_DIRMASK || t > _IOC_TYPEMASK || n > _IOC_NRMASK || s > _IOC_SIZEMASK)
        return UINT64_MAX;
    return _IOC((uint32_t)d, (uint32_t)t, (uint32_t)n, (uint32_t)s);
}
uint64_t unpack(uint64_t word)
{
    if (word > UINT32_MAX)
        return UINT64_MAX;
    return _IOC_NR(word) | ((uint64_t)_IOC_TYPE(word) << 16)
         | ((uint64_t)_IOC_SIZE(word) << 32) | ((uint64_t)_IOC_DIR(word) << 48);
}
'''


def verify(compiler, header, directory):
    data = SOURCE.read_bytes()
    lib, obj, machine = compile_hia(compiler, data, directory, "candidate")
    _, obj2, machine2 = compile_hia(compiler, data, directory, "rebuild")
    need(obj == obj2 and machine == machine2, "nonreproducible HIA compiler output")
    (directory / "ioctl.h").write_bytes(header)
    (directory / "oracle.c").write_text(ORACLE)
    oracle = directory / "oracle.so"
    run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        "-o", oracle, directory / "oracle.c")
    p, u = functions(lib, "linux_ioctl_pack", "linux_ioctl_unpack")
    ref_p, ref_u = functions(oracle, "pack", "unpack")
    pack_count = unpack_count = roundtrips = 0

    def check_pack(d, t, n, s):
        nonlocal pack_count, roundtrips
        args = d, t, n, s
        actual, expected = p(*args), ref_p(*args)
        need(actual == expected, f"pack {args}: {actual:#x} != {expected:#x}")
        pack_count += 1
        if actual != INVALID:
            need(u(actual) == ref_u(actual), f"pack/unpack mismatch for {args}")
            roundtrips += 1

    def check_unpack(word):
        nonlocal unpack_count, roundtrips
        actual, expected = u(word), ref_u(word)
        need(actual == expected, f"unpack {word:#x}: {actual:#x} != {expected:#x}")
        unpack_count += 1
        if actual != INVALID:
            n, t, s, d = ((actual >> k) & 65535 for k in (0, 16, 32, 48))
            need(p(d, t, n, s) == word, f"unpack/pack mismatch for {word:#x}")
            roundtrips += 1

    need(p(3, 255, 255, 16383) == WORD_MASK, "all-ones command is valid")
    need(u(0xC1237A90) == 0x00030123007A0090, "decoded slot ordering or masks differ")
    for pair in range(1 << 16):
        check_pack((pair >> 4) & 3, pair >> 8, pair & 255, (pair * 33) & 16383)
    for d in range(4):
        for s in range(1 << 14):
            check_pack(d, (s >> 3) & 255, s & 255, s)
    rng = random.Random(0x484941)
    for _ in range(32768):
        check_unpack(rng.getrandbits(32))
    for word in [0, 1, WORD_MASK, WORD_MASK + 1, INVALID, *(1 << k for k in range(64))]:
        check_unpack(word)
    for slot, (upper, limit) in enumerate(zip((3, 255, 255, 16383), (2, 8, 8, 14))):
        for bad in [upper + 1, INVALID, *(1 << k for k in range(limit, 64))]:
            args = [3, 255, 255, 16383]
            args[slot] = bad
            check_pack(*args)

    mutants = (
        (b'{"value":30}', b'{"value":29}', lambda mp, _: mp(3, 0, 0, 0), ref_p(3, 0, 0, 0)),
        (b'{"value":16383}', b'{"value":8191}', lambda mp, _: mp(0, 0, 0, 8192), ref_p(0, 0, 0, 8192)),
        (b'{"value":4294967295}', b'{"value":18446744073709551615}',
         lambda _, mu: mu(1 << 32), ref_u(1 << 32)),
        (b'{"value":48}', b'{"value":47}', lambda _, mu: mu(0x40000000), ref_u(0x40000000)),
    )
    for i, (before, after, probe, expected) in enumerate(mutants):
        need(before in data, f"mutant {i} did not match source")
        mutated, _, _ = compile_hia(compiler, data.replace(before, after, 1), directory, f"mutant{i}")
        mpack, munpack = functions(mutated, "linux_ioctl_pack", "linux_ioctl_unpack")
        need(probe(mpack, munpack) != expected, f"semantic mutation {i} escaped the oracle")
    return {
        "status": "PASS", "pack_comparisons": pack_count, "unpack_comparisons": unpack_count,
        "roundtrip_calls": roundtrips, "semantic_mutations_rejected": len(mutants),
        "compiler_sha256": COMPILER, "upstream_header_sha256": HEADER, "upstream_git_blob": BLOB,
        "source_sha256": digest(data), "object_sha256": digest(obj), "text_sha256": digest(machine),
        "x86_64_generic_numeric_only": True, "ioctl_dispatch": False, "full_linux_acceptance": "HOLD",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--linux-header", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    compiler = args.compiler.resolve(strict=True)
    need(digest(compiler.read_bytes()) == COMPILER, "wrong pinned compiler")
    raw = args.linux_header.read_bytes()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    need(digest(raw) == HEADER and blob == BLOB, "wrong pinned Linux ioctl header")
    with tempfile.TemporaryDirectory(prefix="hia-ioctl-word-") as temp:
        report = verify(compiler, raw, Path(temp))
    with args.report.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
