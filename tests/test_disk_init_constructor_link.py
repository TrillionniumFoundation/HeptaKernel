#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild and independently load every HIA-linked constructor."""
import argparse
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_constructor_link as link
import disk_init_native_constructors as host
from disk_init_boot_observe import require, run


def flip(data, index):
    return data[:index] + bytes([data[index] ^ 1]) + data[index+1:]


def exercise(build, output, compiler):
    linker = link.prepare(output, compiler)
    checks = 0
    for stem, (expected, symbol) in host.providers(include_elf32=True).items():
        data = (build / (stem + ".o")).read_bytes()
        require(sha256(data).hexdigest() == expected, "wrong reference constructor")
        shared = link.emit(output, compiler, stem, data)
        lib = output / (stem + ".so")
        lib.write_bytes(shared)
        require(getattr(ctypes.CDLL(str(lib.resolve())), symbol), "missing export")
        sections = host.elf(data)["sections"]
        table, = struct.unpack_from("<Q", data, 40)
        symbols = sections[".symtab"]["offset"]
        strings = sections[".strtab"]["offset"]
        names = sections[".shstrtab"]["offset"]
        abi = sections[".hia.abi"]["offset"]
        # The HIA preflight checks all table fields before constructing a segment.
        for offset in (*range(0, 64, 4), *range(table, len(data), 4), *range(symbols, strings, 4),
                       *range(strings, names), *range(names, abi), *range(abi, abi+48, 4), abi+200):
            changed = flip(data, offset)
            require(run(linker, input=changed, cwd=output, env={"PATH": ""}) == b"",
                    f"{stem} accepted modified byte {offset}")
            checks += 1
        for bad in (data[:2047], data[:-1], data + bytes(8)):
            require(run(linker, input=bad, cwd=output, env={"PATH": ""}) == b"", "bad length accepted")
            checks += 1
        for offset in (64, abi+75):
            try:
                link.emit(output, compiler, stem, flip(data, offset))
            except ValueError:
                checks += 1
            else:
                raise AssertionError("unapproved constructor accepted")
    receipt = link.metadata(output)
    for stem in link.SHARED:
        lib = output / (stem + ".so")
        data = lib.read_bytes()
        for offset in (0, 64, 416, 464, 488, 896, 1280, 4096, len(data)-4096, len(data)-1):
            lib.unlink()
            lib.write_bytes(flip(data, offset))
            try:
                link.metadata(output)
            except ValueError:
                checks += 1
            else:
                raise AssertionError("corrupt library accepted")
        lib.write_bytes(data)
    require(link.metadata(output) == receipt, "unstable constructor inventory")
    return dict(status="PASS", constructors=len(link.SHARED), rejections=checks, **receipt)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(exercise(args.build, Path(temp), args.disjoint_compiler), sort_keys=True))
