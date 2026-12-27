#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise short VFS HIA objects with original providers and persistent models."""
import argparse
import ctypes
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_boot_observe as build
import disk_init_short_views as short
import test_hia_linux_vfs_dispatch as oracle


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("short VFS control accepted")


def controls(folder, compiler, old, new):
    # Check both exact signed boundaries and the two unsigned endpoints.
    for value, kind in [(0, "zero_extend"), (0xffffffff, "zero_extend"),
                        (0x100000000, "unchanged"), (0xffffffff7fffffff, "unchanged"),
                        (0xffffffff80000000, "sign_extend"), (2**64 - 1, "sign_extend")]:
        raw = b"\x48\xb8" + struct.pack("<Q", value)
        assert short.encoding(raw)[0] == kind
        src = f"""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(short_boundary)
fn short_boundary() -> (u64) effects() entry(start)
block start()
  result:u64 = const() {{"value":{value}}}
  ret(result)
end
""".encode()
        previous = short.run(compiler, input=src, env={"PATH": ""}, cwd=folder)
        candidate = short.run(compiler, input=src.replace(b".disjoint.", b".shortdis."),
                              env={"PATH": ""}, cwd=folder)
        proof = short.compare(previous, candidate)
        assert proof["zero_extend"] == int(kind == "zero_extend")
        assert proof["sign_extend"] == int(kind == "sign_extend")
        directory = folder / f"immediate-{value}"
        directory.mkdir()
        obj = directory / "constant.o"
        obj.write_bytes(candidate)
        short.dispatch.observe_generic(directory, [obj], "short_boundary", [], ctypes.c_uint64, [([], value)])
    for disp in (-129, -128, -1, 0, 127, 128):
        raw = b"\x48\x89\x85" + struct.pack("<i", disp)
        assert short.encoding(raw)[0] == ("disp8" if -128 <= disp < 128 else "unchanged")
    slot = 0
    obj = short.frames.elf(new[slot])
    text = obj["sections"][".text"]
    original = short.frames.elf(old[slot])["sections"][".text"]
    before = short.frames.decode(original["data"], 0, shutil.which("objdump"))
    after = short.frames.decode(text["data"], 0, shutil.which("objdump"))
    changes = {"abi": obj["sections"][".hia.abi"]["offset"],
               "relocation": obj["sections"][".rela.text"]["offset"] + 16,
               "call": text["offset"] + short.relocations(obj)[0][0]}
    for a, b in zip(before.values(), after.values(), strict=True):
        kind = short.encoding(a.raw)[0]
        if kind in ("disp8", "zero_extend") or a.operation.startswith("j"):
            label = "branch" if a.operation.startswith("j") else kind
            changes[label] = text["offset"] + b.following - 1
    assert set(changes) == {"disp8", "zero_extend", "branch", "abi", "call", "relocation"}
    for index in changes.values():
        raw = bytearray(new[slot])
        raw[index] ^= 1
        rejected(short.compare, old[slot], bytes(raw))
    for row, prior, actual in zip(short.records(0), old, new, strict=True):
        src, _ = short.source(row)
        assert short.run(compiler, input=src, cwd=folder, env={"PATH": ""}) == prior
        assert short.sha(actual) == row["object_sha256"]
    rejected(short.records, 4)
    return sorted(changes)


def exercise(output, compiler, core, edge_compiler=None):
    functions, receipts, libraries = oracle.support.originals(core, output / "originals")
    assert len(libraries) == len(receipts) == len(functions)
    runs = []
    for count in ((0, 2, 6, 14) if edge_compiler else (0,)):
        case = output / str(count)
        case.mkdir()
        _, objects, _ = build.inputs(case)
        if count:
            short.edges.providers(case, objects, edge_compiler, scalar=count >= 6, descriptors=count == 14)
        old = [p.read_bytes() for p in objects[:short.GROUP]]
        native = short.providers(case, objects, compiler, core, edge_count=count)
        new = [p.read_bytes() for p in objects[:short.GROUP]]
        if not count:
            negative = controls(case, compiler, old, new)
        shared = native["linked"]["path"]
        library, function, receipt = oracle.load_checked(shared)
        directed = oracle.campaign(function, functions, case)
        interleaved = oracle.interleaved(function, functions, case)
        guards = oracle.guards(function, functions)
        assert oracle.load_checked(shared)[2] == receipt
        runs.append(dict(edge_count=count, directed=directed["calls"], persistent=interleaved["calls"],
                         guards=guards, loaded_sha256=receipt["full_loaded_text_sha256"],
                         provider_count=native["prelink"]["objects"]))
    return dict(status="PASS", cases=runs, mutations=negative, full_linux_acceptance="HOLD")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--core-compiler", type=Path, required=True)
    p.add_argument("--edge-compiler", type=Path, help="also verify all three edge predecessor sets")
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="short-views-") as directory:
        print(json.dumps(exercise(Path(directory), a.compiler.resolve(), a.core_compiler.resolve(),
                                  a.edge_compiler), sort_keys=True))
