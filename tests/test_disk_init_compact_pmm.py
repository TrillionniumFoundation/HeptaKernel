#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check compact PMM discovery, publication and page allocation against independent models."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import digest, require, run
import disk_init_compact_pmm as pmm
import test_disk_init_pmm as boot
import test_pmm_multi_arena as arena
import test_pmm_multi_init as discover


def suite(output, compiler, block12_compiler=None):
    _, previous, _ = inputs(output)
    paths = pmm.compile_providers(output, compiler, [previous[i] for i in pmm.SLOTS])
    expected_pins = pmm.OBJECTS
    comparison = {}
    if block12_compiler is not None:
        import disk_init_block12 as blocks
        prior = paths
        paths = blocks.compile_pmm(output, block12_compiler, prior)
        expected_pins = blocks.pmm_objects()
        for kind, old, obj in zip(blocks.PMM, prior, paths, strict=True):
            raw = blocks.checked_object(output, {"block12_pmm": blocks.pmm_evidence()}, kind)
            proof = blocks.compare(old.read_bytes(), raw, kind)
            require(proof == json.loads(obj.with_suffix(".json").read_bytes()), "unstable PMM proof")
            comparison[kind] = {key: value for key, value in proof.items() if key != "frames"}
            text = blocks.frames.elf(raw)["sections"][".text"]
            for off in (7, 46, text["size"] - 1):
                changed = bytearray(raw)
                changed[text["offset"] + off] ^= 1
                try:
                    blocks.compare(old.read_bytes(), bytes(changed), kind)
                except (ValueError, AssertionError):
                    continue
                raise AssertionError(f"{kind} changed instruction accepted at {off}")
    common = ("ld", "-shared", "-nostdlib", "-z", "defs", "-z", "noexecstack", "-Bsymbolic")
    library = output / "pmm.so"
    run(*common, *paths, "-o", library)
    module = C.CDLL(str(library))
    publish, pages = (getattr(module, pmm.SYMBOLS[i]) for i in (0, 2))
    publish.argtypes = pages.argtypes = [C.c_void_p, C.c_size_t] * 3
    publish.restype, pages.restype = C.c_uint64, C.c_uint32
    calls = successes = lifetimes = transitions = 0
    with open(os.devnull, "wt") as trace:
        for label, request, work, metadata in boot.cases():
            roots, expected, _ = boot.invoke(publish, label, request, work, metadata, trace)
            calls += 1
            if expected["status"]:
                continue
            successes += 1
            _, _, again = boot.invoke(publish, label + "-again", *(root.read() for root in roots), trace)
            require(again["signed_status"] == -16, "duplicate publication allowed")
            calls += 1
            lifetime = boot.lifetime(pages, label, roots, expected, trace)
            transitions += len(lifetime["calls"])
            lifetimes += 1
    require(lifetimes == successes >= 30, "insufficient PMM publication coverage")
    # The standalone page models load their native function through f0.
    # Expose that alias only in the two single-provider host libraries.
    libraries = []
    for i in (1, 2):
        path = output / (pmm.KINDS[i] + ".so")
        run(*common, paths[i], "--defsym=f0=" + pmm.SYMBOLS[i], "-o", path)
        handle = C.CDLL(str(path))
        require(C.cast(handle.f0, C.c_void_p).value == C.cast(getattr(handle, pmm.SYMBOLS[i]), C.c_void_p).value,
                "provider alias differs")
        libraries.append(path)
    discovery = discover.model_suite(*libraries)
    allocation = arena.run_model(libraries[1])
    guards = [discover.guarded_suite(libraries[0]), arena.run_guards(libraries[1])]
    require(tuple(map(digest, paths)) == expected_pins and digest(compiler) == pmm.wide.COMPILER,
            "PMM inputs changed")
    if block12_compiler is not None:
        require(digest(block12_compiler) == blocks.COMPILER and tuple(map(digest, prior)) == pmm.OBJECTS,
                "PMM compiler or reference changed")
    return dict(**({"block12_pmm": comparison} if comparison else {}), status="PASS", coordinator_calls=calls, successful_publications=successes,
                lifetime_calls=transitions, discovery=discovery, allocation=allocation, guards=guards)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compact12-compiler", required=True, type=Path)
    parser.add_argument("--block12-compiler", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.compact12_compiler, args.block12_compiler), sort_keys=True))
