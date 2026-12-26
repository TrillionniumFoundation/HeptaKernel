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


def suite(output, compiler):
    _, previous, _ = inputs(output)
    paths = pmm.compile_providers(output, compiler, [previous[i] for i in pmm.SLOTS])
    common = ("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-z,noexecstack,-Bsymbolic")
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
        run(*common, paths[i], "-Wl,--defsym,f0=" + pmm.SYMBOLS[i], "-o", path)
        handle = C.CDLL(str(path))
        require(C.cast(handle.f0, C.c_void_p).value == C.cast(getattr(handle, pmm.SYMBOLS[i]), C.c_void_p).value,
                "provider alias differs")
        libraries.append(path)
    discovery = discover.model_suite(*libraries)
    allocation = arena.run_model(libraries[1])
    guards = [discover.guarded_suite(libraries[0]), arena.run_guards(libraries[1])]
    require(tuple(map(digest, paths)) == pmm.OBJECTS and digest(compiler) == pmm.wide.COMPILER,
            "PMM inputs changed")
    return dict(status="PASS", coordinator_calls=calls, successful_publications=successes,
                lifetime_calls=transitions, discovery=discovery, allocation=allocation, guards=guards)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compact12-compiler", required=True, type=Path)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args().compact12_compiler), sort_keys=True))
