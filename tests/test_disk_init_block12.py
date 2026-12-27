#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check block-local frames instruction by instruction and run the pure disk importer."""
import argparse
import ctypes as C
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_block12 as local
from disk_init_boot_observe import require, digest, run
from hia_link_views_support import GuardedView
from test_disk_init_import_exec import roots, MISSING_VFS


def importer(obj, target):
    run("ld", "-shared", "-nostdlib", "-Bsymbolic", "-z", "noexecstack", "-z", "defs", obj, "-o", target)
    require(local.frames.elf(obj.read_bytes())["sections"][".text"]["data"] ==
            local.frames.elf(target.read_bytes())["sections"][".text"]["data"], "host import text changed")
    fn = C.CDLL(str(target.resolve())).ext2_vfs_import
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64
    return fn


def runs(functions):
    cases = ("exit", "short-disk", "bad-request", MISSING_VFS, "missing-beta", "busy-first",
             "busy-last", "blank", "log-2", "log-3", "log-31")
    for case in cases:
        disk, early, _ = roots(case, 0)
        original = (disk, early[608:715], early[74096:])
        observed = []
        for fn in functions:
            views = [GuardedView(data, readonly=i < 2, guard_end=True) for i, data in enumerate(original)]
            try:
                status = fn(*(v for view in views for v in (view.address, view.length)))
                data = C.string_at(views[2].address, views[2].length)
                for view, expected in zip(views, (*original[:2], data), strict=True):
                    view.check(expected)
                observed.append((status, data))
            finally:
                for view in views:
                    view.close()
        require(observed[0] == observed[1], f"different importer result for {case}")
        if case == "exit":
            require(observed[0][0] == 0 and any(observed[0][1]), "empty import")
        if case in ("busy-first", "busy-last", "blank", MISSING_VFS):
            require(observed[0][0] != 0, "invalid import succeeded")
    return len(cases)


def suite(compiler, build, output):
    total = branches = accesses = refused = 0
    for kind in ("import", "claim"):
        prior = build / ("compact12-" + kind + ".o")
        obj = local.compile_provider(output, compiler, kind, prior)
        raw = obj.read_bytes()
        old = prior.read_bytes()
        proof = json.loads(obj.with_suffix(".json").read_bytes())
        require(proof == local.compare(old, raw, kind), "unstable slot comparison")
        total += proof["complete_instructions"]
        branches += proof["checked_branches"]
        accesses += proof["remapped_accesses"]
        sections = local.frames.elf(raw)["sections"]
        text = sections[".text"]
        offsets = (text["offset"] + 4 + 3, text["offset"]+32, text["offset"]+text["size"]-1,
                   sections[".hia.abi"]["offset"])
        for pos in offsets:
            changed = bytearray(raw)
            changed[pos] ^= 1
            try:
                local.compare(old, bytes(changed), kind)
            except (ValueError, AssertionError):
                refused += 1
            else:
                raise AssertionError(f"changed {kind} instruction or ABI accepted at {pos}")
        if kind == "import":
            cases = runs((importer(prior, output / "old.so"), importer(obj, output / "new.so")))
    require(digest(compiler) == local.COMPILER, "compiler changed")
    return dict(status="PASS", instructions=total, branches=branches, remapped_accesses=accesses,
                refused=refused, import_cases=cases, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--block12-compiler", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(suite(args.block12_compiler, args.build, Path(temp)), sort_keys=True))
