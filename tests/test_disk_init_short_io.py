#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run guarded read, write, stat and copy plan models on short HIA objects."""
from collections import Counter
import argparse
import ctypes as C
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_short_io as io
from disk_init_boot_observe import digest, require, run
from virtio_blk_legacy_support import elf
import test_disk_init_pio_providers as pio
import test_disk_init_usercopy_plan as plan
import test_x86_vfs_write_commit as write
import test_x86_vfs_read_stage as read
import test_x86_vfs_write_preflight as prewrite
import test_x86_vfs_read_preflight as preread
import test_x86_vfs_pio_preflight as prepio
import test_x86_vfs_fstat as fstat
import test_x86_vfs_newfstatat as statat


def calls(shared):
    library = C.CDLL(str(shared))
    counts = Counter()

    def function(name, views=3):
        fn = getattr(library, name)
        fn.argtypes, fn.restype = [C.c_void_p, C.c_size_t] * views, C.c_uint64
        return fn

    for name, oracle in (("write", prewrite), ("read", preread), ("pio", prepio)):
        fn = function(f"vfs_{name}_preflight", 2)
        for _, q, state in oracle.cases():
            require(oracle.call(fn, q, state) == oracle.expected(q, state), "preflight mismatch")
            counts[name + "_preflight"] += 1
    fn = function("native_vfs_write_commit")
    for _, q, page, state in write.cases():
        require(write.invoke(fn, q, page, state) == write.expected(q, page, state), "write commit")
        counts["write_commit"] += 1
    stage, commit = function("vfs_read_stage"), function("vfs_read_commit")
    for _, q, state in preread.cases():
        result, _, page, _ = read.compare(stage, "stage", q, read.PAGE, state)
        counts["read_stage"] += 1
        amount = max(0, read.signed(result))
        for copied in sorted({0, 1, amount // 2, amount, amount + 1, pio.MASK}):
            cq = pio.put(q, 128, copied) if len(q) == 136 else q
            read.compare(commit, "commit", cq, page, state)
            counts["read_commit"] += 1
    functions = {"stage": function("vfs_pread_stage"), "commit": function("vfs_pio_commit")}
    for _, q, page, state in pio.cases():
        for operation, fn in functions.items():
            expected = pio.expected(operation, q, page, state)
            require(pio.invoke(fn, q, page, state) == expected, "positional " + operation)
            counts["pio_" + operation] += 1
    counts["fstat"] = fstat.campaign(function("native_vfs_fstat"))["calls"]
    fn = function("native_vfs_newfstatat")
    for case in statat.cases():
        want = statat.expected(*case.before)
        result, after, before_guard, after_guard = statat.invoke(fn, case.before)
        require(result == want["status"] and tuple(after) == tuple(want["after"]) and
                before_guard == after_guard, "newfstatat " + case.label)
        counts["newfstatat"] += 1
    fn = function("native_disk_init_usercopy_plan")
    for owners in plan.states().values():
        for start in (0, plan.INITIAL, plan.ANON, plan.ANON + plan.PAGE - 1):
            for size in (0, 1, 2, plan.PAGE, plan.PAGE + 1):
                for direction in (0, 1):
                    q = plan.request(start, size, direction)
                    before = bytes(range(192))
                    want = plan.model(q, owners, before)
                    require(pio.invoke(fn, q, owners, before) == (want["status"], q, owners, want["output"]),
                            "usercopy plan")
                    counts["plan"] += 1
    require(len(counts) == len(io.SLOTS) and min(counts.values()) > 0, "uncovered short I/O provider")
    return counts


def exercise(image, compiler, core, build):
    rows = io.records()
    (build / "native").mkdir()
    (build / "short-views").mkdir()
    slots = [None] * io.SLOTS.stop
    for row in rows["providers"]:
        name = row["filename"]
        raw = (image / "native" / name).read_bytes()
        require(io.short.sha(raw) == row["old_object"], "wrong archived I/O provider")
        target = build / "native" / name
        target.write_bytes(raw)
        slots[row["slot"]] = target
    for owner, pin in rows["owners"].items():
        source = image / owner
        require(source.is_file() and digest(source) == pin, "expected a block14 ownership build")
        (build / owner).write_bytes(source.read_bytes())
    slots[60] = build / "block14-ownership.o"
    groups = {}
    for edges in (0, 14):
        group = []
        for row in io.short.records(edges)[1:3]:
            raw = run(compiler, input=io.short.source(row)[1], cwd=build, env={"PATH": ""})
            require(io.short.sha(raw) == row["object_sha256"], "wrong VFS dispatcher")
            target = build / "short-views" / row["filename"]
            target.write_bytes(raw)
            group.append(target)
        groups[edges] = group
    slots[1:3] = groups[14]
    native = io.providers(build, slots, compiler, core, edge_count=14)
    used = set()
    for edges, group in groups.items():
        for owner in rows["owners"]:
            paths = [*group, build / owner, *slots[io.SLOTS.start:]]
            if edges == 14 and paths[2] == slots[60]:
                directory = build / "short-io"
            else:
                directory = build / (str(edges) + "-" + paths[2].stem)
                gate = directory / "gate"
                gate.mkdir(parents=True)
                io.short.dispatch.admit_and_link(core, gate, paths, "vfs_pio_commit",
                                                  expected_object_sha256=[digest(p) for p in paths])
            used.add(io.admission(directory, [p.read_bytes() for p in paths], rows)["bundle.bin"])
    require(used == set(rows["admission"]), "incomplete owner and dispatcher profiles")
    shared = Path(native["linked"]["path"])
    linked = elf(shared.read_bytes())
    rejected = 0
    for row in rows["providers"]:
        raw = slots[row["slot"]].read_bytes()
        io.short.bind(linked, raw)
        original = (build / "native" / row["filename"]).read_bytes()
        obj = io.short.frames.elf(raw)
        for name in (".text", ".rela.text", ".hia.abi"):
            section = obj["sections"][name]
            if not section["size"]:
                continue
            changed = bytearray(raw)
            changed[section["offset"]] ^= 1
            try:
                io.proof(original, bytes(changed))
            except ValueError:
                rejected += 1
                continue
            raise AssertionError("accepted altered I/O object")
    counts = calls(shared)
    return dict(status="PASS", profiles=len(used), rejected=rejected, calls=counts,
                total_calls=sum(counts.values()), full_linux_acceptance="HOLD")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build", type=Path, required=True)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--core-compiler", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="short-io-") as tmp:
        print(json.dumps(exercise(args.build.resolve() / "image", args.compiler.resolve(),
                                  args.core_compiler.resolve(), Path(tmp)), sort_keys=True))
