#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the compact caller with separate ext2 and exec calls on identical bytes."""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require
import disk_init_import_exec as owner
from hia_link_views_support import GuardedView
from test_disk_init_exec_result import EINVAL, MASK, check_call, function, initial
from test_guest_disk_init_boot_observe import MISSING, MISSING_VFS, ENOENT, stimulus

LENGTHS = (4194304, 83120, 66792)


def roots(case, counter):
    payload, runtime, late = initial(stimulus(case), counter)
    if case.startswith("log-"):
        changed = bytearray(payload)
        struct.pack_into("<I", changed, 1048, int(case[4:]))
        payload = bytes(changed)
    if case == "blank":
        payload = bytes(len(payload))
    if case == "missing-beta":
        payload = payload.replace(b"beta.bin", b"none.bin", 1)
    early = bytearray(b"\xa5" * LENGTHS[1])
    early[:512] = runtime
    early[608:715] = owner.request()
    early[74096:] = bytes(9024)
    if case == "bad-request":
        early[608] ^= 1
    if case == "busy-first":
        early[74096] = 1
    if case == "busy-last":
        early[-1] = 1
    return payload, bytes(early), late


def separate(importer, execute, before):
    disk, early, late = [C.create_string_buffer(data, len(data)) for data in before]
    status = importer(disk, len(disk), C.byref(early, 608), 107, C.byref(early, 74096), 9024)
    stage = "import"
    if not status:
        status = execute(disk, len(disk), early, 512, late, len(late))
        stage = "exec" if status else "success"
    require(disk.raw == before[0], "read-only disk changed")
    return status, (disk.raw, early.raw, late.raw), stage


def check_shapes(fn, initialize):
    before = roots("exit", MASK)
    if initialize:
        storage = bytearray(before[1])
        storage[608:715] = bytes(107)
        before = (before[0], bytes(storage), before[2])
    views = [GuardedView(data, readonly=i == 0, guard_end=True) for i, data in enumerate(before)]
    try:
        args = [word for v in views for word in (v.address, v.length)]
        for index in (1, 3, 5):
            for bit in range(64):
                changed = list(args)
                changed[index] ^= 1 << bit
                require(fn(*changed) == EINVAL, "malformed view reached the importer")
        for view, data in zip(views, before, strict=True):
            view.check(data)
    finally:
        for view in views:
            view.close()


def check_stale(fn):
    payload, storage, late = roots("exit", 0)
    disk = GuardedView(payload, readonly=True, guard_end=True)
    try:
        for i in range(107):
            early = bytearray(storage)
            early[608:715] = bytes(107)
            early[608 + i] = 1 << (i % 8)
            views = [GuardedView(data, guard_end=True) for data in (bytes(early), late)]
            try:
                arguments = [word for v in (disk, *views) for word in (v.address, v.length)]
                require(fn(*arguments) == EINVAL, "nonempty request slot accepted")
                views[0].check(bytes(early))
                views[1].check(late)
            finally:
                for view in views:
                    view.close()
        disk.check(payload)
    finally:
        disk.close()


def reference_importer(output, args, archived):
    import disk_init_import_block_size as reader
    directory = output / "reference-importer"
    directory.mkdir()
    graph = owner.execute.admission.admit_and_link(
        args.core_compiler.resolve(), directory, [archived], exported=owner.IMPORT,
        expected_object_sha256=[reader.ARCHIVED])
    return graph["linked"]["path"]


def check_block_size(output, args):
    import disk_init_import_block_size as reader
    from disk_init_boot_observe import digest, run

    original = reader.ORIGINAL.read_bytes()

    def extract(name):
        start = original.index(b"fn " + name + b"(")
        return original[start:original.index(b"\nend\n", start) + 5]

    header = original.split(b"\n", 1)[0] + b"\nexports(block_size)\n"
    functions = []
    for name, body in (("reference", extract(b"block_size") + extract(b"r32")),
                       ("specialized", reader.HELPER.read_bytes())):
        directory = output / name
        directory.mkdir()
        path = directory / "block.o"
        path.write_bytes(run(args.exec_compiler.resolve(), input=header + body, cwd=output, env={"PATH": ""}))
        graph = owner.execute.admission.admit_and_link(
            args.core_compiler.resolve(), directory, [path], exported="block_size",
            expected_object_sha256=[digest(path)])
        fn = C.CDLL(str(graph["linked"]["path"])).block_size
        fn.argtypes, fn.restype = [C.c_void_p, C.c_size_t], C.c_uint64
        functions.append(fn)
    for log in range(64):
        data = b"\xa5" * 1048 + struct.pack("<I", log)
        view = GuardedView(data, readonly=True, guard_end=True)
        try:
            for fn in functions:
                require(fn(view.address, view.length) == (1024 << log) & MASK, "private block size differs")
                view.check(data)
        finally:
            view.close()
    return 64


def check_fetch(reference, candidate):
    """Compare all fetch statuses and full storage against the archived caller."""
    from disk_init_compact_fetch import SYMBOL
    old, new = (function(graph["linked"]["path"], SYMBOL) for graph in (reference, candidate))
    image = b"\xa5" * 65536
    before = (stimulus("exit"), bytes(512), image)
    views = [GuardedView(data, readonly=i == 0, guard_end=True) for i, data in enumerate(before)]
    try:
        words = [item for v in views for item in (v.address, v.length)]
        for index in (1, 3, 5):
            for bit in range(64):
                changed = list(words)
                changed[index] ^= 1 << bit
                require(old(*changed) == new(*changed) == 1, "malformed fetch views accepted")
        for view, data in zip(views, before, strict=True):
            view.check(data)
    finally:
        for view in views:
            view.close()
    for i in range(256, 512):
        work = bytearray(512)
        work[i] = 1
        busy = (before[0], bytes(work), image)
        for fn in (old, new):
            check_call(fn, busy, 2, busy)
    for case, expected in (("exit", 0), (MISSING, 3), ("bad-disk", 3), ("oversize", 4), ("directory", 5)):
        payload = bytearray(stimulus(MISSING if case == MISSING else "exit"))
        inode = 4 * 4096 + 14 * 128
        if case == "bad-disk":
            payload[1080:1082] = bytes(2)
        if case == "oversize":
            struct.pack_into("<I", payload, inode + 4, 65537)
        if case == "directory":
            struct.pack_into("<H", payload, inode, 0o40755)
            payload[9 * 4096 + 24 + 7] = 2
        for count in (0, 1, 2**32 - 1, MASK - 1, MASK):
            prior = (bytes(payload), initial(None, count)[1], image)
            buffers = [C.create_string_buffer(data, len(data)) for data in prior]
            status = old(*(item for v in buffers for item in (v, len(v))))
            require(status == expected and buffers[0].raw == prior[0], f"unexpected archived fetch {case}")
            check_call(new, prior, status, [v.raw for v in buffers])
    return 192 + 256 + 25


def suite(output, args):
    base, objects, _ = inputs(output)
    _, previous, _ = owner.execute.compile_exec(output, args.exec_compiler, args.core_compiler, objects, base)
    archived = objects[25]
    _, current, info = owner.compile_owner(output, args.import_compiler, args.exec_compiler,
                                           args.core_compiler, objects, base, initialize=args.import_request,
                                           block_size=args.import_block_size, compact_fetch=args.compact_fetch,
                                           compact12_compiler=args.compact12_compiler,
                                           compact14_compiler=args.compact14_compiler)
    old = function(previous["linked"]["path"])
    new = function(current["linked"]["path"])
    reference = reference_importer(output, args, archived) if args.import_block_size else current["linked"]["path"]
    importer = getattr(C.CDLL(str(reference)), owner.IMPORT)
    importer.argtypes = [C.c_void_p, C.c_size_t] * 3
    importer.restype = C.c_uint64
    cases = {"exit": (0, "success"), "ud2": (0, "success"), "bad-magic": (2, "exec"),
             "dynamic": (MASK - 7, "exec"), MISSING: (ENOENT, "exec"), MISSING_VFS: (ENOENT, "import"),
             "missing-beta": (ENOENT, "import"), "blank": (None, "import"),
             "busy-first": (MASK - 15, "import"), "busy-last": (MASK - 15, "import"),
             "bad-request": (EINVAL, "import")}
    if args.import_block_size:
        for log in (3, 63, 64, 256, 65536, 16777216, 2**32 - 1):
            cases[f"log-{log}"] = (MASK - 94, "import")
    if args.import_request:
        del cases["bad-request"]
    counts = {"success": 0, "exec": 0, "import": 0}
    for case, (expected, step) in cases.items():
        for count in (0, 1, 2**32 - 1, MASK - 1, MASK):
            before = roots(case, count)
            status, after, stage = separate(importer, old, before)
            require(stage == step and (expected is None or status == expected), f"unexpected reference {case}")
            if stage == "import":
                require(before == after and status != 0, "import refusal mutated an aggregate")
            if args.import_request:
                storage = bytearray(before[1])
                storage[608:715] = bytes(107)
                before = (before[0], bytes(storage), before[2])
            check_call(new, before, status, after)
            counts[stage] += 1
    check_shapes(new, args.import_request)
    if args.import_request:
        check_stale(new)
    stale = 107 if args.import_request else 0
    result = dict(status="PASS", object_sha256=info["object_sha256"], cases=counts,
                  shape_refusals=192, total=192 + stale + sum(counts.values()))
    if stale:
        result["stale_refusals"] = stale
    if args.import_block_size:
        result["block_size_cases"] = check_block_size(output, args)
        result["total"] += result["block_size_cases"]
    if args.compact_fetch:
        result["fetch_cases"] = check_fetch(previous, current)
        result["total"] += result["fetch_cases"]
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("import", "exec", "core"):
        parser.add_argument(f"--{name}-compiler", type=Path, required=True)
    parser.add_argument("--compact12-compiler", type=Path)
    parser.add_argument("--compact14-compiler", type=Path)
    parser.add_argument("--compact-fetch", action="store_true")
    parser.add_argument("--import-block-size", action="store_true")
    parser.add_argument("--import-request", action="store_true")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
