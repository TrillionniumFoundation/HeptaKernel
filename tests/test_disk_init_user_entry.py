#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify that only successful preparation reaches the user-entry terminal."""
import argparse
import ctypes as C
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import digest, require, run
import disk_init_user_entry as entry
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_user_entry_host.c"
LENGTHS = (69584, 1680, 4096)
MASK = (1 << 64) - 1


def check(lib, initializer, setup, terminal, sizes=LENGTHS):
    trace = (C.c_uint64 * 17).in_dll(lib, "entry_trace")
    values = (C.c_uint64 * 3).in_dll(lib, "entry_results")
    values[:] = initializer, setup, terminal
    trace[:] = [0] * 17
    fn = getattr(lib, entry.contract.SYMBOL)
    roots = [bytearray(bytes([i + 1]) * n) for i, n in enumerate(LENGTHS)]
    struct.pack_into("<QQ", roots[0], 744, 0x100800, 0x245880)
    views = [GuardedView(bytes(buf), guard_end=True) for buf in roots]
    try:
        early, late, page = [view.address for view in views]
        expected = [1, early, sizes[0], late, sizes[1], page, sizes[2]] + [0] * 10
        if sizes != LENGTHS:
            action = -22 & MASK
        elif initializer:
            action = initializer
        else:
            expected[7:14] = [1, late + 1536, 16, early, 512, 0x100800, 0x245880]
            action = setup
            if not setup:
                expected[14:] = [1, 0x4C1020, 2]
                action = terminal & 0xFFFFFFFF
        result = fn(early, sizes[0], late, sizes[1], page, sizes[2])
        require(result == action and list(trace) == expected, "user-entry ordering or fixed frame differs")
        for view, buf in zip(views, roots, strict=True):
            view.check(bytes(buf))
    finally:
        for view in views:
            view.close()


def compiler_controls(compiler, directory):
    data = entry.SOURCE.read_bytes()
    changes = [(b"native_disk_init_prepare_user", b"native_disk_init_wrong"),
               (b"native_enter_user", b"native_enter_other"),
               (b"native_enter_user(u64)", b"native_enter_user(u32)"),
               (b"effects(privilege,read,trap)", b"effects(privilege,read,write,trap)"),
               (b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)"),
               (b"mutbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,readbuf"),
               (b"-> (u32)", b"-> (u64)")]
    for old, new in changes:
        require(old in data, "missing compiler control")
        modified = data.replace(old, new, -1 if old.startswith(b"native_") else 1)
        result = subprocess.run([compiler.resolve()], input=modified, cwd=directory,
                                env={"PATH": ""}, capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, "foreign entry terminal accepted")
    return len(changes)


def suite(output, args):
    _, objects, _ = inputs(output)
    compiler = args.ready_compiler.resolve(strict=True)
    require(digest(compiler) == entry.ready.contract.COMPILER and
            digest(entry.ready.SOURCE) == entry.ready.SOURCE_SHA, "prepare inputs differ")
    prepared = output / "prepare-user.o"
    prepared.write_bytes(run(compiler, input=entry.ready.SOURCE.read_bytes(), cwd=output, env={"PATH": ""}))
    owner = entry.compile_owner(output, args.entry_compiler, prepared, objects[35])
    library = output / "handoff.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, owner, prepared)
    lib = C.CDLL(str(library))
    fn = getattr(lib, entry.contract.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64
    cases = dict(initializer_refused=0, setup_refused=0, returned=0, invalid=0)
    words = (0, 1, 16, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    for first, second, third in product(words, repeat=3):
        check(lib, first, second, third)
        cases["initializer_refused" if first else "setup_refused" if second else "returned"] += 1
    for i, size in enumerate(LENGTHS):
        for bit in range(64):
            changed = list(LENGTHS)
            changed[i] = size ^ (1 << bit)
            check(lib, 0, 0, 0, tuple(changed))
            cases["invalid"] += 1
    cases["compiler_refusals"] = compiler_controls(args.entry_compiler, output)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(owner),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entry-compiler", type=Path, required=True)
    parser.add_argument("--ready-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
