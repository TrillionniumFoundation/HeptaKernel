#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check syscall setup, timer activation and success-only handoff with recorded calls."""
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
from disk_init_boot_observe import digest, require, run
import disk_init_launch as launch
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_launch_host.c"
MASK = 2**64 - 1
LENGTHS = (16, 512)


def check(fn, trace, results, timer_count, entry_count, setup, timer, lengths=LENGTHS):
    journal = bytearray(struct.pack("<QQ", timer_count, MASK - 8))
    runtime = bytearray(bytes(range(256)) * 2)
    struct.pack_into("<Q", runtime, 104, entry_count)
    fields = (journal, runtime)
    views = [GuardedView(bytes(data), guard_end=True) for data in fields]
    try:
        callback = timer_count ^ 0x100260
        capture = entry_count ^ 0x22ADC8
        trace[:] = [0] * 10
        results[:] = [setup, timer]
        status = (-22) & MASK
        arguments = [0] * 10
        if lengths == LENGTHS:
            arguments[:6] = [1, 0x4C1000, callback, 0x481000, 0x400000, capture]
            status = setup
            if not setup:
                arguments[6:] = [1, 0x4C1500, 0x4C1000, 0x4C1000]
                struct.pack_into("<2Q", journal, 0, (timer_count + 1) & MASK, timer)
                status = timer
                if not timer:
                    struct.pack_into("<Q", runtime, 16, 11)
                    struct.pack_into("<Q", runtime, 104, (entry_count + 1) & MASK)
        actual = fn(views[0].address, lengths[0], views[1].address, lengths[1], callback, capture)
        require(actual == status and list(trace) == arguments, "launch argument, order or status differs")
        for view, data in zip(views, fields, strict=True):
            view.check(data)
    finally:
        for view in views:
            view.close()


def compiler_controls(compiler, directory):
    data = launch.source()
    changes = [(b"native_disk_init_syscall_start", b"native_disk_init_syscall_other"),
               (b"native_disk_init_timer_start", b"native_disk_init_timer_other"),
               (b"effects(privilege,read,trap)", b"effects(privilege,read,write,trap)"),
               (b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)"),
               (b"u64,u64,u64,u64,u64)", b"u64,u64,u64,u64,u32)")]
    for old, new in changes:
        require(old in data, "missing compiler control")
        modified = data.replace(old, new, -1 if old.startswith(b"native_") else 1)
        result = subprocess.run([compiler.resolve()], input=modified, cwd=directory, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode != 0 and not result.stdout, "unrecognized privileged signature accepted")
    return len(changes)


def suite(output, args):
    previous = launch.timer.compile_timer(output, args.timer_compiler, fixed=True)
    obj = launch.compile_owner(output, args.launch_compiler, previous)
    library = output / "launch.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj)
    module = C.CDLL(str(library))
    fn = getattr(module, launch.timer.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 2 + [C.c_uint64] * 2
    fn.restype = C.c_uint64
    trace = (C.c_uint64 * 10).in_dll(module, "launch_trace")
    results = (C.c_uint64 * 2).in_dll(module, "launch_result")
    runs = dict(handoff=0, setup_refused=0, timer_refused=0, invalid=0)
    counts = (0, 1, (1 << 32) - 1, MASK - 1, MASK)
    statuses = (0, 1, 1 << 32, 1 << 63, MASK)
    for a, b, setup, timer in product(counts, counts, statuses, statuses):
        check(fn, trace, results, a, b, setup, timer)
        runs["setup_refused" if setup else "timer_refused" if timer else "handoff"] += 1
    for i, size in enumerate(LENGTHS):
        for bit in range(64):
            lengths = list(LENGTHS)
            lengths[i] = size ^ (1 << bit)
            check(fn, trace, results, MASK, MASK, 0, 0, tuple(lengths))
            runs["invalid"] += 1
    runs["compiler_refusals"] = compiler_controls(args.launch_compiler, output)
    return dict(status="PASS", cases=runs, total=sum(runs.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timer-compiler", type=Path, required=True)
    parser.add_argument("--launch-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
