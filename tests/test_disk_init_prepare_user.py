#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare prepared user entry with the original two-call sequence on guarded roots."""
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
import disk_init_prepare_user as ready
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_prepare_user_host.c"
MASK = (1 << 64) - 1
LENGTHS = (69584, 1680, 4096)


def module(path, *objects):
    run("cc", "-O2", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic", "-Wall", "-Wextra", "-Werror",
        "-o", path, STUB, *objects)
    result = C.CDLL(str(path))
    for symbol in (ready.contract.SYMBOL, ready.contract.ANON, ready.contract.LAUNCH):
        if not hasattr(result, symbol):
            continue
        function = getattr(result, symbol)
        function.argtypes = [C.c_void_p, C.c_size_t] * 2 + (
            [C.c_uint64] * 2 if symbol == ready.contract.LAUNCH else [C.c_void_p, C.c_size_t])
        function.restype = C.c_uint64
    return result


def check(lib, merged, count, callback, capture, statuses, lengths):
    calls = C.c_uint64.in_dll(lib, "ready_calls")
    trace = ((C.c_uint64 * 7) * 4).in_dll(lib, "ready_trace")
    codes = (C.c_uint64 * 4).in_dll(lib, "ready_status")
    calls.value = 0
    codes[:] = statuses
    data = [bytearray(bytes([i + 1]) * size) for i, size in enumerate(LENGTHS)]
    struct.pack_into("<QQ", data[0], 744, callback, capture)
    struct.pack_into("<QQ", data[1], 1664, count, MASK)
    views = [GuardedView(bytes(buf), guard_end=True) for buf in data]
    try:
        a, b, page = [view.address for view in views]
        sequence = [[0, a + 44944, 12288, a + 57296, 12288, a + 3984, 40960],
                    [1, a, 512, b + 464, 88, page, 4096],
                    [2, a + 512, 80, b, 1280, 0, 0],
                    [3, b + 1536, 16, a, 512, callback, capture]]
        if lengths == LENGTHS:
            expected = next((code for code in statuses if code), 0)
            steps = next((i + 1 for i, value in enumerate(statuses) if value), 4)
            struct.pack_into("<QQ", data[1], 1664, (count + 1) & MASK, statuses[0])
            data[0][3984] ^= 1
            data[0][44943] ^= 2
            if steps >= 2:
                data[0][511] ^= 4
                data[1][464] ^= 8
                data[2][-1] ^= 16
            if steps >= 3:
                data[1][1279] ^= 32
            if steps >= 4:
                data[1][1551] ^= 64
                data[0][0] ^= 128
        else:
            expected, steps = -22 & MASK, 0
        fn = getattr(lib, ready.contract.SYMBOL if merged else ready.contract.ANON)
        result = fn(a, lengths[0], b, lengths[1], page, lengths[2])
        if not merged and not result:
            result = getattr(lib, ready.contract.LAUNCH)(b + 1536, 16, a, 512, callback, capture)
        require(result == expected and calls.value == steps and
                [list(row) for row in trace[:steps]] == sequence[:steps], "startup action or subviews changed")
        for view, buf in zip(views, data, strict=True):
            view.check(bytes(buf))
        return result
    finally:
        for view in views:
            view.close()


def compiler_controls(compiler, directory):
    data = ready.SOURCE.read_bytes()
    changes = [(b"native_disk_init_anon_stack", b"native_disk_init_unknown"),
               (b"native_disk_init_timer_handoff", b"native_disk_init_unknown"),
               (b"mutbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,readbuf"),
               (b"mutbuf,mutbuf,u64,u64", b"mutbuf,mutbuf,u64,u32"),
               (b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)")]
    for old, new in changes:
        require(old in data, "missing compiler control")
        changed = data.replace(old, new, -1 if old.startswith(b"native_") else 1)
        result = subprocess.run([compiler.resolve()], input=changed, cwd=directory, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, "unrecognized privileged signature accepted")
    return len(changes)


def suite(output, args):
    _, objects, _ = inputs(output)
    default = output / "original"
    default.mkdir()
    previous, _ = ready.anon.compile_owner(default, args.anon_compiler, objects, context=True)
    initializer, _ = ready.anon.compile_owner(output, args.anon_compiler, objects, context=True, prepared=True)
    fixed = ready.launch.timer.compile_timer(output, args.timer_compiler, fixed=True)
    handoff = ready.launch.compile_owner(output, args.launch_compiler, fixed)
    prepared = ready.compile_owner(output, args.ready_compiler, initializer, handoff)
    original = module(default / "original.so", previous)
    current = module(output / "current.so", prepared, initializer)
    cases = dict(success=0, invalid=0, init=0, stack=0, context=0, launch=0)
    values = (0, 1, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    for count, pointer in product(values, values):
        for stage, error in [(4, 0), *product(range(4), values[1:])]:
            statuses = [0] * stage + [error] * (4 - stage)
            request = (count, pointer, pointer ^ MASK, statuses, LENGTHS)
            require(check(original, False, *request) == check(current, True, *request), "full-width result differs")
            cases[("init", "stack", "context", "launch", "success")[stage]] += 1
    for i, n in enumerate(LENGTHS):
        for bit in range(64):
            lengths = list(LENGTHS)
            lengths[i] = n ^ (1 << bit)
            request = (MASK, 1, 2, [0] * 4, tuple(lengths))
            require(check(original, False, *request) == check(current, True, *request), "shape refusal differs")
            cases["invalid"] += 1
    cases["compiler_refusals"] = compiler_controls(args.ready_compiler, output)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(prepared),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for profile in ("ready", "anon", "timer", "launch"):
        parser.add_argument("--" + profile + "-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
