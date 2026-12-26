#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test real dispatch, finish and publication with an instrumented user-copy provider."""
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
import disk_init_callback_frame as delivery
import disk_init_callback_exit as completion
from hia_link_views_support import GuardedView
from test_disk_init_callback_exit import function, reference

STUB = ROOT / "tests/fixtures/disk_init_callback_frame_host.c"
MASK = (1 << 64) - 1
LENGTHS = (160, 4096, 126864)
ROOTS = (0x480F20, 0x480F60)


def check(module, dispatch, publish, count, value, status, lengths=LENGTHS, roots=ROOTS):
    fn = getattr(module, delivery.contract.SYMBOL)
    trace = (C.c_uint64 * 7).in_dll(module, "frame_trace")
    trace[:] = [0] * 7
    values = (C.c_uint64 * 3).in_dll(module, "frame_values")
    values[:] = [value, value ^ MASK, count]
    C.c_uint32.in_dll(module, "frame_status").value = status
    packet, user, work = [bytearray(bytes([i + 1]) * n) for i, n in enumerate(LENGTHS)]
    struct.pack_into("<Q", work, 40, count)
    struct.pack_into("<QQ", work, 184, *roots)
    views = [GuardedView(bytes(data), guard_end=True) for data in (packet, user, work)]
    try:
        if lengths != LENGTHS or roots != ROOTS:
            kind, expected, arguments = "invalid", -22 & MASK, [0] * 7
        else:
            arguments = [1, views[0].address, 160, views[1].address, 4096, views[2].address + 3984, 122880]
            struct.pack_into("<Q", packet, 112, value)
            struct.pack_into("<QQ", work, 83264 + 8, value ^ MASK, count)
            packet[-1] ^= 1
            user[0] ^= 2
            user[-1] ^= 4
            work[3984] ^= 8
            work[-1] ^= 16
            kind, expected, after = reference(dispatch, publish, bytes(packet), bytes(work[:83296]), roots[1], status)
            work[:83296] = after
            require(kind == ("resume" if not status else "exit" if status == 16 else "refused"),
                    "bridge status incorrectly classified")
        actual = fn(views[0].address, lengths[0], views[1].address, lengths[1], views[2].address, lengths[2])
        require(list(trace) == arguments and actual == expected, "frame subviews or status changed")
        for view, data in zip(views, (packet, user, work), strict=True):
            view.check(bytes(data))
        return kind
    finally:
        for view in views:
            view.close()


def compiler_controls(compiler, directory):
    data = delivery.SOURCE.read_bytes()
    changes = [(b"native_disk_init_usercopy_frame", b"native_disk_init_foreign_frame"),
               (b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)"),
               (b"effects(privilege,read,write,trap)", b"effects(read,write,trap)"),
               (b"mutbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,readbuf"),
               (b"-> (u32)", b"-> (u64)")]
    for old, new in changes:
        require(old in data, "missing compiler control")
        changed = data.replace(old, new, -1 if old.startswith(b"native_") else 1)
        result = subprocess.run([compiler.resolve()], input=changed, cwd=directory, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode != 0 and not result.stdout, "unrecognized frame signature accepted")
    return len(changes)


def suite(output, args):
    _, objects, _ = inputs(output)
    previous, graph = completion.compile_owner(output, args.callback_compiler, args.core_compiler, objects)
    obj = delivery.compile_owner(output, args.framecall_compiler, previous)
    delivery.contract.providers(objects[75].read_bytes(), previous.read_bytes())
    library = output / "frame.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, previous, *(objects[i] for i in completion.INDEX))
    module = C.CDLL(str(library))
    fn = getattr(module, delivery.contract.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64
    original = C.CDLL(str(graph["linked"]["path"]))
    dispatch, publish = [function(original, name) for name in (completion.DISPATCH, completion.PUBLISH)]
    cases = dict(resume=0, exit=0, refused=0, invalid=0)
    words = (0, 1, (1 << 32) - 1, 1 << 63, MASK)
    for count, value, status in product(words, words, (0, 16, 1, 17, 1 << 31, 0xFFFFFFFF)):
        cases[check(module, dispatch, publish, count, value, status)] += 1
    for template, name in ((LENGTHS, "lengths"), (ROOTS, "roots")):
        for i, field in enumerate(template):
            for bit in range(64):
                fields = list(template)
                fields[i] = field ^ (1 << bit)
                cases[check(module, dispatch, publish, MASK, MASK, 16, **{name: tuple(fields)})] += 1
    cases["compiler_refusals"] = compiler_controls(args.framecall_compiler, output)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--framecall-compiler", type=Path, required=True)
    parser.add_argument("--callback-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
