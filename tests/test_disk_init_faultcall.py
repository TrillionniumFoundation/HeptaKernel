#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the fault-call HIA owner with host probes replacing both privileged providers."""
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
import disk_init_faultcall as owner
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_faultcall_host.c"
MASK = (1 << 64) - 1
WORDS = (0, 1, 14, 15, 6 << 32, 1 << 63, MASK)
FRAME = 0x441000 - 208


def check(module, views, tag, code=71, diagnostic=72, response=73, count=74, sizes=(512, 16)):
    fn = getattr(module, owner.contract.SYMBOL)
    calls = C.c_uint64.in_dll(module, "calls")
    trace = ((C.c_uint64 * 3) * 2).in_dll(module, "trace")
    calls.value = 0
    C.c_uint64.in_dll(module, "diagnostic").value = diagnostic
    C.c_uint64.in_dll(module, "response").value = response
    runtime, receipt = views
    C.c_void_p.in_dll(module, "runtime_bytes").value = runtime.address
    state = bytearray(b"\xaa" * 512)
    output = bytearray(struct.pack("<QQ", count, ~response & MASK))
    C.memmove(runtime.address, bytes(state), len(state))
    C.memmove(receipt.address, bytes(output), len(output))
    incoming = code
    expected = []
    if sizes != (512, 16) or tag not in (0, 1, FRAME):
        result = -22 & MASK
    else:
        phase = int.from_bytes(state[16:24], "little")
        if tag == FRAME:
            expected.append([FRAME, 0x43d000, 0x441000])
            code, phase = diagnostic, 15
        elif tag == 1:
            code, phase = 1, 14
        expected.append([phase, code, 1])
        result = response
        struct.pack_into("<QQ", state, 16, phase, code)
        struct.pack_into("<Q", state, 120, 1)
        struct.pack_into("<QQ", output, 0, (count + 1) & MASK, result)
    if len(fn.argtypes) == 3:
        data = struct.pack("<4Q", runtime.address, sizes[0], receipt.address, sizes[1])
        vector = GuardedView(data, readonly=True, guard_end=bool(incoming & 1))
        try:
            observed = fn(vector.address, incoming, tag)
            vector.check(data)
        finally:
            vector.close()
    else:
        observed = fn(runtime.address, sizes[0], receipt.address, sizes[1], incoming, tag)
    require(observed == result and calls.value == len(expected) and
            [list(row) for row in trace[:calls.value]] == expected, "fault or report arguments differ")
    runtime.check(bytes(state))
    receipt.check(bytes(output))


def compiler_controls(compiler, output, vector):
    data = owner.source(vector)
    changes = []
    for terminal in (owner.contract.CAPTURE, owner.contract.REPORT):
        name = terminal.encode()
        changes += [(name, name[:i] + b"x" + name[i+1:]) for i in range(len(name))]
        changes += [(name, name[:-1]), (name, name + b"x")]
    changes += [(b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)"),
                (b"effects(privilege,trap)", b"effects(privilege,write,trap)"),
                (b"u64,u64,u64", b"u64,u64,usize"), (b"(u64,u64)", b"(usize,u64)")]
    if vector:
        changes += [(b"hepta.hia.program.stopvector.v1", b"hepta.hia.program.faultcall.v1"),
                    (b"status:u64,returned:u64", b"status:usize,returned:u64"),
                    (b"status:u64,returned:u64", b"status:u64,returned:u32")]
    for index, (old, new) in enumerate(changes):
        require(old in data and old != new, "unchanged compiler control")
        proc = subprocess.run([compiler.resolve()], input=data.replace(old, new), cwd=output,
                              env={"PATH": ""}, capture_output=True, timeout=60)
        require(proc.returncode and not proc.stdout, f"unexpected compiler acceptance {index}")
    return len(changes)


def suite(output, args):
    vector = args.stopvector_compiler is not None
    compiler = args.stopvector_compiler or args.faultcall_compiler
    obj = owner.compile_owner(output, compiler, vector=vector)
    library = output / "faultcall.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj)
    lib = C.CDLL(str(library))
    fn = getattr(lib, owner.contract.SYMBOL)
    fn.argtypes = ([C.c_void_p] if vector else [C.c_void_p, C.c_size_t] * 2) + [C.c_uint64] * 2
    fn.restype = C.c_uint64
    cases = dict(accepted=0, extents=0, invalid_tags=0)
    for guard_end in (True, False):
        views = [GuardedView(bytes(n), readonly=False, guard_end=guard_end) for n in (512, 16)]
        try:
            for tag, code, diagnostic, response, count in product((0, 1, FRAME), WORDS, WORDS, WORDS, WORDS):
                check(lib, views, tag, code, diagnostic, response, count)
                cases["accepted"] += 1
            for tag in (2, MASK, FRAME - 1, FRAME + 1, *(FRAME ^ (1 << i) for i in range(64))):
                check(lib, views, tag)
                cases["invalid_tags"] += 1
            for tag, slot, bit in product((0, 1, FRAME), range(2), range(64)):
                sizes = [512, 16]
                sizes[slot] ^= 1 << bit
                check(lib, views, tag, sizes=tuple(sizes))
                cases["extents"] += 1
        finally:
            for view in views:
                view.close()
    cases["compiler_refusals"] = compiler_controls(compiler, output, vector)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    profile = parser.add_mutually_exclusive_group(required=True)
    profile.add_argument("--faultcall-compiler", type=Path)
    profile.add_argument("--stopvector-compiler", type=Path)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
