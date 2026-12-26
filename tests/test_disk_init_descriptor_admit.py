#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the first HIA call on guarded roots without loading any privileged code."""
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
import disk_init_descriptor_admit as early
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_descriptor_admit_host.c"
MASK = (1 << 64) - 1
MINIMUM = 1048576 + 2136
LIMIT = 4194304
EXTENT = 184320


def check(module, low, high, width, extension, activation, admission, size=EXTENT):
    calls = C.c_uint64.in_dll(module, "early_calls")
    trace = ((C.c_uint64 * 7) * 2).in_dll(module, "early_trace")
    statuses = (C.c_uint64 * 2).in_dll(module, "early_status")
    fn = getattr(module, early.contract.SYMBOL)
    calls.value = 0
    statuses[:] = activation, admission
    work = bytearray(b"\xa5" * EXTENT)
    view = GuardedView(bytes(work), guard_end=True)
    try:
        base = view.address
        expected = []
        if not MINIMUM <= width <= LIMIT or size != EXTENT:
            result = -22 & MASK
        else:
            expected.append([0, low.address + width - 2136, 2136, base + 151552, 4248, base, 72])
            work[151552] ^= 1
            work[151552 + 4247] ^= 2
            work[0] ^= 4
            work[71] ^= 8
            if not activation:
                expected.append([1, low.address, 1048576, high.address, extension, base + 80, 184240])
                work[80] ^= 16
                work[-1] ^= 32
                struct.pack_into("<Q", work, 80 + 264, 0x43D000)
            result = activation or admission
        status = fn(low.address, width, high.address, extension, base, size)
        require(result == status and calls.value == len(expected) and
                [list(row) for row in trace[:calls.value]] == expected, "early status, order or roots changed")
        view.check(bytes(work))
    finally:
        view.close()


def compiler_controls(compiler, directory):
    data = early.SOURCE.read_bytes()
    symbol = early.contract.DESCRIPTOR.encode()
    changes = [(symbol, symbol[:i] + (b"x" if symbol[i] != 120 else b"y") + symbol[i+1:])
               for i in range(len(symbol))]
    changes += [(symbol, symbol[:32]), (symbol, symbol[:-1]), (symbol, symbol + b"x"),
                (b"readbuf,mutbuf,mutbuf", b"mutbuf,mutbuf,mutbuf"),
                (b"effects(privilege,read,write,trap)", b"effects(privilege,read,trap)"),
                (b"effects(privilege,read,write,trap)", b"effects(read,write,trap)"),
                (b"-> (u64)", b"-> (u32)")]
    for old, new in changes:
        require(old in data, "missing compiler control")
        changed = data.replace(old, new, -1 if old == symbol else 1)
        result = subprocess.run([compiler.resolve()], input=changed, cwd=directory, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, "unrecognized descriptor signature accepted")
    return len(changes)


def suite(output, args):
    baseline, objects, _ = inputs(output)
    descriptor, _ = early.tables.compile_descriptor(output, args.descriptor_compiler, objects)
    capture, _, _ = early.capture.compile_capture(output, args.capture_compiler, args.core_compiler, objects, baseline)
    owner = early.compile_owner(output, args.admit_compiler, descriptor, capture)
    library = output / "entry.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, owner, capture)
    module = C.CDLL(str(library))
    fn = getattr(module, early.contract.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64
    cases = dict(activated=0, activation_refused=0, admission_refused=0, invalid=0)
    words = (0, 1, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    low_data = b"\x5a" * LIMIT
    high_data = b"\x3c" * 0x10D000
    low = GuardedView(low_data, readonly=True, guard_end=True)
    high = GuardedView(high_data, readonly=True, guard_end=True)
    try:
        for width, extension, first, second in product((MINIMUM, 0x34CB88, LIMIT), (0, 1, 0x10D000), words, words):
            check(module, low, high, width, extension, first, second)
            cases["activation_refused" if first else "admission_refused" if second else "activated"] += 1
        for width in (0, 1048576, MINIMUM - 1, LIMIT + 1, 1 << 32, MASK):
            check(module, low, high, width, 1, 16, MASK)
            cases["invalid"] += 1
        for bit in range(64):
            check(module, low, high, MINIMUM, 1, 16, MASK, EXTENT ^ (1 << bit))
            cases["invalid"] += 1
        low.check(low_data)
        high.check(high_data)
    finally:
        low.close()
        high.close()
    cases["compiler_refusals"] = compiler_controls(args.admit_compiler, output)
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(owner),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for profile in ("admit", "descriptor", "capture", "core"):
        parser.add_argument("--" + profile + "-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
