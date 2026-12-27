#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the HIA monotonic converter with integer arithmetic and x86-64 Linux."""
import argparse
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import platform
import random
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/x86_monotonic_query_v1.hepta"
COMPILER = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
OBJECT = "41e3e123f991ce43f399161305c874326a64c61f4dd14ba3b71346ddad4d8722"
MASK = (1 << 64) - 1
NS = 1_000_000_000
PIT = 1_193_182


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def build(compiler, folder):
    compiler = compiler.resolve(strict=True)
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER, "compiler drift")
    source = SOURCE.read_bytes()
    raw = [subprocess.run([compiler], input=source, env={"PATH": ""}, check=True,
                          capture_output=True, timeout=90).stdout for _ in range(2)]
    require(raw[0] == raw[1] and sha256(raw[0]).hexdigest() == OBJECT, "object drift")
    obj, so = folder / "mono.o", folder / "mono.so"
    obj.write_bytes(raw[0])
    subprocess.run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "defs",
                    "-o", so, obj], check=True)
    fn = C.CDLL(str(so)).native_x86_monotonic_query_v1
    fn.argtypes = [C.c_uint64] * 4 + [C.c_void_p, C.c_size_t]
    fn.restype = C.c_int64
    return fn


def check(fn, nr, clock, ticks, hz, size=16, alignment=0):
    prefix = 32 + alignment
    init = bytes((i * 37 + 151) & 255 for i in range(prefix + size + 32))
    output = C.create_string_buffer(init, len(init))
    rc = fn(nr, clock, ticks, hz, C.byref(output, prefix) if size else None, size)
    expected = init
    if nr not in (228, 229):
        want = -38
    elif clock & 0xffffffff != 1 or not 2 <= hz <= NS:
        want = -22
    elif nr == 229 and size == 0:
        want = 0
    elif size != 16:
        want = -14
    else:
        want = 0
        pair = divmod((ticks * NS) // hz if nr == 228 else (NS + hz - 1) // hz, NS)
        expected = init[:prefix] + struct.pack("<qq", *pair) + init[prefix + 16:]
    require(rc == want and output.raw == expected, (nr, clock, ticks, hz, size, alignment, rc, want))
    return rc, output.raw[prefix:prefix + size]


def compare(fn):
    total = 0
    rates = (2, 3, 100, 250, 1000, 32768, PIT, 10_000_000, NS - 1, NS)
    for hz in rates:
        for ticks in (0, 1, hz - 1, hz, hz + 1, 2 * hz - 1, 1 << 63, MASK - 1, MASK):
            for nr in (228, 229):
                for width in (0, 1, 7, 8, 15, 16, 17, 32):
                    check(fn, nr, 1, ticks, hz, width, total % 16)
                    total += 1
    rng = random.Random(1193182)
    for i in range(8192):
        hz = rng.choice(rates) if i % 2 else rng.randint(2, NS)
        check(fn, 229 if i % 7 == 0 else 228, (rng.getrandbits(32) << 32) | 1,
              rng.getrandbits(64), hz, 16, i % 16)
        total += 1
    for nr in (0, 228, 229, MASK):
        for clk in (0, 1, 0x7fffffff, MASK):
            for hz in (0, 1, PIT, NS + 1, MASK):
                for width in (0, 16):
                    check(fn, nr, clk, MASK, hz, width)
                    total += 1
    return total


def linux(fn):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "x86-64 Linux required")
    raw = C.CDLL(None, use_errno=True).syscall
    raw.restype = C.c_long

    def invoke(nr, ident, ptr):
        rc = raw(C.c_long(nr), C.c_long(ident), ptr)
        return rc if rc >= 0 else -C.get_errno()

    ref = C.create_string_buffer(16)
    for nr in (228, 229):
        for clock, width in ((1, 0), (0x7fffffff, 16), (0x7fffffff, 0)):
            rc = invoke(nr, clock, ref if width else C.c_void_p())
            require(check(fn, nr, clock, 0, NS, width)[0] == rc, "errno precedence")
    require(invoke(229, 1, ref) == 0, "clock_getres failed")
    resolution = struct.unpack("<qq", ref.raw)
    require(resolution == (0, 1) and check(fn, 229, 1, 0, NS)[1] == ref.raw, "high-res clock required")
    previous = -1
    for i in range(1024):
        require(invoke(228, 1, ref) == 0, "clock_gettime failed")
        sec, nsec = struct.unpack("<qq", ref.raw)
        sample = sec * NS + nsec
        require(sample >= previous and 0 <= nsec < NS, "time went backwards")
        require(check(fn, 228, 1, sample, NS, alignment=i % 16)[1] == ref.raw, "Linux sample")
        previous = sample
    return 1031


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        fn = build(args.compiler, Path(temp))
        print(json.dumps(dict(object_sha256=OBJECT, source_sha256=sha256(SOURCE.read_bytes()).hexdigest(),
                              cases=compare(fn), linux_checks=linux(fn), guest_boots=0,
                              status="PASS", full_linux_acceptance="HOLD"), sort_keys=True))


if __name__ == "__main__":
    main()
