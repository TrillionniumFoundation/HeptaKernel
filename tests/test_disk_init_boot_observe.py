#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native x86-64 checks for the actual disk-init HIA boot observer."""
import argparse
import json
from pathlib import Path
import random
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from disk_init_boot_observe import compile_observer, digest, require, run

ROOT, TOP = 0x400070, 0x43D000
MASK = (1 << 64) - 1


def check(executable):
    invalid = set()
    for action in range(5):
        good = (ROOT, 512, action, TOP if action == 0 else 0)
        for index in (0, 1, 3):
            for bit in range(64):
                args = list(good)
                args[index] ^= 1 << bit
                invalid.add(tuple(args))
        for wrong in (5, 6, 255, 1 << 32, (1 << 32) | action, 1 << 63, MASK):
            invalid.add((ROOT, 512, wrong, good[3]))
    invalid.update(((ROOT, 512, 0, 0), (ROOT, 512, 1, TOP), (0, 512, 0, TOP),
                    (ROOT, 0, 1, 0), (MASK, 512, 4, 0)))
    rng = random.Random(0x484941)
    words = [0, MASK, (1 << 32) - 1, 0x1122334455667788, 0xFFFFFFFF00000000]
    words += [1 << bit for bit in range(64)]
    words += [(1 << bit) - 1 for bit in range(1, 64)]
    words += [rng.getrandbits(64) for _ in range(128)]
    request = bytearray(struct.pack("<QQ", len(invalid), len(words)))
    for args in sorted(invalid):
        request.extend(struct.pack("<4Q", *args))
    responses = bytearray()
    cases = 0
    for word in words:
        expected = bytearray(rng.randbytes(4096))
        struct.pack_into("<Q", expected, ROOT - 0x400000 + 104, word ^ MASK)
        struct.pack_into("<Q", expected, ROOT - 0x400000 + 24, word)
        request.extend(expected)
        for action in (0, 1, 4, 2, 2, 3):
            request.extend(struct.pack("<4Q", ROOT, 512, action, TOP if action == 0 else 0))
            if action == 0:
                struct.pack_into("<Q", expected, ROOT - 0x400000 + 232, TOP)
            if action in (1, 2, 3):
                struct.pack_into("<Q", expected, ROOT - 0x400000 + 16, (0, 2, 11, 14)[action])
            if action == 2:
                at = ROOT - 0x400000 + 104
                old = struct.unpack_from("<Q", expected, at)[0]
                struct.pack_into("<Q", expected, at, (old + 1) & MASK)
            wanted = word if action == 4 else int(action == 3)
            responses.extend(struct.pack("<Q", wanted))
            responses.extend(expected)
            cases += 1
    actual = run(executable, input=request)
    require(len(actual) == len(responses), "host output size differs")
    if actual != responses:
        at = next(i for i, pair in enumerate(zip(actual, responses)) if pair[0] != pair[1])
        raise ValueError(f"native output differs at call {at // 4104}, byte {at % 4104}")
    return dict(valid_calls=cases, refused_calls=len(invalid))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        obj = compile_observer(args.compiler, Path(tmp))
        host = Path(tmp) / "observer"
        fixture = Path(__file__).resolve().parent / "fixtures/disk_init_boot_observe_host.c"
        run("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
            "-Wl,-z,noexecstack", "-o", host, fixture, obj)
        print(json.dumps(dict(status="PASS", object_sha256=digest(obj), **check(host))))


if __name__ == "__main__":
    main()
