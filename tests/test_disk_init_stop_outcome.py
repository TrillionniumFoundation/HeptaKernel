#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe stop publication on both tagged routes without executing port I/O."""
import argparse
import ctypes as C
import itertools
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run
from disk_init_stop_outcome import compile_stop
from hia_link_views_support import GuardedView
import test_disk_init_stop_start as reference


def check(directory, compiler):
    _, objects, _ = inputs(directory)
    info = compile_stop(directory, compiler, objects)
    shared = directory / "outcome.so"
    run("cc", "-O2", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
        "-shared", "-Wl,-Bsymbolic,-z,noexecstack", reference.DOUBLE, objects[91], "-o", shared)
    double, fn, reread = reference.load_function(shared)
    fn.argtypes = [*fn.argtypes, C.c_uint64]
    counts = dict(fatal=0, returned=0, invalid=0)
    cases = itertools.product((0, 1), (0, 11, 15, 1 << 63), reference.FATAL_STATUSES,
                              (0, reference.MASK), (0, 16, 1 << 32, reference.MASK))
    for tag, phase, status, count, result in cases:
        before = reference.seeded_roots(bytes(32), str(sum(counts.values())), count=count,
                                        phase=phase, status=status, prior=reference.MASK)
        runtime = bytearray(before[0])
        if tag:
            reference.put(runtime, 16, 14)
        expected, after, observed, snapshot = reference.predict(
            [runtime, before[1]], (512, 16), 1 if tag else status, result)
        views = [GuardedView(data, guard_end=True) for data in before]
        try:
            first, second = (v.address for v in views)
            double.configure(first, second, result)
            require(fn(first, 512, second, 16, status, tag) == expected, "report result changed")
            require(reference.observed(double) == (observed, snapshot), "stop report arguments differ")
            for view, wanted in zip(views, after, strict=True):
                view.check(wanted)
        finally:
            for view in views:
                view.close()
        counts["returned" if tag else "fatal"] += 1
    double.configure(None, None, 0)
    for index, start in ((1, 0), (3, 0), (5, 1)):
        for bit in range(start, 64):
            for tag in (0, 1):
                arguments = [None, 512, None, 16, reference.MASK, tag]
                arguments[index] ^= 1 << bit
                require(fn(*arguments) == reference.MASK - 21, "bad stop input accepted")
                counts["invalid"] += 1
    require(reference.observed(double) == ([0] * 4, bytes(528)), "invalid shape reached reporter")
    reread()
    return dict(status="PASS", cases=counts, total=sum(counts.values()), object_sha256=info["object_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stop-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(check(Path(tmp), args.stop_compiler), sort_keys=True))
