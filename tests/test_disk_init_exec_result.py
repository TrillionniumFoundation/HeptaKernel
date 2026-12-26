#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check full-width exec diagnostics with real loaders and controlled provider responses."""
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
from disk_init_boot_observe import require, run
import disk_init_exec_result as owner
from disk_init_boot_observe_fixture import disk, init_elf
from hia_link_views_support import GuardedView
import test_disk_init_exec_start as reference

MASK = 2**64 - 1
EINVAL = MASK - 21
SIZES = (4194304, 512, 66792)


def function(path, name=owner.SYMBOL):
    fn = getattr(C.CDLL(str(path)), name)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64 if name == owner.SYMBOL else C.c_uint32
    return fn


def initial(payload, count):
    runtime = bytearray(512)
    struct.pack_into("<Q", runtime, 24, 0xFEDCBA9876543210)
    struct.pack_into("<QQ", runtime, 64, count, count)
    return [payload, bytes(runtime), bytes(1256) + b"\xa5" * 65536]


def check_call(fn, before, status, expected, double=None, config=None):
    views = [GuardedView(data, readonly=i == 0, guard_end=True) for i, data in enumerate(before)]
    try:
        if double is not None:
            double.configure(*(v.address for v in views), *config)
        arguments = [item for view in views for item in (view.address, view.length)]
        result = fn(*arguments)
        require(result == status, f"expected {status:#x}, got {result:#x}")
        for view, data in zip(views, expected, strict=True):
            view.check(data)
    finally:
        for view in views:
            view.close()


def real(directory, baseline, objects, core, fn):
    paths = [objects[i] for i in (81, *owner.OBJECT_INDICES)]
    hashes = [baseline["sealed_inputs"]["object_sha256"][i] for i in (81, *owner.OBJECT_INDICES)]
    link = directory / "reference"
    link.mkdir()
    graph = owner.admission.admit_and_link(core.resolve(), link, paths, exported=owner.OLD,
                                          expected_object_sha256=hashes)
    old = function(graph["linked"]["path"], owner.OLD)
    counts = dict(success=0, prepare_error=0, fetch_error=0)
    for case, result in (("good", 0), ("bad-magic", 2), ("dynamic", MASK - 7), ("bad-disk", None)):
        program = bytearray(init_elf(b"\x0f\x0b"))
        if case == "bad-magic":
            program[0] = 0
        elif case == "dynamic":
            struct.pack_into("<H", program, 16, 3)
        payload = disk(program) if case != "bad-disk" else bytes(SIZES[0])
        for count in (0, MASK - 1, MASK):
            before = initial(payload, count)
            roots = [C.create_string_buffer(data, len(data)) for data in before]
            args = [item for v in roots for item in (v, len(v))]
            code = old(*args)
            expected = [v.raw for v in roots]
            require(expected[0] == payload, "reference disk changed")
            status = (reference.word(expected[1], 24) or EINVAL) if code else 0
            require(code == (2 if case == "bad-disk" else 3 if result else 0), "wrong reference path")
            require(result is None or status == result, "wrong ELF outcome")
            check_call(fn, before, status, expected)
            counts[{0: "success", 2: "fetch_error", 3: "prepare_error"}[code]] += 1
    return counts


def controlled(directory, obj):
    shared = directory / "record.so"
    run("cc", "-O2", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
        "-shared", "-Wl,-Bsymbolic,-z,noexecstack", reference.DOUBLE, obj, "-o", shared)
    double, fn = C.CDLL(str(shared)), function(shared)
    double.configure.argtypes = [C.c_void_p] * 3 + [C.c_uint32, C.c_uint64, C.c_uint64, C.c_uint64]
    double.configure.restype = None
    double.observations.restype = C.c_uint64
    double.observed_boundaries.restype = C.c_void_p
    before = initial(bytes(SIZES[0]), MASK)
    cases = [(1, status, 0, 0) for status in (0, 1, 1 << 32, 1 << 63, MASK, MASK - 7)]
    cases += [(0, MASK, size, code) for size in (0, 1, 65535, 65536, 65537, MASK)
              for code in (0, 1, 1 << 32, MASK - 7)]
    for config in cases:
        code, expected, calls, boundaries = reference.controlled_prediction(before, config, SIZES)
        status = (reference.word(expected[1], 24) or EINVAL) if code else 0
        check_call(fn, before, status, expected, double, config)
        require(double.observations() == (1 | (int("prepare" in calls) << 16)), "provider order differs")
        require(C.string_at(double.observed_boundaries(), 128) == boundaries, "provider arguments differ")
    return len(cases)


def check(args, directory):
    baseline, objects, _ = inputs(directory)
    obj, graph, info = owner.compile_exec(directory, args.exec_compiler, args.core_compiler, objects, baseline)
    fn = function(graph["linked"]["path"])
    counts = real(directory, baseline, objects, args.core_compiler, fn)
    counts["controlled"] = controlled(directory, obj)
    counts["no_access"] = 0
    for bit in range(64):
        for i in range(3):
            arguments = [v for size in SIZES for v in (None, size)]
            arguments[2 * i + 1] ^= 1 << bit
            require(fn(*arguments) == EINVAL, "shape accepted")
            counts["no_access"] += 1
    print(json.dumps(dict(status="PASS", cases=counts, total=sum(counts.values()),
                          object_sha256=info["object_sha256"]), sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exec-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        check(parser.parse_args(), Path(tmp))
