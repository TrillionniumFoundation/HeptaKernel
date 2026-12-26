#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the HIA callback owner with the original dispatch and publication graph."""
import argparse
import ctypes as C
from itertools import product
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import digest, require, run
import disk_init_callback_exit as owner
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_callback_exit_host.c"
MASK = 2**64 - 1
LENGTHS = (160, 83296)
ARGUMENTS = [C.c_void_p, C.c_size_t] * 2


def function(module, name):
    fn = getattr(module, name)
    fn.argtypes = ARGUMENTS + ([] if name == owner.PUBLISH else [C.c_uint64] * 2)
    fn.restype = C.c_uint64
    return fn


def reference(dispatch, publish, frame, work, location, status):
    original = C.create_string_buffer(frame, len(frame))
    runtime = C.create_string_buffer(work, len(work))
    action = dispatch(original, 160, runtime, 512, location, status)
    kind = "refused"
    if action == 16:
        kind = "exit"
        require(publish(C.byref(runtime, 83264), 32, runtime, 512) == 0, "reference publisher refused")
    elif action == 0:
        kind = "resume"
    else:
        require(action == status and runtime.raw == work, "reference refusal differs")
    require(original.raw == frame, "reference mutated the syscall frame")
    return kind, action, runtime.raw


def check(fn, frame, work, location, status, result, expected, lengths=LENGTHS):
    packet = GuardedView(frame, readonly=True, guard_end=True)
    memory = GuardedView(work, guard_end=True)
    try:
        actual = fn(packet.address, lengths[0], memory.address, lengths[1], location, status)
        require(actual == result, "callback action or full-width refusal changed")
        packet.check(frame)
        memory.check(expected)
        return memory.address
    finally:
        memory.close()
        packet.close()


def forced_refusals(output, obj, objects):
    library = output / "callback-stub.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, objects[100], objects[90])
    module = C.CDLL(str(library))
    fn = function(module, owner.SYMBOL)
    result = C.c_uint64.in_dll(module, "publication_result")
    trace = (C.c_uint64 * 5).in_dll(module, "publication_trace")
    frame, work = bytes(160), bytes(83296)
    statuses = (1, 16, 2**32, 2**32 + 16, 1 << 63, MASK)
    for value in statuses:
        trace[:] = [0] * 5
        result.value = value
        expected = (-71 & MASK) if value == 16 else value
        base = check(fn, frame, work, 0x480F60, 16, expected, work)
        require(list(trace) == [1, base + 83264, 32, base, 512], "unexpected terminal subviews")
    trace[:] = [0] * 5
    check(fn, frame, work, 0, MASK, MASK, work)
    require(list(trace) == [0] * 5, "bridge refusal reached publication")
    return len(statuses) + 1


def suite(output, args):
    _, objects, _ = inputs(output)
    obj, graph = owner.compile_owner(output, args.callback_compiler, args.core_compiler, objects)
    module = C.CDLL(str(graph["linked"]["path"]))
    fn, dispatch, publish = [function(module, name) for name in (owner.SYMBOL, owner.DISPATCH, owner.PUBLISH)]
    counts = dict(resume=0, exit=0, refused=0, invalid=0)
    words = (0, 1, 2**32 - 1, 1 << 63, MASK)
    for count, value, high, low in product(words, words, (0, 1, 0xFFFFFFFF), (0, 16, 1, 17, 0xFFFFFFFF)):
        frame = bytearray(range(160))
        struct.pack_into("<Q", frame, 112, value)
        work = bytearray(b"\xa5" * 83296)
        struct.pack_into("<Q", work, 40, count)
        struct.pack_into("<QQ", work, 83264 + 8, value, count)
        location = count ^ 0x480F60
        status = (high << 32) | low
        kind, action, expected = reference(dispatch, publish, bytes(frame), bytes(work), location, status)
        require(kind == ("resume" if low == 0 else "exit" if low == 16 else "refused"),
                "unexpected reference status class")
        check(fn, bytes(frame), bytes(work), location, status, action, expected)
        counts[kind] += 1
    frame, work = bytes(160), bytes(83296)
    for index, size in enumerate(LENGTHS):
        for bit in range(64):
            lengths = list(LENGTHS)
            lengths[index] = size ^ (1 << bit)
            check(fn, frame, work, 0x480F60, 16, -22 & MASK, work, lengths)
            counts["invalid"] += 1
    counts["publisher_controls"] = forced_refusals(output, obj, objects)
    return dict(status="PASS", total=sum(counts.values()), cases=counts, object_sha256=digest(obj))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--callback-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
