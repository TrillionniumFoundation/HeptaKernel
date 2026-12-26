#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guard HIA device startup, substituting only the CR3 and PIC terminals."""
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
from disk_init_boot_observe import require, run
import disk_init_device_activate as activation
from hia_link_views_support import GuardedView

MASK = 2**64 - 1
LENGTHS = (32, 512, 256)
STUBS = ROOT / "tests/fixtures/disk_init_device_activate_host.c"


def check(fn, observed, statuses, count, reload, pic, lengths=LENGTHS):
    log = bytearray(struct.pack("<4Q", count, MASK, count ^ 1, MASK))
    runtime = bytearray(bytes(range(256)) * 2)
    struct.pack_into("<Q", runtime, 48, count)
    ram = bytearray([0xA5] * 256)
    expected = (log, runtime, ram)
    views = [GuardedView(bytes(data), guard_end=True) for data in expected]
    statuses[:] = (reload, pic)
    observed[:] = (0,) * 4
    try:
        trace = [0, 0, 0, 0]
        status = (-22) & MASK
        if lengths == LENGTHS:
            trace = [1 if reload else 12, 0x41F000, 0x41F000, 32]
            struct.pack_into("<2Q", log, 0, (count + 1) & MASK, reload)
            if not reload:
                struct.pack_into("<2Q", log, 16, ((count ^ 1) + 1) & MASK, pic)
            status = reload or pic
            if not status:
                struct.pack_into("<Q", runtime, 16, 3)
                struct.pack_into("<Q", runtime, 48, (count + 1) & MASK)
                struct.pack_into("<Q", runtime, 144, 1)
                ram[:] = bytes(256)
        args = [v for root, length in zip(views, lengths, strict=True) for v in (root.address, length)]
        require(fn(*args) == status and list(observed) == trace, "terminal sequence or status differs")
        for root, wanted in zip(views, expected, strict=True):
            root.check(wanted)
    finally:
        for root in views:
            root.close()


def suite(directory, compiler):
    _, objects, _ = inputs(directory)
    device = objects[95]
    caller, info = activation.compile_activation(directory, compiler, device)
    # Link only the checked bootcall object, the ordinary device object and
    # host stubs. No privileged provider is loaded into the host process.
    library = directory / "transport.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUBS, caller, device)
    module = C.CDLL(str(library))
    fn = getattr(module, activation.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64
    observed = (C.c_uint64 * 4).in_dll(module, "observations")
    statuses = (C.c_uint64 * 2).in_dll(module, "statuses")
    runs = dict(reload_failed=0, pic_failed=0, prepared=0, invalid=0)
    values = (0, 1, 1 << 32, 1 << 63, MASK)
    for count, reload, pic in product((0, 1, MASK - 1, MASK), values, values):
        check(fn, observed, statuses, count, reload, pic)
        runs["reload_failed" if reload else "pic_failed" if pic else "prepared"] += 1
    for i, size in enumerate(LENGTHS):
        for invalid in (0, size - 1, size + 1, size + (1 << 32), MASK):
            lengths = list(LENGTHS)
            lengths[i] = invalid
            check(fn, observed, statuses, MASK, 0, 0, tuple(lengths))
            runs["invalid"] += 1
    return dict(status="PASS", cases=runs, total=sum(runs.values()), object_sha256=info["object_sha256"],
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--activation-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.activation_compiler), sort_keys=True))
