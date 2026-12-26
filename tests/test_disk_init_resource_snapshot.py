#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Snap-call with independent startup providers and a recording disk terminal."""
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
from disk_init_boot_observe import require, run
import disk_init_resource_snapshot as owner
import test_disk_init_boot_resources as baseline
from test_disk_init_device_activate import MASK, STUBS
from test_disk_init_memory_paging import invoke

FIXTURES = ROOT / "tests/fixtures"


def negatives(compiler, directory, raw, phase):
    probe = (FIXTURES / "disk_init_snapcall_probe.hepta").read_bytes()
    terminal = b"native_disk_init_snapshot_views"
    changes = [
        probe.replace(terminal, b"native_disk_init_snapshot_other"),
        probe.replace(terminal, b"native_disk_init_pic_mask_all"),
        probe.replace(b"atomic,", b"", 1),
        probe.replace(b"privilege,", b"", 1),
        probe.replace(b"write,", b"", 1),
        probe.replace(b"mutbuf,mutbuf", b"mutbuf,readbuf", 1),
        probe.replace(b"-> (u64)", b"-> (u32)", 1),
        probe.replace(b".snapcall.v1", b".bootcall.v1"),
        probe.replace(b".snapcall.v1", b".disjoint.v1"),
        probe.replace(terminal, b"ordinary_import").replace(b"privilege,", b""),
        probe.replace(terminal, b"ordinary_import").replace(b"atomic,", b""),
    ]
    for i, changed in enumerate(changes):
        result = subprocess.run([compiler.resolve()], cwd=directory, input=changed, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(changed != probe and result.returncode > 0 and not result.stdout, f"probe {i} accepted")
    meta = owner.contract.metadata()
    require(raw.count(meta) == 1, "ambiguous metadata")
    start = raw.index(meta)
    for i in range(len(meta)):
        changed = bytearray(raw)
        changed[start + i] ^= 1
        try:
            owner.contract.inspect_object(bytes(changed), phase)
        except ValueError:
            continue
        raise ValueError("changed metadata accepted")
    return len(changes), len(meta)


def suite(directory, args):
    phase = args.resource_phase
    base, objects, _ = inputs(directory)
    prior, report = owner.resource.compile_resources(directory, args.resource_compiler, args.core_compiler,
                                                     objects, base, resource_phase=phase)
    terminal, _ = owner.snapshot.compile_snapshot(directory, args.snapshot_compiler, objects, views=True)
    caller, info = owner.compile_owner(directory, args.snapcall_compiler, objects, prior, report, terminal, phase=phase)
    invalid, altered = negatives(args.snapcall_compiler, directory, caller.read_bytes(), phase)
    ordinary = [objects[i] for i in owner.resource.OBJECT_INDICES]
    library = directory / "record.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUBS, FIXTURES / "disk_init_resource_snapshot_host.c", caller, *ordinary)
    module = C.CDLL(str(library))
    functions = []
    for name, arity in ((owner.SYMBOL, 3), (owner.resource.ALLOCATE, 3), (owner.resource.PUBLISH, 2)):
        fn = getattr(module, name)
        fn.argtypes = [C.c_void_p, C.c_size_t] * arity
        fn.restype = C.c_uint64
        functions.append(fn)
    startup, memory, paging = functions
    observed = (C.c_uint64 * 4).in_dll(module, "observations")
    statuses = (C.c_uint64 * 2).in_dll(module, "statuses")
    calls = C.c_uint64.in_dll(module, "snapshot_calls")
    status = C.c_uint64.in_dll(module, "snapshot_status")
    runs = dict(startup_refused=0, io_refused=0, success=0, malformed=0)
    failures = ("busy-metadata", "bad-boot", "busy-claim", "shortage", "bad-request", "bad-tables", "busy-receipt")
    for layout, count, mode in product(("success", *failures), (0, 1, MASK - 1, MASK), (0, 32, 64, 96)):
        before = baseline.initial(layout, count, mode)
        cases = [(MASK, MASK, MASK)]
        if layout == "success":
            cases = [(1 << 32, MASK, MASK), (0, 1 << 63, MASK)]
            cases += [(0, 0, x) for x in (0, 1, 2**32, 2**63, MASK - 21, MASK)]
        for reload, pic, outcome in cases:
            observed[:] = (0,) * 4
            statuses[:] = (reload, pic)
            calls.value, status.value = 0, outcome
            comparison, trace = baseline.reference(memory, paging, before, count, reload, pic, phase)
            result, fields = comparison
            ready = layout == "success" and not reload and not pic
            require((result == 0) == ready, "independent provider outcome differs")
            if ready:
                early, late, control = map(bytearray, fields)
                struct.pack_into("<Q", control, 0, 1)
                if not outcome:
                    struct.pack_into("<Q", early, 48, 4)
                    previous = struct.unpack_from("<Q", early, 88)[0]
                    struct.pack_into("<Q", early, 88, (previous + 1) & MASK)
                comparison = outcome, (early, late, control)
            invoke(startup, before, baseline.LENGTHS, comparison)
            require(list(observed) == trace and calls.value == int(ready), "I/O terminal order differs")
            runs["startup_refused" if not ready else "io_refused" if outcome else "success"] += 1
    before = baseline.initial("success", MASK, 0x60)
    for slot in range(3):
        for bit in range(64):
            lengths = list(baseline.LENGTHS)
            lengths[slot] ^= 1 << bit
            observed[:] = (0,) * 4
            calls.value = 0
            invoke(startup, before, lengths, ((-22) & MASK, before))
            require(not any(observed) and not calls.value, "bad length reached a privileged terminal")
            runs["malformed"] += 1
    return dict(status="PASS", cases=runs, total=sum(runs.values()), compiler_rejections=invalid,
                metadata_rejections=altered, object_sha256=info["object_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("resource", "core", "snapshot", "snapcall"):
        parser.add_argument(f"--{flag}-compiler", type=Path, required=True)
    parser.add_argument("--resource-phase", action="store_true")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
