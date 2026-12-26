#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the capture owner with an independent RSP stamp and the archived HIA provider."""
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
from disk_init_boot_observe import require
from disk_init_capture_admit import SYMBOL, PROVIDER, compile_capture
from hia_link_views_support import GuardedView
import test_disk_init_memory_admit as reference

RSP = 0x43D000
EINVAL = 2**64 - 22


def invoke(fn, before, lengths):
    views = [GuardedView(data, readonly=i != 2, guard_end=True) for i, data in enumerate(before)]
    try:
        arguments = [item for v, n in zip(views, lengths, strict=True) for item in (v.address, n)]
        result = fn(*arguments)
        after = C.string_at(views[2].address, views[2].length)
        for view, expected in zip(views, [*before[:2], after], strict=True):
            view.check(expected)
        return result, after
    finally:
        for view in views:
            view.close()


def check(path):
    library = C.CDLL(str(path))
    owner, admit = getattr(library, SYMBOL), getattr(library, PROVIDER)
    for fn in (owner, admit):
        fn.argtypes = [C.c_void_p, C.c_size_t] * 3
        fn.restype = C.c_uint64
    counts = dict(accepted=0, refused=0, shape=0, invalid_no_access=0)
    for row in reference.real_cases():
        before = row["before"]
        lengths = row.get("lengths", list(map(len, before)))
        if lengths[0] != 1048576 or lengths[2] != 184240:
            expected = EINVAL, before[2]
            counts["shape"] += 1
        else:
            stamped = bytearray(before[2])
            struct.pack_into("<Q", stamped, 264, RSP)
            expected = invoke(admit, [*before[:2], stamped], lengths)
            require(reference.word(expected[1], 264) == RSP, "provider changed the RSP observation")
            counts["refused" if expected[0] else "accepted"] += 1
        require(invoke(owner, before, lengths) == expected, "capture mismatch for " + row["label"])
    require(all(counts[key] > 0 for key in ("accepted", "refused", "shape")), "incomplete admission coverage")
    # No root may be accessed with a malformed shape, even on a
    # one-bit error in the high half of the BSP-derived extent.
    for bit in range(64):
        for index in (1, 5):
            arguments = [None, 1048576, None, 0, None, 184240]
            arguments[index] ^= 1 << bit
            require(owner(*arguments) == EINVAL, "shape accepted")
            counts["invalid_no_access"] += 1
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        baseline, objects, _ = inputs(directory)
        _, graph, info = compile_capture(directory, args.capture_compiler, args.core_compiler, objects, baseline)
        counts = check(graph["linked"]["path"])
        print(json.dumps(dict(status="PASS", cases=counts, total=sum(counts.values()),
                              object_sha256=info["object_sha256"], objects=graph["prelink"]["objects"]),
                         sort_keys=True))
