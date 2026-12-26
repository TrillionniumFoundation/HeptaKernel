#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the single task with CPU and I/O priority syscalls."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_open_status as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_priorities.inc.hepta"
PINS = ("4e44a99a8f81bb9ea10db7baeded12b94f232a9099399bad3d98ab5015583712",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "d22194a2d9fe067ee75d367a67ad6863b01368d9ae20382abc6712a577e668cf")
PARENT = ("5cb8e5011a86fad7c22be6a717c66242ddbaeb19e541ba4964b5b7cf8a2a12a9",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "d6b37a6b3ff7202811c122108d49dbadfc7240c0ded12448c8bfea7ee9867d4f")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  pr_handle:bool =", b"fn priority_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "priority syscall fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(prior_claim,ram_claim)\n", selector)
    attrs = change(attrs, b'  other:u64 = call(du,dc,dn) {"function":"before_ofd"}\n', delegate)
    return frame, files, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed open status parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "priorities", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
