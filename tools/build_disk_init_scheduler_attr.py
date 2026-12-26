#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement versioned Linux scheduler attributes for the single task."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_scheduler_policy as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_scheduler_attr.inc.hepta"
PINS = ("4e44a99a8f81bb9ea10db7baeded12b94f232a9099399bad3d98ab5015583712",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "39e57fd8f04aa33da6676918b4471b4eca96f7e1abe34bb1d1af7ba0bee30f7b")
PARENT = ("5cb8e5011a86fad7c22be6a717c66242ddbaeb19e541ba4964b5b7cf8a2a12a9",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "a7c6dd7d196712872ee5538e17f2cb6463cbbb116108418917a4c87a88e3c64b")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  attr_request:bool =", b"fn attr_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "scheduler attribute fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(pr_base,sched)\n", selector)
    attrs = change(attrs, b"""  sched_request:bool = call(dn) {"function":"sched_call"}
  branch sched_request scheduler(du,dc,dn) pr_check(du,dc,dn)
""", delegate)
    return frame, files, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed scheduler policy parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "scheduler-attr", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
