#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement legacy scheduler policy and parameter calls for the single task."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_priorities as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_scheduler_policy.inc.hepta"
PINS = ("4e44a99a8f81bb9ea10db7baeded12b94f232a9099399bad3d98ab5015583712",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "20a020d467fdd21201cdbb43a14fb294156c28789a7f7a8a73a6e81156b37767")
PARENT = ("5cb8e5011a86fad7c22be6a717c66242ddbaeb19e541ba4964b5b7cf8a2a12a9",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "176a7b804dc4dbce1512607c128fb4d90c2a188b4d566f92f5f6c9efd86ad255")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  sched_request:bool =", b"  branch write save(", b"  fallback:u64 =",
               b"fn sched_call(")
    require(all(extra.count(m) == 1 for m in markers), "policy fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "policy fragment order")
    selector, handler, context, effective, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    attrs = change(attrs, b"  claim:bool = bool.or(ordinary,priority)\n", selector)
    attrs = change(attrs, b"""  pr_handle:bool = call(dn) {"function":"priority_call"}
  branch pr_handle priority(dc,dn) previous_call(du,dc,dn)
""", handler)
    attrs = change(attrs, b"""  branch write save(bc,ba,br) query(bw,bv,bp)
block query(qw:bool,qv:u64,qp:u64)
""", context)
    attrs = change(attrs, b"""  fallback:u64 = call(qv) {"function":"priority_effective"}
  answer:u64 = select(explicit,qp,fallback)
""", effective)
    return frame, files, attrs + implementation


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed priority parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "scheduler-policy", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
