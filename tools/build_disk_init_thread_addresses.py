#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register and retrieve native thread addresses in the single-task image."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_scheduler_cpu as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_thread_addresses.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "db1a522ef083106e081a96039fa0d59a801da992d6112ebc22524588459ba60f")
PARENT = ("5cb8e5011a86fad7c22be6a717c66242ddbaeb19e541ba4964b5b7cf8a2a12a9",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "833c8c2a9f050a7947a0bc1a2647b889538c33dc99772dfaf69a41117fc6a305")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  thread_ops:bool =", b"  thread_arg_at:usize =", b"fn thread_address_call(")
    require(all(extra.count(m) == 1 for m in markers), "thread address fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "thread address order")
    option, selector, delegate, impl = (
        extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"""block start(r:mutbuf,u:mutbuf,c:mutbuf,n:u64)
  rsi:usize = const() {"value":80}
  argument:u64 = call(r,rsi) {"function":"uc_frame_read_frame"}
  mask:u64 = const() {"value":4294967295}
  command:u64 = bit.and(argument,mask)
  claim:bool = call(n,command) {"function":"metadata_route"}
""", b"""block start(r:mutbuf,u:mutbuf,c:mutbuf,n:u64)
""" + option + b"""  mask:u64 = const() {"value":4294967295}
  command:u64 = bit.and(argument,mask)
  claim:bool = call(n,command) {"function":"metadata_route"}
""")
    attrs = change(attrs, b"  claim:bool = bool.or(prior_sched,cpu_ops)\n", selector)
    attrs = change(attrs, b"""  cpu_request:bool = call(dn) {"function":"cpu_sched_call"}
  branch cpu_request cpu_sched(du,dc,dn) attr_test(du,dc,dn)
""", delegate)
    return frame, files, attrs + impl


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed CPU scheduler parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "thread-addresses", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
