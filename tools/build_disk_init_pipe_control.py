#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Report queued pipe bytes and the actual bounded capacity."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_pipe_vmsplice as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_pipe_control.inc.hepta"
PINS = ("00c7967ae79a611263635267e157bb9c87f0e640b30b152ea74c59ff59f25bfc",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "9bd9026a2eb727f3aded4e823e88d79fd576e154a4d3da2e369a7c6a0bf4dfc0")
PARENT = ("df5307b02fa2804aea12f7c03b676486989946cd0702872a0cfc0a399b7b938d",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "cc1df03eca76273107c5bb9cfbdb5ef7bc736db864a29ae6345027d4bfdba808",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "3b757d2d5ba9ef39ca93d081432d0e67110885aa9576f2dc123c892121ce96c3")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 5 and all(parts), "pipe control")
    action, route, guard, dispatch, impl = parts
    metadata = change(metadata, b'  event_action:u64 = const() {"value":1}\n', action + b"\n")
    events = change(events, b"  branch query claim(n,signal) apply(n,signal)\n", route + b"\n")
    events = change(events, b"""fn event_guard(r:mutbuf,c:mutbuf,n:u64) -> (u64) effects(read,trap) entry(start)
block start(r:mutbuf,c:mutbuf,n:u64)
""", b"""fn event_guard(cp_rr:mutbuf,cp_cc:mutbuf,cp_nn:u64) -> (u64) effects(read,trap) entry(start)
block start(cp_rr:mutbuf,cp_cc:mutbuf,cp_nn:u64)
""" + guard + b"\n")
    events = change(events, b"""fn event_dispatch(u:mutbuf,c:mutbuf,n:u64) -> (u64) effects(read,write,trap) entry(start)
block start(u:mutbuf,c:mutbuf,n:u64)
""", b"""fn event_dispatch(pc_uu:mutbuf,pc_cc:mutbuf,pc_nn:u64) -> (u64) effects(read,write,trap) entry(start)
block start(pc_uu:mutbuf,pc_cc:mutbuf,pc_nn:u64)
""" + dispatch + b"\n")
    return frame, files, metadata, processes, attrs, events + impl


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed pipe_vmsplice parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "pipe_control", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
