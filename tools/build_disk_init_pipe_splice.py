#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement tee and splice between independent anonymous pipes."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_pipe_vectors as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_pipe_splice.inc.hepta"
PINS = ("00c7967ae79a611263635267e157bb9c87f0e640b30b152ea74c59ff59f25bfc",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "dc1975cc0cf9447a04186ee03d59eb4f0702e1bd1adf766c9f6b66fdb562dc18",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "cfe4f1ed9cf804b7a09dfe570103d95d03c649985291dc3aca17182f45396c23")
PARENT = ("df5307b02fa2804aea12f7c03b676486989946cd0702872a0cfc0a399b7b938d",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "cc1df03eca76273107c5bb9cfbdb5ef7bc736db864a29ae6345027d4bfdba808",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "4a8b208e826ac261581f3d4c57ed99f08ec2e33ff1c585a0819d35b8cda1442e")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "pipe transfer")
    claim, dispatch, impl = parts
    events = change(events, b'  stream:bool = call(n) {"function":"pipe_call"}\n', claim + b"\n")
    events = change(events, b"""  pipe_open:bool = call(n) {"function":"pipe_call"}
  branch pipe_open pipe_entry(u,c,n) counter_test(u,c,n)
""", dispatch + b"\n")
    events = change(events, b"""  object:u64 = call(ic,id) {"function":"query_object"}
  stride:u64 = const() {"value":8}
  skip:u64 = int.mul.wrap(object,stride)
  table:u64 = const() {"value":122152}
  address:u64 = int.add.wrap(table,skip)
  status_at:usize = int.cast(address) {"mode":"wrap"}
  flags:u64 = call(ic,status_at) {"function":"uc_frame_read_frame"}
  nb:u64 = const() {"value":2048}
  fast:u64 = bit.and(flags,nb)
  now:bool = compare.eq(fast,nb)
""", b'  now:bool = call(ic,id) {"function":"pipe_nonblock"}\n')
    return frame, files, metadata, processes, attrs, events + impl


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed pipe_vectors parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "pipe_splice", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
