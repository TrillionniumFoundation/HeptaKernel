#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Shut down either direction of an anonymous UNIX stream pair."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_names as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_shutdown.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "7b8d88ab5597db1086fc2bc8477942a3185fbdd0f7bd8bcbe95ec461192642d3")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "1bdc7e119a8ac769418a5319f44b9fb39b7db0bf046e70e93e519f778f9a3126")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 7 and all(parts), "shutdown")
    claim, dispatch, poll, hangup, peer, data, impl = parts
    events = change(events, b"  ret(names)\n", claim + b"\n")
    events = change(events, b"""  rsi:usize = const() {"value":79168}
  rdx:usize = const() {"value":79176}
  addr:u64 = call(ctx,rsi) {"function":"uc_frame_read_frame"}
  size:u64 = call(ctx,rdx) {"function":"uc_frame_read_frame"}
  answer:u64 = call(ru,addr,size) {"function":"socket_address"}
  ret(answer)
""", dispatch + b"\n")
    events, tail = events.split(b"fn socket_poll(")
    tail = change(tail, b"  read:u64 = select(buffered,input,zero)\n", poll + b"\n")
    tail = change(tail, b"  mandatory:u64 = select(live,zero,hangup)\n", hangup + b"\n")
    tail = change(tail, b'  live:bool = call(kc,ki,side) {"function":"socket_peer"}\n', peer + b"\n")
    tail = change(tail, b'  at:usize = call(slot,queue) {"function":"socket_queue"}\n', data + b"\n")
    return frame, files, metadata, processes, attrs, events + b"fn socket_poll(" + tail + impl

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_names parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_shutdown", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
