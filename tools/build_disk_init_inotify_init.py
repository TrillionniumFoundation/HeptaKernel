#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement inotify descriptors and queue reads."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_pipe_control as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_inotify_init.inc.hepta"
PINS = ("00c7967ae79a611263635267e157bb9c87f0e640b30b152ea74c59ff59f25bfc",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "b7d395e8abe5fadf719aa1c572132c3cc7c6136cdb3fd1e7885c071776f8e752")
PARENT = ("df5307b02fa2804aea12f7c03b676486989946cd0702872a0cfc0a399b7b938d",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "3208d6d5ccde89ba28d61aed302056f2cd59a88b94d0464ed21fe8bdb17b304f")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 8 and all(parts), "inotify init")
    claim, dispatch, kind, guard, control, readiness, io, impl = parts
    events = change(events, b"  signal:bool = bool.or(signal_fd,stream)\n", claim + b"\n")
    events = change(events, b"""  splice:bool = call(n) {"function":"pipe_join_call"}
  branch splice splice_kind(u,c,n) pipe_candidate(u,c,n)
""", dispatch + b"\n")
    events = change(events, b"  special:bool = bool.or(older,stream)\n", kind + b"\n")
    events = change(events, b"  branch cp_pipe apply() pass()\n", guard + b"\n")
    events = change(events, b'  valid:bool = call(tag) {"function":"pipe_marker"}\n', b"")
    events = change(events, b"  branch valid classify(u,tag,cmd,argument,request,available) badfd()\n",
                    control + b"\n")
    events = change(events, b"  fallback:u64 = select(timer,silent,regular)\n", readiness + b"\n")
    events = change(events, b"""  is_pipe:bool = call(tag) {"function":"pipe_marker"}
  branch is_pipe pipe_io(u,c,n,fd,inode,tag) signal_check(u,c,n,fd,inode,tag,accepts,reject)
""", io + b"\n")
    return frame, files, metadata, processes, attrs, events + impl


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed pipe_control parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "inotify_init", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
