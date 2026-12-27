#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enter the listening state on abstract UNIX stream sockets."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_bind as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_listen.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "a3bffb543acbf9090784cf77e0805102b0188ea5212f76e2b81a608836d05079",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "4170ecda77b86fd5e24c9452b0a896cf11a415bde5f29555d574d4f1ca0c9760")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "398212f2a4a135525d699b14e247713c0bae5a690b8875888ef262058eb12c6a",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "ef798b19e57a8682b9451353ca4327c3437bbfa09d9f61ff3d64b7847bf667d6")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 7 and all(parts), "listen fragments")
    claim, route, listen, options, state, poll, helper = parts
    metadata = change(metadata, b"  ret(bind)\n", claim + b"\n")
    metadata = change(metadata, b'  result:u64 = call(au,ac,ai) {"function":"socket_attach"}\n',
                      route + b"\n")
    events = change(events, b"  unit:bool = bool.or(typ,family)\n", options + b"\n")
    events = change(events, b"  viable:bool = bool.and(half,live)\n", state + b"\n")
    events = change(events, b"  detached:u64 = select(single,unused,closed)\n", poll + b"\n")
    return frame, files, metadata + listen + b"\n", processes, attrs, events + helper

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_bind parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_listen", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
