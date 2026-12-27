#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create unconnected AF_UNIX stream sockets."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_batch as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_open.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "9cdd6aa845202f4fb24c4aceef1227e61a5d618239ef22532af4336989c6954d")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "36af3911414c036733fd5fdd3a02f7e69ddaf27ac02f95540c3b572416916129")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 7 and all(parts), "open socket")
    claim, entry, kind, names, poll, transfer, impl = parts
    events = change(events, b"  combined:bool = bool.or(address_query,socket_pair)\n", claim + b"\n")
    events = change(events, b"  branch request socket_call(u,c,n) pair_test(u,c,socket_pair,n)\n",
                    entry + b"\n")
    head, tail = events.split(b"fn socket_marker(")
    tail = change(tail, b"  result:bool = compare.eq(tag,marker)\n", kind + b"\n")
    tail = change(tail, b"  branch valid request(u,c,n,fd,inode) reject(c,fd)\n", names + b"\n")
    tail = change(tail, b"  available:u64 = select(live,normal,closed)\n", poll + b"\n")
    tail = change(tail, b"  branch active check(su,sc,sd,si,sr,sv,count,sf) done(count)\n",
                  transfer + b"\n")
    return frame, files, metadata, processes, attrs, head + b"fn socket_marker(" + tail + impl

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_batch parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_open", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
