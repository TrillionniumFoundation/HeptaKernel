#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Transfer UNIX stream vectors with sendmsg and recvmsg."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_stat as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_vectors.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "b54984f1609c0ce9d20a07a1f83474ce34202f45c79655262d16931ac30ccb29")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "c71f9418030034d9e8c090f96d54f95aa97cd0e2be51938cf6db6218a8aeef8c")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 5 and all(parts), "socket vectors")
    data, vector, recv, dispatch, impl = parts
    head, tail = events.split(b"fn socket_transfer(")
    tail = change(tail, b"  data:bool = bool.or(a,b)\n", data + b"\n")
    tail = change(tail, b"""  vector:bool = compare.le(offset,one)
  op:u64 = select(vector,offset,n)
""", vector + b"\n")
    tail = change(tail, b"  receiving:bool = compare.eq(n,receive)\n", recv + b"\n")
    tail = change(tail, b"""fn socket_message(u:mutbuf,c:mutbuf,n:u64,fd:u64,inode:u64) -> (u64) effects(read,write,trap) entry(start)
block start(u:mutbuf,c:mutbuf,n:u64,fd:u64,inode:u64)
""", b"""fn socket_message(vu:mutbuf,vc:mutbuf,vn:u64,vd:u64,vi:u64) -> (u64) effects(read,write,trap) entry(start)
""" + dispatch + b"\n")
    events = head + b"fn socket_transfer(" + tail
    return frame, files, metadata, processes, attrs, events + impl

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_stat parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_vectors", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
