#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Batch UNIX stream messages and defer late receive errors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_vectors as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_batch.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "f28eee90b8e958788d078d9503904ad32bf4425ad37a929fad3af28f7b17b2dd")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "dd9d33e813116d8a02a0d5cf728cd133eb1ddc4ef01d64b72f9a8463a0d89a86")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 6 and all(parts), "socket batches")
    claim, dispatch, error, call, readiness, impl = parts
    events = change(events, b"  all:bool = bool.or(matched,option)\n", claim + b"\n")
    events = change(events, b"  branch option_op option(ru,ctx,rn,rf,ri) known(ru,ctx,rn,rf,ri,shutdown,data_op)\n",
                    dispatch + b"\n")
    events = change(events, b"""  immutable:bool = bool.or(unit,nil)
  recognized:bool = bool.or(writable,immutable)
""", error + b"\n")
    events = change(events, b"  branch write update(hu,hc,hp,hl,hw,at) fetch(hu,hc,hp,hl,hw,at,hv)\n",
                    call + b"\n")
    head, tail = events.split(b"fn socket_poll(")
    tail = change(tail, b"  result:u64 = bit.or(interest,mandatory)\n", readiness + b"\n")
    return frame, files, metadata, processes, attrs, head + b"fn socket_poll(" + tail + impl

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_vectors parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_batch", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
