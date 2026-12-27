#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind explicit abstract AF_UNIX stream addresses."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_open as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_bind.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "cf4b3f6a03a977b18cd4eee813fc9034a3f5aec76fd78a22119615729e0b8134",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "bb2c55c4ddbf078c8a8fa74f8bba914da42a3a6ef5a8d8abd86a74246fc2d029")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "5b74245b49306ca69e8c8e12bb594811742688b8554a866b1cf5a2211f844b83")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 7 and all(parts), "bind fragments")
    claim, route, attach, control, describe, address, local = parts
    metadata = change(metadata, b"  ordinary:bool = bool.or(prior_claim,ram_claim)\n", claim + b"\n")
    metadata = change(metadata, b"  branch take lookup(u,c,cmd,n,ram) delegate(u,c,n)\n", route + b"\n")
    for old, name in ((b"event_tag", b"local_tag"), (b"epoll_storage", b"local_storage"),
                      (b"socket_single", b"local_single"), (b"pipe_peers", b"local_peers")):
        entry = b"fn " + old + b"("
        require(events.count(entry) == 1, "socket helper name")
        code = events.split(entry)[1].split(b"\nend\n", 1)[0]
        metadata += b"fn " + name + b"(" + code + b"\nend\n"
    events = change(events, b"  branch stop_it stop(cc,cd,ci) describe(cu,cc)\n", control + b"\n")
    events = change(events, b"block describe(name_u:mutbuf,name_c:mutbuf)\n", describe + b"\n")
    events = change(events, b'  answer:u64 = call(name_u,addr,size) {"function":"socket_address"}\n',
                    address + b"\n")
    return frame, files, metadata + attach + b"\n", processes, attrs, events + local

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_open parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_bind", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
