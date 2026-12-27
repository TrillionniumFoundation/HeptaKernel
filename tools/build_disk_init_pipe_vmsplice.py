#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement vmsplice delivery from buffered pipes into user vectors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_pipe_splice as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_pipe_vmsplice.inc.hepta"
PINS = ("00c7967ae79a611263635267e157bb9c87f0e640b30b152ea74c59ff59f25bfc",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "dc1975cc0cf9447a04186ee03d59eb4f0702e1bd1adf766c9f6b66fdb562dc18",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "bd0febfcea9b53ab1fe6b923574801c427513055f8b7b4fb26c96c3edfc2b8ba")
PARENT = ("df5307b02fa2804aea12f7c03b676486989946cd0702872a0cfc0a399b7b938d",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "cc1df03eca76273107c5bb9cfbdb5ef7bc736db864a29ae6345027d4bfdba808",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "6088436c46eeffc95a18b78d0b9de25961526510774c7c0ca2be11d4222e764e")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 2 and all(parts), "vmsplice")
    impl, dispatch = parts
    events = change(events, b"""  hit:bool = bool.or(a,b)
  ret(hit)
end
fn pipe_join(""", impl + b"\nfn pipe_join(")
    events = change(events, b"""  splice:bool = call(n) {"function":"pipe_join_call"}
  branch splice splice_entry(c,n) pipe_candidate(u,c,n)
""", dispatch)
    return frame, files, metadata, processes, attrs, events


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed pipe_splice parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "pipe_vmsplice", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
