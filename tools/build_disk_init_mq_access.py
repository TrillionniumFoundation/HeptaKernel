#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enforce access modes on POSIX queue descriptors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_mq_notify as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_mq_access.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "b294d507edcf39fb08f6ec855242d92a36b5deaef73777b36227b01fe7cd03cf",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "be3127bdb57fc0a7fb18078f4b68059b14d6bcee658cc34bb1b5c0662b49bc90")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "36522c3bd94860d8a0ed50d2c5ab4496457e63111d50debe6701a314608510f8",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "8ca5fc212df5217b8182fc96f9272a9f15bffb203f0f18712cf4da6645b657b9")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 4 and all(parts), "queue access fragments")
    check, mode, child, transfer = parts
    metadata = change(metadata, b"  valid_mode:bool = compare.eq(mode,rdwr)", check)
    prefix, local = metadata.split(b"fn local_bind(")
    helper, tail = local.split(b"\nend\n", 1)
    helper = change(helper, b'  rw:u64 = const() {"value":3}', mode)
    metadata = prefix + b"fn local_bind(" + helper + b"\nend\n" + tail
    metadata = change(metadata, b'  child:u64 = call(uc,fd,side,uf) {"function":"local_bind"}', child)
    events = change(events, b"  branch mq sizes(du,dc,dd,db,dl,dv,dr,de,slot) bad()\n", transfer)
    return frame, files, metadata, processes, attrs, events

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed mq_notify parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "mq_access", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
