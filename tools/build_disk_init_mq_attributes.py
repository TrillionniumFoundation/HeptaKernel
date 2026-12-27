#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose and update POSIX queue attributes on open file descriptions."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_mq_open as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_mq_attributes.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "523a99e91037c953e4ac62f2f21148cd84ea290f6f56cf48524fe52d4f49c511",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "1afed558e167ca5df7b7e887fbf09cc64db7dfe4d3cdec5bf7e712b7aa3b7818")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "2236fdd5c62544e09a04c826d9ba4eec46b3ea257c6e00956aab64d9216387aa",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "70b2ee520917040f9d41fac16c5cf963bc6e332cff0863fe7a0860c5f8a4daa0")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "queue attribute fragments")
    claim, dispatch, code = parts
    head, tail = metadata.split(b"fn mq_name_nr(")
    tail = change(tail, b"  name:bool = compare.le(offset,one)", claim)
    start, body = tail.split(b"fn mq_namespace(")
    before, rest = body.split(b'  rdi:usize = ', 1)
    commands, after = rest.split(b"block lookup(", 1)
    commands = change(commands, b"call(c,rdi)", b"call(cc,rdi)")
    commands = change(commands, b"call(u,pos)", b"call(uu,pos)")
    commands = change(commands, b"lookup(u,c,n,pos,len)", b"lookup(uu,cc,nn,pos,len)")
    metadata = (head + b"fn mq_name_nr(" + start + b"fn mq_namespace(" + before +
                dispatch + b'\n  rdi:usize = ' + commands + b"block lookup(" + after + code)
    return frame, files, metadata, processes, attrs, events

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed mq_open parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "mq_attributes", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
