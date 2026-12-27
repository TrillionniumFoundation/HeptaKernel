#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Send and receive bounded POSIX messages in priority and FIFO order."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_mq_attributes as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_mq_transfer.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "523a99e91037c953e4ac62f2f21148cd84ea290f6f56cf48524fe52d4f49c511",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "d5da8a593ffe83a2c937ae45a3b7c4545e1ffc9b8048ad2c31db17c1b7ebe6ce")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "36522c3bd94860d8a0ed50d2c5ab4496457e63111d50debe6701a314608510f8",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "70b2ee520917040f9d41fac16c5cf963bc6e332cff0863fe7a0860c5f8a4daa0")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "POSIX timed queue fragments")
    claim, dispatch, code = parts
    events = change(events, b"  signal:bool = bool.or(signal_events,combined)", claim)
    events = change(events, b'  mq_open:u64 = const() {"value":240}\n'
                    b"  mq_new:bool = compare.eq(pc_nn,mq_open)\n"
                    b"  branch mq_new queue_alloc(pc_uu,pc_cc) controls(pc_uu,pc_cc,pc_nn)",
                    dispatch)
    return frame, files, metadata, processes, attrs, events + code

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed mq_attributes parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "mq_transfer", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
