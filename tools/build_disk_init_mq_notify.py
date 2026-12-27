#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register and consume one-shot SIGEV_NONE queue notifications."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_mq_transfer as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_mq_notify.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "523a99e91037c953e4ac62f2f21148cd84ea290f6f56cf48524fe52d4f49c511",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "2894ea7d5489ccf38b490374b5a860a60a321cccc190e3cc274af34b24d3c80c")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "36522c3bd94860d8a0ed50d2c5ab4496457e63111d50debe6701a314608510f8",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "2780dbb8fab1638ced490ac88adedc7b27fb89ce1cb3cd2c0921bb03822420c3")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 6 and all(parts), "queue notification fragments")
    capture, release, claim, dispatch, transition, code = parts
    frame = change(frame, b"  result:u64 = select(final,token,inr)", capture)
    frame = change(frame, b"  branch final_close after_close(r0,c0,state,b0) normal(r0,c0,n0,b0)", release)
    events = change(events, b"  signal:bool = bool.or(old_signal,mq)", claim)
    events = change(events, b'  transfer:bool = call(pc_nn) {"function":"mq_transfer_nr"}\n'
                    b"  branch transfer queue_op(pc_uu,pc_cc,pc_nn) pre_open(pc_uu,pc_cc,pc_nn)",
                    dispatch)
    events = change(events, b"  blank:bool = compare.eq(il,zero)", transition)
    return frame, files, metadata, processes, attrs, events + code

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed mq_transfer parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "mq_notify", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
