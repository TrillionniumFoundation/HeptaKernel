#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read and seek queue status through the shared open file description."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_mq_access as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_mq_status.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "91d9268bc5a19d534de23d7ea16cb0a620e980e5727fdf2c9f748442d417d545",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "be3127bdb57fc0a7fb18078f4b68059b14d6bcee658cc34bb1b5c0662b49bc90")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "5522853993b8125b6c7a1c9f7d83e86460c44db4164633da16f48bca3ad2b20f",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "a1aba852c5be1446dbed2050100b619da3712b13955cc771c4b729f11f4ccef7")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 2 and all(parts), "queue status fragments")
    dispatch, code = parts
    metadata = change(metadata,
                      b'  event_result:u64 = call(evh_u,evh_c,evh_n) {"function":"mq_event_call"}',
                      dispatch)
    return frame, files, metadata + code, processes, attrs, events

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed mq_access parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "mq_status", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
