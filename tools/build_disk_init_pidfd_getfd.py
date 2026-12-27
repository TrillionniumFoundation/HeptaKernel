#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Share a live task descriptor through pidfd_getfd."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_pidfd_open as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_pidfd_getfd.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "641b31a01d8ae989d84a0baa770c89398e6cbfc3b981459f48768fb5f250bbff",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "dcace304a957d87204c840e6a6354b2809e7a03c2f8fdadf6ea5380e4f5543f7")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "806715c44e95e45237736bbff365873349ed7b03950b55428a8947136de4fce5",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "109f669f0685745d87b8a1932be4f92c79f772390226eeabb715f3d0a67e00a6")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "pidfd_getfd fragments")
    claim, dispatch, code = parts
    events = change(events, b"  signal:bool = bool.or(earlier,extra)", claim)
    events = change(events, b'  notify_op:u64 = const() {"value":244}\n'
                    b"  notification:bool = compare.eq(pc_nn,notify_op)\n"
                    b"  branch notification control_notice(pc_uu,pc_cc) test_queue(pc_uu,pc_cc,pc_nn)",
                    dispatch)
    return frame, files, metadata, processes, attrs, events + code

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed pidfd_open parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "pidfd_getfd", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
