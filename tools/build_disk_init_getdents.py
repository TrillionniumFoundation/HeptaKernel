#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the visible namespace with both x86-64 getdents layouts."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_open as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_getdents.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "701fae3c70eb8374bd2574490d5a5179794c0ad8f76f6d62bdb4d9efdc5e2005",
        "02ec9946bfacb934b1e91f6413185f6dc6f0f41a23d9117f7e1f8ab8677ec67a",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "1c8454d261cb8dd8bd01c8008a571030eaef5d7d9660cbf7d29e156b84c27ad7",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "directory listing fragments")
    route, select, code = parts
    processes = change(processes, b"  claim:bool = bool.or(before_itimer,itimer_ops)", route)
    processes = change(processes, b'  rseq_request:bool = call(dn) {"function":"rseq_call"}\n'
                       b"  branch rseq_request rseq(du,dc,id_arg) stack_test(du,dc,dn,id_option,id_arg)",
                       select)
    return frame, files, metadata, processes + code, attrs, events

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_open parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "getdents", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
