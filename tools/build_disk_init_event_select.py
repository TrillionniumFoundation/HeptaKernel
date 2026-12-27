#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select ready eventfd, epoll and signal descriptors through fd sets."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_signalfd as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_event_select.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "4a27a3610143e5ad296718594c145a6df36b5775507efe4f7f08756f40bc0f53",
        "b7fe9e48038e8abfeefe60ab60c49822ccb301408ff9660024029b141d60011b",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "d806249a7e1e0159ac0704cd5aca5abd90b645a359a05af2c98914e2e6840f08",
          "7c22e17f0b2e8c625426b2f1eff56ecf134f24ce8eaaf9c63db41e0eb49b6192",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "event_select fragments")
    selector, route, impl = parts
    start = metadata.index(b"fn event_poll_call(")
    end = metadata.index(b"fn event_present(", start)
    old = metadata[start:end]
    updated = change(old, b"""  selected:bool = bool.or(a,b)
  ret(selected)
end
""", selector + b"\n")
    metadata = change(metadata, old, updated)
    metadata = change(metadata, b"""  poll_rc:u64 = call(pa_u,pa_c,pa_n) {"function":"event_poll_apply"}
  ret(poll_rc)
""", route + b"\n")
    return frame, files, metadata + impl, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed signalfd parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "event_select", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
