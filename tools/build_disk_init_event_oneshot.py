#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deliver and disarm EPOLLONESHOT on the existing eventfd watch."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_event_pwait as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_event_oneshot.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "c79752c0e8a519dadcd612ee7c4191dc873e774db6069296877466844aabdd83",
        "1711ef78d2922c465e7b2ff97c72969f0671a77932b21768e25307a326b896fb",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "435d6970a3dd284218e3041614361e5e6315ba78d4ad19dfe4969fb6071cdc8e",
          "05f81d476705aa60be0f233d2f850043f05b68ff48be42984dd71988aef19928",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 2 and all(parts), "event_oneshot fragments")
    allowed, emit = parts
    metadata = change(metadata, b"""  allowed:u64 = const() {"value":31}
  supported:bool = compare.le(mask,allowed)
""", allowed + b"\n")
    start = metadata.index(b"  branch any span(ru,rp,selected,data) empty(rt)\n")
    end = metadata.index(b"block empty(duration:u64)\n", start)
    require(metadata[start:end].count(b"block ") == 2, "epoll event copy")
    metadata = change(metadata, metadata[start:end], emit)
    return frame, files, metadata, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_pwait parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "event_oneshot", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
