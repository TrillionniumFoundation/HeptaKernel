#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enable edge-triggered epoll wakeups for eventfd and vector I/O."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_event_oneshot as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_event_edge.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "c79752c0e8a519dadcd612ee7c4191dc873e774db6069296877466844aabdd83",
        "f4903cb6a57e1e17dd78281c1366a6de1474c7c7470d24d5c192423454aab38b",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "435d6970a3dd284218e3041614361e5e6315ba78d4ad19dfe4969fb6071cdc8e",
          "24058c3a59a9cd2d377eaa271954bc68940b9a0bbc2e61dcc1076f3a2d6bd934",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 7 and all(parts), "event_edge fragments")
    allowed, ready, read, write, readv, writev, notify = parts
    edits = (
        (b'  allowed:u64 = const() {"value":1073741855}', allowed),
        (b'  emptied:u32 = call(cc,ca,cv) {"function":"uc_frame_write_word"}', read),
        (b'  saved:u32 = call(bc,ba,bv) {"function":"uc_frame_write_word"}', write),
        (b'  consumed:u32 = call(sc,sa,sn) {"function":"uc_frame_write_word"}', readv),
        (b'  stored:u32 = call(cc,ca,cv) {"function":"uc_frame_write_word"}', writev),
    )
    for before, after in edits:
        metadata = change(metadata, before + b"\n", after + b"\n")
    start = metadata.index(b"  selected:u64 = bit.and(events,available)\n")
    end = metadata.index(b"  branch any span(ru,rp,selected,data,rc,rf,retained) empty(rt)\n", start)
    require(metadata[start:end].count(b"\n") == 7, "epoll oneshot policy")
    metadata = change(metadata, metadata[start:end], ready + b"\n")
    return frame, files, metadata + notify, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_oneshot parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "event_edge", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
