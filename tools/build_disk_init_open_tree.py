#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Open a non-cloning O_PATH reference to the RAM root."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_link_mutations as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_open_tree.inc.hepta"
PINS = ("fe44ae00fe8d0b1724b5cf4c9a96c7f2ff9c54b05c5fa7931c190c2823b4a04f",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "68bde99497d6e3968d46380c4cb0e2eca0c3499d10c5a74fc1d269b005c5b8c2",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("3e39fe778c63af85c5e5d8364679676563a33c29e1c23194cf65379f05f0234f",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "7a1197d8a9680c7d06f489ac482c1a1c2bbd4a610279a9191ca10474dde4b39e",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 5 and all(parts), "open_tree fragments")
    claim, capture, report, guard, helpers = parts
    metadata = change(metadata, b"  claim:bool = bool.or(before_event_create,event_claim)", claim)
    start = metadata.index(b"  root_selected:bool = bool.or(root_plain,root_at)")
    end = metadata.index(b"\nblock before_root(", start)
    metadata = change(metadata, metadata[start:end], capture)
    metadata = change(metadata, b"  result:u64 = select(directory,all_flags,earlier_result)", report)
    frame = change(frame, b"  branch ready modes(r,u,c) pass()", guard)
    return frame + helpers, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed link_mutations parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "open_tree", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
