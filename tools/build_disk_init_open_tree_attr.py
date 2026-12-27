#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Support optional null mount attributes on open_tree_attr."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_open_tree as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_open_tree_attr.inc.hepta"
PINS = ("fe44ae00fe8d0b1724b5cf4c9a96c7f2ff9c54b05c5fa7931c190c2823b4a04f",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "80e82bc37cabf9153ba26533cb87edfeb4635bc090ed7fa92fd39296ea9acfe9",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("f3c3769f4ec113d39218320c6b7902f662cbc94d081391d5e28ab8fd32d9adfa",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "9d7db5cbd3418e3fea5be9fad3288511742c80077b0f177d15999d49f71840b2",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 4 and all(parts), "open_tree_attr fragments")
    claim, dispatch, clone, gate = parts
    metadata = change(metadata, b"  claim:bool = bool.or(ordinary_request,tree_call)", claim)
    metadata = change(metadata, b"  branch tree tree_open(u,c,arg) "
                      b"root_select(u,c,n,cmd,ram,take,root_selected,root_at)", dispatch)
    metadata = change(metadata, b'  to_clone:u64 = const() {"value":1}\n'
                      b"  to_copy:u64 = bit.and(to_flags,to_clone)\n"
                      b"  to_cloning:bool = compare.eq(to_copy,to_clone)", clone)
    metadata = change(metadata,
                      b"block root_allocate(ro_page:mutbuf,ro_ctx:mutbuf,ro_bits:u64,ro_path:bool)",
                      gate.rstrip())
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed open_tree parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "open_tree_attr", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
