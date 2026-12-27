#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check access to the RAM root through dot components and retained descriptors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_components as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_root_access.inc.hepta"
PINS = ("4ccba0579489433636c4b83a5b3e7638ee2e29297d2099c8d09019013c113b0d",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "ed224369b43ac6f5c702f0ca2771433b92870dcc1b35727c62833e5c750ee968",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("09c6a826cee3ea3ef8a94212f61e3160b29dcc502bd0779ddb6f7cd2a859d00f",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "3bca773450973bd12508cd81d4dc198c862916a9bc4a90aefafb7ba3cd213359",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    at, direct, dispatch = SOURCE.read_bytes().split(b"\n\n")
    metadata = change(metadata, b"  sq_query:bool = bool.or(sq_at,sq_x)", at)
    metadata = change(metadata, b"  sq_direct:bool = bool.or(sq_stat_call,sq_link_call)", direct)
    metadata = change(metadata,
                      b"  branch hq_known stat_arguments(hq_u,hq_c,query_extended,hq_arg,hq_direct)"
                      b" tree_original(hq_u,hq_c,hq_n,hq_cmd,hq_ram,hq_take,hq_root_selected,"
                      b"hq_root_at,hq_tree,hq_arg)", dispatch.rstrip())
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_components parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "root_access", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
