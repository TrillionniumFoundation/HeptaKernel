#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve relative file names through an open RAM root descriptor."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_stat_at as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_root_lookup.inc.hepta"
PINS = ("c139514c7083abf5919145a22f12ab69ba9aa8644db09f2fc7dcf05d84ab16bf",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "297417f583a464dec3f9ee755a2c8b147a8c981a9fec8c826b6fe16dbfe2360b",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("1d1c541305a053d75fc84c58a518f03560884395edd0a7983f57723db78d3b6f",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "3ecf3fedfeb1c2ce276133a496ce5698d41e7efbe826d8b96aefd7cb44fa07eb",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 8 and all(parts), "root lookup fragments")
    begin, end, deny, head, descriptor, inode, report, helpers = parts
    frame = change(frame, b'  link_action:u64 = call(dr,du,dc) {"function":"follow_plan"}', begin)
    frame = change(frame, b'  restored:u64 = call(dc,installed) {"function":"follow_alias"}', end)
    frame = change(frame, b'  tree_denied:bool = call(tree_r,tc) {"function":"tree_guard"}', deny)
    frame = change(frame,
                   b"fn tree_guard(r:mutbuf,c:mutbuf) -> (bool) effects(read,trap) entry(start)\n"
                   b"block start(r:mutbuf,c:mutbuf)", head)
    frame = change(frame, b"  branch bounded object(r,c,fd) pass()\n"
                   b"block object(oraw:mutbuf,oc:mutbuf,od:u64)", descriptor)
    frame = change(frame, b"  branch live inode(oraw,oc,ofd) pass()\n"
                   b"block inode(iraw:mutbuf,ic:mutbuf,io:u64)", inode)
    frame = change(frame, b"  branch reference check(iraw) pass()", report)
    frame = frame.rstrip() + b"\n" + helpers
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_stat_at parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "root_lookup", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
