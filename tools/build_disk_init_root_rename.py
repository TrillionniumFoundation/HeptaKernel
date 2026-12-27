#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve both directory operands of renameat and renameat2."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_mutations as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_root_rename.inc.hepta"
PINS = ("d36e4848a3452e5acbd51f02f57658220ebbe436ee934ebfd1fedc573eacdf11",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "297417f583a464dec3f9ee755a2c8b147a8c981a9fec8c826b6fe16dbfe2360b",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("029d04fa9b9d25e8ae0f34ccabe46f1f0fea436bb14f08df2e37254299e9d529",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "3ecf3fedfeb1c2ce276133a496ce5698d41e7efbe826d8b96aefd7cb44fa07eb",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 10 and all(parts), "paired directory lookup fragments")
    begin, end, inspect, head, args, select, pointer, bind, tail, restore = parts
    frame = change(frame, b'  rooted:u64 = call(dr,du,dc) {"function":"root_lookup_begin"}', begin)
    frame = change(frame, b'  rebound:u64 = call(dr,dc,rooted) {"function":"root_lookup_end"}', end)
    gate = b"block start(r:mutbuf,c:mutbuf,inspect:bool)\n" b'  rdi:usize = const() {"value":72}'
    frame = change(frame, gate, gate + b"\n" + inspect)
    frame = change(frame,
                   b"fn root_lookup_begin(r:mutbuf,u:mutbuf,c:mutbuf) -> (u64)"
                   b" effects(read,write,trap) entry(start)\nblock start(r:mutbuf,u:mutbuf,c:mutbuf)",
                   head)
    frame = change(frame, b"  branch ready select_at(r,u,c) skip()\n"
                   b"block select_at(sr:mutbuf,su:mutbuf,sc:mutbuf)", args)
    frame = change(frame, b"  accepted:bool = bool.or(lookup,directory)\n"
                   b"  branch accepted check(sr,su,sc) skip()\n"
                   b"block check(cr:mutbuf,cu:mutbuf,cc:mutbuf)\n"
                   b'  inspect:bool = const() {"value":true}\n'
                   b'  root:bool = call(cr,cc,inspect) {"function":"tree_guard"}\n'
                   b'  si:usize = const() {"value":80}', select)
    frame = change(frame, b"  branch valid prefix(cr,cu,at) skip()\n"
                   b"block prefix(pr:mutbuf,pu:mutbuf,pi:usize)", pointer)
    frame = change(frame, b"  branch relative bind(pr) skip()\nblock bind(br:mutbuf)\n"
                   b'  di:usize = const() {"value":72}', bind)
    frame = change(frame,
                   b"fn root_lookup_end(r:mutbuf,c:mutbuf,fd:u64) -> (u64)"
                   b" effects(write,trap) entry(start)\nblock start(r:mutbuf,c:mutbuf,fd:u64)", tail)
    frame = change(frame, b"  branch changed restore(r,c,fd) done(fd)\n"
                   b"block restore(rr:mutbuf,rc:mutbuf,rd:u64)\n"
                   b'  di:usize = const() {"value":72}\n'
                   b'  saved:usize = const() {"value":79160}', restore.rstrip())
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_mutations parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "root_rename", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
