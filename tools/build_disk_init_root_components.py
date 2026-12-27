#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve stat metadata for dot and parent components of the RAM root."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_xattr as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_root_components.inc.hepta"
PINS = ("4ccba0579489433636c4b83a5b3e7638ee2e29297d2099c8d09019013c113b0d",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "f4fb19e51087703f94302b6198ee2acd4321e7696440fcef11d1c02904601dae",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("09c6a826cee3ea3ef8a94212f61e3160b29dcc502bd0779ddb6f7cd2a859d00f",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "3ecf3fedfeb1c2ce276133a496ce5698d41e7efbe826d8b96aefd7cb44fa07eb",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 7 and all(parts), "dot path metadata fragments")
    direct, base, pointer, scan, query, operands, dispatch = parts
    metadata = change(metadata,
                      b"  branch sq_query query_inode(sq_r,sq_u,sq_c,sq_mask) original(sq_r,sq_u,sq_c)\n"
                      b"block query_inode(qi_r:mutbuf,qi_u:mutbuf,qi_c:mutbuf,qi_mask:u64)", direct)
    metadata = change(metadata,
                      b"  branch qi_match query_name(qi_r,qi_u,qi_c) original(qi_r,qi_u,qi_c)\n"
                      b"block query_name(qn_r:mutbuf,qn_u:mutbuf,qn_c:mutbuf)\n"
                      b'  qn_si:usize = const() {"value":80}', base)
    metadata = change(metadata,
                      b"  branch qn_mapped query_byte(qn_r,qn_u,qn_c,qn_at) root_request_done()\n"
                      b"block query_byte(qb_r:mutbuf,qb_u:mutbuf,qb_c:mutbuf,qb_at:usize)", pointer)
    metadata = change(metadata,
                      b"  branch qb_empty root_request_done() original(qb_r,qb_u,qb_c)", scan)
    metadata = change(metadata,
                      b"  branch query_at stat_arguments(hq_u,hq_c,query_extended,hq_arg)"
                      b" tree_original(hq_u,hq_c,hq_n,hq_cmd,hq_ram,hq_take,hq_root_selected,"
                      b"hq_root_at,hq_tree,hq_arg)\n"
                      b"block stat_arguments(sa_u:mutbuf,sa_c:mutbuf,sa_x:bool,sa_name:u64)", query)
    metadata = change(metadata,
                      b"  sa_dst:u64 = select(sa_x,sa_fifth,sa_third)\n"
                      b"  sa_raw:u64 = select(sa_x,sa_third,sa_fourth)", operands)
    metadata = change(metadata,
                      b"  branch sa_reject error(sa_einval)"
                      b" stat_pointer(sa_u,sa_x,sa_name,sa_flags,sa_dst,sa_bad)", dispatch.rstrip())
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_xattr parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "root_components", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
