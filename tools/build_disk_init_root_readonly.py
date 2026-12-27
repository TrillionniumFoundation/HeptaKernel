#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Open and inspect the RAM root through read-only path components."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_access as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_root_readonly.inc.hepta"
PINS = ("4ccba0579489433636c4b83a5b3e7638ee2e29297d2099c8d09019013c113b0d",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "462e3456d5f65945f858dac2489ae21470032b3dd0e47997e119e6ab1e927b31",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("09c6a826cee3ea3ef8a94212f61e3160b29dcc502bd0779ddb6f7cd2a859d00f",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "46d462bb056d3caf7f6aae8904bdc3962c7a792888f6e38a65e80fabcac647eb",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    select, scan, store, status = SOURCE.read_bytes().split(b"\n\n")
    metadata = change(metadata, b"  ra_plain:bool = compare.eq(ra_required,ra_directory)", select)
    metadata = change(metadata, b"  branch rp_root root_request_done() original(rp_r,rp_u,rp_c)", scan)
    metadata = change(metadata, b"  rw_value:u64 = select(rw_tree,rw_status,rw_zero)", store)
    metadata = change(metadata, b"  root_status:u64 = select(path_only,path_type,all_flags)",
                      status.rstrip())
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_access parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "root_readonly", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
