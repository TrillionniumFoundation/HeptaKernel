#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Handle file synchronization and cache advice on resident RAM files."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_fd_queries as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_ram_advice.inc.hepta"
PINS = ("5490dad1f42d47faf49dc59a65730701275a8ef5bcd21514c57e976d5f2627a8",
        "97938a5e6e0ac1fad895c70eae48660d209e374bb74a112d1707e71b8f240ea1",
        "19099155560cc3c7150062feff0fd043af3dfabed5463d526836736d90a5bfe8")
PARENT = ("6d1d883a5690ef93f09f1d07f858f4c8e1feb143208baf56145d065e4742e276",
          "97539702fb39676428161e3fd24e899cec54a82fc5d6a32d1c00b4f69c6b14bb",
          "444fa44a84668a3d50d8a6dfefbceb48cf1b15e6a98588632b9448063068e6ff")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  ram:bool =", b"block lookup(", b"  branch live ram_gate(",
               b"fn ram_file_call(", b"fn ram_file_apply(")
    require(all(extra.count(m) == 1 for m in markers), "RAM operation fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "RAM operation fragment order")
    route, dispatch, lookup, gate, selector, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"  claim:bool = bool.or(attrs,before)\n", route)
    attrs = change(attrs, b"""  take:bool = bool.or(status_entry,fcntl_owned)
  branch take lookup(u,c,cmd) delegate(u,c,n)
""", dispatch)
    attrs = change(attrs, b"block lookup(lu:mutbuf,lc:mutbuf,lk:u64)\n", lookup)
    attrs = change(attrs,
                   b"  branch live status_gate(lu,lc,lk,fd,inode,info,io_get) error(inode)\n",
                   gate)
    return frame + selector, files, attrs + selector + implementation


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed descriptor query parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "ram-advice", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
