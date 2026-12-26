#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement bounded user extended attributes on the RAM file profile."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_utimes as utimes
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from disk_init_file_pair import build_pair

SOURCE = ROOT / "src/disk_init_xattr.inc.hepta"
PINS = ("49f66b567bfc16f9431342e8d9eb87a11db7d225bc2c371077e5bcf3e30d648c",
        "ee3039f471cadbfd31e39f59a4a0c8a192ccce8080a1a310580c258d695dfe8d")
PARENT = ("3df889b8e0764b0d658e59d171c948f003010daaea3c2a587777297aa5ae6fe3",
          "2baf04f2de95b9397319c93f8954dad8978533f6d637085f0137c127c09fe29e")


def augment(frame, files):
    extra = SOURCE.read_bytes()
    markers = (b"  xattr_first:usize =", b"fn xattr_route(", b"fn memfd_dispatch(")
    require(all(extra.count(m) == 1 for m in markers), "xattr fragments")
    bounds = [0, *(extra.index(m) for m in markers), len(extra)]
    require(bounds == sorted(bounds), "xattr fragment order")
    route, reset, shared, impl = (extra[a:b] for a, b in zip(bounds, bounds[1:]))
    frame = change(frame, b"  claim:bool = bool.or(time_request,others)\n", route)
    files = change(files, b"fn memfd_dispatch(", b"fn before_xattr(")
    anchor = b'  reset_timestamps:u64 = call(c,reset_time,reset_size) {"function":"dir_clear"}\n'
    files = change(files, anchor, anchor + reset)
    return frame + shared, files + shared + impl


def compose():
    pair = utimes.compose()
    require(tuple(map(digest, pair)) == PARENT, "changed utimes parent")
    return augment(*pair)


def build(compiler, disjoint, output):
    return build_pair(compiler, disjoint, output, "xattr", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
