#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Share O_NONBLOCK via fcntl and FIONBIO with the mutable-file profile."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_fcntl_owner as owner
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_file_status.inc.hepta"
PINS = ("7a838af7e97a15411cefa3b09df0fa3402bc00261e48ff3652a31ea60df6d27d",
        "986e4d01e558513e3c1045ace77db551dd5e0f246bb961c3cb381e3ac41e4c27",
        "0026805d5d962fa35a7a54599241db59425c79cb61a08a701aa7a06c4b301e74")
PARENT = ("eb00a553466ac567e9ee7b604cf15ec2d5cc95ee1acab19e801cf5d1889aaee6",
          "0efd611a37b7e4d36df78358c908499095fded413f8dc13902963b687763cf5e",
          "c2f8104ccc479d91b8ca80cd5b55b03c4f4b09b6a4dfda69b46a796f4847d04f")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  status_entry:bool =", b"  io_get:bool =", b"  nb_origin:usize =",
               b"fn status_request(", b"fn status_apply(")
    require(all(extra.count(m) == 1 for m in markers), "status fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "status fragment order")
    route, dispatch, handler, reset, shared, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"  request:bool = bool.and(control,owned)\n", route)
    attrs = change(attrs, b"  take:bool = bool.and(control,lock)\n", dispatch)
    attrs = change(attrs, b"  branch live choose(lu,lc,lk,fd,inode,info) error(inode)\n", handler)
    clear = b'  owner_clear:u64 = call(wc,owner_at,owner_width) {"function":"dir_clear"}\n'
    files = change(files, clear, clear + reset)
    return frame + shared, files, attrs + shared + implementation


def compose():
    units = owner.compose()
    require(tuple(map(digest, units)) == PARENT, "changed fcntl owner parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "file-status", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
