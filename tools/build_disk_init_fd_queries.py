#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement descriptor identity and named-file creation queries."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_nonblock_open as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_fd_queries.inc.hepta"
PINS = ("6c598cf44d7536a5bf10fddb85b66cd1dc7788b513083a368be7f9c34f0fb455",
        "97938a5e6e0ac1fad895c70eae48660d209e374bb74a112d1707e71b8f240ea1",
        "cc0ee21e5cfea050d32c82f39613499f3bf2fd9a35da2e6cd813f9af50969929")
PARENT = ("efa86022961f1ada5c6963e277914123ed87fd57d9588e65c42ab00eafd90364",
          "fc1234202d6a8443f1e7792bf27ab164216705d61bdc1775690ddf9b9cb76024",
          "410203d2d39616d53d1191f3c3e36525b37f0dab7bd0efe1d157b8d9a52fe18d")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  fd_query:bool =", b"  created_object:u64 =", b"  created_clear_at:usize =",
               b"fn fd_query_command(", b"fn query_object(", b"fn fd_query(")
    require(all(extra.count(m) == 1 for m in markers), "descriptor query fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "descriptor query fragment order")
    route, dispatch, opened, retired, selector, lookup, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    command = b"  yes:bool = bool.or(io,flags)\n"
    frame = change(frame, command, route)
    attrs = change(attrs, command, route)
    attrs = change(attrs,
                   b'  status_result:u64 = call(bu,bc,bk,bf,bi) {"function":"status_apply"}\n',
                   dispatch)
    commit = b'  written:u64 = call(wc,ws,wm) {"function":"create_commit"}\n'
    clear = b'  nb_retired:u32 = call(wc,nb_at,wz) {"function":"uc_frame_write_word"}\n'
    files = change(files, commit, commit + opened)
    files = change(files, clear, clear + retired)
    return frame + selector, files + lookup, attrs + selector + lookup + implementation


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed nonblocking open parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "fd-queries", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
