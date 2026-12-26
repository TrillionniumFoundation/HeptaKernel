#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add fcntl owner, signal number and write lifetime hint operations."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_posix_locks as locks
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_fcntl_owner.inc.hepta"
PINS = ("df5b92ded51c12061d194ab70c8c6aa46608e7f7a32c768b8b407ab1e2b8bdbe",
        "eef80d225d3d7a3a0def58101c1259931394b1adf23c81687ad78aedd423d841",
        "8ff6ac02ccd19c831dc304c9ec788b1900c8e89391ec2bb139fcf2fae500414a")
PARENT = ("90896675b4127c54cd3ee97a9ec8911b7114f33c4eaf82cfecdf488b44789567",
          "4767a837c949de0400931f088865c6652125893659463b127b277e2c34ddf0e5",
          "a560aaa57672d163850c906bb5d9f6c16c3b5abff08aded4281e7ad34b1e41ba")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  info:bool =", b"  owner_begin:usize =", b"  hint_left:usize =",
               b"fn owner_command(", b"fn owner_apply(")
    require(all(extra.count(m) == 1 for m in markers), "fcntl fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "fcntl fragment order")
    choose, dispatch, release, reset, shared, handlers = (
        extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"  yes:bool = bool.or(ofd,query)\n", choose)
    attrs = change(attrs, b"  yes:bool = bool.or(ofd,query)\n", choose)
    attrs = change(attrs, b"  branch live address(lu,lc,lk,fd,inode) error(inode)\n", dispatch)
    clear = b'  ofd_cleared:u64 = call(wc,ofd_records,ofd_span) {"function":"dir_clear"}\n'
    files = change(files, clear, clear + release)
    fresh = b'  reset_xattrs:u64 = call(c,xattr_base,xattr_extent) {"function":"dir_clear"}\n'
    files = change(files, fresh, fresh + reset)
    return frame + shared, files, attrs + shared + handlers


def compose():
    units = locks.compose()
    require(tuple(map(digest, units)) == PARENT, "changed process lock parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "fcntl-owner", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
