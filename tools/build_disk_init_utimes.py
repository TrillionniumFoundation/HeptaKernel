#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply explicit access and modification times to RAM file inodes."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_hardlinks as links
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from disk_init_file_pair import build_pair

SOURCE = ROOT / "src/disk_init_utimes.inc.hepta"
PINS = ("26654b3e38525fd2a3d5cc83f1195e3c212fbe13d1674fff67021914408fa9ff",
        "c1316deb4f937599897280eb8db677bf50fa44ece1e0e1174ccf51d7b3dd454b")
PARENT = ("cab50708328dc6361a1e09363ecb943a9eec6d0f6bda2add312ce2896db8d0ab",
          "cf889de81ef5fce85d77c3e6a9eea8511ae4a0e00646e7f4503ca85115849801")


def augment(frame, files):
    extra = SOURCE.read_bytes()
    markers = (b"  reset_left:usize =", b"  time_start:usize =", b"  branch imported timestamps(",
               b"fn utimes_route(", b"fn utimes_request(")
    require(all(extra.count(m) == 1 for m in markers), "utimes fragments")
    bounds = [0, extra.rindex(b"  time_request:bool ="), *(extra.index(m) for m in markers), len(extra)]
    require(bounds == sorted(bounds), "utimes fragment order")
    route, call, reset, borrow, stamp, shared, helpers = (
        extra[a:b] for a, b in zip(bounds, bounds[1:]))
    frame = change(frame, b"  claim:bool = bool.or(memory_call,link_call)\n", route)
    files = change(files, b"  branch link_call linkat(u,c,h_fd,h_path) memfd(u,c,fd,first,arg,seals)\n",
                   call)
    initialized = b'  permissions:u32 = call(c,field,mode) {"function":"uc_frame_write_word"}\n'
    files = change(files, initialized, initialized + reset)

    def metadata(unit):
        # The staged and direct paths both borrow just the two timestamp
        # records, independently of the permission words and user data.
        anchor = b"  permissions:mutbuf = borrow.mut_range(pc,perms_at,perms_size)\n"
        unit = change(unit, anchor, anchor + borrow)
        unit = change(unit, b'detached) {"function":"file_patch_stat"}\n',
                      b'detached,times) {"function":"file_patch_stat"}\n  _ = loan.end(times)\n')
        for prefix in (b"fn file_patch_stat", b"block start"):
            args = prefix + b"(u:mutbuf,m:mutbuf,pos:usize,extended:bool,hidden:u64"
            unit = change(unit, args + b")", args + b",times:mutbuf)")
        unit = change(unit, b"  branch imported links(u,m,id,mode_at,pos,hidden) done()\n", stamp)
        return unit + shared

    return metadata(frame), metadata(files) + helpers


def compose():
    pair = links.compose()
    require(tuple(map(digest, pair)) == PARENT, "changed hard link parent")
    return augment(*pair)


def build(compiler, disjoint, output):
    return build_pair(compiler, disjoint, output, "utimes", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
