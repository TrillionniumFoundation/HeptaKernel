#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Publish an unnamed temporary file through linkat with AT_EMPTY_PATH."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_tmpfile as tmpfile
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from disk_init_file_pair import build_pair

SOURCE = ROOT / "src/disk_init_linkat.inc.hepta"
PINS = ("3c0a71c48d2bc1cd57a71ac1cdeb50b1ae813ed3c30071dcd47c11df6c975bb9",
        "18efc876584774d3e93a12cce8081ff62fdf9e0e36c4e42e90123dfc7938c836")
PARENT = ("53794cc0d707998fb52c274bc435735e4967a4fd848601cee0766afd78a41beb",
          "7ac995774df4711e6645e0db5e72270f5e9700f73fffa331830e613111cdab4e")


def augment(frame, files):
    extra = SOURCE.read_bytes()
    start = extra.index(b"  link_syscall:u64 =", 1)
    markers = (b"  tmp_excl:u64 =", b"  tmp_public_max:u64 =", b"  w_private:u64 =",
               b"  alive_a:u64 =", b"fn linkat_origin(")
    require(all(extra.count(m) == 1 for m in markers), "missing linkat fragments")
    bounds = [0, start, *(extra.index(m) for m in markers), len(extra)]
    require(bounds == sorted(bounds), "invalid linkat order")
    route, call, excl, seals, query, retire, helpers = (
        extra[a:b] for a, b in zip(bounds, bounds[1:]))
    frame = change(frame, b"  claim:bool = bool.or(request,make)\n", route)
    files = change(files, b"  branch seals control(c,fd,arg) flags(u,c,first,arg)\n", call)
    files = change(files, b"  tmp_stored:u64 = select(tmp_anonymous,tmp_mask,seal)\n", excl)
    files = change(files, b"  tmp_anon:bool = compare.eq(state,tmp_marker)\n", seals)
    files = change(files, b"tmp_marker(v_r,v_c,v_s,v_old,v_at,v_id)",
                   b"tmp_marker(v_r,v_c,v_s,v_old,v_at,v_id,v_fd)")
    files = change(files, b"w_at:usize,w_id:u64)", b"w_at:usize,w_id:u64,w_fd:u64)")
    files = change(files, b"  w_file:bool = compare.eq(w_tag,w_mask)\n", query)
    files = change(files, b"  first:u64 = select(retain_a,previous,none)\n"
                   b"  second:u64 = select(retain_b,other,none)\n", retire)
    return frame, files + helpers


def compose():
    pair = tmpfile.compose()
    require(tuple(map(digest, pair)) == PARENT, "changed O_TMPFILE parent")
    return augment(*pair)


def build(compiler, disjoint, output):
    return build_pair(compiler, disjoint, output, "linkat", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
