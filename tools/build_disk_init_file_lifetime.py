#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Detach regular RAM files while preserving open descriptions."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_file_rename as rename
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_file_lifetime.inc.hepta"


def change(data, old, new):
    require(data.count(old) == 1, f"ambiguous file lifetime anchor {old[:40]}")
    return data.replace(old, new)


def compose_file_lifetime():
    data = rename.compose_file_rename()
    require(digest(data) == "9ae0cd5cab72c16a756cf58a453e469075311263d3d868129f38e976b9fe15c0",
            "file rename source mismatch")
    extra = SOURCE.read_bytes()
    markers = [b"block file_replace(", b"fn detach_route(", b"block links("]
    require(all(extra.count(m) == 1 for m in markers), "lifetime fragments")
    first, second, third = [extra.index(m) for m in markers]
    require(0 < first < second < third, "fragment order")
    route, replace = extra[:first], extra[first:second]
    helpers, links = extra[second:third], extra[third:]
    data = change(data, b'{"function":"how_route"}', b'{"function":"detach_route"}')
    data = change(data, b"  branch dc_captured how_select(", b"  branch dc_captured detach_select(")
    data = change(data, b"block how_select(", route + b"block how_select(")
    data = change(data, b"file_replace(fa_c,fa_s,fa_d,fa_src,fa_dst)",
                  b"file_replace(fa_u,fa_c,fa_b,fa_n,fa_s,fa_d,fa_src,fa_dst)")
    a = data.index(b"block file_replace(")
    b = data.index(b"block file_ready(", a)
    require(b"\nend\n" not in data[a:b], "cross-function edit")
    data = data[:a] + replace + data[b:]
    # Both metadata paths patch the same imported inode's link count.
    for marker in (b"block patch(pu:mutbuf,pc:mutbuf,ps:u32,pp:usize,px:bool)\n",
                   b"block patch(pc:mutbuf)\n  stage_at:usize"):
        start, tail = marker.split(b"\n")
        data = change(data, marker, start + b'\n  detached:u64 = call(pc) '
                      b'{"function":"file_unlinked"}\n' + tail)
    for args in (b"pu,permissions,pp,px", b"stage,permissions,offset,extended"):
        data = change(data, b"call(" + args + b")", b"call(" + args + b",detached)")
    arg = b"(u:mutbuf,m:mutbuf,pos:usize,extended:bool)"
    for name in (b"fn file_patch_stat", b"block start"):
        data = change(data, name + arg, name + arg[:-1] + b",hidden:u64)")
    data = change(data, b"  branch imported lookup(u,m,id,mode_at) done()\n",
                  b"  branch imported links(u,m,id,mode_at,pos,hidden) done()\n" + links)
    return data + helpers


def compile_file_lifetime(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(rename.compile_file_rename(compiler)) ==
            "656c4f864e5e9784e9cfc1a4c180a24ea7bf19cb66b7e88ea5c8902f923fc46a",
            "file rename provider mismatch")
    return base.compile_bridge(compiler, compose_file_lifetime())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("file-lifetime", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
