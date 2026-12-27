#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mark one RAM file for FID events and deliver coalesced fanotify records."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_fanotify_init as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_fanotify_mark.inc.hepta"
PINS = ("5b105cf687b431f49f428e911940686a40efa0f228a9d686888ff059eef4a11e",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "462e3456d5f65945f858dac2489ae21470032b3dd0e47997e119e6ab1e927b31",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "1c9030ea29e2917437dcf15c8bcee4ab0bb20dacd542655eae99657c97e250a7",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("09c6a826cee3ea3ef8a94212f61e3160b29dcc502bd0779ddb6f7cd2a859d00f",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "90441d15354d7f03f8c36c974ab34a68e27d03ff2c6b9e5827ef3fb0a926689b",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "d1dad5a4b3367f5fbe2e2a7b996b6613ab8c0a6096b0fa754386d90b06f18b07",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    (marker, generation, check, publish, selector, dispatch, poll,
     read, mark) = SOURCE.read_bytes().split(b"\n\n")
    frame = change(frame, b"fn inotify_marker(", marker + b"\nfn inotify_marker(")
    frame = change(frame, b'  left:bool = call(tag) {"function":"inotify_marker"}', generation)
    frame = change(frame, b"  watching:bool = bool.and(regular,listener)\n"
                   b"  branch watching verify(tc,id,te,slot,marker,generation,tb) ignore()\n"
                   b"block verify(vc:mutbuf,vi:u64,ve:u64,vs:usize,vm:usize,vg:usize,vb:u64)", check)
    frame = change(frame, b"  branch send publish(vc,vs,vm,wd,ve,mask_at,once) ignore()", publish)
    old_marker = parent.SOURCE.read_bytes().split(b"\n\n")[-1]
    events = change(events, old_marker.rstrip(), marker)
    events = change(events, b"  active:bool = bool.or(a,b)\n  ret(active)\nend\nfn watch_change(",
                    selector)
    events = change(events, b"  branch allowed lookup(u,c,fd,watch,b,mask,deleting) invalid()", dispatch)
    events = change(events, b"  fallback:u64 = select(watch,queue,standard)", poll)
    events = change(events, b"  branch fan fan_io(nt_c,nt_n,nt_d) "
                    b"notify_queue(nt_u,nt_c,nt_n,nt_d,nt_i,nt_t,nt_a,nt_r)\n"
                    b"block fan_io(f_c:mutbuf,f_n:u64,f_d:u64)\n"
                    b'  f_read:u64 = const() {"value":0}\n'
                    b'  f_readv:u64 = const() {"value":19}\n'
                    b"  f_in:bool = compare.eq(f_n,f_read)\n"
                    b"  f_vector:bool = compare.eq(f_n,f_readv)\n"
                    b"  branch f_in fan_wait(f_c,f_d) fan_other(f_c,f_n,f_vector)", read)
    events = change(events, b"fn watch_change(", mark.rstrip() + b"\nfn watch_change(")
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed fanotify_init parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "fanotify_mark", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
