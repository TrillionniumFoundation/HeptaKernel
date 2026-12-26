#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add ordinary hard links to the two-row RAM namespace."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_linkat as linkat
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from disk_init_file_pair import build_pair

SOURCE = ROOT / "src/disk_init_hardlinks.inc.hepta"
PINS = ("ad581178e4f6927caf49d3e2c4996db7eb6d9deaa0d5b34d748186f3b704a6ec",
        "10cc68a50e259183a834f413f1cd5bf027ce870246d80e5bccf6b1ee6c80ade7")
PARENT = ("761316d1a587e5580ccd88c00b5ae1b58dfa0cb835478b9344d0d0db047e0a48",
          "37d7cffa946202642eaef4d9f3915f7e6e88082f018e676b3bfaca0aaabdb3a1")


def augment(frame, files):
    extra = SOURCE.read_bytes()
    markers = (b"  h_cwd:u64 =", b"  h_nr_at:usize =", b"  branch empty permitted(",
               b"  ht_at:usize =", b"  branch hidden anonymous(", b"  hl_dual:bool =",
               b"  hl_scale:u64 =", b"  hd_first:u64 =", b"fn hardlink_layout(")
    # The scale appears in both the producer and the consumer. Select the
    # second occurrence as the beginning of the metadata patch.
    bounds = [0, *(extra.rindex(m) for m in markers), len(extra)]
    require(bounds == sorted(bounds), "invalid hard link fragment order")
    route, call, flags, source, target, publish, encode, links, detach, helpers = (
        extra[a:b] for a, b in zip(bounds, bounds[1:]))
    dispatch = b"  link_call:bool = compare.eq(n,link_syscall)\n"
    frame = change(frame, dispatch, route)
    files = change(files, dispatch, route)
    files = change(files, b"  branch link_call linkat(u,c,fd,second) memfd(u,c,fd,first,arg,seals)\n",
                   call)
    files = change(files, b"  options:u64 = bit.and(flags,low)\n", flags)
    files = change(files, b"  branch empty permitted(nu,nc,nf,ne) unsupported()\n", source)
    files = change(files, b'  ptr:u64 = call(tc,r10) {"function":"uc_frame_read_frame"}\n'
                   b'  bits:u64 = const() {"value":4294967295}\n  dir:u64 = bit.and(raw,bits)\n', target)
    files = change(files, b"  branch hidden anonymous(wu,wc,wf,wp,wn,wr,state,tag,linkable) unsupported()\n",
                   publish)
    begin = files.index(b"fn linkat_empty(")
    old_error = files.index(b"block unsupported()", begin)
    end = files.index(b"\nend\n", begin)
    require(old_error < end, "unexpected linkat error block")
    files = files[:old_error] + files[end + 1:]
    start = files.index(b"fn file_detach(")
    body = files.index(b"  row:usize =", start)
    end = files.index(b"\nend\n", body)
    old = files[body:end]
    renamed = old.replace(b"call(slot)", b"call(ds)").replace(b"wrap(slot,one)", b"wrap(ds,one)")
    renamed = renamed.replace(b"call(c,", b"call(dc,")
    files = files[:body] + detach + renamed + files[end:]
    for caller, name, a, b in (("vc", "distinct", "a", "b"), ("c", "distinct", "x", "y"),
                               ("c", "unique", "a", "b"), ("sc", "distinct", "a", "b")):
        old = f'  {name}:bool = compare.ne({a},{b})\n'.encode()
        new = f'  {name}:bool = call({caller},{a},{b}) '.encode() + b'{"function":"hardlink_layout"}\n'
        require(old in files, "lost two-inode check")
        files = files.replace(old, new, 1)

    def metadata(unit):
        unit = change(unit, b"  hidden:u64 = bit.or(a,b)\n  ret(hidden)\n",
                      b"  hidden:u64 = bit.or(a,b)\n" + encode)
        start = unit.index(b"  branch vl_flag unlinked(")
        stop = unit.index(b"block lookup(lu:mutbuf,lm:mutbuf,li:u64,la:usize)", start)
        return unit[:start] + links + unit[stop:]

    return metadata(frame), metadata(files) + helpers


def compose():
    pair = linkat.compose()
    require(tuple(map(digest, pair)) == PARENT, "changed linkat parent")
    return augment(*pair)


def build(compiler, disjoint, output):
    return build_pair(compiler, disjoint, output, "hardlinks", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
