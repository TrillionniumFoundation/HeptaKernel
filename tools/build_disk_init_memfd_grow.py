#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enforce F_SEAL_GROW on admitted RAM file mutations."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_memfd_write as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_memfd_grow.inc.hepta"
PINS = ("efcfa7173aad773e330b4d16536ca2899145d9320fef1c7a506a819d3c6d8679",
        "dfba5a0d41ccbc267598b07ee6cb4a67c62a974f74fdb414ef7368ff8ad3fab9",
        "3be0e5c62cfede96e4e54cd22b221600d5aae1df0a76471d68695492436b573f")
PARENT = ("9cffcf62826f0f3ce60ce1e2edc09c9cf43553be8cbde5f796aacd6305209eab",
          "dc7e43e1a093e1c7772071f29e3555e955d39febf7d81fa54968473cfe208533",
          "74d786959df223cc8d8b6c8808f1c1264f14df62b31c4ba79f7a215f84d7f78f")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  size_seals:u64 =", b"  branch valid size(", b"  shrink:u64 =",
               b"  grow_bit:u64 =", b"fn growth_size(")
    require(all(extra.count(m) == 1 for m in markers), "growth seal fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "growth seal fragment order")
    supported, bits, dispatch, resize, guard, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    former = b'  supported:u64 = const() {"value":27}\n'
    require(files.count(former) == 2, "unexpected marker or seal check")
    files = files.replace(former, supported)
    attrs = change(attrs, former, supported)
    files = change(files, b"""  shrink:u64 = const() {"value":2}
  bits_shrink:u64 = bit.and(mask,shrink)
  active:bool = compare.eq(bits_shrink,shrink)
""", bits)
    files = change(files, b"""  branch valid size(ic,ii,il,protected) error(corrupt)
block size(vc:mutbuf,vi:u64,vl:u64,vp:bool)
  branch vp sealed(vc,vi,vl) change(vc,vi,vl)
block sealed(sc:mutbuf,si:u64,sl:u64)
""", dispatch)
    files = change(files, b"  permitted:bool = compare.ge(sl,old)\n", resize)
    attrs = change(attrs,
                   b"  branch applicable classify(ir,iu,ic,inr,ifd,ix,ie,it,iv,limited) pass()\n",
                   guard)
    return frame, files, attrs + implementation


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed write seal parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "memfd-grow", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
