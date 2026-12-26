#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply memfd write seals before dispatching file writes."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_memfd_shrink as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_memfd_write.inc.hepta"
PINS = ("efcfa7173aad773e330b4d16536ca2899145d9320fef1c7a506a819d3c6d8679",
        "20e48efd43f1979f79750fdfeb92fec7632c66adf8d6bffe66ec5e7a1f1c2908",
        "79c9985144f8fbf085171f3028aec13cf2d6eb5634b57a0d7219d3989ae74d2d")
PARENT = ("4f1becd45be0c7f89db521dfe0e49d149e222a8cc29513dc5c2615c153304ad9",
          "08118aff22ac379f393ca4f109a8fefca0807c22263d1969612f3750f4be52a4",
          "93ea5195854e49c25758f7be911f78f6896ecb555ec2ff754a1507e93eea00e8")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  branch mf_handle ", b"  known:bool =", b"  supported:u64 = const()",
               b"  external:bool =", b"  one_tag:u64 =", b"fn seal_marker(", b"fn seal_guard(")
    cut = extra.index(b"fn seal_marker(")
    require(all(extra[:cut].count(m) == 1 for m in markers[:-2])
            and all(extra.count(m) == 1 for m in markers[-2:]), "write seal fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "write seal fragment order")
    route, dispatch, known, allowed, linkat, resize, shared, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    declaration = b"import metadata_route(u64,u64) -> (bool) effects()\n"
    frame = change(frame, declaration, declaration +
                   b"import seal_guard(mutbuf,mutbuf,mutbuf) -> (u64) effects(read,trap)\n")
    frame = change(frame, b"  branch claim own() previous(r,u,c,n)\n", route)
    frame = change(frame, b"  branch mf_handle memfd_apply(mf_r,mf_u,mf_c,mf_n) "
                   b"previous_lock_select(mf_r,mf_u,mf_c,mf_n,mf_p)\n", dispatch)
    attrs = change(attrs, b"exports(memfd_dispatch,metadata_route)\n",
                   b"exports(memfd_dispatch,metadata_route,seal_guard)\n")
    files = change(files, b"""  limit:u64 = const() {"value":4}
  known:bool = compare.le(cs,limit)
""", known)
    files = change(files, b"""  supported:u64 = const() {"value":3}
  one_bit:u64 = const() {"value":1}
  available:bool = compare.le(br,supported)
""", allowed)
    files = change(files, b"""  mem_a:u64 = const() {"value":1}
  mem_last:u64 = const() {"value":4}
  mem_present:bool = compare.ge(tagged,mem_a)
  mem_known:bool = compare.le(tagged,mem_last)
  external:bool = bool.and(mem_present,mem_known)
""", linkat)
    files = change(files, b"""  min:u64 = const() {"value":3}
  max:u64 = const() {"value":4}
  lower:bool = compare.ge(marker,min)
  upper:bool = compare.le(marker,max)
  protected:bool = bool.and(lower,upper)
""", resize)
    return frame, files + shared, attrs + shared + implementation


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed shrink seal parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "memfd-write", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
