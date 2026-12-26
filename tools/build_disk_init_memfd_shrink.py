#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enforce F_SEAL_SHRINK when resizing an anonymous file descriptor."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_metadata_route as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_memfd_shrink.inc.hepta"
PINS = ("d595db5199808ab5b0945880f84fc774da3c8293983c27c7304bd418a66e211d",
        "a960e26f5e7b1e2e2b008310d171e4630a37830f1589fa2e433fed3009e6da11",
        "312ad6c15579309fe843e9bc24e55ede695015fa12ce99c8c65a5635ca1d87a0")
PARENT = ("2b03bbf929e8a38365e26520f76fe9949384e1efa2451fe18830481aae1561bc",
          "97539702fb39676428161e3fd24e899cec54a82fc5d6a32d1c00b4f69c6b14bb",
          "93ea5195854e49c25758f7be911f78f6896ecb555ec2ff754a1507e93eea00e8")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  trs_fd:u64 =", b"  branch nonnegative classify(", b"  limit:u64 =",
               b"  seal_bit:u64 =", b"  mem_last:u64 =", b"fn fd_resize(")
    require(all(extra.count(m) == 1 for m in markers), "shrink seal fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "shrink seal fragment order")
    route, dispatch, choose, limit, install, linkat, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"""  truncate:u64 = const() {"value":76}
  selected:bool = compare.eq(n,truncate)
""", route)
    frame = change(frame, b"  trs_hit:bool = compare.eq(trs_n,trs_nr)\n", dispatch)
    files = change(files, b"  branch nonnegative name(u,c,ptr,length) invalid()\n", choose)
    files = change(files, b"""  limit:u64 = const() {"value":2}
  known:bool = compare.le(cs,limit)
""", limit)
    files = change(files, b"""  allowed:bool = compare.eq(sm,none)
  branch allowed admit(sc,sa,sr) denied()
block admit(bc:mutbuf,ba:usize,br:u64)
  only:u64 = const() {"value":1}
  available:bool = compare.le(br,only)
  next:u64 = int.add.wrap(br,only)
""", install)
    files = change(files, b"""  mem_b:u64 = const() {"value":2}
  unsealed:bool = compare.eq(tagged,mem_a)
  sealed:bool = compare.eq(tagged,mem_b)
  external:bool = bool.or(unsealed,sealed)
""", linkat)
    return frame, files + implementation, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed metadata route parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "memfd-shrink", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
