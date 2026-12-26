#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Initialize nonblocking status on file creation and existing-file opens."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_file_status as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_nonblock_open.inc.hepta"
PINS = ("25c5c9f5e9f892e447ca58ed4ea5160945df45ac7f5a89d04ba62b1c4ba5db49",
        "e8e9aa2589e133b93985ee2b1e0f71400df4125d95dc01653cd09b10c4a2c6cb",
        "0026805d5d962fa35a7a54599241db59425c79cb61a08a701aa7a06c4b301e74")
PARENT = ("80ee1c3b14c651d445701888724adab0f1ec760053081a8d29328d2558dc2bfb",
          "93b14dec1c49d08c2c525cf1743e56cc66758eacd176592109a4277ea5b67b4d",
          "410203d2d39616d53d1191f3c3e36525b37f0dab7bd0efe1d157b8d9a52fe18d")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  support:u64 =", b"  tc_return:u64 =", b"  cn_return:u64 =",
               b"  branch vd notdir()", b"  branch allowed publish(", b"fn nb_opened(")
    require(all(extra.count(m) == 1 for m in markers), "nonblocking open fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "nonblocking open fragment order")
    route, subset, temporary, create, permission, publish, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"  wanted:bool = bool.or(regular_creation,temporary)\n", route)
    files = change(files, b'  support:u64 = const() {"value":4818883}\n', subset)
    files = change(files, b"  ret(tc_rc)\n", temporary)
    files = change(files, b"  ret(cn_result)\n", create)
    files = change(files, b"""  branch vd notdir() permission(vu,vc,vf,vn,bits)
block permission(mu:mutbuf,mc:mutbuf,mf:u64,mn:u64,mg:u64)
""", permission)
    files = change(files, b"""  branch allowed publish(mu,mc,mg) error(permit)
block publish(wu:mutbuf,wc:mutbuf,wg:u64)
  existing:u64 = const() {"value":2}
  result:u64 = call(wu,wc,wg,existing) {"function":"how_publish"}
  ret(result)
""", publish)
    return frame, files + implementation, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed file status parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "nonblock-open", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
