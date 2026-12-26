#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Evaluate native futex vectors and requeue requests without queued peers."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_futex_words as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_futex_vector.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "c3df89d98909a71276d5f903e777e46bee9a5ef3d109bd3536bd0178b715a08d")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "c1479542a9bf5fd7a2fc3a984b6e393abb02eff727d61281a9cef05d4618aba6")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  fv_wait:u64 =", b"  fv_code:u64 =", b"fn futex_move(")
    require(all(extra.count(m) == 1 for m in markers), "futex vector fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "futex vector order")
    selector, handler, legacy, implementation = (
        extra[a:b] for a, b in zip(points, points[1:]))
    attrs = change(attrs, b"  claimed:bool = bool.or(legacy,modern)\n", selector)
    attrs = change(attrs, b"""  old:u64 = const() {"value":202}
  legacy:bool = compare.eq(n,old)
  branch legacy classic(u,ptr,second,third,fourth,fifth,sixth) modern(u,ptr,second,third,fourth,fifth,sixth,n)
""", handler)
    attrs = change(attrs, b'  rc:u64 = call(cu,cp,operation,arg,cf,cv,extra) {"function":"futex_legacy"}\n',
                   legacy)
    return frame, files, attrs + implementation


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed futex word parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "futex-vector", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
