#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain Linux regular-file open flags through dup, F_SETFL and FIONBIO."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_memfd_exec as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_open_status.inc.hepta"
PINS = ("4e44a99a8f81bb9ea10db7baeded12b94f232a9099399bad3d98ab5015583712",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "c31d8cc4af1c20d2fcba6800d79cf5d28e22218be4942c92baca6b26cfe1eafb")
PARENT = ("9cffcf62826f0f3ce60ce1e2edc09c9cf43553be8cbde5f796aacd6305209eab",
          "cfde9e9537ac9e41aa78f64816b993d3d7c50063682b394dfd193f1661b4888f",
          "a69cd286c9f4fa0943b7dedfc582df74f7a0e264f1ebb73f4bc25d3b0c07126c")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  support:u64 =", b"  mask:u64 =", b"  bit:u64 = const(",
               b"  io_keep:u64 =", b"  unsupported:u64 =", b"  nb:u64 =")
    require(all(extra.count(m) == 1 for m in markers), "status flag fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "status flag order")
    route, allow, publish, valid, ioctl, reject, update = (
        extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"""  nb_mask:u64 = const() {"value":2048}
  nb_selected:u64 = bit.and(flags,nb_mask)
  nb_open:bool = compare.eq(nb_selected,nb_mask)
""", route)
    files = change(files, b'  support:u64 = const() {"value":4820931}\n', allow)
    files = change(files, b"""  mask:u64 = const() {"value":2048}
  bit:u64 = bit.and(flags,mask)
  active:bool = compare.eq(bit,mask)
""", publish)
    attrs = change(attrs, b"""  bit:u64 = const() {"value":2048}
  visible:u64 = bit.and(status,bit)
  good:bool = compare.eq(status,visible)
""", valid)
    attrs = change(attrs, b"  jump store(ic,ia,nonblocking)\n", ioctl)
    attrs = change(attrs, b'  unsupported:u64 = const() {"value":278528}\n', reject)
    attrs = change(attrs, b"""  nb:u64 = const() {"value":2048}
  canonical:u64 = bit.and(fr,append)
  extra:u64 = bit.and(fr,nb)
""", update)
    return frame, files, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed execution seal parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "open-status", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
