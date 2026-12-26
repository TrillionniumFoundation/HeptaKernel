#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add per-open-description byte-range locking to the metadata profile."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_metadata_ops as metadata
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change

SOURCE = ROOT / "src/disk_init_ofd_locks.inc.hepta"
PINS = ("5960c54bc72fd4b2dd04d02db4b8ba94621cff1acf37635299a59077203a66d0",
        "fbe2721ab7149f8c0d62a390605a8044273a760da2069bb1a5b2503764cefa37",
        "f2ee2aae825da62cf04c0ce6ae54862750b28fad3427169408308ad813aa79b1")
PARENT = ("2e0e7da820bb2092cef8fdc8e03dcef7ba72c4b9a26a4daccccdd9e3113dc6e8",
          "e6dc49632f5154e8a66e1248f8563070cbff79b7063c16bfbf1c9e6c9985f7f7",
          "1cfb8b278a77addff1089b79380fdffac20f4d10a3afeb8d161a214c30e52953")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  ofd_first:usize =", b"fn ofd_command(", b"fn memfd_dispatch(")
    require(all(extra.count(m) == 1 for m in markers), "OFD fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "OFD fragment order")
    route, reset, shared, implementation = (extra[a:b] for a, b in zip(points, points[1:]))
    frame = change(frame, b"  request:bool = bool.and(control,seals)\n", route)
    release = b'  written:u32 = call(wc,at,wz) {"function":"uc_frame_write_word"}\n'
    files = change(files, release, release + reset)
    attrs = change(attrs, b"fn memfd_dispatch(", b"fn before_ofd(")
    return frame + shared, files, attrs + shared + implementation


def compose():
    units = metadata.compose()
    require(tuple(map(digest, units)) == PARENT, "changed metadata parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return metadata.build_triple(compiler, disjoint, output, "ofd-locks", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
