#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply MFD_NOEXEC_SEAL and F_SEAL_EXEC to anonymous RAM files."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_memfd_grow as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_memfd_exec.inc.hepta"
PINS = ("efcfa7173aad773e330b4d16536ca2899145d9320fef1c7a506a819d3c6d8679",
        "2c07c516b61d2336a7f8fe10b3e76e7fb10571afb205043ecb0f63125be8ba1b",
        "2ab74e7915e9dc609e617fab246fc4d9e5d9b6e96952bc6f9acc39c32665c93a")
PARENT = ("9cffcf62826f0f3ce60ce1e2edc09c9cf43553be8cbde5f796aacd6305209eab",
          "d17648c9100ff45793e5067bfabc137be7f7da3c9c434d06caa8513f38c74ece",
          "971e9e98975f3d31263e2e0c7be15444c74be88a4820c3322eac07c213de2448")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  mask:u64 =", b"  no_execute:u64 =", b"  basic:u64 =",
               b"  first_at:usize =", b"  branch supported permission(")
    require(all(extra.count(m) == 1 for m in markers), "execution seal fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "execution seal fragment order")
    supported, flags, mode, initial, addition, permission = (
        extra[a:b] for a, b in zip(points, points[1:]))
    former = b'  supported:u64 = const() {"value":31}\n'
    require(files.count(former) == 2, "unexpected marker or seal check")
    files = files.replace(former, supported)
    attrs = change(attrs, former, supported)
    files = change(files, b'  mask:u64 = const() {"value":19}\n', flags)
    files = change(files, b'  default_mode:u64 = const() {"value":33279}\n', mode)
    files = change(files, b"  seal:u64 = select(mutable,bit,allow)\n", initial)
    files = change(files, b"""  combined:u64 = bit.or(bm,br)
  next:u64 = int.add.wrap(combined,one_bit)
  branch available install(bc,ba,next) unsupported()
""", addition)
    files = change(files, b"  branch supported publish(cc,ci,cm) unsupported()\n", permission)
    return frame, files, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed growth seal parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "memfd-exec", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
