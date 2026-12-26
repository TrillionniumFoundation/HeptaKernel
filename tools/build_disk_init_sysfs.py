#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enumerate the filesystem type exported by the resident namespace."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_lockall as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_process_ops import build_quad

SOURCE = ROOT / "src/disk_init_sysfs.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "bca90360d4a50d6e7bbd52c4d0e26a20494ebe276ea61347654a8c7eecd5feb3")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "ce824913eeb66cbc0fecb50d9397aedb37a4626cf737e9fc350d41480244a339")


def augment(frame, files, metadata, attrs):
    statfs = (ROOT / "src/disk_init_statfs.inc.hepta").read_bytes()
    require(statfs.count(b'magic:u64 = const() {"value":1212892755}') == 1,
            "unexpected resident filesystem type")
    extra = SOURCE.read_bytes()
    start, impl = b"  branch lockall_request ", b"fn sysfs_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "sysfs fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_lockall,lockall_ops)\n", selector)
    attrs = change(attrs, b"""  branch lockall_request lockall(lat_c,lat_n,lat_o) family_test(lat_u,lat_c,lat_n,lat_o,lat_a)
""", delegate)
    return frame, files, metadata, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed lockall parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_quad(compiler, disjoint, output, "sysfs", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
