#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read a queue message by position without removing it."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_msg_info as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_msg_copy.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "8c4c6c3529b878701af2c84fa663fd9b825451e9503af7214cc3a26e349df1f7")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "03a7bd3c98eee1347050e5bd450815c7cdef85b764df5bd0150a13cdf3a70615",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "1965b1333740723d4c87a3d7c2e7b49b60ed447e7308303e2974f3d91ab82cf0")


def augment(frame, files, metadata, processes, attrs):
    extra = SOURCE.read_bytes()
    split = b"fn msg_peek("
    require(extra.count(split) == 1, "msg_copy entry")
    previous = b"""  branch ry duplicate(rw,re) lookup(ru,rc,ri,rp,rn,rt,rw,re,rx)
block duplicate(dw:bool,de:bool)
  branch de invalid() copying(dw)
block copying(fast:bool)
  branch fast unsupported() invalid()
"""
    entries = change(attrs, previous, extra[:extra.index(split)])
    return frame, files, metadata, processes, entries + extra[extra.index(split):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed msg_info parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "msg_copy", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
