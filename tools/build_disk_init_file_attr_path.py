#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend RAM file attribute lookups to regular pathnames."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_file_attr as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_file_attr_path.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "fb91a863f74c1c46bd3ec7cdc8eccc34513fad2715e5e7db83cc085bc0eacff3")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "03a7bd3c98eee1347050e5bd450815c7cdef85b764df5bd0150a13cdf3a70615",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "c1aea24b2c98fb3c05b78fb5ec4408d5800a31d9ee9c55397ae112875b411be5")


def augment(frame, files, metadata, processes, attrs):
    declaration, body = SOURCE.read_bytes().split(b"\n", 1)
    expected = b"import hardlink_lookup(mutbuf,mutbuf,u64,usize) -> (u64) effects(read,trap)"
    require(declaration == expected and processes.count(declaration + b"\n") == 1,
            "unexpected accounting import")
    anchor = b"import file_fd(mutbuf,u64) -> (u64) effects(read,trap)\n"
    attrs = change(attrs, anchor, anchor + declaration + b"\n")
    prior = b"  branch blank accept(fc,ff,fe) unsupported()\n"
    return frame, files, metadata, processes, change(attrs, prior, body)


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed file_attr parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "file_attr_path", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
