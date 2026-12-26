#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the xattr profile with descriptor-relative x86-64 calls."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_xattr as xattr
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from disk_init_file_pair import build_pair

SOURCE = ROOT / "src/disk_init_xattrat.inc.hepta"
PINS = ("1e541234921d5d7ddf859d049062b55f962e7bceae84c2379ad4d42e4d16d1d1",
        "891d93797055bdd209215e8876ef93018509cfee018ed1b5ad99e851502f61d5")
PARENT = ("deb1b3b94edb9675addae14f4b387b32174627c67668d1e38efe7144522f3f37",
          "2f66c30f105829513da914c6ee95ddc6738feadddedda969e95daa92bfd13021")


def augment(frame, files):
    extra = SOURCE.read_bytes()
    marker = b"fn memfd_dispatch("
    require(extra.count(marker) == 1, "xattrat dispatcher")
    route, impl = extra.split(marker)
    frame = change(frame, b"  claim:bool = bool.or(metadata_request,prior_call)\n",
                   b"  attrs:bool = call(n) {\"function\":\"xattrat_route\"}\n"
                   b"  before:bool = bool.or(metadata_request,prior_call)\n"
                   b"  claim:bool = bool.or(attrs,before)\n")
    files = change(files, marker, b"fn before_xattrat(")
    return frame + route, files + route + marker + impl


def compose():
    pair = xattr.compose()
    require(tuple(map(digest, pair)) == PARENT, "changed xattr parent")
    return augment(*pair)


def build(compiler, disjoint, output):
    return build_pair(compiler, disjoint, output, "xattrat", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
