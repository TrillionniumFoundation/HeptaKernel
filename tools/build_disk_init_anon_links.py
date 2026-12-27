#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose anonymous kernel descriptor targets through process links."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_proc_links as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_anon_links.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "701fae3c70eb8374bd2574490d5a5179794c0ad8f76f6d62bdb4d9efdc5e2005",
        "3f20765d9fa74bd39769821dde9db52265d5a00d29fe0a0c3deaa3b341e892f6",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "b9d273804d58dd8923165f1ef30075a99ccdac5d317943e5c454650db86b6b3c")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "1c8454d261cb8dd8bd01c8008a571030eaef5d7d9660cbf7d29e156b84c27ad7",
          "6f66c78c5a946591db0f30899920db00052989e705484e6323e892a357e33c46",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "de3c2850087827c1eff72cd344b6f7c0c27063bb6f8746e1b73240571cc2ba5b")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "anonymous link fragments")
    classify, emit, routines = parts
    directories = change(directories, b"  branch directory done(zero) evaluate(mc,mi,normal)",
                         classify)
    directories = change(directories,
                         b'  written:u64 = call(eu,ec,er,eo,en) {"function":"proc_link_emit"}',
                         emit)
    markers = [b"fn " + body for body in events.split(b"fn ")[1:]
               if body.startswith(b"inotify_marker(")]
    require(len(markers) == 1, "inotify marker")
    return frame, files, metadata, processes, attrs, events, directories + markers[0] + routines


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed proc_links parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "anon_links", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
