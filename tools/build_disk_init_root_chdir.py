#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve chdir and fchdir within the root-only working directory model."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_directory_ops as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_root_chdir.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "701fae3c70eb8374bd2574490d5a5179794c0ad8f76f6d62bdb4d9efdc5e2005",
        "3f20765d9fa74bd39769821dde9db52265d5a00d29fe0a0c3deaa3b341e892f6",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "fc62c9c73de84c690f9cd8a080c80969f2442a557b41b84b0cdb94eb62397e12")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "1c8454d261cb8dd8bd01c8008a571030eaef5d7d9660cbf7d29e156b84c27ad7",
          "6f66c78c5a946591db0f30899920db00052989e705484e6323e892a357e33c46",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "9c779754478256b7816dfe47090f23cda0de582f352951c5264f5032bd7f7a12")


def augment(frame, files, metadata, processes, attrs, events, directories):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 4 and all(parts), "root chdir fragments")
    claim, dispatch, selected, walk = parts
    directories = change(directories, b"  selected:bool = bool.or(old,new)", claim)
    directories = change(directories,
                         b'  inode:u64 = call(c,fd) {"function":"process_file_inode"}', dispatch)
    directories = change(directories, b"  branch live classify(u,c,n,fd,inode) done(inode)",
                         b"  branch live classify(ou,oc,on,od,inode) done(inode)")
    directories = change(directories, b"  branch directory prepare(ku,kc,kn,kd) done(enotdir)",
                         selected)
    helpers = [b"fn " + body for body in files.split(b"fn ")[1:]
               if body.startswith((b"dir_lookup(", b"dir_compare("))]
    require(len(helpers) == 2, "directory lookup helpers")
    return frame, files, metadata, processes, attrs, events, directories + walk + b"".join(helpers)


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed directory_ops parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "root_chdir", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
