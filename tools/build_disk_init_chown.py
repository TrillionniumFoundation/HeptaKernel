#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve Linux ownership requests against the unprivileged RAM namespace."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_identity_controls as parent
from build_disk_init_metadata_route import definition
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_chown.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "fb25fac31853bfa02a5a35a20d2a6f041ce14a393c3b6ecb530688206d098ebd")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "f434ff2fb205871edd015e805acc5f73b4099701f95bd93511b5aaa8d674f953")


def augment(frame, files, attrs):
    # hardlink_lookup reports EPERM for a resolved directory, including root.
    require(digest(definition(files, b"hardlink_lookup")) ==
            "ffb7b4ac935a865155348b177d98bb0e2fc43bf7f234f078c17a6a4f29d429b5",
            "changed directory sentinel")
    extra = SOURCE.read_bytes()
    start, impl = b"  branch identity_request ", b"fn chown_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "chown fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_ids,identity_ops)\n", selector)
    attrs = change(attrs, b"""  branch identity_request identities(dc,dn,id_option) cap_test(du,dc,dn)
""", delegate)
    return frame, files, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed identity_controls parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "chown", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
