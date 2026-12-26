#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a policy to the single data mapping independently from the task policy."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_mempolicy as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_process_ops import build_quad

SOURCE = ROOT / "src/disk_init_mbind.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "941cfc0a51d4c0b1f77eb568427992ef06102af0e8a533cdf22305a5fca226ac")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "9b7b31dcc3f1f4ac030b8a4d9243433566c2711ac4358482cf4f98e8d0c7955f")


def augment(frame, files, metadata, attrs):
    attrs = change(attrs, b'call(qu,qa,qp,qn,qv,addr,flags) {"function":"mpol_get"}',
                   b'call(qu,qc,qa,qp,qn,qv,addr,flags) {"function":"mbind_get"}')
    extra = SOURCE.read_bytes()
    start, impl = b"  branch mpol_request ", b"fn mbind_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "mbind fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_mpol,mpol_ops)\n", selector)
    attrs = change(attrs, b"""  branch mpol_request mpol(mpt_u,mpt_c,mpt_n,mpt_a) family_test(mpt_u,mpt_c,mpt_n,mpt_o,mpt_a)
""", delegate)
    return frame, files, metadata, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed mempolicy parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_quad(compiler, disjoint, output, "mbind", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
