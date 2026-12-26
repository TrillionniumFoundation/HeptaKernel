#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply and query task memory policies on the single-node guest."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_page_locks as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_process_ops import build_quad

SOURCE = ROOT / "src/disk_init_mempolicy.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "2e833c0fe082978bf819097530826738adb78f2e96bb10c835d732871267f7d8")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "1f35fab0679b8626212dbed3e2f44e2a5282741bbe45b475129349659dd715f6")


def augment(frame, files, metadata, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  branch page_request ", b"fn mpol_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "mempolicy fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_locks,lock_pages)\n", selector)
    attrs = change(attrs, b"""  branch page_request page_lock(plt_c,plt_n,plt_a) family_test(plt_u,plt_c,plt_n,plt_o,plt_a)
""", delegate)
    return frame, files, metadata, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed page_locks parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_quad(compiler, disjoint, output, "mempolicy", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
