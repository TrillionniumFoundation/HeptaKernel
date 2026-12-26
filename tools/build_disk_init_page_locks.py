#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement mlock, mlock2 and munlock for the eager private user page."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_madvise as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_process_ops import build_quad

SOURCE = ROOT / "src/disk_init_page_locks.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "b650b2b72c6669588e9f942f03403e236141530dde3443eb0fc037915805b09d")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "679faec2279dee0ef8a0d52e018dd43f35198092ed034fd32f07269daa7c1af4")


def augment(frame, files, metadata, attrs):
    attrs = change(attrs, b'{"function":"resident_apply"}', b'{"function":"page_lock_sync"}')
    attrs = change(attrs, b'{"function":"advice_apply"}', b'{"function":"page_lock_advice"}')
    extra = SOURCE.read_bytes()
    start, impl = b"  branch advice_request ", b"fn page_lock_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "page_locks fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_advice,advice_ops)\n", selector)
    attrs = change(attrs, b"""  branch advice_request advise(adv_u,adv_c,adv_a) family_test(adv_u,adv_c,adv_n,adv_o,adv_a)
""", delegate)
    return frame, files, metadata, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed madvise parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_quad(compiler, disjoint, output, "page_locks", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
