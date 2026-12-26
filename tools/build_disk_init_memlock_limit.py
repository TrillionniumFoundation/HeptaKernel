#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enforce getrlimit, setrlimit and prlimit64 for the guest memory lock budget."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_kcmp as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_process_ops import build_quad

SOURCE = ROOT / "src/disk_init_memlock_limit.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "4b41e33fd1afe0333061b25b1e3bdeb0b738f2b9c98607956b5203239c9771ff")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "ca0fcb4eae95bb7530f4696318a8b7fde9c6dcd2622405b656ab2aae16d7985c")


def augment(frame, files, metadata, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  branch kcmp_request ", b"fn memlimit_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "memlock_limit fragments")
    guard = b"block authorize(azc:mutbuf"
    require(extra.count(guard) == 1 and extra.index(guard) < extra.index(start), "lock quota guard")
    selector = extra[:extra.index(guard)]
    attrs = change(attrs, b"  branch known range(c,addr,length,update) invalid()\n",
                   b"  branch known authorize(c,addr,length,update) invalid()\n" +
                   extra[extra.index(guard):extra.index(start)])
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_compare,compare_ops)\n", selector)
    attrs = change(attrs, b"""  branch kcmp_request kcmp(kct_u,kct_c,kct_o) family_test(kct_u,kct_c,kct_n,kct_o,kct_a)
""", delegate)
    return frame, files, metadata, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed kcmp parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_quad(compiler, disjoint, output, "memlock_limit", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
