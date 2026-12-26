#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select the task personality and report its uname identity."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_sysfs as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_process_ops import build_quad

SOURCE = ROOT / "src/disk_init_personality.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "6a16caa7d633d13cabbe8df8ab9c0fbd607f42b2d6d6962ab06750cd546897b8")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "0772202fff4a4b25dfe86789943b0ad4cf6df565020561c613e2d8c6f9830178")


def augment(frame, files, metadata, attrs):
    uts = (ROOT / "src/disk_init_uname.inc.hepta").read_bytes()
    require(digest(uts) == "acd2497b8bd6170f735c299629eb9944362d4d344ac01bf9467636fd2f4c63ee",
            "changed uname snapshot")
    owner = b"fn disk_init_uts_snapshot("
    snapshot = uts[uts.index(owner):]
    snapshot = snapshot[:snapshot.index(b"\nend\n") + 5]
    snapshot = change(snapshot, owner, b"fn process_uts_snapshot(")
    require(snapshot.count(b'{"function":"write_word"}') == 9, "UTS fields")
    snapshot = snapshot.replace(b'{"function":"write_word"}', b'{"function":"uc_frame_write_word"}')
    extra = SOURCE.read_bytes() + snapshot
    start, impl = b"  branch sysfs_request ", b"fn persona_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "personality fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_sysfs,sysfs_ops)\n", selector)
    attrs = change(attrs, b"""  branch sysfs_request sysfs(sft_u,sft_c,sft_o) family_test(sft_u,sft_c,sft_n,sft_o,sft_a)
""", delegate)
    return frame, files, metadata, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed sysfs parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_quad(compiler, disjoint, output, "personality", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
