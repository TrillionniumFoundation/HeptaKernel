#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind Linux file xflags to live RAM inode identities."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_cachestat as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_file_attr.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "efa818aaa0ddacf8f320e8620ea941177fa5e8afe712f1c86bb785b3657765f3")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "f9a021e07a3b324fa491a7c00f2c37266d0a377be4d2fddc76809b0bca7a0c53")


def augment(frame, files, metadata, processes, attrs):
    source = SOURCE.read_bytes()
    marker = b"  file_attrs:bool ="
    require(source.count(marker) == 1, "file flags reset fragment")
    reset, extra = source[:source.index(marker)], source[source.index(marker):]
    anchor = b'  hint_reset:u32 = call(c,hint_field,none) {"function":"uc_frame_write_word"}\n'
    files = change(files, anchor, anchor + reset)
    start, impl = b"  branch cache_request ", b"fn file_attr_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "file_attr fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_cache,cache)\n", selector)
    attrs = change(attrs, b"""  branch cache_request cache(ct_u,ct_c,ct_o) unknown()
""", delegate)
    return frame, files, metadata, processes, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed cachestat parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "file_attr", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
