#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Implement the Linux capability ABI for the fixed unprivileged task."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_futex_vector as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_capabilities.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "f3af3e1c157a74bd5b53e6bec7e26e8671ed9cfe0cef956fd9a0a2788f87d11a")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "b54b91ed57c789029494c870296889d0946067bd3e2d717e9a2136005f2fdefe")


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  cap_request:bool =", b"fn capability_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "capability fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    attrs = change(attrs, b"  claim:bool = bool.or(before_words,word_ops)\n", selector)
    attrs = change(attrs, b"""  word_request:bool = call(dn) {"function":"futex_word_call"}
  branch word_request futex_words(du,dc,dn) address_test(du,dc,dn)
""", delegate)
    return frame, files, attrs + extra[extra.index(impl):]


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed futex vector parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "capabilities", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
