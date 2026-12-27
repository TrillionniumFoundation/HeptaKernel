#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Track per-task PR_SET_KEEPCAPS and its two Linux readbacks."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_queued_signals as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_keep_caps.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "23cc9574f22287b197e77899c02525fa1472d7ec145227b532b0784a21f4f49f",
        "6afccd58620e51587783784441bf7c74dfb2c92d47121d12e352fa23cf63d9fd",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "03a7bd3c98eee1347050e5bd450815c7cdef85b764df5bd0150a13cdf3a70615",
          "44cd738b39dd59e279a9f202cb4490e0a82e66413c8859540cd9d4e3ce12f1f4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    extra = SOURCE.read_bytes()
    start, impl = b"  branch queued_request ", b"fn keep_caps_call("
    require(extra.count(start) == extra.count(impl) == 1 and extra.index(start) < extra.index(impl),
            "keep_caps fragments")
    selector = extra[:extra.index(start)]
    delegate = extra[extra.index(start):extra.index(impl)]
    metadata = change(metadata, b"  claim:bool = bool.or(before_queued_signal,queued_signal_ops)\n", selector)
    metadata = change(metadata, b"""  branch queued_request queue_send(qsi_u,qsi_c,qsi_n) previous_call(qsi_u,qsi_c,qsi_n)
""", delegate)
    return frame, files, metadata + extra[extra.index(impl):], processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed queued_signals parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "keep_caps", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
