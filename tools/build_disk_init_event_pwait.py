#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add signal-aware immediate epoll waits."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_event_poll as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_event_pwait.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "c79752c0e8a519dadcd612ee7c4191dc873e774db6069296877466844aabdd83",
        "3140da6461d7ed4b835669229eca4f6a510c40ed2a5a59cb8735ce5aadf2c9f5",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "435d6970a3dd284218e3041614361e5e6315ba78d4ad19dfe4969fb6071cdc8e",
          "b11f3c4aa5406e0750dfecd049508a977aeac2e944aa85282ae95fdc7852cc9d",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    fragments = SOURCE.read_bytes().split(b"\n\n")
    require(len(fragments) == 3 and all(fragments), "event_pwait fragments")
    selector, route, impl = fragments
    before, after = b"fn epoll_existing(", b"fn epoll_marker("
    begin = metadata.index(before)
    end = metadata.index(after, begin)
    selection = metadata[begin:end]
    updated = change(selection, b"""  selected:bool = bool.or(a,b)
  ret(selected)
end
""", selector + b"\n")
    metadata = change(metadata, selection, updated)
    head = b"""fn epoll_apply(u:mutbuf,c:mutbuf,n:u64) -> (u64) effects(read,write,trap) entry(start)
block start(u:mutbuf,c:mutbuf,n:u64)
"""
    entry = head.replace(b"(u:mutbuf,c:mutbuf,n:u64)", b"(epu:mutbuf,epc:mutbuf,epn:u64)")
    metadata = change(metadata, head, entry + route + b"\n")
    return frame, files, metadata + impl, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_poll parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "event_pwait", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
