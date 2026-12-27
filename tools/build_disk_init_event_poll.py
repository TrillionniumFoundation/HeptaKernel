#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Watch one eventfd through level-triggered epoll on real anonymous descriptors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_event_vectors as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_event_poll.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "c79752c0e8a519dadcd612ee7c4191dc873e774db6069296877466844aabdd83",
        "1db6e3a2dd1121fe0d1748e3ad47f5502c76060123abc62845290114196a993a",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "5c03ad2c18a56ed95af0fa780282ed184989925d13914b579eea37fe29cf892a",
          "d65b9869eb93ad088d307d6d87fe7b64541d6e9b02d20697080281278b98bb17",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    fragments = SOURCE.read_bytes().split(b"\n\n")
    require(len(fragments) == 6 and all(fragments), "epoll fragments")
    claim, control, guard, entry, allocation, ops = fragments
    metadata = change(metadata, b"  claim:bool = bool.or(before_event_create,event_create_ops)\n",
                      claim + b"\n")
    metadata = change(metadata, b"""  branch counter_request counter_io(evt_u,evt_c,evt_n) previous_call(evt_u,evt_c,evt_n)
""", control + b"\n")
    metadata = change(metadata, b"""  branch live operation(u,c,n,fd,inode,tag) corrupt()
""", guard + b"\n")
    for local in (b"counter", b"special"):
        check = b'  ' + local + b':bool = call(marker) {"function":"event_marker"}\n'
        metadata = change(metadata, check, check.replace(b"event_marker", b"event_special"))
    files = change(files, b"""  branch ev_open reserve_event(c,fd,ev_bits) stamp_test(u,c,n,h_fd,h_path,fd,first,arg,seals,link_call,time_request)
""", entry + b"\n")
    return frame, files + allocation + b"\n", metadata + ops, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_vectors parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "event_poll", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
