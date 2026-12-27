#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read blocked self notifications through shared signal descriptors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_timerfd as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_signalfd.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "4a27a3610143e5ad296718594c145a6df36b5775507efe4f7f08756f40bc0f53",
        "659c1a404c6854bf1a6cfd61bdb1655a863fa44a251c80347762a74f1ac26191",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "bd33620d2fc69057ba20e5bb98b9188e426c12c6c53dd1c1f23073a0a5734bcf",
          "76ec8f61345f324bf0a8a090d327776daa08b280155e0344d8192583c4f0941a",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 7 and all(parts), "signalfd fragments")
    reserve, claim, dispatch, kind, io, poll, control = parts
    files = change(files, b"""  ev_open:bool = bool.or(ev_plain,ev_flags)
  ev_zero:u64 = const() {"value":0}
  ev_bits:u64 = select(ev_flags,arg,ev_zero)
""", reserve + b"\n")
    files = change(files, b"event_test(u,c,n,h_fd,h_path,fd,first,arg,",
                   b"event_test(u,c,n,h_fd,h_path,ev_initial_value,first,arg,")
    metadata = change(metadata, b"  claim:bool = bool.or(before_timerfd,timerfd_ops)\n", claim + b"\n")
    metadata = change(metadata, b"""  branch tft_update timerfd_action(tft_u,tft_c,tft_n) previous_call(tft_u,tft_c,tft_n)
""", dispatch + b"\n")
    metadata = change(metadata, b"  special:bool = bool.or(anonymous,timer)\n", kind + b"\n")
    metadata = change(metadata, b"  branch reject invalid() routed(u,c,n,fd,inode,tag,accepts)\n",
                      io + b"\n")
    metadata = change(metadata, b"  ordinary:u64 = select(timer,silent,regular)\n", poll + b"\n")
    return frame, files, metadata + control, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed timerfd parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "signalfd", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
