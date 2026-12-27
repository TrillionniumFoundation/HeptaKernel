#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add disarmed timerfd state, interval exchange and descriptor readiness."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_event_pollfd as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_accounting_ops import build_five

SOURCE = ROOT / "src/disk_init_timerfd.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "e07ba53c08a61d1e4128a3c565d92abff9cc7dc90e07973cc99ae32bae33c505",
        "6f73fa3c4699650151e37b30a52c7de3770288d05caa9788a33c8a0faffdf6f6",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "435d6970a3dd284218e3041614361e5e6315ba78d4ad19dfe4969fb6071cdc8e",
          "75193c44b9ca1e9c6740a4e79227fa1da397c721ad63d4ec77de4ca0efa0f223",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")


def augment(frame, files, metadata, processes, attrs):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 9 and all(parts), "timerfd fragments")
    claim, dispatch, create, reserve, kind, io, watch, poll, control = parts
    files = change(files, b"""  branch eto_e reserve_event(eto_c,eto_f,eto_flags) stamp_test(eto_u,eto_c,eto_n,eto_d,eto_p,eto_f,eto_a,eto_b,eto_s,eto_l,eto_t)
""", create + b"\n")
    metadata = change(metadata, b"  claim:bool = bool.or(before_epoll,epoll_ops)\n", claim + b"\n")
    metadata = change(metadata, b"""  branch poll_request poll_action(pt_u,pt_c,pt_n) previous_call(pt_u,pt_c,pt_n)
""", dispatch + b"\n")
    metadata = change(metadata, b"  special:bool = bool.or(counter,poll)\n", kind + b"\n")
    metadata = change(metadata, b"""  live:bool = call(tag) {"function":"event_marker"}
  branch live operation(u,c,n,fd,inode,tag) epoll_check(c,n,tag)
""", io + b"\n")
    metadata = change(metadata, b"  both:bool = bool.and(ts,counter)\n", watch + b"\n")
    metadata = change(metadata, b'  ordinary:u64 = const() {"value":325}\n', poll + b"\n")
    return frame, files + reserve + b"\n", metadata + control, processes, attrs


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_pollfd parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "timerfd", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
