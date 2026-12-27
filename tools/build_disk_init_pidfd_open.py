#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Allocate task and thread pidfds backed by the live descriptor graph."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_mq_status as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_pidfd_open.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "641b31a01d8ae989d84a0baa770c89398e6cbfc3b981459f48768fb5f250bbff",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "c708bcdebccc48246648b1b8e1c1c1c4bf901a929474afe63caaaecd837349cc")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "f7922e243e449cc0db13eafba7b48d6b000c6cb2a46a5b6365ab02adbac1e3a3",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "a1aba852c5be1446dbed2050100b619da3712b13955cc771c4b729f11f4ccef7")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 10 and all(parts), "pidfd fragments")
    claim, dispatch, signal, advice, flags, create, marker, poll, io, code = parts

    def edit(unit, name, old, new):
        before, tail = unit.split(b"fn " + name + b"(")
        function, after = tail.split(b"\nend\n", 1)
        return before + b"fn " + name + b"(" + change(function, old, new) + b"\nend\n" + after

    metadata = edit(metadata, b"pidfd_signal_call", b"  selected:bool = compare.eq(n,number)", claim)
    metadata = change(metadata,
                      b"  branch pidfd_request pidfd_send(pfs_u,pfs_c) queue_test(pfs_u,pfs_c,pfs_n)",
                      dispatch)
    metadata = edit(metadata, b"pidfd_signal", b"  task:bool = compare.eq(pidfd,self)\n"
                    b"  process:bool = compare.eq(pidfd,leader)", signal)
    metadata = edit(metadata, b"process_advice", b"  task:bool = compare.eq(pidfd,self)\n"
                    b"  group:bool = compare.eq(pidfd,leader)", advice)
    metadata = edit(metadata, b"status_get", b"  result:u64 = select(counter,event_flags,ordinary)", flags)
    events = edit(events, b"event_special", b"  special:bool = bool.or(old_types,queue)", marker)
    events = edit(events, b"event_poll_result", b"  standard:u64 = select(timer,silent,regular)", poll)
    events = edit(events, b"event_io", b'  mq:bool = call(tag) {"function":"mq_marker"}\n'
                  b"  branch mq mq_bytes(timer_output) old_io(u,c,n,fd,inode,tag,accepts,reject)", io)
    return frame, files, metadata + create + b"\n", processes, attrs, events + code

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed mq_status parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "pidfd_open", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
