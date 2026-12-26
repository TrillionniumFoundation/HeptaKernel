#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep single-task POSIX record locks alongside per-description locks."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_ofd_locks as ofd
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change

SOURCE = ROOT / "src/disk_init_posix_locks.inc.hepta"
PINS = ("3bcd63a65aa8b14a28a356eae25ceb9f58f26c391902df51aa9c2b088f23647a",
        ofd.PINS[1],
        "5055f59904f8c0358d2704f75b63498c38cc3655e9f7f2bbaf41912df045f718")
PARENT = ("98c458d250247e97ebe85f7bc3c97e8974e385e7ec2334d008625b1f4b8bb00c",
          "4767a837c949de0400931f088865c6652125893659463b127b277e2c34ddf0e5",
          "25d8a97ed1abef135de6c9eba96e2d1ca4653ecb27b338e67b4a8b2004a6a750")


def rewrite(unit, name, old, new):
    first = b"fn " + name + b"("
    require(unit.count(first) == 1, "missing lock routine")
    i = unit.index(first)
    j = unit.index(b"\nend\n", i)
    return unit[:i] + change(unit[i:j], old, new) + unit[j:]


def augment(frame, files, attrs):
    extra = SOURCE.read_bytes()
    markers = (b"  posix_max:", b"  five_cmd:", b"  first_owner:", b"  open_file:",
               b"  last_process:", b"  plain:", b"  process_first:", b"  posix_targets:",
               b"  posix_final:", b"fn posix_closing(", b"fn posix_find(")
    require(all(extra.count(m) == 1 for m in markers), "POSIX lock fragments")
    points = [0, *(extra.index(m) for m in markers), len(extra)]
    require(points == sorted(points), "POSIX fragment order")
    (route, pid, access, graph, live, owner, wait, reply, before, after, release, find) = (
        extra[a:b] for a, b in zip(points, points[1:]))
    query = b"  query:bool = compare.eq(cmd,getlk)\n"
    frame = rewrite(frame, b"ofd_command", query, route)
    attrs = rewrite(attrs, b"ofd_command", query, route)
    # Keep the original inode mask live across the legacy provider call.
    # A close or dup2 may have retired the descriptor by the time it returns.
    saved = b'  fm_original:u64 = call(ucb_legacy_lraw,fm_nr_at) {"function":"uc_frame_read_frame"}\n'
    frame = change(frame, saved, saved + before)
    frame = change(frame, b"  ret(locks_final)\n", after)
    attrs = rewrite(attrs, b"ofd_request", b"  accepted:bool = bool.or(no_pid,process)\n", pid)
    attrs = rewrite(attrs, b"ofd_request", b"  test:bool = compare.le(ak,get)\n", access)
    attrs = rewrite(attrs, b"ofd_valid",
                    b'  graph:usize = call(id) {"function":"ofd_graph"}\n', graph)
    attrs = rewrite(attrs, b"ofd_valid", b"  live:bool = compare.ne(inode,zero)\n", live)
    start = attrs.index(b"  process:bool = compare.eq(cmd,five)", attrs.index(b"fn ofd_perform("))
    end = attrs.index(b"block route(", start)
    attrs = rewrite(attrs, b"ofd_perform", attrs[start:end], owner)
    attrs = rewrite(attrs, b"ofd_perform", b"  nonblock:bool = compare.eq(command,set)\n", wait)
    attrs = rewrite(attrs, b"ofd_report", b"  tail:u64 = bit.or(old_tail,low)\n", reply)
    return frame + release, files, attrs + find


def compose():
    units = ofd.compose()
    require(tuple(map(digest, units)) == PARENT, "changed OFD lock parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return ofd.metadata.build_triple(compiler, disjoint, output, "posix-locks", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
