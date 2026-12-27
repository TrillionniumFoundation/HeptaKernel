#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create unprivileged FID notification descriptors in the RAM file graph."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_readonly as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_fanotify_init.inc.hepta"
PINS = ("4ccba0579489433636c4b83a5b3e7638ee2e29297d2099c8d09019013c113b0d",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "462e3456d5f65945f858dac2489ae21470032b3dd0e47997e119e6ab1e927b31",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "f0d6f34bbc86b7bd973a4eba243ae08ef8791eb50eb0e4ae18a182b030485931",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("09c6a826cee3ea3ef8a94212f61e3160b29dcc502bd0779ddb6f7cd2a859d00f",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "90441d15354d7f03f8c36c974ab34a68e27d03ff2c6b9e5827ef3fb0a926689b",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    (selector, flags, publish, modes, retain, special, guard, control, idle,
     io, marker) = SOURCE.read_bytes().split(b"\n\n")
    events = change(events, b"  call:bool = bool.or(plain,options)", selector)
    events = change(events, b"  branch known allocate(u,c,flags) invalid()\n"
                    b"block allocate(au:mutbuf,ac:mutbuf,af:u64)", flags)
    events = change(events, b"  branch created publish(ac,af,fd) done(fd)\n"
                    b"block publish(pc:mutbuf,pf:u64,pd:u64)", publish)
    events = change(events, b'  apply_fd:u32 = call(pc,fd_at,read) {"function":"uc_frame_write_word"}\n'
                    b'  apply_ofd:u32 = call(pc,ofd_at,read) {"function":"uc_frame_write_word"}', modes)
    events = change(events, b'  marker:u64 = const() {"value":1375731712}\n'
                    b'  tagged:u32 = call(pc,inode,marker) {"function":"pipe_update"}\n  ret(pd)', retain)
    events = change(events, b"  special:bool = bool.or(streams_or_pid,dir_kind)", special)
    events = change(events, b"  cp_old:bool = bool.or(cp_pipe,watch)", guard)
    events = change(events, b"  is_queue:bool = bool.or(watcher,socket)", control)
    events = change(events, b"  no_events:bool = bool.or(timer,pidfd)", idle)
    events = change(events, b'  watch:bool = call(nt_t) {"function":"inotify_marker"}\n'
                    b"  branch watch notify_io(nt_u,nt_c,nt_n,nt_d,nt_i,nt_t) "
                    b"pipe_test(nt_u,nt_c,nt_n,nt_d,nt_i,nt_t,nt_a,nt_r)", io)
    events = change(events, b"fn inotify_marker(", marker.rstrip() + b"\nfn inotify_marker(")
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_readonly parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "fanotify_init", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
