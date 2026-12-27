#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create read and write ends sharing a bounded FIFO inode."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_event_ops as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_pipe_pair.inc.hepta"
PINS = ("00c7967ae79a611263635267e157bb9c87f0e640b30b152ea74c59ff59f25bfc",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "dc1975cc0cf9447a04186ee03d59eb4f0702e1bd1adf766c9f6b66fdb562dc18",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "faac748784d679e86990ff50ebb169e17ade09023278bcba1d74e157843dd083")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "d806249a7e1e0159ac0704cd5aca5abd90b645a359a05af2c98914e2e6840f08",
          "cc1df03eca76273107c5bb9cfbdb5ef7bc736db864a29ae6345027d4bfdba808",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f",
          "25f2712a1e13b7d80b6abc698b99254018a26ef8acf4a45786d12511d7a86cc7")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 11 and all(parts), "pipe fragments")
    route, flags, validate, links, allocation, claim, dispatch, kind, io, poll, impl = parts
    files = change(files, b"""  branch tfs_hit timerfd_open(tfs_c,tfs_f,tfs_b) stamp_test(tfs_u,tfs_c,tfs_n,tfs_d,tfs_p,tfs_f,tfs_a,tfs_b,tfs_s,tfs_l,tfs_t)
""", route + b"\n")
    files = change(files, b"  open_flags:u64 = select(tmp_anonymous,tmp_status,tmp_memfd)\n",
                   flags + b"\n")
    check = b"""  valid:bool = bool.and(lower,upper)
  branch valid done(actual) bad()
"""
    frame, files, attrs = (change(unit, check, validate + b"\n")
                           for unit in (frame, files, attrs))
    link = b"  hl_links:u8 = select(vl_flag,hl_zero,hl_live)\n"
    frame, files = (change(unit, link, links + b"\n") for unit in (frame, files))
    events = change(events, b'  signal:bool = call(n) {"function":"signalfd_call"}\n', claim + b"\n")
    events = change(events, b"  jump counter_test(u,c,n)\n", dispatch + b"\n")
    events = change(events, b"  special:bool = bool.or(conventional,signal)\n", kind + b"\n")
    events = change(events, b"""  signal_kind:bool = call(tag) {"function":"signalfd_marker"}
  branch signal_kind signal_io(u,c,n,fd,inode) timer_io(u,c,n,fd,inode,tag,accepts,reject)
""", io + b"\n")
    events = change(events, b"""  branch counter event(kc,inode,ke) other(kc,inode,ke,epoll,ordinary)
""", poll + b"\n")
    events = change(events, b'{"function":"before_xattr"}', b'{"function":"event_allocate"}')
    events = change(events, b"  ready_r:u64 = bit.and(kv,input)\n  ready_w:u64 = bit.and(kv,output)\n",
                    b"""  input_hup:u64 = const() {"value":17}
  output_err:u64 = const() {"value":12}
  ready_r:u64 = bit.and(kv,input_hup)
  ready_w:u64 = bit.and(kv,output_err)
""")
    return frame, files + allocation + b"\n", metadata, processes, attrs, events + impl


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_ops parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "pipe_pair", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
