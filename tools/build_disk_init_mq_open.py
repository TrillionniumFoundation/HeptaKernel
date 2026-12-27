#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add a persistent bounded POSIX message queue namespace."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_connect as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_mq_open.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "5e14071d06881d02300ebbb4955b145ed3d4de8add9b60a5e76a4fe1bb2d4822",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "1afed558e167ca5df7b7e887fbf09cc64db7dfe4d3cdec5bf7e712b7aa3b7818")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "8b9faf45e73337933ad739f25748df6b6284d1408b2b4732a8d4583492847f32",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "77149350175384e9198fb884abc7433e9f795bbf41cc7b5b9727401c2a5ac327")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 11 and all(parts), "POSIX queue fragments")
    (vacant, retain, claim, dispatch, allocation, special, io, ready, marker, namespace, status) = parts

    def definition(unit, name):
        prefix = b"fn " + name + b"("
        require(unit.count(prefix) == 1, "queue helper " + name.decode())
        return prefix + unit.split(prefix)[1].split(b"\nend\n", 1)[0] + b"\nend\n"

    # Recover room for the queue namespace by folding only identical graph helpers.
    for name in (b"read_table_u64", b"write_u64", b"ofd_base", b"state_at", b"field", b"put"):
        lc = definition(files, b"lc_" + name)
        op = definition(files, b"op_" + name)
        require(lc.replace(b"fn lc_", b"fn op_").replace(b'"function":"lc_', b'"function":"op_')
                == op, "nonidentical graph helpers")
        files = change(files, lc, b"")
        files = files.replace(b'"function":"lc_' + name + b'"', b'"function":"op_' + name + b'"')

    def reserve(unit, name, key, context, helper):
        before = definition(unit, name)
        old = b"  " + key + b':u64 = call(' + context + b') {"function":"file_unlinked"}'
        new = old.replace(key + b":u64", b"mq_mask:u64") + b"\n"
        new += b"  " + key + b':u64 = call(' + context + b',mq_mask) {"function":"' + helper + b'"}'
        return change(unit, before, change(before, old, new))

    for name, key, context in ((b"create_file", b"mask", b"cc"), (b"fs_free_blocks", b"mask", b"bc"),
                               (b"memfd_create", b"hidden", b"rc")):
        files = reserve(files, name, key, context, b"mq_vacant")
    files = change(files, b'  spare:u64 = call(c,target) {"function":"file_id"}',
                   b'  spare:u64 = call(c,target) {"function":"file_id"}\n'
                   b'  permitted:u64 = call(c,hidden) {"function":"mq_vacant"}')
    files = change(files, b"call(graph,spare,hidden,target)", b"call(graph,spare,permitted,target)")
    files = change(files, b"  retain_a:bool = compare.eq(a,one)\n  retain_b:bool = compare.eq(b,two)", retain)
    files += vacant + b"\n"
    attrs = reserve(attrs, b"fs_free_blocks", b"mask", b"bc", b"account_mq_vacant")
    attrs += vacant.replace(b"fn mq_vacant(", b"fn account_mq_vacant(") + b"\n"
    metadata = change(metadata, b"  ordinary:bool = bool.or(old_claim,socket_meta)", claim)
    metadata = change(metadata, b'  socket_req:bool = call(n) {"function":"socket_meta_call"}\n'
                      b'  branch socket_req socket_action(u,c,n) classify_socket(u,c,cmd,n,ram,take)',
                      dispatch)
    metadata = change(metadata, b'{"function":"event_dispatch"}', b'{"function":"mq_event_call"}')
    old_status = definition(metadata, b"status_get")
    metadata = change(metadata, old_status, change(old_status, b"  ret(result)\n", status))
    metadata += namespace + b"\n"
    before = definition(events, b"event_dispatch")
    start, rest = before.split(b'  pc_rsi:usize = ', 1)
    rest = b'  pc_rsi:usize = ' + rest
    for old, new in ((b"pc_uu", b"c_uu"), (b"pc_cc", b"c_cc"), (b"pc_nn", b"c_nn")):
        rest = rest.replace(old, new)
    events = change(events, before, start + allocation + b"\n" + rest)
    events = change(events, b"  special:bool = bool.or(old_special,sock)", special)
    events = change(events, b'  socket:bool = call(tag) {"function":"socket_marker"}\n'
                    b'  branch socket socket_io(u,c,n,fd,inode) notify_test(u,c,n,fd,inode,tag,accepts,reject)', io)
    events = change(events, b'  socket:bool = call(tag) {"function":"socket_marker"}\n'
                    b'  branch socket socket_ready(kc,kd,inode,ke) pipe_poll_test(kc,kd,inode,tag,ke,counter,epoll,ordinary)',
                    ready)
    events += marker + b"\n"
    return frame, files, metadata, processes, attrs, events

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_connect parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "mq_open", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
