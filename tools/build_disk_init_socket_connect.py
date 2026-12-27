#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Connect an abstract local stream and accept its queued endpoint."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_accept as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_connect.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "f722ca1c2704ace675d76da1d039eec21dc5ef2c291f4583afab402310c86a8c",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "ebc13d49df82b80314accd6f6292a78b28486462d03a80af0fa9138ae9703794")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "9a01d6b950b069fcd023961718a4473dece6c52d66559c367145b219a7383f90",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "c3960c1d27f8bf6cfa15c33554d895b6f08e5f293c03f9b0771791c924c162ac")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 11 and all(parts), "stream connection fragments")
    (marker, queued, ready, event_helpers, claim, classify, connect, describe,
     saved, pending, implementation) = parts

    def definition(unit, name):
        marker = b"fn " + name + b"("
        require(unit.count(marker) == 1, "socket definition " + name.decode())
        return marker + unit.split(marker)[1].split(b"\nend\n", 1)[0] + b"\nend\n"

    metadata = change(metadata, b"  eligible:bool = bool.or(local,common)", claim)
    metadata = change(metadata, b"  stream:bool = bool.or(single,connected)", classify)
    metadata = change(metadata, b"  branch ls apply(lu,lc,ln,li) unsupported()", connect)
    metadata = change(metadata, b'  answer:u64 = call(du,dc,di,addr,size) {"function":"socket_local"}',
                      describe)
    metadata = change(metadata, b'  fast:bool = call(wc,wd) {"function":"local_nonblock"}',
                      pending)
    before = definition(metadata, b"socket_local")
    after = before.replace(b",ptr:u64,lenp:u64)", b",ptr:u64,lenp:u64,server:bool)")
    after = change(after, b'  word:usize = const() {"value":56}\n  name:usize = const() {"value":64}', saved)
    after = change(after, b"local:bool = bool.and(valid,single)", b"local:bool = bool.and(valid,address)")
    metadata = change(metadata, before, after)

    events = change(events, b"  result:bool = bool.or(paired,single)", marker)
    events = change(events, b"  jump scan(c,inode,side,first)", queued)
    events = change(events, b"  server:u64 = select(taking,zero,shutdown_in)", ready)
    for name, args in ((b"socket_transfer", b"kc,ki"), (b"socket_poll", b"c,inode")):
        before = definition(events, name)
        after = change(before, b'  cap:u64 = const() {"value":2016}',
                       b'  cap:u64 = call(' + args + b') {"function":"socket_capacity"}')
        events = change(events, before, after)
    events += event_helpers + b"\n"

    waiting = definition(events, b"socket_waiting")
    for old, new in ((b"socket_waiting", b"local_waiting"), (b"event_tag", b"local_tag"),
                     (b"epoll_storage", b"local_storage"), (b"socket_listening", b"local_listening"),
                     (b"pipe_peers", b"local_peers")):
        waiting = waiting.replace(old, new)
    binding = definition(events, b"socket_bind").replace(b"fn socket_bind(", b"fn local_bind(")
    # Reuse the versioned graph allocator. Keep local symbols unique across providers.
    graph = b"".join(definition(files, b"op_" + name) for name in (
        b"allocate", b"ofd_base", b"state_at", b"read_table_u64", b"find_free", b"field",
        b"publish", b"zero_inode", b"put", b"write_u64", b"put_ofd", b"inode_base"))
    graph = graph.replace(b"fn op_", b"fn netop_")
    graph = graph.replace(b'"function":"op_', b'"function":"netop_')
    metadata += graph + binding + waiting + implementation
    return frame, files, metadata, processes, attrs, events

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_accept parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_connect", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
