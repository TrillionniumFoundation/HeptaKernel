#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate stream controls and validate accept on idle listeners."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_socket_listen as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_socket_accept.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "07d6e4840254c7d2161feb5e4548d2161d8f47087191b157796252e1e84ed0c7",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "8bc921e38a5a855f7fc28a2df3cc67a24081d25183ca25f8b1d8592f022a1a3a")
PARENT = ("9e96f5eb67606a7d946a0f01acc70f857aa310e6e7cdd6ae03821a05154b4f04",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "3f8e050d2928b83c83adab0e2294f8ca2e0ba7ff1808af72a3d983a576fa87ed",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "ca04a22942169a454d42a0c70be9a14e9c1610369c66bd7c025b6680b8dc0af5")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 2 and all(parts), "socket control split")
    event_dispatch, socket_control = parts

    def definition(unit, name):
        marker = b"fn " + name + b"("
        require(unit.count(marker) == 1, "socket definition " + name.decode())
        return marker + unit.split(marker)[1].split(b"\nend\n", 1)[0] + b"\nend\n"

    for name in (b"socket_meta_call", b"socket_meta"):
        metadata = change(metadata, definition(metadata, name), b"")
    for name in (b"socket_request", b"socket_call"):
        events = change(events, definition(events, name), b"")
    moved = b""
    for name in (b"socket_option_nr", b"socket_option", b"socket_int", b"socket_opt_out",
                 b"socket_address", b"socket_local"):
        body = definition(events, name)
        events = change(events, body, b"")
        moved += body
    for name in (b"socket_side", b"socket_listening", b"pipe_nonblock"):
        moved += definition(events, name)
    for old, local in ((b"event_tag", b"local_tag"), (b"epoll_storage", b"local_storage"),
                       (b"socket_single", b"local_single"), (b"socket_side", b"local_side"),
                       (b"socket_listening", b"local_listening"), (b"pipe_nonblock", b"local_nonblock")):
        moved = moved.replace(b"fn " + old + b"(", b"fn " + local + b"(")
        moved = moved.replace(b'"function":"' + old + b'"', b'"function":"' + local + b'"')
    moved = change(moved, b'  copied:u64 = call(wu,wc,wp,wa,start_at,wn,read) {"function":"pipe_copy"}\n',
                   b'  copied:u64 = call(wc,wu,wa,wp,wn) {"function":"xattr_copy"}\n')
    return (frame, files, metadata + moved + socket_control, processes, attrs,
            events + event_dispatch + b"\n")

def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed socket_listen parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "socket_accept", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
