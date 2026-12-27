#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind file watches and deliver successful file operations to inotify queues."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_inotify_init as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_inotify_watch.inc.hepta"
PINS = ("d74e38ff70d8104ebcb83dcfe11740e5cbfb8516a9d93c355d5b293415c48ca2",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "86d443cadd65c0a5543fb2fe3ae04026443cee3c11520056274c31fdab3ce3f8")
PARENT = ("df5307b02fa2804aea12f7c03b676486989946cd0702872a0cfc0a399b7b938d",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "23a6e52333b1ff73c30c1600945cab01789d242d25fef74ca5582fb6bd8b3568")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 5 and all(parts), "inotify watch")
    claim, dispatch, impl, shared, hook = parts
    start = events.index(b"fn inotify_marker(")
    end = events.index(b"fn inotify_open(", start)
    marker = events[start:end]
    frame = change(frame, b"fn native_disk_init_usercopy_frame(", b"fn notify_dispatch(")
    frame += hook + marker + shared + b"\n"
    events = change(events, b'  listeners:bool = call(n) {"function":"inotify_call"}\n', claim + b"\n")
    events = change(events, b"""  notify:bool = call(n) {"function":"inotify_call"}
  branch notify inotify_open(u,c,n) join_candidate(u,c,n)
""", dispatch + b"\n")
    return frame, files, metadata, processes, attrs, events + impl + b"\n" + shared + b"\n"


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed inotify_init parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "inotify_watch", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
