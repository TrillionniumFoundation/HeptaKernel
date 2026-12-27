#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit close notifications for the final alias of an open file description."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_inotify_oneshot as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_inotify_close.inc.hepta"
PINS = ("00dafe3896322164ab14bd848334ec4219fbd91e705f5ef22daa7de5fba1e335",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "fccc70de0c2b3bd57eed4befef39b71137cc6b10cf100b47f600394657421872")
PARENT = ("9e67124a75c52efd19587cabe2b0f6dfca0f409fb51cef5c0729dacdb4041c24",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "4e43f235df21dc80e15ef70910272c03dd3006340b206d528fcf704da74139ff")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 6 and all(parts), "close notifications")
    capture, result, classify, helper, allowed, interest = parts
    frame = change(frame, b"  jump dispatch(cr,cu,cc,nr)\n", capture + b"\n")
    frame = change(frame, b"""fn watch_result(raw:mutbuf,c:mutbuf,n:u64,before:u64) -> (u64) effects(read,write,trap) entry(start)
block start(raw:mutbuf,c:mutbuf,n:u64,before:u64)
""", b"""fn watch_result(r0:mutbuf,c0:mutbuf,n0:u64,b0:u64) -> (u64) effects(read,write,trap) entry(start)
block start(r0:mutbuf,c0:mutbuf,n0:u64,b0:u64)
""" + result + b"\n")
    frame = change(frame, b"""block target(tc:mutbuf,to:u64,te:u64,tb:u64)
  base:u64 = const() {"value":70456}
  stride:u64 = const() {"value":48}
  index:u64 = int.mul.wrap(to,stride)
  location:u64 = int.add.wrap(base,index)
  field:usize = int.cast(location) {"mode":"wrap"}
  id:u64 = call(tc,field) {"function":"uc_frame_read_frame"}
""", classify + b"\n")
    events = change(events, b'  allowed:u64 = const() {"value":3003121699}\n', allowed + b"\n")
    events = change(events, b'  interest:u64 = const() {"value":35}\n', interest)
    return frame + helper + b"\n", files, metadata, processes, attrs, events


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed inotify_oneshot parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "inotify_close", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
