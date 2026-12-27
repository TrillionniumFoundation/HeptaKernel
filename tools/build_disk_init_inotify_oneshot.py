#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retire one-shot watches immediately after their first matching event."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_inotify_watch as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_event_ops import build_six

SOURCE = ROOT / "src/disk_init_inotify_oneshot.inc.hepta"
PINS = ("436f4f51f8c16197108298248ad7676685f9097f9787fff29f749fbecb402b49",
        "c9cdde41654e88d6168558f91e4708e67dec544c29b9f8b2ba62a6685004d548",
        "6480a4fc136759844dc35a7ddeca094ae5fcfdf6583f92e8d81a44632aa69e96",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "245b101419d097f8777f79a371f0af37d41ba058406ba754eaba34405c2aff16",
        "97372cdf33b4372fbfc87583fa40df79cfd44c77ebe1f73c705bc2edf2b80b0e")
PARENT = ("d4f47a6d6772adc5e1a3e97e78ad3294b1f550c7105d3c318f8d52e96491ea47",
          "5a1f819c8b317b3133bde548271b2853dc116ec3a3fd4735db617b12a337e58c",
          "108177036e3e52f1edef0ea69076093ed8109be7f75b1d19a2890358fe3f50d4",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "bc793100c00e627936fa83fe07e755705716b116e2cec172b8c5fd1eeacd2420",
          "dd9217d17bb4b8749731eb8c164527a6080805a91bd8c91600dd6104803bc06c")


def augment(frame, files, metadata, processes, attrs, events):
    parts = SOURCE.read_bytes().split(b"\n\n")
    require(len(parts) == 3 and all(parts), "inotify one shot")
    allowed, mask, retire = parts
    events = change(events, b'  allowed:u64 = const() {"value":855638051}\n', allowed + b"\n")
    events = change(events, b"  branch file kind(pc,ps,pm,pw,pa,pv,pe,inode) done(inode)\n",
                    mask + b"\n")
    frame = change(frame, b"""  branch send publish(vc,vs,vm,wd,ve) ignore()
block publish(pc:mutbuf,ps:usize,pm:usize,pw:u64,pe:u64)
  pushed:u64 = call(pc,ps,pm,pw,pe) {"function":"watch_append"}
  ret(pushed)
""", retire)
    return frame, files, metadata, processes, attrs, events


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed inotify_watch parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "inotify_oneshot", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
