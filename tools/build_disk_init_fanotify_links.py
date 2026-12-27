#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose the fanotify group type through process descriptor links."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_fanotify_mark as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_fanotify_links.inc.hepta"
PINS = ("5b105cf687b431f49f428e911940686a40efa0f228a9d686888ff059eef4a11e",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "462e3456d5f65945f858dac2489ae21470032b3dd0e47997e119e6ab1e927b31",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "1c9030ea29e2917437dcf15c8bcee4ab0bb20dacd542655eae99657c97e250a7",
        "5b415e7db1400b51066d537e62732ca37bec53ce213b64a2a33e114667aa6912")
PARENT = ("c95b4b0ee12c4e906b324344fea51a0163b7285879e8507a7b093f4b942dd4fd",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "90441d15354d7f03f8c36c974ab34a68e27d03ff2c6b9e5827ef3fb0a926689b",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "df68ec8ffe2be7d7e6486283080b482af4a6e75224e60b13f974b2a30a0b9f03",
          "4148c7169f1b01a74d07f5ee9bc6924c812e7eb82f5567b2cb9032224f1d847e")


def augment(frame, files, metadata, processes, attrs, events, directories):
    kind, upper, length, middle, ending = SOURCE.read_bytes().split(b"\n\n")
    marker = parent.SOURCE.read_bytes().split(b"\n\n")[0]
    require(events.count(marker) == 1, "changed fanotify marker")
    directories = change(directories, b"fn proc_anon_type(", marker + b"\nfn proc_anon_type(")
    directories = change(directories, b"  result:u64 = select(pidfd,pid,special)", kind)
    directories = change(directories, b'  upper:u64 = const() {"value":6}\n'
                         b"  inside:bool = compare.le(lower,kind)", upper)
    directories = change(directories, b"  long:u64 = select(s,twenty_one,normal)", length)
    directories = change(directories, b"  middle:u64 = select(d,pid_mid,c)", middle)
    directories = change(directories, b"  suffix:u64 = select(d,pid_end,tail)", ending.rstrip())
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed fanotify_mark parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "fanotify_links", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
