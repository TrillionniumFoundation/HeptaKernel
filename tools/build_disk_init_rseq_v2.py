#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Register aligned extended restartable-sequence records on a single CPU."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_root_openat2 as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_rseq_v2.inc.hepta"
PINS = ("5b105cf687b431f49f428e911940686a40efa0f228a9d686888ff059eef4a11e",
        "c65487d13ce367260c188ab3b103b0f8f826b1e2001d2881064856d655308e66",
        "4f9a67b0636759eed7c5feb67d11cccf916e3a9af185aef324ee6fc0c3f54684",
        "c9e392ff8e9249613aad9eea0a07268f3939e800a6e98ea39fb3618177c9c100",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "1c9030ea29e2917437dcf15c8bcee4ab0bb20dacd542655eae99657c97e250a7",
        "4e166daeb9e46120a2be68444355a1e745ca2fd8d79d21fd60c99565218fa648")
PARENT = ("c95b4b0ee12c4e906b324344fea51a0163b7285879e8507a7b093f4b942dd4fd",
          "e629a7f5b80d88888fc9fd35d3419b014125ce0049df1bcc181e4c64552845b6",
          "10d22b2267fc126b7ecb642cd6a6b0e077cfa8fbe665765073164acb3236b686",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "38988a2c09750f98f6b528f04af9e6daced7b04b237f56cc02e9e21b11df2371",
          "df68ec8ffe2be7d7e6486283080b482af4a6e75224e60b13f974b2a30a0b9f03",
          "1956dadbed50fb923e81dac4e070571553aea162fccecb6194d1f395303417a9")


def splice(function, start, end, fragment):
    begin = function.index(start)
    stop = function.index(end, begin)
    return change(function, function[begin:stop], fragment.rstrip() + b"\n")


def augment(frame, files, metadata, processes, attrs, events, directories):
    validate, register, active = SOURCE.read_bytes().split(b"\n\n")
    begin = processes.index(b"fn rseq_apply(")
    end = processes.index(b"\nend", begin)
    original = processes[begin:end]
    body = change(original, b"  clean:bool = compare.le(signature,mask)", validate)
    body = splice(body, b'  align:u64 = const() {"value":31}', b"block range(", register)
    body = splice(body, b'  max:u64 = const() {"value":4064}', b"  where:usize =", active)
    processes = change(processes, original, body)
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed root_openat2 parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "rseq_v2", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
