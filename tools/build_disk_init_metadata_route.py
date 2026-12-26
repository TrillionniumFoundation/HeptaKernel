#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Move the repeated metadata selector into the ordinary HIA provider."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_ram_advice as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_file_create import change
from build_disk_init_metadata_ops import build_triple

SOURCE = ROOT / "src/disk_init_metadata_route.inc.hepta"
PINS = ("d8b3c8c7ab9553ae47937b2f368176519d01faa03bb13d0f01def86ec0c4aba0",
        "97938a5e6e0ac1fad895c70eae48660d209e374bb74a112d1707e71b8f240ea1",
        "312ad6c15579309fe843e9bc24e55ede695015fa12ce99c8c65a5635ca1d87a0")
PARENT = ("8b9cca1e5ac1741c85eee67937b1a95100eb4b5ece7682d9c3632f5fd4168705",
          "97539702fb39676428161e3fd24e899cec54a82fc5d6a32d1c00b4f69c6b14bb",
          "caba0b41c8c3c53c981fd5cf88cd0c153fe24a0dc45d5b0cbd53350303baa695")
HELPERS = (b"utimes_route", b"xattr_route", b"xattrat_route", b"ofd_command",
           b"owner_command", b"status_request", b"status_command",
           b"fd_query_command", b"ram_file_call")


def definition(unit, name):
    matches = re.findall(rb"(?ms)^fn " + name + rb"\(.*?^end\n", unit)
    require(len(matches) == 1, f"expected exactly one {name!r} definition")
    return matches[0]


def augment(frame, files, attrs):
    selector = SOURCE.read_bytes()
    route = definition(frame, b"lock_route")
    require(digest(route) == "5c07853ff40b33afd2923b7072d280055e10c1520cee894bf272a7ac1a0f88fe",
            "unexpected metadata route")
    start = route.index(b"  syscall:u64 =")
    fetch = route.index(b"  rsi:usize =")
    after = route.index(b"  add:u64 =")
    end = route.index(b"  branch claim ")
    expected = (b"fn metadata_route(n:u64,command:u64) -> (bool) effects() entry(start)\n"
                b"block start(n:u64,command:u64)\n" + route[start:fetch] + route[after:end]
                + b"  ret(claim)\nend\n")
    require(selector == expected, "selector differs from frame logic")
    call = b'  claim:bool = call(n,command) {"function":"metadata_route"}\n'
    frame = change(frame, route, route[:start] + route[fetch:after] + call + route[end:])
    for name in HELPERS:
        body = definition(frame, name)
        if name == b"utimes_route":
            require(definition(files, name) == body and b"fn utimes_route(" not in attrs,
                    "time selector drift")
            attrs += body
        else:
            require(definition(attrs, name) == body, f"selector drift {name!r}")
        frame = change(frame, body, b"")
    for name in HELPERS:
        require(b'{"function":"' + name + b'"}' not in frame, f"leftover call {name!r}")
    entry = b"import memfd_dispatch(mutbuf,mutbuf,u64) -> (u64) effects(read,write,trap)\n"
    frame = change(frame, entry, entry + b"import metadata_route(u64,u64) -> (bool) effects()\n")
    attrs = change(attrs, b"exports(memfd_dispatch)\n",
                   b"exports(memfd_dispatch,metadata_route)\n")
    return frame, files, attrs + selector


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed RAM advice parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "metadata-route", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
