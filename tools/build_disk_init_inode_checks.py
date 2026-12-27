#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Share the inode validation graph with the file provider."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_symlink as parent
from build_disk_init_credential_queries import digest, require
from build_disk_init_directory_ops import build_seven

SOURCE = ROOT / "src/disk_init_inode_checks.inc.hepta"
PINS = ("2580b9e2aca2fb6e42e969b7ef02749208653709a446f3481a8de7a2e9fdf223",
        "b80d1ccf47312acf4f3e402dda92d0fe01d096ff60513708b9f180a08912be71",
        "662673951e60727481b24dc4337d37db84ec98e57f1eb9140bb243ce43bdca0c",
        "f16729fcb18381666e7b6703c5fff8dd39b87a5bf490251bf2036f0eed14fe4f",
        "71636f59cfd075dc002d1a240fa86f28e5f16fa235c8c8e67423bcdb8e1c0c14",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "6eac797c161b1a9cb5dd0f07c75fd3cbd62b4ed0a1e6e007d364ac7e676c627a")
PARENT = ("b1f1ed5a105afb27f57a830cfba6943866f48be13d31178df5cafc48a257159f",
          "f44a9bea7fea69312b7bf0c894daed997584da1566d2765cd0fb6c806bca0670",
          "7a1197d8a9680c7d06f489ac482c1a1c2bbd4a610279a9191ca10474dde4b39e",
          "77e2e8179f9095bc47f8d8f494ae524bd2309ab4fa0a6148a51a85032ae0a8dc",
          "7607e69144532a33059ebdc8a5e933cf1ca95b8df3d544881421b594b6234e2f",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b",
          "73b9c537d8565225ca0f6fb74d171ec02b10267fe7c00318119daa9dcc304134")


ENTRY = b"file_rename_ready"
VALIDATORS = {ENTRY, b"eio_pin_valid", b"eio_writable", b"lc_state_valid",
              b"lc_count_refs", b"lc_fd_valid", b"lc_ofd_valid"}
ALIASES = {b"lc_" + name: b"op_" + name for name in
           (b"read_table_u64", b"field", b"ofd_base", b"state_at")}


def definitions(source):
    header, *bodies = source.split(b"fn ")
    functions = {fn.split(b"(", 1)[0]: b"fn " + fn for fn in bodies}
    require(len(functions) == len(bodies), "duplicate function")
    return header, functions


def reachable(functions, starts, stop=None):
    active = set()
    todo = list(starts)
    while todo:
        name = todo.pop()
        if name in active or name == stop or name not in functions:
            continue
        body = functions[name]
        calls = re.findall(rb'\{"function":"(\w+)"\}', body)
        require(len(calls) == body.count(b" = call("), "unrecognized call")
        active.add(name)
        todo.extend(calls)
    return active


def share(source, files, *, accounting):
    """Replace a closed, equivalent local call graph by one existing file export."""
    header, functions = definitions(source)
    front, providers = definitions(files)
    root = re.findall(rb"(?m)^exports\((.+)\)$", header)
    require(len(root) == 1 and ENTRY in front.splitlines()[1][8:-1].split(b","),
            "missing unit roots or file export")
    declaration = SOURCE.read_bytes()
    signature = providers[ENTRY].split(b" entry(", 1)[0][3:]
    require(declaration == b"import " + re.sub(rb"\w+:", b"", signature) + b"\n"
            and declaration not in header, "inode validator declaration")
    roots = root[0].split(b",")
    retained = reachable(functions, roots, ENTRY)
    moved = reachable(functions, [ENTRY])
    removed = VALIDATORS | ({b"file_get", b"file_word"} if accounting else set())
    require(moved - retained == removed and retained | removed == functions.keys(),
            "changed validation graph")
    aliases = ALIASES if accounting else {}
    for name in moved:
        definition = functions[name]
        for old, new in aliases.items():
            definition = definition.replace(b"fn " + old + b"(", b"fn " + new + b"(")
            definition = definition.replace(b'"' + old + b'"', b'"' + new + b'"')
        require(definition == providers.get(aliases.get(name, name)),
                f"different validator body for {name!r}")
    body = b"".join(definition for name, definition in functions.items() if name in retained)
    require(body.count(b'{"function":"file_rename_ready"}') == (2 if accounting else 1),
            "changed validation calls")
    return header + declaration + body


def augment(frame, files, metadata, processes, attrs, events, directories):
    attrs = share(attrs, files, accounting=True)
    directories = share(directories, files, accounting=False)
    return frame, files, metadata, processes, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed symlink parent")
    return augment(*units)


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "inode_checks", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
