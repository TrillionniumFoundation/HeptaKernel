#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Split directory operations into a separately bound HIA provider."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_credential_queries as base
import build_disk_init_file_ops_split as split
import build_disk_init_getdents as parent
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_directory_ops.inc.hepta"
PINS = ("b9e2622d37490fb8e0eb0aa04ac448eb738edf3667c713149e0e1ea669eecc6e",
        "f82b55f5d6372d6679697b3cee8124f3efd8f44400f4fbf1e64d95dd7f29fd08",
        "701fae3c70eb8374bd2574490d5a5179794c0ad8f76f6d62bdb4d9efdc5e2005",
        "3f20765d9fa74bd39769821dde9db52265d5a00d29fe0a0c3deaa3b341e892f6",
        "7e90a07f3ef2e81f456118cfd7eb45dd0fba5860e87045804cd51abdd657857b",
        "c489c016033a2e46ebab7ebd6cd3a85898db35d1c70d8fc1c168ee4e0939c6b1",
        "99d60e5f6f6490b0f124a8a47e892b22e417d4a59073a8340c05e9f8ca761b10")
PARENT = ("29ae0de4b306065ff84965e2cc213fc74a8ba5e64be8f5c20086459f2c87323c",
          "cf271a6a89580fd29e43f13562b34948588ce6cc229f43a2fec62c720a1309bd",
          "1c8454d261cb8dd8bd01c8008a571030eaef5d7d9660cbf7d29e156b84c27ad7",
          "326ecf830088dd9896c4b498b8c7005888d65a9ffda209f2804701587fe2e559",
          "582b697a03a167a415c79dd098f2a9c29ea513c64cfd4730d1aaa960e518a333",
          "90d29f196815a395797020c61d39198d4eb448d390392ea4af1c0d947bb5f71b")
ROOTS = ("process_route", "process_dispatch")
DIRECTORY = ("directory_route", "directory_dispatch")
RENAME = {"getdents_call": "directory_route", "getdents_apply": "directory_dispatch"}
SHARED = {"uc_frame_read_frame", "uc_frame_write_word", "process_file_inode"}


def partition(source):
    """Move only the checked directory call graph and copy its three dependencies."""
    require(digest(source) == PARENT[3], "changed getdents process input")
    header, *definitions = re.split(r"(?m)(?=^fn )", source.decode("ascii"))
    profile, exports, *lines = header.splitlines()
    require(profile == split.ORDINARY and exports == "exports(" + ",".join(ROOTS) + ")",
            "unexpected process roots")
    imports = split.declarations(lines)
    boundary = split.declarations(SOURCE.read_text(encoding="ascii").splitlines())
    require(tuple(boundary) == DIRECTORY, "directory ABI names")
    functions = {}
    for body in definitions:
        name = body[3:body.index("(")]
        require(name not in boundary, "colliding directory definition")
        for old, new in RENAME.items():
            body = body.replace(f"fn {old}(", f"fn {new}(").replace(f'"{old}"', f'"{new}"')
        name = RENAME.get(name, name)
        require(name not in functions and name not in imports, "duplicate process definition")
        functions[name] = body
    for name, declaration in boundary.items():
        signature = functions[name].split(" entry(", 1)[0].removeprefix("fn ")
        require("import " + re.sub(r"\w+:", "", signature) == declaration,
                f"directory ABI mismatch for {name}")

    def unit(entries, stop):
        todo, selected, used = set(entries), set(), set()
        while todo:
            name = todo.pop()
            if name in stop:
                used.add(name)
                continue
            require(name in functions, f"unknown provider routine {name}")
            selected.add(name)
            fn = functions[name]
            calls = re.findall(r'\{"function":"(\w+)"\}', fn)
            require(len(calls) == fn.count(" = call("), f"unrecognized call in {name}")
            todo.update(set(calls) - selected)
        require(used == stop.keys(), "unexpected directory provider import set")
        head = [profile, "exports(" + ",".join(entries) + ")", *stop.values()]
        body = "".join(fn for name, fn in functions.items() if name in selected)
        return ("\n".join(head) + "\n" + body).encode("ascii"), selected

    processes, retained = unit(ROOTS, imports | boundary)
    directories, active = unit(DIRECTORY, {"file_fd": imports["file_fd"]})
    require(retained & active == SHARED and retained | active == functions.keys(),
            "changed directory provider reachability")
    return processes, directories


def augment(frame, files, metadata, processes, attrs, events):
    tasks, directories = partition(processes)
    return frame, files, metadata, tasks, attrs, events, directories


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed getdents parent")
    return augment(*units)


def compile_units(compiler, disjoint, compose, pins):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong provider compilers")
    sources = compose()
    providers = tuple(base.compile_bridge(cc, src) for cc, src in
                      zip((compiler, *(disjoint,) * 6), sources, strict=True))
    require(sources == compose() and tuple(map(digest, providers)) == pins,
            "changed directory inputs or providers")
    return sources, providers


def build_seven(compiler, disjoint, output, profile, compose, pins):
    sources, compiled = compile_units(compiler, disjoint, compose, pins)
    frame, files, metadata, processes, accounting, events, directories = sources
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    disjoint = disjoint.resolve(strict=True)
    require(digest(objects[75].read_bytes()) == split.task.PARENT and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "unexpected baseline providers")
    bridge = split.compat.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects.extend(objects[75].with_name(name) for name in (
        "102-file-ops.o", "103-metadata-ops.o", "104-process-ops.o", "105-accounting-ops.o",
        "106-event-ops.o", "107-directory-ops.o"))
    names = ("usercopy", "file-ops", "metadata-ops", "process-ops", "accounting-ops",
             "event-ops", "directory-ops")
    slots = (objects[75], *objects[-6:])
    for name, src, obj, raw in zip(names, sources, slots, compiled, strict=True):
        (output / (name + ".hepta")).write_bytes(src)
        obj.write_bytes(raw)
    base.link(output, objects)
    return dict(profile=profile, native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                metadata_ops=split.measure(metadata), process_ops=split.measure(processes),
                accounting_ops=split.measure(accounting), event_ops=split.measure(events),
                directory_ops=split.measure(directories),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], *objects[-6:], output / "guest.elf",
                    output / "guest32.elf")})


def build(compiler, disjoint, output):
    return build_seven(compiler, disjoint, output, "directory_ops", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
