#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Split resource comparisons and child accounting into a fifth provider."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_credential_queries as base
import build_disk_init_file_ops_split as split
import build_disk_init_itimer as parent
from build_disk_init_process_ops import pieces
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_accounting_ops.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "3bf5a2365781d4e4348541abbebcb37291ab8150e7015ce220f4b72fbb902803")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "bef362b3617ccf93604b3ab2a7977d275e161fea6ba462ce77fdbe16787d316b",
          "4c2e925139238973bbeb1840e07eed027d6bf228947594cd8992ca29c1458205")
ROOTS = ("process_route", "process_dispatch")
ACCOUNTING = ("accounting_route", "accounting_dispatch")


def partition(source):
    """Move existing kcmp definitions while retaining shared helpers byte for byte."""
    require(digest(source) == PARENT[3], "changed itimer process input")
    header, *definitions = re.split(r"(?m)(?=^fn )", source.decode("ascii"))
    profile, exports, *lines = header.splitlines()
    require(profile == split.ORDINARY and exports == "exports(" + ",".join(ROOTS) + ")",
            "unexpected process roots")
    imports = split.declarations(lines)
    functions = {fn[3:fn.index("(")]: fn for fn in definitions}
    require(len(functions) == len(definitions) and not functions.keys() & imports.keys(),
            "process definitions")
    declarations, selector, forward, target, handlers = pieces(
        SOURCE.read_text(encoding="ascii"),
        ("  compare_ops:bool =", "  accounting_request:bool =", "block accounting(",
         "fn accounting_route("))
    boundary = split.declarations(declarations.splitlines())
    require(tuple(boundary) == ACCOUNTING, "accounting ABI names")
    gate, _, tail = pieces(functions["process_route"],
                           ("  compare_ops:bool =", "  before_compare:bool ="))
    head, _, body, _, rest = pieces(functions["process_dispatch"],
                                    ("  kcmp_request:bool =", "block memlimit_test(",
                                     "block kcmp(", "block migrate("))
    functions["process_route"] = gate + selector + tail
    functions["process_dispatch"] = head + forward + body + target + rest
    for fn in re.split(r"(?m)(?=^fn )", handlers)[1:]:
        name = fn[3:fn.index("(")]
        require(name not in functions and name not in imports, "duplicate accounting routine")
        functions[name] = fn
    for name, declaration in boundary.items():
        signature = functions[name].split(" entry(", 1)[0].removeprefix("fn ")
        require("import " + re.sub(r"\w+:", "", signature) == declaration,
                f"accounting ABI mismatch for {name}")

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
        require(used == stop.keys(), "unexpected accounting provider import set")
        head = [profile, "exports(" + ",".join(entries) + ")", *stop.values()]
        body = "".join(fn for name, fn in functions.items() if name in selected)
        return ("\n".join(head) + "\n" + body).encode("ascii"), selected

    tasks, retained = unit(ROOTS, imports | boundary)
    accounting, moved = unit(ACCOUNTING, {"file_fd": imports["file_fd"]})
    shared = {"uc_frame_read_frame", "dir_clear", "sched_read32", "process_file_inode"}
    require(retained & moved == shared and retained | moved == functions.keys(),
            "changed accounting provider reachability")
    return tasks, accounting


def augment(frame, files, metadata, tasks):
    return frame, files, metadata, *partition(tasks)


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed itimer parent")
    return augment(*units)


def compile_units(compiler, disjoint, compose, pins):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong provider compilers")
    sources = compose()
    providers = tuple(base.compile_bridge(cc, src) for cc, src in
                      zip((compiler, *(disjoint,) * 4), sources, strict=True))
    require(sources == compose() and tuple(map(digest, providers)) == pins,
            "changed accounting inputs or providers")
    return sources, providers


def build_five(compiler, disjoint, output, profile, compose, pins):
    sources, compiled = compile_units(compiler, disjoint, compose, pins)
    frame, files, metadata, processes, accounting = sources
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
        "102-file-ops.o", "103-metadata-ops.o", "104-process-ops.o", "105-accounting-ops.o"))
    names = ("usercopy", "file-ops", "metadata-ops", "process-ops", "accounting-ops")
    slots = (objects[75], *objects[-4:])
    for name, src, obj, raw in zip(names, sources, slots, compiled, strict=True):
        (output / (name + ".hepta")).write_bytes(src)
        obj.write_bytes(raw)
    base.link(output, objects)
    return dict(profile=profile, native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                metadata_ops=split.measure(metadata), process_ops=split.measure(processes),
                accounting_ops=split.measure(accounting),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], *objects[-4:], output / "guest.elf",
                    output / "guest32.elf")})


def build(compiler, disjoint, output):
    return build_five(compiler, disjoint, output, "accounting_ops", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
