#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Split process operations out of the metadata provider and add family controls."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_credential_queries as base
import build_disk_init_file_ops_split as split
import build_disk_init_process_vm as parent
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_process_ops.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "617fd693d6f0a81e8abdb4bf14f9ffcc8c651e8f02d624b04960b3c0f3487026",
        "a2d5bcd779b8cf660aecec7d1e1cf61b6e35f010b3f134e5c9c50c0c73f4570d",
        "26e98d2df53fee854745fb3fe4ba72e3ada6b4641146bed749ce32ea36d9371b")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "de786d09b0f73a30a95c4f5e7abbf6ae5048cfe794fb1af94735c20cc54b565b",
          "d28fbcb94ffec3d5fa7c2b9907f8b6821d0a2911d35e8fa2618ad6144bc13327")
ROOTS = ("memfd_dispatch", "metadata_route", "seal_guard")
TASKS = ("process_route", "process_dispatch")


def pieces(source, markers):
    points = [0]
    for marker in markers:
        require(source.count(marker) == 1, f"expected one {marker!r}")
        points.append(source.index(marker))
    points.append(len(source))
    require(points == sorted(set(points)), "fragment order changed")
    return [source[a:b] for a, b in zip(points, points[1:])]


def partition(source):
    """Compute the two reachable function sets with explicit ABI boundaries."""
    require(digest(source) == PARENT[2], "changed process_vm metadata input")
    header, *definitions = re.split(r"(?m)(?=^fn )", source.decode("ascii"))
    profile, exports, *lines = header.splitlines()
    require(profile == split.ORDINARY and exports == "exports(" + ",".join(ROOTS) + ")",
            "unexpected metadata roots")
    imports = split.declarations(lines)
    functions = {fn[3:fn.index("(")]: fn for fn in definitions}
    require(len(functions) == len(definitions) and not functions.keys() & imports.keys(),
            "metadata definitions")
    (declarations, selector, forward, process_route, dispatch, family, unknown, handlers) = pieces(
        SOURCE.read_text(encoding="ascii"),
        ("  ordinary:bool =", "block delegate(", "fn process_route(", "fn process_dispatch(",
         "  family_request:bool =", "block previous_call(", "fn family_call("))
    boundary = split.declarations(declarations.splitlines())
    require(tuple(boundary) == TASKS, "process ABI names")
    gate, _, retained = pieces(functions["metadata_route"], ("  priority:bool =", "  sa:bool ="))
    head, args, _, body, tail = pieces(
        functions["memfd_dispatch"], ("block delegate(", "  identity_request:bool =",
                                      "block chown_test(", "block previous_call("))
    functions["metadata_route"] = gate + selector
    functions["memfd_dispatch"] = head + forward + tail
    functions["process_route"] = process_route + retained
    functions["process_dispatch"] = dispatch + args + family + body + unknown
    for fn in re.split(r"(?m)(?=^fn )", handlers)[1:]:
        name = fn[3:fn.index("(")]
        require(name not in functions and name not in imports, "duplicate family routine")
        functions[name] = fn
    for name, declaration in boundary.items():
        signature = functions[name].split(" entry(", 1)[0].removeprefix("fn ")
        require("import " + re.sub(r"\w+:", "", signature) == declaration,
                f"process ABI mismatch for {name}")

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
        require(used == stop.keys(), "unexpected process provider import set")
        head = [profile, "exports(" + ",".join(entries) + ")", *stop.values()]
        body = "".join(fn for name, fn in functions.items() if name in selected)
        return ("\n".join(head) + "\n" + body).encode("ascii"), selected

    files = {name: imports[name] for name in ("file_fd", "hardlink_lookup")}
    metadata, original = unit(ROOTS, imports | boundary)
    processes, moved = unit(TASKS, files)
    shared = {"uc_frame_read_frame", "uc_frame_write_word", "dir_clear"}
    require(original & moved == shared and original | moved == functions.keys(),
            "changed process provider reachability")
    return metadata, processes


def augment(frame, files, attrs):
    return frame, files, *partition(attrs)


def compose():
    triple = parent.compose()
    require(tuple(map(digest, triple)) == PARENT, "changed process_vm parent")
    return augment(*triple)


def compile_units(compiler, disjoint, compose, pins):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong provider compilers")
    sources = compose()
    providers = tuple(base.compile_bridge(cc, src) for cc, src in
                      zip((compiler, disjoint, disjoint, disjoint), sources, strict=True))
    require(sources == compose() and tuple(map(digest, providers)) == pins,
            "changed process inputs or providers")
    return sources, providers


def build_quad(compiler, disjoint, output, profile, compose, pins):
    sources, compiled = compile_units(compiler, disjoint, compose, pins)
    frame, files, metadata, processes = sources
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
        "102-file-ops.o", "103-metadata-ops.o", "104-process-ops.o"))
    names = ("usercopy", "file-ops", "metadata-ops", "process-ops")
    slots = (objects[75], *objects[-3:])
    for name, src, obj, raw in zip(names, sources, slots, compiled, strict=True):
        (output / (name + ".hepta")).write_bytes(src)
        obj.write_bytes(raw)
    base.link(output, objects)
    return dict(profile=profile, native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                metadata_ops=split.measure(metadata), process_ops=split.measure(processes),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], *objects[-3:], output / "guest.elf",
                    output / "guest32.elf")})


def build(compiler, disjoint, output):
    return build_quad(compiler, disjoint, output, "process_ops", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
