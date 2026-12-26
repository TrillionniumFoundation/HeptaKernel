#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate metadata routines from the existing ordinary file provider."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_credential_queries as base
import build_disk_init_file_ops_split as split
import build_disk_init_xattrat as parent
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_metadata_ops.inc.hepta"
ENTRY = "memfd_dispatch"
PINS = (parent.PINS[0],
        "8dcd85a13d3a053c51d28d7825822dce50b1cbed925e375e27e45d12b73c16fd",
        "1df4ed67279a8c984e68d1fc4f197d7712f49e6626534dbf1b2ac2c6ac08d5e0")
PARENT = ("2e0e7da820bb2092cef8fdc8e03dcef7ba72c4b9a26a4daccccdd9e3113dc6e8",
          "12e029428cf5b32311b7bbf5d9b4c4066a16a1ad4023cd2cbf54bf98768a3d87")


def partition(source):
    """Preserve definition order and keep all cross-object calls explicit."""
    header, *definitions = re.split(r"(?m)(?=^fn )", source.decode("ascii"))
    profile, exports, *lines = header.splitlines()
    roots = tuple(split.declarations(split.BOUNDARY.read_text(encoding="ascii").splitlines()))
    require(profile == split.ORDINARY and exports == "exports(" + ",".join((ENTRY, *roots)) + ")",
            "unexpected ordinary provider roots")
    imports = split.declarations(lines)
    boundary = split.declarations(SOURCE.read_text(encoding="ascii").splitlines())
    functions = {fn[3:fn.index("(")]: fn for fn in definitions}
    require(len(functions) == len(definitions) and not functions.keys() & imports.keys()
            and boundary.keys() <= functions.keys() and not boundary.keys() & set(roots),
            "unexpected ordinary provider definitions")
    for name, declaration in boundary.items():
        signature = functions[name].split(" entry(", 1)[0].removeprefix("fn ")
        require("import " + re.sub(r"\w+:", "", signature) == declaration,
                f"metadata ABI mismatch for {name}")

    def unit(entries, stop):
        todo, selected, used = set(entries), set(), set()
        while todo:
            name = todo.pop()
            if name in stop:
                used.add(name)
                continue
            require(name in functions, f"unexpected metadata call to {name}")
            selected.add(name)
            fn = functions[name]
            calls = re.findall(r'\{"function":"(\w+)"\}', fn)
            require(len(calls) == fn.count(" = call("), f"unrecognized call in {name}")
            todo.update(set(calls) - selected)
        require(used == stop.keys(), "unexpected metadata import set")
        head = [profile, "exports(" + ",".join(entries) + ")", *stop.values()]
        body = "".join(fn for name, fn in functions.items() if name in selected)
        return ("\n".join(head) + "\n" + body).encode("ascii"), selected

    files, retained = unit((*roots, *boundary), imports)
    metadata, extracted = unit((ENTRY,), boundary)
    require(ENTRY not in retained and retained | extracted == functions.keys()
            and not re.search(rb"\bprivilege\b", source), "metadata closure drift")
    return files, metadata


def augment(frame, files):
    return frame, *partition(files)


def compose():
    pair = parent.compose()
    require(tuple(map(digest, pair)) == PARENT, "changed xattrat parent")
    return augment(*pair)


def compile_units(compiler, disjoint, compose, pins):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong provider compilers")
    sources = compose()
    providers = tuple(base.compile_bridge(cc, src) for cc, src in
                      zip((compiler, disjoint, disjoint), sources, strict=True))
    require(sources == compose() and tuple(map(digest, providers)) == pins,
            "changed metadata inputs or providers")
    return sources, providers


def build_triple(compiler, disjoint, output, profile, compose, pins):
    sources, compiled = compile_units(compiler, disjoint, compose, pins)
    frame, files, metadata = sources
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    disjoint = disjoint.resolve(strict=True)
    require(digest(objects[75].read_bytes()) == split.task.PARENT and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "unexpected baseline providers")
    bridge = split.compat.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects.extend(objects[75].with_name(name) for name in ("102-file-ops.o", "103-metadata-ops.o"))
    for name, src, obj, raw in zip(("usercopy", "file-ops", "metadata-ops"), sources,
                                   (objects[75], *objects[-2:]), compiled, strict=True):
        (output / (name + ".hepta")).write_bytes(src)
        obj.write_bytes(raw)
    base.link(output, objects)
    return dict(profile=profile, native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                metadata_ops=split.measure(metadata),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], *objects[-2:], output / "guest.elf",
                    output / "guest32.elf")})


def build(compiler, disjoint, output):
    return build_triple(compiler, disjoint, output, "metadata-ops", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
