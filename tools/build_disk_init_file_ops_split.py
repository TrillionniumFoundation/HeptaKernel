#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Partition the opt-in flock profile into usercopy and ordinary file operations."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_compat as compat
import build_disk_init_credential_queries as base
import build_disk_init_task_controls as task
from build_disk_init_credential_queries import digest, require
from disk_init_usercopy_profiles import PROFILES

BOUNDARY = ROOT / "src/disk_init_file_ops.inc.hepta"
ENTRY = "native_disk_init_usercopy_frame"
PARENT = "25c77279bd941bdde04882cceca5bdd329c95f39c22ca724c8bc17e2b8113597"
FRAME_SHA = "f01521bb28296346f9fcb5745adb46fdb1b77c10f2bb9cbc70c5d5601bdfa945"
FILES_SHA = "9321440150549389d201e588011cdd54658d514c41a562e5c6718a53231c07b0"
HEADER = "hia-asm.v1 hepta.hia.program.userviews.v1 selfhost_elf"
ORDINARY = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"


def declarations(lines):
    result = {}
    for line in lines:
        name = line.split("(", 1)[0].removeprefix("import ")
        require(line.startswith("import ") and name.isidentifier() and name not in result,
                "invalid import declaration")
        result[name] = line
    return result


def partition(source):
    """Keep whole HIA definitions in source order, with private copies of shared helpers."""
    header, *definitions = re.split(r"(?m)(?=^fn )", source.decode("ascii"))
    profile, exports, *lines = header.splitlines()
    require(profile == HEADER and exports == f"exports({ENTRY})", "wrong frame profile")
    imports = declarations(lines)
    boundary = declarations(BOUNDARY.read_text(encoding="ascii").splitlines())
    functions = {fn[3:fn.index("(")]: fn for fn in definitions}
    require(len(functions) == len(definitions) and not functions.keys() & imports.keys()
            and boundary.keys() <= functions.keys(), "unexpected frame definitions")
    for name, declaration in boundary.items():
        signature = functions[name].split(" entry(", 1)[0].removeprefix("fn ")
        require("import " + re.sub(r"\w+:", "", signature) == declaration,
                f"file ABI mismatch for {name}")

    def unit(profile, roots, stop):
        todo, selected, external = set(roots), set(), set()
        while todo:
            name = todo.pop()
            if name in imports or name in stop:
                external.add(name)
            else:
                require(name in functions, f"unknown HIA call to {name}")
                selected.add(name)
                fn = functions[name]
                targets = re.findall(r'\{"function":"(\w+)"\}', fn)
                require(len(targets) == fn.count(" = call("), f"unsupported call in {name}")
                todo.update(set(targets) - selected)
        head = [profile, "exports(" + ",".join(roots) + ")"]
        head.extend(line for name, line in {**imports, **stop}.items() if name in external)
        body = "".join(fn for name, fn in functions.items() if name in selected)
        return ("\n".join(head) + "\n" + body).encode("ascii"), selected, external

    frame, retained, uses = unit(HEADER, [ENTRY], boundary)
    files, moved, calls = unit(ORDINARY, boundary, {})
    require(boundary.keys() <= uses and calls == {"native_vfs_open_packet", "vfs_open_syscalls"}
            and retained | moved == functions.keys() and not re.search(rb"\bprivilege\b", files),
            "file provider closure changed")
    return frame, files


def compose():
    parent = PROFILES["flock"].compose()
    require(digest(parent) == PARENT, "flock source mismatch")
    return partition(parent)


def measure(source):
    return dict(functions=source.count(b"\nfn "), blocks=source.count(b"\nblock "),
                operations=source.count(b"\n  "), imports=source.count(b"\nimport "),
                bytes=len(source), sha256=digest(source))


def compile_pair(compiler, disjoint):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong split compilers")
    frame, files = compose()
    user = base.compile_bridge(compiler, frame)
    ordinary = base.compile_bridge(disjoint, files)
    require((frame, files) == compose() and digest(user) == FRAME_SHA
            and digest(ordinary) == FILES_SHA, "partition inputs or providers changed")
    return (frame, user), (files, ordinary)


def build(compiler, disjoint, output):
    (frame, user), (files, ordinary) = compile_pair(compiler, disjoint)
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    disjoint = disjoint.resolve(strict=True)
    require(digest(objects[75].read_bytes()) == task.PARENT and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "unexpected baseline providers")
    bridge = compat.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    (output / "usercopy.hepta").write_bytes(frame)
    (output / "file-ops.hepta").write_bytes(files)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects[75].write_bytes(user)
    objects.append(objects[75].with_name("102-file-ops.o"))
    objects[-1].write_bytes(ordinary)
    base.link(output, objects)
    return dict(profile="file-ops-split", native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=measure(frame), file_ops=measure(files),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], objects[-1], output / "guest.elf",
                    output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
