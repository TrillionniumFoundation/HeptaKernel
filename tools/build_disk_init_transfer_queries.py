#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Integrate the stream owner into the credential-enabled frame bridge."""
import argparse
import json
import re
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_disk_init_credential_queries as base
from build_disk_init_uname import compose_uname

ROUTE = b"  branch cwd_selected getcwd(cwd_raw,cwd_user,cwd_context) dispatch(cwd_raw,cwd_user,cwd_context)\n"
SRC = base.ROOT / "src"


def compose_transfer(bridge):
    base.require(bridge.count(ROUTE) == 1, "unexpected getcwd continuation")
    result = bridge.replace(ROUTE, (SRC / "disk_init_transfer_queries.inc.hepta").read_bytes())
    units = {}
    for filename in ("x86_vfs_copy_file_range.inc.hepta", "x86_vfs_sendfile.inc.hepta",
                     "x86_vfs_exec_io_syscalls.hepta"):
        source = (SRC / filename).read_bytes()
        if filename == "x86_vfs_exec_io_syscalls.hepta":
            base.require(base.digest(source) ==
                         "30465219ce1de1771fed7c0b3b9687874236e929eae91195b549df1951efcbe2",
                         "unexpected sequential owner")
        header, body = source.split(b"\n", 1)
        base.require(header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf", "profile mismatch")
        for definition in re.split(rb"(?m)(?=^fn )", body):
            if not definition:
                continue
            name = definition[3:definition.index(b"(")]
            base.require(name not in units and definition.endswith(b"end\n"), "invalid unit")
            units[name] = definition
    # Reuse the resident sequential provider for the fallback. Only the
    # transfer-specific functions and their dependencies enter this unit.
    pending = [b"vfs_transfer_syscalls"]
    selected = set()
    while pending:
        name = pending.pop()
        if name in selected or name == b"vfs_exec_io_syscalls":
            continue
        selected.add(name)
        pending.extend(re.findall(rb'"function":"(\w+)"', units[name]))
    marker = b"fn native_vfs_resident_bridge("
    dependency = b"import vfs_exec_io_syscalls(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n"
    base.require(result.count(marker) == 1, "lost imports anchor")
    return result.replace(marker, dependency + marker) + b"".join(
        body for name, body in units.items() if name in selected)


def build(compiler, output):
    compiler = compiler.resolve(strict=True)
    base.require(base.digest(compiler.read_bytes()) == base.COMPILER, "wrong disjoint compiler")
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    parent = base.BRIDGE.read_bytes()
    base.require(objects[26].read_bytes() == base.compile_bridge(compiler, parent),
                 "original bridge mismatch")
    source = compose_transfer(compose_uname(base.compose(parent, base.QUERY.read_bytes())))
    (output / "bridge.hepta").write_bytes(source)
    objects[26].write_bytes(base.compile_bridge(compiler, source))
    base.link(output, objects)
    return {path.name: base.digest(path.read_bytes()) for path in
            (output / "bridge.hepta", objects[26], output / "guest.elf", output / "guest32.elf")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    print(json.dumps(build(options.compiler, options.output), sort_keys=True))
