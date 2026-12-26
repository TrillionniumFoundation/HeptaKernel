#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile dense RAM fallocate with the retained graph validators and User-view routes."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_directory_statx as statx
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_fallocate.inc.hepta"
GRAPH = ROOT / "src/x86_vfs_exec_io_syscalls.hepta"
HELPERS = ("eio_pin_valid", "eio_writable", "io_fd_route", "io_inode_base", "io_zero_gap",
           "lc_count_refs", "lc_fd_valid", "lc_field", "lc_ofd_base", "lc_ofd_valid",
           "lc_put", "lc_read_table_u64", "lc_state_at", "lc_state_valid", "lc_write_u64",
           "read_table_u64")


def compose_fallocate():
    previous = statx.compose_directory_statx()
    graph = GRAPH.read_bytes()
    require(digest(graph) == "30465219ce1de1771fed7c0b3b9687874236e929eae91195b549df1951efcbe2",
            "RAM graph source differs")
    selected = []
    for name in HELPERS:
        marker = b"fn " + name.encode() + b"("
        require(graph.count(marker) == 1, "unknown graph function")
        start = graph.index(marker)
        end = graph.index(b"\nend\n", start) + 5
        selected.append(graph[start:end])
    extra, marker = SOURCE.read_bytes(), b"fn fallocate_route("
    capture = b"  branch dc_captured statx_select("
    select = b'{"function":"dir_route"}'
    anchor = b"block statx_select("
    require(previous.count(capture) == previous.count(select) == previous.count(anchor)
            == extra.count(marker) == 1, "unexpected fallocate route")
    route, helpers = extra.split(marker)
    previous = previous.replace(capture, b"  branch dc_captured fallocate_select(")
    previous = previous.replace(select, b'{"function":"fallocate_route"}')
    return previous.replace(anchor, route + anchor) + marker + helpers + b"".join(selected)


def compile_fallocate(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(statx.compile_directory_statx(compiler)) ==
            "8f7dd4261ff4bbcbd6e27b926d9cf9e215b7620121ffa2a82919a47dd2da06a3",
            "directory statx provider mismatch")
    return base.compile_bridge(compiler, compose_fallocate())


def build(compiler, disjoint, output):
    import build_disk_init_compat as compat
    from disk_init_usercopy_profiles import PROFILES
    current = PROFILES['fallocate']
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    require(objects[75].name == "075-usercopy-frame.o" and
            digest(objects[75].read_bytes()) == statx.rename.dirs.task.PARENT, "usercopy mismatch")
    disjoint = disjoint.resolve(strict=True)
    require(digest(disjoint.read_bytes()) == base.COMPILER and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "disjoint compiler or bridge mismatch")
    bridge, source = compat.compose(), current.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    (output / "fallocate.hepta").write_bytes(source)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects[75].write_bytes(current.compile(compiler))
    require(source == current.compose() and bridge == compat.compose(), "inputs changed")
    base.link(output, objects)
    return dict(native_objects=len(objects), full_linux_acceptance="HOLD", default_changed=False,
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], output / "fallocate.hepta", output / "guest.elf",
                    output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
