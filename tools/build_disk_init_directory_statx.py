#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pair the compatibility bridge with a statx provider for live directories."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_directory_rename as rename
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_directory_statx.inc.hepta"


def compose_directory_statx():
    previous = rename.compose_rename()
    start = b"  ds_plan:u64 = call(rr_r,rr_u,rr_c,rr_nr)"
    stop = b"block rename_select("
    capture = b"  branch dc_captured rename_select("
    extra, marker = SOURCE.read_bytes(), b"fn dir_statx("
    require(previous.count(start) == previous.count(stop) == previous.count(capture) ==
            extra.count(marker) == 1, "unexpected directory statx route")
    route, helpers = extra.split(marker)
    source = previous[:previous.index(start)] + route + previous[previous.index(stop):]
    source = source.replace(capture, b"  branch dc_captured statx_select(")
    return source + marker + helpers


def compile_directory_statx(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(rename.compile_rename(compiler)) ==
            "e9b5372326f01e588775651d820197d5216e4e2e3a002e6ad113b36058fe6085",
            "rename provider mismatch")
    return base.compile_bridge(compiler, compose_directory_statx())


def build(compiler, disjoint, output):
    import build_disk_init_compat as compat
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    require(objects[75].name == "075-usercopy-frame.o" and
            digest(objects[75].read_bytes()) == rename.dirs.task.PARENT, "usercopy mismatch")
    disjoint = disjoint.resolve(strict=True)
    require(digest(disjoint.read_bytes()) == base.COMPILER and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "disjoint compiler or bridge mismatch")
    bridge, source = compat.compose(), compose_directory_statx()
    (output / "bridge.hepta").write_bytes(bridge)
    (output / "directory-statx.hepta").write_bytes(source)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects[75].write_bytes(compile_directory_statx(compiler))
    require(source == compose_directory_statx() and bridge == compat.compose(), "inputs changed")
    base.link(output, objects)
    return dict(native_objects=len(objects), full_linux_acceptance="HOLD", default_changed=False,
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], output / "directory-statx.hepta", output / "guest.elf",
                    output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
