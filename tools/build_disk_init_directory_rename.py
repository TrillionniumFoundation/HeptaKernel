#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add directory rename, replacement and exchange at the User-view provider."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_directories as dirs
from build_disk_init_credential_queries import require, digest

SOURCE = ROOT / "src/disk_init_directory_rename.inc.hepta"


def compose_rename():
    source = dirs.compose_directories()
    first = b"  ds_plan:u64 = call(ds_r,ds_u,ds_c,ds_nr)"
    last = b"block directory_live("
    apply = b"  branch dc_captured directory_apply("
    marker = b"fn dir_rename("
    extra = SOURCE.read_bytes()
    require(source.count(first) == source.count(last) == source.count(apply) ==
            extra.count(marker) == 1, "directory route changed")
    route, helpers = extra.split(marker)
    source = source[:source.index(first)] + route + source[source.index(last):]
    source = source.replace(apply, b"  branch dc_captured rename_select(")
    return source + marker + helpers


def compile_rename(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(dirs.compile_directories(compiler)) ==
            "f508ad9c69e3c85855658b43da05f6d87703d2d391713cde2a7a42328151a869",
            "directory provider mismatch")
    return base.compile_bridge(compiler, compose_rename())


def build(compiler, output):
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    require(objects[75].name == "075-usercopy-frame.o"
            and digest(objects[75].read_bytes()) == dirs.task.PARENT, "usercopy mismatch")
    source = compose_rename()
    (output / "rename.hepta").write_bytes(source)
    objects[75].write_bytes(compile_rename(compiler))
    require(source == compose_rename(), "rename inputs changed")
    base.link(output, objects)
    return dict(native_objects=len(objects), full_linux_acceptance="HOLD", default_changed=False,
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[75], output / "rename.hepta", output / "guest.elf",
                    output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), sort_keys=True))
