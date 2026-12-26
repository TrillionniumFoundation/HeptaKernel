#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Report actual file and directory capacity through statfs and fstatfs."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_file_create as create
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_statfs.inc.hepta"


def compose_statfs():
    previous = create.compose_file_create()
    extra, marker = SOURCE.read_bytes(), b"fn fs_route("
    capture = b"  branch dc_captured create_select("
    select = b'{"function":"create_route"}'
    anchor = b"block create_select("
    require(previous.count(capture) == previous.count(select) == previous.count(anchor)
            == extra.count(marker) == 1, "unexpected statfs route")
    route, helpers = extra.split(marker)
    previous = previous.replace(capture, b"  branch dc_captured fs_select(")
    previous = previous.replace(select, b'{"function":"fs_route"}')
    return previous.replace(anchor, route + anchor) + marker + helpers


def compile_statfs(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(create.compile_file_create(compiler)) ==
            "eec53af9e36fa93d2bfa9f84ea93e07bdfe5731805f7fdf7059cf56555bed4de",
            "file creation provider mismatch")
    return base.compile_bridge(compiler, compose_statfs())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("statfs", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
