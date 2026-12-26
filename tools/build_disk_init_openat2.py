#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode Linux open_how and open an existing RAM file."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_file_modes as modes
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_openat2.inc.hepta"


def compose_openat2():
    previous = modes.compose_file_modes()
    extra, marker = SOURCE.read_bytes(), b"fn how_route("
    capture = b"  branch dc_captured file_select("
    select = b'{"function":"file_route"}'
    anchor = b"block file_select("
    require(previous.count(capture) == previous.count(select) == previous.count(anchor)
            == extra.count(marker) == 1, "unexpected openat2 route")
    route, helpers = extra.split(marker)
    previous = previous.replace(capture, b"  branch dc_captured how_select(")
    previous = previous.replace(select, b'{"function":"how_route"}')
    return previous.replace(anchor, route + anchor) + marker + helpers


def compile_openat2(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(modes.compile_file_modes(compiler)) ==
            "cedaf3687c0607009335a13e570cceb786414261f511985c87df916e72e646fc",
            "file modes provider mismatch")
    return base.compile_bridge(compiler, compose_openat2())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("openat2", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
