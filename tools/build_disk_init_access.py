#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add pathname access checks for the single-owner RAM namespace."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_directory_chmod as chmod
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_access.inc.hepta"


def compose_access():
    previous = chmod.compose_directory_chmod()
    extra, marker = SOURCE.read_bytes(), b"fn access_route("
    capture = b"  branch dc_captured chmod_select("
    select = b'{"function":"chmod_route"}'
    anchor = b"block chmod_select("
    require(previous.count(capture) == previous.count(select) == previous.count(anchor)
            == extra.count(marker) == 1, "unexpected access route")
    route, helpers = extra.split(marker)
    previous = previous.replace(capture, b"  branch dc_captured access_select(")
    previous = previous.replace(select, b'{"function":"access_route"}')
    return previous.replace(anchor, route + anchor) + marker + helpers


def compile_access(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(chmod.compile_directory_chmod(compiler)) ==
            "59b29495deefd2b1a4a4e0bf2369da47986ee41684d9a2f49c2b6c41688f9ecc",
            "directory chmod provider mismatch")
    return base.compile_bridge(compiler, compose_access())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("access", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
