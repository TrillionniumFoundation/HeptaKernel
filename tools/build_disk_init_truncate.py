#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add pathname truncate to the bounded directory and file graph."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_fallocate as fallocate
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_truncate.inc.hepta"


def compose_truncate():
    previous = fallocate.compose_fallocate()
    extra, marker = SOURCE.read_bytes(), b"fn truncate_route("
    capture = b"  branch dc_captured fallocate_select("
    select = b'{"function":"fallocate_route"}'
    anchor = b"block fallocate_select("
    require(previous.count(capture) == previous.count(select) == previous.count(anchor)
            == extra.count(marker) == 1, "unexpected truncate route")
    route, helpers = extra.split(marker)
    previous = previous.replace(capture, b"  branch dc_captured truncate_select(")
    previous = previous.replace(select, b'{"function":"truncate_route"}')
    return previous.replace(anchor, route + anchor) + marker + helpers


def compile_truncate(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(fallocate.compile_fallocate(compiler)) ==
            "47feb99c5e11871d8240157f0cf4e4b3adc918e22ee6e74695cee9c05edca6a7",
            "fallocate provider mismatch")
    return base.compile_bridge(compiler, compose_truncate())



def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("truncate", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
