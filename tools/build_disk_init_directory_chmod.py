#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose owner metadata changes for the live disk-init directory records."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_truncate as truncate
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_directory_chmod.inc.hepta"


def compose_directory_chmod():
    previous = truncate.compose_truncate()
    extra, marker = SOURCE.read_bytes(), b"fn chmod_route("
    capture = b"  branch dc_captured truncate_select("
    select = b'{"function":"truncate_route"}'
    anchor = b"block truncate_select("
    permission_limit = b'mode_max:u64 = const() {"value":17407}'
    require(previous.count(capture) == previous.count(select) == previous.count(anchor)
            == previous.count(permission_limit) == extra.count(marker) == 1,
            "unexpected chmod route")
    route, helpers = extra.split(marker)
    previous = previous.replace(capture, b"  branch dc_captured chmod_select(")
    previous = previous.replace(select, b'{"function":"chmod_route"}')
    # chmod admits S_ISUID and S_ISGID in addition to the mkdir permission bits.
    previous = previous.replace(permission_limit, b'mode_max:u64 = const() {"value":20479}')
    return previous.replace(anchor, route + anchor) + marker + helpers


def compile_directory_chmod(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(truncate.compile_truncate(compiler)) ==
            "9077ae73ac79246d34432cabaa67469a9307e8c9ea6c822c9ecbdf550d9f24de",
            "truncate provider mismatch")
    return base.compile_bridge(compiler, compose_directory_chmod())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("directory-chmod", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
