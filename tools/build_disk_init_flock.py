#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Share advisory whole-file locks between descriptor aliases."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_statfs as statfs
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_flock.inc.hepta"


def compose_flock():
    previous = statfs.compose_statfs()
    extra, marker = SOURCE.read_bytes(), b"fn lock_route("
    capture = b"  branch dc_captured fs_select("
    select = b'{"function":"fs_route"}'
    anchor = b"block fs_select("
    require(previous.count(capture) == previous.count(select) == previous.count(anchor)
            == extra.count(marker) == 1, "unexpected flock route")
    route, helpers = extra.split(marker)
    previous = previous.replace(capture, b"  branch dc_captured lock_select(")
    previous = previous.replace(select, b'{"function":"lock_route"}')
    result = b"  ret(fm_final)\n"
    require(previous.count(result) == 1, "flock retirement hook")
    previous = previous.replace(result, b'  locks_final:u32 = call(ucb_legacy_lraw,'
                                b'ucb_legacy_lcontext,fm_original,fm_final) '
                                b'{"function":"lock_retire"}\n  ret(locks_final)\n')
    return previous.replace(anchor, route + anchor) + marker + helpers


def compile_flock(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(statfs.compile_statfs(compiler)) ==
            "b13aea088851239bd64b68b7a477a0a7cdec4565ac78e610942f9ae583f5b02d",
            "statfs provider mismatch")
    return base.compile_bridge(compiler, compose_flock())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("flock", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
