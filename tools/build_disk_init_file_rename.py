#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Relabel and exchange live regular-file names without changing inode identity."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_openat2 as how
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_file_rename.inc.hepta"


def compose_file_rename():
    previous = how.compose_openat2()
    require(digest(previous) == "9aeea289454f664fa787fcf9afc88e7ec372a6edf6751eca941ba10ded9cf39e",
            "openat2 source mismatch")
    extra, marker = SOURCE.read_bytes(), b"fn file_row_at("
    first = b"  branch file conflict(regular_source,regular_target,te,tx)"
    last = b"block same(su:mutbuf,sc:mutbuf,sb:usize,st:u64,ss:u64,sd:u64,se:bool,sx:bool)"
    require(previous.count(first) == previous.count(last) == extra.count(marker) == 1,
            "file rename anchor mismatch")
    start = previous.index(first)
    end = previous.index(last, start)
    require(b"\nend\n" not in previous[start:end], "cross-function edit")
    route, helpers = extra.split(marker)
    return previous[:start] + route + previous[end:] + marker + helpers


def compile_file_rename(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(how.compile_openat2(compiler)) ==
            "8c1787e353b8cceb5d48b4b94a74b56279a7adcaa97b7d293b7a8008f9fa8d5b",
            "openat2 provider mismatch")
    return base.compile_bridge(compiler, compose_file_rename())


def build(compiler, disjoint, output):
    from disk_init_usercopy_profiles import build_profile
    return build_profile("file-rename", compiler, disjoint, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
