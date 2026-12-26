#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add query-only RLIMIT_NOFILE routes to a disk-init frame bridge."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
from build_disk_init_uname import compose_uname
from build_disk_init_credential_queries import require, digest

ANCHOR = (b"  branch is_exit exit_begin(exit_context,exit_number) "
          b"metadata_number(exit_raw,exit_user,exit_context,exit_number)\n")


def compose_limits(bridge):
    require(bridge.count(ANCHOR) == 1, "unexpected exit continuation")
    return bridge.replace(ANCHOR, (ROOT / "src/disk_init_rlimit.inc.hepta").read_bytes())


def build(compiler, output):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler.read_bytes()) == base.COMPILER, "unexpected compiler")
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    bridge = base.BRIDGE.read_bytes()
    require(base.compile_bridge(compiler, bridge) == objects[26].read_bytes(),
            "original bridge differs")
    source = compose_limits(compose_uname(base.compose(bridge, base.QUERY.read_bytes())))
    (output / "bridge.hepta").write_bytes(source)
    objects[26].write_bytes(base.compile_bridge(compiler, source))
    base.link(output, objects)
    return dict(native_objects=len(objects), full_linux_acceptance="HOLD", default_changed=False,
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], output / "bridge.hepta", output / "guest.elf", output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), sort_keys=True))
