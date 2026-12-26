#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose single-CPU topology and priority queries into the native frame bridge."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
from build_disk_init_uname import compose_uname
from build_disk_init_rlimit import compose_limits
from build_disk_init_credential_queries import require, digest

ANCHOR = (b"  branch is_fstat metadata(metadata_raw,metadata_user,metadata_context) "
          b"path_stat_number(metadata_raw,metadata_user,metadata_context,metadata_number)\n")


def compose_cpu(bridge):
    marker = b"fn disk_init_put_cpu_field("
    extra = (ROOT / "src/disk_init_cpu_queries.inc.hepta").read_bytes()
    require(bridge.count(ANCHOR) == extra.count(marker) == 1, "unexpected CPU query boundary")
    route, helper = extra.split(marker)
    return bridge.replace(ANCHOR, route) + marker + helper


def build(compiler, output):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler.read_bytes()) == base.COMPILER, "unexpected compiler")
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    bridge = base.BRIDGE.read_bytes()
    require(base.compile_bridge(compiler, bridge) == objects[26].read_bytes(),
            "original bridge differs")
    source = compose_cpu(compose_limits(compose_uname(base.compose(bridge, base.QUERY.read_bytes()))))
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
