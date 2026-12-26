#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add normal-personality uname to the isolated disk-init bridge."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
from build_disk_init_credential_queries import require, digest

ANCHOR = (b"  branch own_identity identity_one(number_raw,number_context) "
          b"zero_identity(number_raw,number_user,number_context,number)\n")
PROFILE = b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_uname64)\n"


def compose_uname(bridge):
    """Keep existing frame and UTS provider bodies, replacing one fallback edge."""
    retained = (ROOT / "src/x86_uname64.hepta").read_bytes()
    require(digest(retained) == "c31a231fd33d31250da87c8d0a3fa79065d399c964012395b911614e35cb67de"
            and retained.startswith(PROFILE), "uname source changed")
    addition = (ROOT / "src/disk_init_uname.inc.hepta").read_bytes()
    marker = b"fn disk_init_uts_snapshot("
    require(bridge.count(ANCHOR) == addition.count(marker) == 1 and bridge.endswith(b"end\n"),
            "unexpected bridge or uname addition")
    route, helper = addition.split(marker)
    return bridge.replace(ANCHOR, route) + marker + helper + retained[len(PROFILE):]


def build(compiler, output):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler.read_bytes()) == base.COMPILER, "unexpected compiler")
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    bridge = base.BRIDGE.read_bytes()
    require(base.compile_bridge(compiler, bridge) == objects[26].read_bytes(),
            "original bridge differs")
    source = compose_uname(base.compose(bridge, base.QUERY.read_bytes()))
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
