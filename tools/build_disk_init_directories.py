#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the umask-aware disk-init directory extension with pinned User-view HIA."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
import build_disk_init_task_controls as task
from build_disk_init_credential_queries import require, digest

SOURCE = ROOT / "src/disk_init_directories.inc.hepta"
OFFSET, SIZE = 119072, 8 * 48
ANCHOR = b"  branch route_v11 select(raw,user,context) invalid()\n"


def compose_directories():
    previous = task.compose_task()
    contract = json.loads(task.ABI.read_bytes())
    layout = contract["regions"]["namespace"]
    require(layout == dict(offset=65600, bytes=96) and task.OFFSET + task.SIZE == OFFSET
            and OFFSET + SIZE <= contract["root_bytes"][2], "layout mismatch")
    extra, marker = SOURCE.read_bytes(), b"fn dir_route("
    require(previous.count(ANCHOR) == extra.count(marker) == 1, "directory route mismatch")
    route, helper = extra.split(marker)
    return previous.replace(ANCHOR, route) + marker + helper


def compile_directories(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(task.compile_task(compiler)) ==
            "c2a2f82883ec214e5985b6ce9e22fc425e73619b86503264469d298326289671",
            "task provider changed")
    return base.compile_bridge(compiler, compose_directories())


def build(compiler, output):
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    require(objects[75].name == "075-usercopy-frame.o"
            and digest(objects[75].read_bytes()) == task.PARENT, "unexpected usercopy provider")
    source = compose_directories()
    (output / "directories.hepta").write_bytes(source)
    objects[75].write_bytes(compile_directories(compiler))
    require(source == compose_directories(), "directory inputs changed")
    base.link(output, objects)
    return dict(directory_region=[OFFSET, OFFSET + SIZE], native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[75], output / "directories.hepta", output / "guest.elf",
                    output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), sort_keys=True))
