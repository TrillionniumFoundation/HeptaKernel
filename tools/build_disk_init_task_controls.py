#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the per-task mask and name extension at native object slot 075."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_disk_init_credential_queries as base
from build_disk_init_credential_queries import require, digest

COMPILER = "8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a"
PARENT = "3588df71bded023f2f7b497aaa6df87962b9009fc55473b51998b5f91fb3f569"
SOURCE = ROOT / "src/disk_init_usercopy_frame.hepta"
EXTRA = ROOT / "src/disk_init_task_controls.inc.hepta"
ABI = ROOT / "compatibility/disk-init-usercopy-frame-abi.json"
OFFSET, SIZE = 119040, 32
ANCHOR = (b"  branch route_v95 ioctl_process(ucb_ioctl_select_io_raw,ucb_ioctl_select_io_user,"
          b"ucb_ioctl_select_io_context) legacy(ucb_ioctl_select_io_raw,ucb_ioctl_select_io_user,"
          b"ucb_ioctl_select_io_context)\n")


def compose_task():
    retained, extra, contract = SOURCE.read_bytes(), EXTRA.read_bytes(), ABI.read_bytes()
    require(digest(retained) == "d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e"
            and digest(contract) == "b03ee44342ff27c70595e7bcf9756e733812b7257193ce77eb3e40c0edc19661",
            "usercopy source or layout changed")
    abi = json.loads(contract)
    end = max(row["offset"] + row["bytes"] for row in abi["regions"].values())
    require(end == 119032 and end <= OFFSET and OFFSET + SIZE <= abi["root_bytes"][2],
            "task state overlaps usercopy regions")
    marker = b"fn task_control("
    require(retained.count(ANCHOR) == extra.count(marker) == 1, "route anchor")
    route, helpers = extra.split(marker)
    return retained.replace(ANCHOR, route) + marker + helpers


def compile_task(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler.read_bytes()) == COMPILER, "wrong User-view compiler")
    require(digest(base.compile_bridge(compiler, SOURCE.read_bytes())) == PARENT,
            "original usercopy object differs")
    return base.compile_bridge(compiler, compose_task())


def build(compiler, output):
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    require(objects[75].name == "075-usercopy-frame.o"
            and digest(objects[75].read_bytes()) == PARENT, "unexpected usercopy provider")
    source = compose_task()
    (output / "task.hepta").write_bytes(source)
    objects[75].write_bytes(compile_task(compiler))
    require(source == compose_task(), "task inputs changed")
    base.link(output, objects)
    return dict(task_region=[OFFSET, OFFSET+SIZE], native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[75], output / "task.hepta", output / "guest.elf", output / "guest32.elf")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.output), sort_keys=True))
