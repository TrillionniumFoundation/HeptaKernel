#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the three disk-init entry compilers from the source-built kernel compiler."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_disk_init_base as base
from rebuild_disk_init_base import read, require

LOCKS = {
    "irq-user": "1d461996105e2e95c4b1158e18947dffb3d518f014d6f6ed37e33edc07a569d9",
    "syscall-capture": "bf83fb9cf3c4a88495beed6d4e2d9216e3814eef49272d400baba9707193809a",
    "user-frame": "c8e3e5436f7a5aded2b531198cfa15118c15064402a97f0fa025fa48860c7440",
}
CAPACITY = 11000
BRIDGE = {
    "compiler_source_sha256": "f00cb7563d8fd6cc27514ecab738b686b4864878273cc8492676bb9d90c9feb0",
    "compiler_sha256": "5e8237242d72d350ce6d73907f3a9fbfd3d2ed84ca11ca0698f4cbb61169622a",
}


def records():
    result = {"bridge": BRIDGE}
    for name, expected in LOCKS.items():
        info = json.loads(read(ROOT / f"compatibility/hia-{name}-toolchain-lock.json", expected))
        read(ROOT / info["base_lock"], info["base_lock_sha256"])
        read(ROOT / info["overlay"], info["overlay_sha256"])
        require(info["instruction_capacity"] == CAPACITY and info["commit"] == base.lock("kernel")["commit"],
                "entry compiler inputs differ")
        result[name] = info
    return result


def author(root, output):
    """Use the pinned author in an isolated subprocess, with each overlay applied separately."""
    base.check_source(root, base.manifest()["kernel"])
    sys.path.insert(0, str(root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    for name, info in records().items():
        if name == "bridge":
            # The original 10,000-op producer can compile this 9,989-op program.
            with patch.object(upstream, "CANDIDATE_INSTRUCTIONS", CAPACITY):
                source, shape = upstream.candidate_source()
            require(shape["ops"] <= upstream.CANDIDATE_INSTRUCTIONS, "bridge exceeds producer capacity")
        else:
            spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / info["overlay"])
            overlay = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(overlay)
            source, shape = overlay.candidate_source(upstream)
        require(shape["ops"] <= CAPACITY and source.startswith(base.HEADER), "unexpected program shape")
        directory = output / name
        directory.mkdir()
        path = directory / "candidate.hepta"
        path.write_bytes(source)
        read(path, info["compiler_source_sha256"])


def program(directory, info):
    source = read(directory / "candidate.hepta", info["compiler_source_sha256"])
    require(source.startswith(base.HEADER), "unexpected compiler header")
    return base.HEADER.replace(b"selfhost\n", b"selfhost_exec\n") + source[len(base.HEADER):]


def producer(build):
    info = base.inventory(build)
    require(json.loads((build / "base-build.json").read_bytes()) == info, "base build differs")
    return build / info["compilers"]["kernel"]["path"]


def inventory(build, output):
    producer(build)
    compiled = {}
    for name, info in records().items():
        path = output / name
        program(path, info)
        for target in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
            body = read(path / target, info["compiler_sha256"])
            require(os.access(path / target, os.X_OK), "compiler executable mode differs")
        initial = base.lock("kernel") if name == "bridge" else BRIDGE
        compiled[name] = dict(bytes=len(body), sha256=info["compiler_sha256"],
                              source_sha256=info["compiler_source_sha256"],
                              producer_sha256=initial["compiler_sha256"], path=name + "/compiler-rebuilt-2")
    return dict(schema="heptakernel.disk-init-entry-build.v1", compilers=compiled,
                instruction_capacity=CAPACITY, empty_path_rebuilds=2, full_linux_acceptance="HOLD")


def build(source, output):
    source = source.resolve(strict=True)
    output = output.resolve()
    initial = producer(source)
    output.mkdir(parents=True, exist_ok=False)
    base.run_python(output, Path(__file__).resolve(), "--author", "--base", source, "--output", output)
    for name, info in records().items():
        directory = output / name
        data = program(directory, info)
        compiler = initial if name == "bridge" else output / "bridge/compiler-rebuilt-2"
        for target in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
            compiler = base.isolated(directory, data, compiler, info["compiler_sha256"], target)
    result = inventory(source, output)
    (output / "entry-build.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--author", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.author:
        require(sys.flags.isolated and sys.flags.no_site and not sys.flags.optimize and sys.dont_write_bytecode,
                "author requires isolated Python without optimization or bytecode writes")
        author(args.base.resolve(strict=True) / "sources/kernel", args.output.resolve(strict=True))
    else:
        print(json.dumps(build(args.base, args.output), sort_keys=True))
