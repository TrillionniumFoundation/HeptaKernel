#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the isolated VM-view and shorter VM-view compilers from locked HIA."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from rebuild_disk_init_compilers import MANIFEST_SHA, author, checked, inputs, native, require, STAGES

LOCK = ROOT / "compatibility/hia-short-views/vm-toolchain-lock.json"
LOCK_SHA = "dcb8cbd4aba7a53fa26cd6447ecbe636c483d54971a68298ce9d31ded420782e"
BASE = "compatibility/hia-vm-views-toolchain-lock.json"
OVERLAY = "tools/hia_short_vm_views_overlay.py"
SHORT = ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")


def sources(root, kernel_compiler):
    files, producer, _ = inputs(root, kernel_compiler)
    active = json.loads(checked(LOCK, LOCK_SHA))
    parent = json.loads(checked(ROOT / BASE, active["vm_lock_sha256"]))
    for path, pin in active["kernel"].items():
        files["kernel/" + path] = checked(ROOT / path, pin)
    require(parent["native_producer_sha256"] == sha256(producer).hexdigest() and
            parent["compiler_sha256"] == active["native_producer_sha256"] and
            parent["core_authoring_commit"] == active["core_authoring_commit"] and
            parent["core_authoring_source_sha256"] == active["core_authoring_source_sha256"],
            "VM compiler chain differs")
    return files, producer, parent, active


def stages(build, parent, active, *, producer=None):
    directory = build / "vmviews"
    checked(directory / "candidate/candidate-seed.hepta", parent["compiler_source_sha256"])
    previous = producer
    for target, name, source_key, binary_key in STAGES:
        data = checked(directory / name, parent[source_key + "_sha256"])
        path = directory / target
        expected = parent[binary_key + "_sha256"]
        if producer:
            native(previous, data, path, expected, executable=True)
        checked(path, expected)
        require(path.stat().st_mode & 0o100, "non-executable original VM compiler")
        previous = path
    seed = checked(build / "candidate-seed.hepta", active["seed_source_sha256"])
    source = checked(build / "candidate-self.hepta", active["compiler_source_sha256"])
    for i, name in enumerate(SHORT):
        target = build / name
        if producer:
            native(previous, source if i else seed, target, active["compiler_sha256"], executable=True)
        checked(target, active["compiler_sha256"])
        require(target.stat().st_mode & 0o100, "non-executable short VM compiler")
        previous = target
    return dict(status="PASS", manifest_sha256=MANIFEST_SHA, lock_sha256=LOCK_SHA,
                compiler_sha256=active["compiler_sha256"], vm_compiler_sha256=parent["compiler_sha256"],
                kernel_compiler_sha256=parent["native_producer_sha256"], full_toolchain_requalification=False)


def rebuild(root, kernel_compiler, output, *, verify=False):
    files, producer, parent, active = sources(root, kernel_compiler)
    require(not output.is_symlink(), "linked VM compiler output")
    output = output.resolve()
    if not verify:
        if output.exists():
            raise FileExistsError(output)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            stage = Path(tmp)
            for name, data in files.items():
                path = stage / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            compiler = stage / "producer"
            compiler.write_bytes(producer)
            compiler.chmod(0o500)
            build = stage / "out"
            author(stage, "tools/hia_vm_views_overlay.py", build / "vmviews", parent)
            subprocess.run([sys.executable, "-I", "-S", "-B", stage / "kernel" / OVERLAY,
                            "--root", stage / "hepta", "--output", stage / "candidate"],
                           check=True, timeout=180, cwd=stage, stdout=subprocess.PIPE)
            for name in ("candidate-seed.hepta", "candidate-self.hepta"):
                (stage / "candidate" / name).rename(build / name)
            report = stages(build, parent, active, producer=compiler)
            require(sources(root, kernel_compiler) == (files, producer, parent, active),
                    "VM compiler inputs changed")
            (build / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
            build.rename(output)
    report = stages(output, parent, active)
    require((output / "report.json").read_text() == json.dumps(report, sort_keys=True, indent=2) + "\n",
            "short VM compiler receipt changed")
    return dict(report, fresh_native_runs=0 if verify else len(STAGES) + len(SHORT))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--kernel-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.kernel_compiler, args.output, verify=args.verify_only), sort_keys=True))
