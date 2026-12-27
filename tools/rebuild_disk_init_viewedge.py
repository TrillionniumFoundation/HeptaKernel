#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the user-view edge-copy compiler in isolation and verify all four generations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from rebuild_disk_init_compilers import MANIFEST, MANIFEST_SHA, checked, native, require

OVERLAY = "tools/hia_viewedge_overlay.py"
OVERLAY_SHA = "2e6192dc5e9c4002072d0d6eb56308f08f10bc9a7704c91366bff2ecca1d8259"
PRODUCER = "8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a"
SEED = "2a25c5879749fe91e70d26d6e25125936c929304ad1b1be78e82b7996d9b5a4f"
SELF = "1a69ddbe011ae2563e3364f51977f28c50cf4ef10baeaf4729780d0f0d829ca6"
COMPILER = "6b199893d8f8796b44b3b5e8a333c5ae507174e07e496f0843542952195ad0a9"
GENERATIONS = ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")


def inputs(root, userviews):
    manifest = json.loads(checked(MANIFEST, MANIFEST_SHA))
    manifest["kernel"][OVERLAY] = OVERLAY_SHA
    manifest["kernel"]["tools/hia_edge_overlay.py"] = "47ca80283fe2c9b2dd0aa6f3bab5ee43fca782c955354886ab7ef4cac9e2cffb"
    files = {Path(group) / name: checked(base / name, digest)
             for group, base in (("kernel", ROOT), ("hepta", root))
             for name, digest in manifest[group].items()}
    return files, checked(userviews, PRODUCER), manifest["commit"]


def sources(folder):
    seed = checked(folder / "candidate-seed.hepta", SEED)
    successor = checked(folder / "candidate-self.hepta", SELF)
    require(seed.split(b"\n", 1)[1] == successor.split(b"\n", 1)[1], "compiler body changed")
    return seed, successor


def validate(folder, commit):
    sources(folder)
    for name in GENERATIONS:
        path = folder / name
        require(not path.is_symlink() and path.stat().st_mode & 0o111, "invalid compiler path")
        checked(path, COMPILER)
    return dict(status="PASS", compiler_sha256=COMPILER, authoring_commit=commit,
                producer_sha256=PRODUCER, seed_sha256=SEED, successor_sha256=SELF,
                generations=len(GENERATIONS), full_toolchain_requalification=False)


def rebuild(root, userviews, output, verify=False):
    files, producer, commit = inputs(root, userviews)
    require(not output.is_symlink(), "linked output directory")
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
            build = stage / "build"
            subprocess.run([sys.executable, "-ISB", stage / "kernel" / OVERLAY,
                            "--root", stage / "hepta", "--output", build],
                           cwd=stage, check=True, timeout=180)
            seed, successor = sources(build)
            compiler = stage / "producer"
            compiler.write_bytes(producer)
            compiler.chmod(0o500)
            for i, name in enumerate(GENERATIONS):
                checked(compiler, COMPILER if i else PRODUCER)
                native(compiler, successor if i else seed, build / name, COMPILER, executable=True)
                compiler = build / name
            validate(build, commit)
            require(inputs(root, userviews) == (files, producer, commit), "input drift during bootstrap")
            build.rename(output)
    return dict(validate(output, commit), fresh_native_runs=0 if verify else len(GENERATIONS))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--userviews-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.userviews_compiler, args.output, args.verify), sort_keys=True))
