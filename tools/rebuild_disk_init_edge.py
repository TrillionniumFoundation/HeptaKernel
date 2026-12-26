#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the edge-copy compiler in isolation and verify all four generations."""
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

OVERLAY = "tools/hia_edge_overlay.py"
OVERLAY_SHA = "47ca80283fe2c9b2dd0aa6f3bab5ee43fca782c955354886ab7ef4cac9e2cffb"
PRODUCER = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SEED = "d3fcee8bc474ddd6bae8bc97264cfc02c82f2ee307b2f5120acc5a3214c220cd"
SELF = "3d18009bc2ca454bd52b2da3dd28a1213e42438c61df6ffef3b73d994d2e79eb"
COMPILER = "89e470d87d15205ea6ceba6f0e78c8879b11437ad539a01d3415c54a5afef998"
GENERATIONS = ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")


def inputs(root, disjoint):
    manifest = json.loads(checked(MANIFEST, MANIFEST_SHA))
    manifest["kernel"][OVERLAY] = OVERLAY_SHA
    files = {Path(group) / name: checked(base / name, digest)
             for group, base in (("kernel", ROOT), ("hepta", root))
             for name, digest in manifest[group].items()}
    return files, checked(disjoint, PRODUCER), manifest["commit"]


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


def rebuild(root, disjoint, output, verify=False):
    files, producer, commit = inputs(root, disjoint)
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
            require(inputs(root, disjoint) == (files, producer, commit), "input drift during bootstrap")
            build.rename(output)
    return dict(validate(output, commit), fresh_native_runs=0 if verify else len(GENERATIONS))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.disjoint_compiler, args.output, args.verify), sort_keys=True))
