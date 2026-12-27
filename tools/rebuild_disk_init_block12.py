#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild a block-local compiler using the locked disjoint producer."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rebuild_disk_init_compact as parent
from rebuild_disk_init_compilers import checked, native, require

OVERLAY = "tools/hia_block12_overlay.py"
LOCK = "compatibility/hia-block12/toolchain-lock.json"
PINS = {OVERLAY: "7c2881698aa540adb7f2b49333758d3a5708f5911c6c02358ab74ff3d4885782", LOCK: "2bedcb10af68babe83343512cb8e6dfff5bbdc9a4e454d3864ea1d4fd16d0d9e"}
OVERLAY14 = "tools/hia_block14_overlay.py"
LOCK14 = "compatibility/hia-block14/toolchain-lock.json"
PINS14 = {OVERLAY: PINS[OVERLAY], OVERLAY14: "a24a373f90dbc2192e2256d66b31bc6f584df8cfd6d200895803fb62c5559997", LOCK14: "79c23a8af1e7b28405754d8efb6f812c455690ce67115589431f1d1f8e1dc3d4"}
SOURCES = (("bridge-seed.hepta", "seed_source_sha256"), ("bridge.hepta", "bridge_source_sha256"),
           ("candidate-self.hepta", "compiler_source_sha256"))
STAGES = ("bridge-seed", "bridge", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")


def inputs(root, disjoint, *, block14=False):
    files, predecessor, producer = parent.inputs(root, disjoint, compact12=not block14, compact14=block14)
    for name, expected in (PINS14 if block14 else PINS).items():
        files["kernel/" + name] = checked(ROOT / name, expected)
    lock = json.loads(files["kernel/" + (LOCK14 if block14 else LOCK)])
    for field in ("core_authoring_commit", "core_authoring_source_sha256", "native_producer_sha256",
                  "compact_layout", "metadata"):
        require(lock[field] == predecessor[field], "changed block compiler bootstrap contract")
    return files, lock, producer


def expected(lock, index):
    return lock["bridge_compiler_sha256" if index < 2 else "compiler_sha256"]


def validate(directory, lock, *, block14=False):
    for name, key in SOURCES:
        checked(directory / name, lock[key])
    for i, name in enumerate(STAGES):
        path = directory / name
        checked(path, expected(lock, i))
        require(path.stat().st_mode & 0o100, "missing native compiler mode")
    return dict(status="PASS", lock_sha256=PINS14[LOCK14] if block14 else PINS[LOCK], manifest_sha256=parent.MANIFEST_SHA,
                producer_sha256=lock["native_producer_sha256"], compiler_sha256=lock["compiler_sha256"],
                bridge_sha256=lock["bridge_compiler_sha256"], full_toolchain_requalification=False)


def rebuild(root, disjoint, output, *, verify=False, block14=False):
    files, lock, producer = inputs(root, disjoint, block14=block14)
    require(not output.is_symlink(), "linked block compiler output")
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
            for name, flags in (("bridge", ["--bridge"]), ("target", [])):
                subprocess.run([sys.executable, "-I", "-S", "-B", stage / "kernel" / (OVERLAY14 if block14 else OVERLAY),
                                "--root", stage / "hepta", "--output", stage / name, *flags],
                               cwd=stage, check=True, timeout=180, stdout=subprocess.PIPE)
            build = stage / "out"
            build.mkdir()
            paths = ("bridge/candidate-seed.hepta", "bridge/candidate-self.hepta", "target/candidate-self.hepta")
            for (name, key), path in zip(SOURCES, paths, strict=True):
                (build / name).write_bytes(checked(stage / path, lock[key]))
            compiler = stage / "producer"
            compiler.write_bytes(producer)
            compiler.chmod(0o500)
            for i, name in enumerate(STAGES):
                checked(compiler, expected(lock, i-1) if i else lock["native_producer_sha256"])
                source, key = SOURCES[min(i, 2)]
                native(compiler, checked(build / source, lock[key]), build / name, expected(lock, i), executable=True)
                compiler = build / name
            record = validate(build, lock, block14=block14)
            (build / "report.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
            require(inputs(root, disjoint, block14=block14) == (files, lock, producer), "block compiler inputs changed")
            build.rename(output)
    record = validate(output, lock, block14=block14)
    require((output / "report.json").read_text() == json.dumps(record, sort_keys=True, indent=2) + "\n",
            "block compiler report changed")
    return dict(record, fresh_native_runs=0 if verify else len(STAGES))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--block14", action="store_true", help="build the 14-value profile")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.disjoint_compiler, args.output, verify=args.verify, block14=args.block14), sort_keys=True))
