#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce a four-, twelve- or fourteen-value compact compiler from the disjoint producer."""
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

OVERLAY = "tools/hia_compact_overlay.py"
LOCK = "compatibility/hia-compact/toolchain-lock.json"
EXTRA = {
    OVERLAY: "e83487b6948b17f2f4da997edc51bae31d44c67b0caf9c9c92187b7451bd074c",
    LOCK: "7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac",
}
OVERLAY12 = "tools/hia_compact12_overlay.py"
LOCK12 = "compatibility/hia-compact12/toolchain-lock.json"
EXTRA12 = {
    OVERLAY12: "94a546d25c3acee89d6ef699e220e5c3519a51e37013afbd13ca70475bb8efef",
    LOCK12: "df4a577dcb4ace929051c0fb286fff57e167f045ec29df7e3c388387ece09dfd",
}
OVERLAY14 = "tools/hia_compact14_overlay.py"
LOCK14 = "compatibility/hia-compact14/toolchain-lock.json"
EXTRA14 = {
    OVERLAY14: "5218a7e1931cd82e017d3e294a24e8c379688e65ef96aa247138d43aae6f8110",
    LOCK14: "c1ffc1e670584c2a4b53c50b5de75bfc0a8fe94cf6f05c2e58191286bf17a1cb",
}
BINARIES = ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")


def inputs(root, disjoint, *, compact12=False, compact14=False):
    manifest = json.loads(checked(MANIFEST, MANIFEST_SHA))
    manifest["kernel"].update(EXTRA)
    require(not (compact12 and compact14), "conflicting private layouts")
    if compact14:
        manifest["kernel"].update(EXTRA14)
    if compact12 or compact14:
        manifest["kernel"].update(EXTRA12)
    files = {f"{key}/{name}": checked(folder / name, expected)
             for key, folder in (("hepta", root), ("kernel", ROOT))
             for name, expected in manifest[key].items()}
    lock = json.loads(files["kernel/" + (LOCK14 if compact14 else LOCK12 if compact12 else LOCK)])
    require(lock["core_authoring_commit"] == manifest["commit"] and
            lock["core_authoring_source_sha256"] in manifest["hepta"].values() and
            lock["native_successor_rebuilds"] == 3, "compact bootstrap inputs differ")
    return files, lock, checked(disjoint, lock["native_producer_sha256"])


def validate(directory, lock, *, compact12=False, compact14=False):
    seed = checked(directory / "candidate-seed.hepta", lock["seed_source_sha256"])
    source = checked(directory / "candidate-self.hepta", lock["compiler_source_sha256"])
    require(seed.split(b"\n", 1)[1] == source.split(b"\n", 1)[1], "compiler bodies differ")
    for name in BINARIES:
        path = directory / name
        checked(path, lock["compiler_sha256"])
        require(path.stat().st_mode & 0o100, f"compiler mode missing on {path}")
    return dict(status="PASS", compiler_sha256=lock["compiler_sha256"], source_sha256=lock["compiler_source_sha256"],
                producer_sha256=lock["native_producer_sha256"],
                lock_sha256=EXTRA14[LOCK14] if compact14 else EXTRA12[LOCK12] if compact12 else EXTRA[LOCK],
                manifest_sha256=MANIFEST_SHA, full_toolchain_requalification=False)


def rebuild(root, disjoint, output, *, verify=False, compact12=False, compact14=False):
    require(not output.is_symlink(), "linked compact output directory")
    output = output.resolve()
    files, lock, producer = inputs(root, disjoint, compact12=compact12, compact14=compact14)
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
            candidate = stage / "candidate"
            subprocess.run([sys.executable, "-I", "-S", "-B", stage / "kernel" /
                            (OVERLAY14 if compact14 else OVERLAY12 if compact12 else OVERLAY),
                            "--root", stage / "hepta", "--output", candidate],
                           cwd=stage, check=True, timeout=180, stdout=subprocess.PIPE)
            build = stage / "out"
            build.mkdir()
            seed = checked(candidate / "candidate-seed.hepta", lock["seed_source_sha256"])
            source = checked(candidate / "candidate-self.hepta", lock["compiler_source_sha256"])
            (build / "candidate-seed.hepta").write_bytes(seed)
            (build / "candidate-self.hepta").write_bytes(source)
            compiler = stage / "producer"
            compiler.write_bytes(producer)
            compiler.chmod(0o500)
            for i, name in enumerate(BINARIES):
                checked(compiler, lock["compiler_sha256" if i else "native_producer_sha256"])
                native(compiler, source if i else seed, build / name, lock["compiler_sha256"], executable=True)
                compiler = build / name
            report = validate(build, lock, compact12=compact12, compact14=compact14)
            (build / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
            require(inputs(root, disjoint, compact12=compact12, compact14=compact14) == (files, lock, producer), "compact bootstrap inputs changed")
            build.rename(output)
    record = validate(output, lock, compact12=compact12, compact14=compact14)
    require((output / "report.json").read_text() == json.dumps(record, sort_keys=True, indent=2) + "\n",
            "compact receipt changed")
    return dict(record, fresh_native_runs=0 if verify else 4)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    layout = parser.add_mutually_exclusive_group()
    layout.add_argument("--compact14", action="store_true", help="build the isolated 14-value private layout")
    layout.add_argument("--compact12", action="store_true", help="build the isolated 12-value private layout")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.disjoint_compiler, args.output, verify=args.verify,
                             compact12=args.compact12, compact14=args.compact14), sort_keys=True))
