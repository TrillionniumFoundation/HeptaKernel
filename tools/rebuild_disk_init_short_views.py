#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bootstrap the optional short x86 encoding modes with the locked disjoint HIA compiler."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from rebuild_disk_init_compilers import MANIFEST, MANIFEST_SHA, checked, native, require

OVERLAY = "tools/hia_short_views_overlay.py"
LOCK = "compatibility/hia-short-views/toolchain-lock.json"
LOCK_SHA = "eeee03fc52c6ac0cce04d33cc913db5330e36a48cd2fe0b5d8f182bd66174f0f"
USER_OVERLAY = "tools/hia_short_user_views_overlay.py"
USER_LOCK = "compatibility/hia-short-views/user-toolchain-lock.json"
USER_LOCK_SHA = "069fd3251c90133f42f8edef9b3e3ce5b6af0af03a965c9bc0b36d1ebbe154bc"
STAGES = ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")


def inputs(root, disjoint, *, user=False):
    manifest = json.loads(checked(MANIFEST, MANIFEST_SHA))
    lock = json.loads(checked(ROOT / USER_LOCK, USER_LOCK_SHA) if user else checked(ROOT / LOCK, LOCK_SHA))
    require(manifest["commit"] == lock["core_authoring_commit"] and
            lock["core_authoring_source_sha256"] in manifest["hepta"].values(), "wrong authoring inputs")
    manifest["kernel"]["tools/hia_edge_overlay.py"] = lock["edge_overlay_sha256"]
    if user:
        manifest["kernel"]["tools/hia_viewedge_overlay.py"] = lock["viewedge_overlay_sha256"]
        manifest["kernel"][OVERLAY] = lock["short_overlay_sha256"]
    manifest["kernel"][USER_OVERLAY if user else OVERLAY] = lock["overlay_sha256"]
    files = {f"{key}/{name}": checked(folder / name, expected)
             for key, folder in (("hepta", root), ("kernel", ROOT))
             for name, expected in manifest[key].items()}
    return files, lock, checked(disjoint, lock["native_producer_sha256"])


def validate(directory, lock, *, user=False):
    checked(directory / "candidate-seed.hepta", lock["seed_source_sha256"])
    checked(directory / "candidate-self.hepta", lock["compiler_source_sha256"])
    for stage in STAGES:
        path = directory / stage
        checked(path, lock["compiler_sha256"])
        require(path.stat().st_mode & 0o100, "non-executable compiler")
    return dict(status="PASS", compiler_sha256=lock["compiler_sha256"], source_sha256=lock["compiler_source_sha256"],
                producer_sha256=lock["native_producer_sha256"], lock_sha256=USER_LOCK_SHA if user else LOCK_SHA, manifest_sha256=MANIFEST_SHA,
                full_toolchain_requalification=False)


def rebuild(root, disjoint, output, *, verify=False, user=False):
    files, lock, producer = inputs(root, disjoint, user=user)
    require(not output.is_symlink(), "linked short-views output")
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
            candidate = stage / "candidate"
            subprocess.run([sys.executable, "-I", "-S", "-B", stage / "kernel" / (USER_OVERLAY if user else OVERLAY),
                            "--root", stage / "hepta", "--output", candidate],
                           cwd=stage, check=True, timeout=180, stdout=subprocess.PIPE)
            seed = checked(candidate / "candidate-seed.hepta", lock["seed_source_sha256"])
            source = checked(candidate / "candidate-self.hepta", lock["compiler_source_sha256"])
            compiler = stage / "producer"
            compiler.write_bytes(producer)
            compiler.chmod(0o500)
            build = stage / "out"
            build.mkdir()
            (build / "candidate-seed.hepta").write_bytes(seed)
            (build / "candidate-self.hepta").write_bytes(source)
            for i, name in enumerate(STAGES):
                checked(compiler, lock["compiler_sha256" if i else "native_producer_sha256"])
                native(compiler, source if i else seed, build / name, lock["compiler_sha256"], executable=True)
                compiler = build / name
            record = validate(build, lock, user=user)
            (build / "report.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
            require(inputs(root, disjoint, user=user) == (files, lock, producer), "short-views bootstrap inputs changed")
            build.rename(output)
    record = validate(output, lock, user=user)
    require((output / "report.json").read_text() == json.dumps(record, sort_keys=True, indent=2) + "\n",
            "short-views compiler report changed")
    return dict(record, fresh_native_runs=0 if verify else len(STAGES))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    producer = parser.add_mutually_exclusive_group(required=True)
    producer.add_argument("--disjoint-compiler", type=Path)
    producer.add_argument("--userviews-compiler", type=Path, help="build the exact-import UserViews variant")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    print(json.dumps(rebuild(args.root, args.disjoint_compiler or args.userviews_compiler, args.output,
                             verify=args.verify_only, user=args.userviews_compiler is not None), sort_keys=True))
