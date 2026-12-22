#!/usr/bin/env python3
"""Reproduce the separately pinned native HIA kernel-profile compiler.

The ordinary Core v8 compiler retains its existing lock and bootstrap. This
profile explicitly admits typed privileged operations; it is not a proof of
device or address-space ownership. Its upstream bootstrap authors Core source,
then executes three native generations and two empty-PATH self-rebuilds.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "compatibility/hia-kernel-toolchain-lock.json"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_compiler(directory: Path) -> dict:
    lock_bytes = LOCK.read_bytes()
    lock = json.loads(lock_bytes)
    if lock["schema"] != "heptakernel.hia-kernel-toolchain-lock.v1":
        raise RuntimeError("Unexpected kernel toolchain lock schema")
    report = json.loads((directory / "report.json").read_text())
    if (report["status"] != "PASS"
            or report["compiler_sha256"] != lock["compiler_sha256"]
            or report["source_sha256"] != lock["compiler_source_sha256"]):
        raise RuntimeError("Native kernel qualification does not match its lock")
    identities = {}
    for name, expected in (
        (lock["compiler_source"], lock["compiler_source_sha256"]),
        ("compiler", lock["compiler_sha256"]),
        ("compiler-rebuilt-1", lock["compiler_sha256"]),
        ("compiler-rebuilt-2", lock["compiler_sha256"]),
        *((f"B{i}.image.bin", lock["B1_B2_B3_sha256"]) for i in (1, 2, 3)),
    ):
        observed = digest((directory / name).read_bytes())
        if observed != expected:
            raise RuntimeError("Kernel compiler identity mismatch: " + name)
        identities[name] = observed
    return {"lock_sha256": digest(lock_bytes), "commit": lock["commit"],
            "profile": lock["profile"], "artifacts": identities,
            "qualification_report_sha256": digest((directory / "report.json").read_bytes())}


def source_identity(root: Path, commit: str) -> dict:
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args],
                                       text=True, timeout=30).strip()
    if Path(git("rev-parse", "--show-toplevel")).resolve() != root:
        raise RuntimeError("--root must identify the Hepta checkout itself")
    if git("rev-parse", "HEAD") != commit:
        raise RuntimeError("Hepta source does not match the separate kernel lock")
    if git("status", "--porcelain", "--untracked-files=all"):
        raise RuntimeError("Kernel-profile compiler source checkout must be clean")
    return {"commit": commit, "tree": git("rev-parse", "HEAD^{tree}"),
            "worktree_clean": True}


def require_atomic_observer(root: Path) -> None:
    # A clean sparse checkout can omit this non-Python qualification input.
    # Check it before the expensive native generations, retaining the original
    # upstream observer and every existing compiler qualification check.
    observer = root / "tests/fixtures/hia_kernel_atomic64_observer.c"
    if not observer.is_file():
        raise SystemExit(
            "Missing kernel-profile qualification input: " + str(observer)
            + ". Include tests/fixtures in the pinned Hepta sparse checkout "
            "or restore the file from that same commit using a full checkout, "
            "then retry. Native compilation has not started."
        )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    a = ap.parse_args()
    root, output = a.root.resolve(), a.output.resolve()
    if output.exists():
        raise SystemExit("Use a new output directory; previous evidence is retained")
    lock_bytes = LOCK.read_bytes()
    lock = json.loads(lock_bytes)
    if any(key.startswith("HEPTA_HIA_") for key in os.environ):
        raise SystemExit("Run without HEPTA_HIA_ owner selectors")
    identity = source_identity(root, lock["commit"])
    require_atomic_observer(root)
    command = [sys.executable, "-B", str(root / lock["qualification_script"]),
               "--output", str(output)]
    result = subprocess.run(command, capture_output=True, timeout=900,
                            env={**os.environ, "LC_ALL": "C"})
    output.mkdir(parents=True, exist_ok=True)
    (output / "bootstrap.stdout.log").write_bytes(result.stdout)
    (output / "bootstrap.stderr.log").write_bytes(result.stderr)
    receipt = {"schema": "heptakernel.hia-kernel-bootstrap.v1", "status": "FAIL",
               "source": identity, "command": command, "returncode": result.returncode}
    try:
        if result.returncode != 0:
            raise RuntimeError("Native kernel compiler qualification failed")
        receipt["compiler"] = validate_compiler(output)
        if source_identity(root, lock["commit"]) != identity or LOCK.read_bytes() != lock_bytes:
            raise RuntimeError("Bootstrap source identity changed")
        receipt["status"] = "PASS"
    except Exception as exc:
        receipt["error"] = str(exc)
    (output / "kernel-bootstrap-report.json").write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
