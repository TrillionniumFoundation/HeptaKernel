#!/usr/bin/env python3
"""Record one authorized host header campaign and preserve all original bytes.

This is the checkpoint driver used for architecture labels derived from the
fixed source tree. Qualification itself stays in linux_headers_export.py.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch")
    parser.add_argument("--source-label", default="source-all-v2")
    parser.add_argument("--attempt", help="Unique retained attempt label, for an explained source-slice correction")
    parser.add_argument("--durable", type=Path, required=True)
    args = parser.parse_args()
    attempt = args.attempt or args.arch
    if any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in attempt):
        raise ValueError("unsafe attempt label")
    root = Path(__file__).resolve().parents[3]
    task = root.parent
    validation = root / "validation/linux-uapi-exports-20261207"
    if any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in args.source_label):
        raise ValueError("unsafe source evidence label")
    preparation = json.loads((validation / args.source_label / "source-preparation.json").read_text())
    if args.arch not in preparation["arch_labels_from_pinned_tree"]:
        raise ValueError("architecture label is absent from the fixed source tree")
    durable = args.durable.resolve()
    maximum = 6_000_000
    current = sum(p.stat().st_size for p in durable.iterdir() if p.is_file())
    reserve_bytes, receipt_reserve_bytes = 2_000_000, 16_000
    if (current + reserve_bytes + receipt_reserve_bytes > maximum
            or shutil.disk_usage(durable).free < reserve_bytes + receipt_reserve_bytes + 64_000):
        raise RuntimeError("stop before a new qualification: pending storage headroom is insufficient")
    spec = importlib.util.spec_from_file_location("capsule", root / "tools/linux_headers_capsule.py")
    capsule = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(capsule)
    bases = {"x86": validation / "x86/original-evidence.tar.xz",
             "inputs": validation / "capsule-storage/input-and-host-tests.tar.xz",
             "source_update": validation / "capsule-storage/source-symlink-update.tar.xz"}
    fixed = {"x86": "006c919adf714e007917f52d252909f75ea06302746acc0043671c15c5263eac",
             "inputs": "e5f40b1b04f017d21b4c4892bfd06cc2dbec5e647fdaf9a251a585084de86d74",
             "source_update": "ebd88217771979b85b5900813c81a27ab12cf1256ad01550b18058f1485dd98b"}
    for name, expected in fixed.items():
        if sha(bases[name].read_bytes()) != expected:
            raise ValueError("immutable initial archive changed: " + name)
    # Use a fixed small set of published bases; later architectures need not
    # form an ever-growing chain of unrelated architecture dependencies.
    previous_archives = [validation / "capsule-storage" / name for name in
                         ("arm64-capsule.tar.xz", "arm64-symlink-inputs-capsule.tar.xz")]
    for previous in sorted(previous_archives):
        bases[previous.name.removesuffix("-capsule.tar.xz")] = previous
    evidence = validation / attempt
    if evidence.exists() and any(evidence.iterdir()):
        raise RuntimeError("refuse to overwrite existing architecture evidence")
    evidence.mkdir(parents=True, exist_ok=True)
    work = task / "uapi-export-runs" / attempt
    raw = task / "uapi-raw-archives" / (attempt + ".tar.xz")
    temporary = task / "uapi-raw-archives" / (attempt + "-capsule.tar.xz")
    destination = durable / temporary.name
    reservation = durable / (attempt + ".capsule.reserve")
    receipt_reservation = durable / (attempt + ".receipt.reserve")
    if raw.exists() or temporary.exists() or destination.exists():
        raise RuntimeError("refuse to overwrite an original or pending checkpoint")
    # Reserve real filesystem blocks before any new qualification, including
    # room for its receipt. Reuse these blocks without truncating them first so
    # concurrent task writes cannot consume the promised checkpoint capacity.
    for path, size in [(reservation, reserve_bytes), (receipt_reservation, receipt_reserve_bytes)]:
        with path.open("xb+") as stream:
            os.posix_fallocate(stream.fileno(), 0, size)
    environment = json.loads((validation / "capsule-storage/host-tools.json").read_text())["environment"]
    shutil.copy2(validation / "capsule-storage/host-tools.json", evidence / "host-tools.json")
    shutil.copy2(validation / "host-dependencies.json", evidence / "host-dependencies.json")
    command = [sys.executable, "-I", "-B", str(root / "tools/linux_headers_export.py"), "run",
               "--source", str(task / ("uapi-export-" + args.source_label)),
               "--source-evidence", str(validation / args.source_label),
               "--arch", args.arch, "--work", str(work), "--evidence", str(evidence),
               "--checkpoint", str(raw), "--path", environment["PATH"],
               "--ld-library-path", environment["LD_LIBRARY_PATH"], "--jobs", "4"]
    invocation = {"argv": command, "cwd": str(root), "driver_sha256": sha(Path(__file__).read_bytes()),
                  "exporter_sha256": sha((root / "tools/linux_headers_export.py").read_bytes()),
                  "storage_tool_sha256": sha((root / "tools/linux_headers_capsule.py").read_bytes()),
                  "storage_baselines": {k: {"path": str(p), "sha256": sha(p.read_bytes())}
                                        for k, p in bases.items()},
                  "pending_budget_bytes": maximum,
                  "durable_bytes_reserved_before_qualification": reserve_bytes + receipt_reserve_bytes}
    write(evidence / "checkpoint-invocation.json", invocation)
    with (evidence / "invocation-output.log").open("wb") as log:
        result = subprocess.run(command, cwd=root, env=environment, stdout=log,
                                stderr=subprocess.STDOUT, check=False)
    if not raw.exists():
        raise RuntimeError("campaign did not emit its mandatory original archive")
    packed = capsule.pack(raw, temporary, bases, [Path(__file__),
                          evidence / "invocation-output.log", evidence / "checkpoint-invocation.json",
                          root / "tools/linux_headers_capsule.py",
                          root / "tests/test_linux_headers_capsule.py"])
    if temporary.stat().st_size > reserve_bytes:
        raise RuntimeError("complete original exists locally but capsule exceeds its reserved durable capacity")
    with reservation.open("r+b") as stream, temporary.open("rb") as source_stream:
        shutil.copyfileobj(source_stream, stream)
        stream.flush()
        os.fsync(stream.fileno())
        stream.truncate(temporary.stat().st_size)
    reservation.rename(destination)
    if destination.read_bytes() != temporary.read_bytes():
        raise ValueError("persistent checkpoint readback differs")
    report = json.loads((evidence / "report.json").read_text())
    receipt = {**packed, "arch": args.arch, "attempt": attempt, "campaign_exit_code": result.returncode,
               "campaign_status": report["status"], "counts": report.get("counts"),
               "installed_set_sha256": report.get("installed_set_sha256"),
               "capsule_path": str(destination), "original_path": str(raw),
               "report_sha256": sha((evidence / "report.json").read_bytes()),
               "pending_budget_bytes": maximum,
               "total_pending_bytes_before_this_receipt": sum(p.stat().st_size for p in durable.iterdir() if p.is_file()),
               "publication": "PENDING_CHECKPOINT_PUBLICATION",
               "durable_bytes_reserved_before_qualification": reserve_bytes + receipt_reserve_bytes,
               "same_execution_qualification_archive_pack_and_readback": True}
    write(evidence / "original-evidence.json", receipt)
    receipt_bytes = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    if len(receipt_bytes) > receipt_reserve_bytes:
        raise RuntimeError("receipt exceeds reserved capacity")
    with receipt_reservation.open("r+b") as stream:
        stream.write(receipt_bytes)
        stream.flush()
        os.fsync(stream.fileno())
        stream.truncate(len(receipt_bytes))
    receipt_reservation.rename(durable / (attempt + "-capsule.json"))
    print(json.dumps(receipt, sort_keys=True, indent=2), flush=True)
    return 0 if result.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
