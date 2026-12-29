#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain a completed original runtime-cache test and read-only verifier profile."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT.parent
HERE = Path(__file__).resolve().parent
DEPENDENCY = ROOT / "validation/native-disk-init-exec-frontier-v1-20261228/raw-evidence.tar.xz"
DEPENDENCY_SHA = "21c2ce3e229a035b62c4b3e0a30d3aabcbdeab0bc5d7634f527574fce37c5cd4"
FORMAT = "heptakernel.runtime-cache-native-evidence.v1"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()

def identity(path):
    path = Path(path)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def safe(name):
    p = Path(name)
    require(not p.is_absolute() and ".." not in p.parts and p.as_posix() == name,
            "Unsafe archive name")

def check_original():
    report = json.loads((BASE / "runtime-cache-r1/test/report.json").read_bytes())
    acquisition = json.loads((BASE / "runtime-cache-r1/acquisition.json").read_bytes())
    profile = json.loads((BASE / "runtime-verifier-profile-r1/report.json").read_bytes())
    require(report["schema"] == "heptakernel.disk-init-build-cache-test.v1"
            and report["status"] == "PASS", "Original cache test incomplete")
    for key in ("boot_stack_proof_recomputed", "complete_reports_and_images_unchanged",
                "no_new_build_revision", "same_process_positive_readback",
                "selected_revision_unchanged"):
        require(report[key] is True, "Missing original cache assertion")
    for key in ("failure_injection_qualified", "power_loss_durability_qualified", "runtime_qualified"):
        require(report[key] is False, "Cache qualification scope changed")
    require(report["qemu_boots"] == 0 and len(report["revisions"]) == 1, "Cache count changed")
    require({r["name"] for r in report["proof_readback_controls"]} ==
            {"missing-proof", "altered-proof-bound", "candidate-proof", "missing-policy-input"}
            and all(r["status"] == "REJECT" for r in report["proof_readback_controls"]),
            "Mandatory proof controls incomplete")
    cache = BASE / "managed-runtime101-cache-r1"
    for name, target in report["stable_symlinks"].items():
        require(os.readlink(cache / name) == target, "Stable cache link changed")
    for name, expected in report["identities"].items():
        raw = (cache / name).read_bytes()
        require(expected == dict(bytes=len(raw), sha256=sha(raw)), "Cache bytes changed")
    for name, digest in report["source_inputs"].items():
        require(sha((ROOT / name).read_bytes()) == digest, "Original cache source changed")
    require(acquisition["status"] == "PASS" and len(acquisition["steps"]) == 2
            and all(r["exit_code"] == 0 for r in acquisition["steps"]), "CLI receipts incomplete")
    require(profile["status"] == "PASS" and profile["exit_code"] == 0
            and profile["native_or_guest_campaigns_requested"] == 0, "Profile incomplete")
    require(sha((ROOT / "tools/build_disk_init_runtime.py").read_bytes()) == profile["source_sha256"]
            and sha((BASE / "runtime101-r1/report.json").read_bytes()) == profile["runtime_report_sha256"],
            "Profile input changed")
    return report, acquisition, profile

def verify(archive_path):
    require(identity(DEPENDENCY)["sha256"] == DEPENDENCY_SHA, "Published dependency changed")
    archive_path = Path(archive_path)
    manifest, found = None, set()
    selected = {}
    with tarfile.open(archive_path, "r|xz") as archive:
        for member in archive:
            require(member.name not in found, "Duplicate archive member")
            found.add(member.name)
            if member.name == "manifest.json":
                require(len(found) == 1 and member.isfile(), "Manifest must be first")
                manifest = json.loads(archive.extractfile(member).read())
                require(manifest["schema"] == FORMAT, "Wrong capsule")
                rows = {r["path"]: r for r in manifest["files"]}
                links = {r["path"]: r for r in manifest["symlinks"]}
                require(len(rows) == len(manifest["files"]) and len(links) == len(manifest["symlinks"])
                        and not set(rows) & set(links), "Duplicate logical inventory")
            else:
                require(manifest is not None, "Missing manifest")
                safe(member.name)
                if member.isfile():
                    row = rows[member.name]
                    raw = archive.extractfile(member).read()
                    require(len(raw) == row["bytes"] == member.size and sha(raw) == row["sha256"]
                            and member.mode == row["mode"], "Archive payload differs")
                    if member.name in manifest["claim_files"]:
                        selected[member.name] = raw
                else:
                    require(member.issym() and member.name in links
                            and member.linkname == links[member.name]["target"], "Unexpected special member")
    require(manifest is not None and found == {"manifest.json"} | set(rows) | set(links),
            "Missing or extra archive member")
    require(manifest["dependency"]["sha256"] == DEPENDENCY_SHA, "Dependency identity differs")
    for row in links.values():
        safe(row["resolved_path"])
        require(row["resolved_path"] in rows or any(p.startswith(row["resolved_path"] + "/") for p in rows),
                "Cache link target not retained")
    report = json.loads(selected["runtime-cache-r1/test/report.json"])
    acquisition = json.loads(selected["runtime-cache-r1/acquisition.json"])
    profile = json.loads(selected["runtime-verifier-profile-r1/report.json"])
    require(report == manifest["original_cache_result"] and acquisition == manifest["original_acquisition"]
            and profile == manifest["original_profile"], "Original reports changed in capture")
    require(report["status"] == acquisition["status"] == profile["status"] == "PASS", "Incomplete retained reports")
    controller = json.loads(selected["runtime-cache-r1/root-pty-receipt.json"])
    final = controller["final_observation"]
    raw = bytes.fromhex(final["bytes_hex"])
    require(final["status"]["exit_code"] == 0 and final["output_complete"] is True
            and final["offset"] == 0 and final["next_offset"] == len(raw) == final["status"]["bytes_stored"]
            and sha(raw) == final["chunk_sha256"] and raw.decode() == final["text"],
            "Original terminal observation incomplete")
    require(json.loads(final["text"].splitlines()[-1]) == acquisition, "Controller and acquisition differ")
    return dict(status="PASS", archive=identity(archive_path), files=len(rows), symlinks=len(links),
        logical_bytes=sum(r["bytes"] for r in rows.values()), complete_member_readback=True,
        original_cache_result=report, profile=profile, new_guest_executions=0,
        new_native_subject_calls=0, check_scope="complete archive bytes and original report consistency",
        full_linux_acceptance="HOLD")

def capture():
    report, acquisition, profile = check_original()
    require(identity(DEPENDENCY)["sha256"] == DEPENDENCY_SHA, "Wrong published dependency")
    destination = HERE / "raw-evidence.tar.xz"
    require(not destination.exists(), "Refusing to replace an evidence capsule")
    paths = {Path(__file__).resolve()}
    for relative in ("runtime-cache-r1", "managed-runtime101-cache-r1", "runtime-verifier-profile-r1"):
        paths.update((BASE / relative).rglob("*"))
    for name in report["source_inputs"]:
        paths.add(ROOT / name)
    files, links = [], []
    for path in sorted(paths):
        name = path.relative_to(BASE).as_posix()
        safe(name)
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if stat.S_ISLNK(mode):
            resolved = path.resolve(strict=True)
            require(resolved.is_relative_to(BASE), "External cache symlink")
            links.append(dict(path=name, target=os.readlink(path),
                              resolved_path=resolved.relative_to(BASE).as_posix()))
        else:
            require(stat.S_ISREG(mode), "Special capture input")
            before = path.stat()
            row = identity(path)
            after = path.stat()
            require((before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                    "Input changed while reading")
            files.append(dict(path=name, bytes=row["bytes"], sha256=row["sha256"],
                              mode=stat.S_IMODE(mode)))
    manifest = dict(schema=FORMAT, original_base=str(BASE), files=files, symlinks=links,
        claim_files=["runtime-cache-r1/test/report.json", "runtime-cache-r1/acquisition.json",
                     "runtime-cache-r1/root-pty-receipt.json", "runtime-verifier-profile-r1/report.json"],
        dependency=dict(repository_path=str(DEPENDENCY.relative_to(ROOT)), sha256=DEPENDENCY_SHA,
                        commit="18350b9e122c0421acffe547db7861a9565d1346"),
        original_cache_result=report, original_acquisition=acquisition, original_profile=profile,
        full_linux_acceptance="HOLD", new_subject_executions_by_capture=0)
    with tarfile.open(destination, "w:xz", preset=6, format=tarfile.PAX_FORMAT) as archive:
        raw = encode(manifest)
        item = tarfile.TarInfo("manifest.json");item.size=len(raw);item.mode=0o444
        archive.addfile(item, io.BytesIO(raw))
        for row in files:
            raw = (BASE / row["path"]).read_bytes()
            require(len(raw) == row["bytes"] and sha(raw) == row["sha256"], "Capture input changed")
            item = tarfile.TarInfo(row["path"]);item.size=len(raw);item.mode=row["mode"]
            archive.addfile(item, io.BytesIO(raw))
        for row in links:
            require(os.readlink(BASE / row["path"]) == row["target"], "Cache link changed during capture")
            item = tarfile.TarInfo(row["path"]);item.type=tarfile.SYMTYPE;item.linkname=row["target"]
            archive.addfile(item)
    result = verify(destination)
    (HERE / "summary.json").write_bytes(encode(result))
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    result = verify(args.verify) if args.verify else capture()
    print(json.dumps({k: result[k] for k in ("status", "archive", "files", "symlinks", "logical_bytes")}, sort_keys=True))

if __name__ == "__main__":
    main()
