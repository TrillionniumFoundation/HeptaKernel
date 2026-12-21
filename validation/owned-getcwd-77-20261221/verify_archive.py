#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify retained archive bytes without extraction, compilation or guest execution."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile

MANIFEST_SHA256 = "b88b8553a28f4495d5a716055c99cba22859eaf25ee7f4f2a373eb266288f532"
ARCHIVES = {
    "evidence": (7626336, "45ef96af84ec9fc22b19dd66ad88456df8c49a15e196047551d679f943b36bde", 3587, 171057783),
    "tools": (23392144, "261ce75e17dde96621f08f4438109129a1e91d3a6c0883c0c141eae77bb94d33", 1402, 174562569),
}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def digest(stream):
    result = hashlib.sha256()
    total = 0
    while chunk := stream.read(1024 * 1024):
        result.update(chunk)
        total += len(chunk)
    return total, result.hexdigest()

def verify(path, group):
    path = Path(path)
    size, wanted, count, payload_bytes = ARCHIVES[group]
    with path.open("rb") as stream:
        require(digest(stream) == (size, wanted), group + " compressed archive differs")
    with tarfile.open(path, "r:xz") as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        require(len(set(names)) == len(names), "Duplicate archive member")
        require(all(member.isfile() for member in members), "Unexpected nonregular member")
        raw = archive.extractfile("manifest.json").read()
        require(hashlib.sha256(raw).hexdigest() == MANIFEST_SHA256, "Manifest differs")
        manifest = json.loads(raw)
        require(manifest["missing"] == [], "Manifest has missing inputs")
        require(manifest["report_paths_rewritten"] is False, "Historical report paths changed")
        require(manifest["full_linux_acceptance"] == "HOLD", "Scope differs")
        receipts = manifest["groups"][group]
        expected = {}
        for original, receipt in receipts.items():
            source = PurePosixPath(original)
            require(source.is_absolute() and ".." not in source.parts, "Invalid original path")
            require(receipt["path"] == original, "Receipt path differs")
            expected["payload/" + original.lstrip("/")] = receipt
        require(set(names) == set(expected) | {"manifest.json"}, "Member inventory differs")
        require(len(expected) == count, "Member count differs")
        actual_bytes = 0
        for name, receipt in expected.items():
            member = archive.getmember(name)
            require(member.size == receipt["bytes"], "Member size differs: " + name)
            with archive.extractfile(member) as stream:
                observed = digest(stream)
            require(observed == (receipt["bytes"], receipt["sha256"]), "Member bytes differ: " + name)
            actual_bytes += observed[0]
        require(actual_bytes == payload_bytes, "Payload byte total differs")
    return dict(group=group, path=str(path.resolve()), bytes=size, sha256=wanted,
                files_verified=count, payload_bytes_verified=actual_bytes,
                manifest_sha256=MANIFEST_SHA256)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path,
                        default=Path(__file__).with_name("owned-getcwd-evidence.tar.xz"))
    parser.add_argument("--tools-archive", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    rows = [verify(args.evidence, "evidence")]
    if args.tools_archive is not None:
        rows.append(verify(args.tools_archive, "tools"))
    result = dict(schema="heptakernel.owned-getcwd-portable-archive-readback.v1",
                  status="PASS", archives=rows, archive_only=True,
                  semantic_saved_replay_executed=False, fresh_guest_executions=0,
                  fresh_compiler_invocations=0, files_extracted=0,
                  full_linux_acceptance="HOLD")
    text = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.output:
        require(not args.output.exists(), "Output already exists")
        args.output.write_text(text)
    print(text, end="")

if __name__ == "__main__":
    main()
