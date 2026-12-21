#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconstruct and verify the published runtime qualification archives.

Run from any directory:
  python3 restore_evidence.py --output-dir /tmp/heptakernel-runtime98-evidence

The adjacent artifacts.json lists every part in order. This command verifies
each part's byte count, SHA256 and Git blob identity, then the complete archive.
It does not extract archives or overwrite a different existing output file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

SCHEMA = "heptakernel.qualification-artifact-parts.v1"
HEX256 = re.compile(r"[0-9a-f]{64}")
HEX160 = re.compile(r"[0-9a-f]{40}")
CHUNK = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest_file(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(CHUNK), b""):
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def validate_manifest(value):
    require(isinstance(value, dict) and value.get("schema") == SCHEMA,
            "Unsupported artifact manifest")
    artifacts = value.get("artifacts")
    require(isinstance(artifacts, list) and artifacts, "No artifacts")
    names, used_paths = set(), set()
    for artifact in artifacts:
        name = artifact.get("name")
        require(isinstance(name, str) and name.endswith(".tar.xz")
                and Path(name).name == name and name not in names,
                "Invalid or duplicate archive name")
        names.add(name)
        require(type(artifact.get("bytes")) is int and artifact["bytes"] > 0,
                "Invalid archive byte count")
        require(isinstance(artifact.get("sha256"), str)
                and HEX256.fullmatch(artifact["sha256"]), "Invalid archive digest")
        parts = artifact.get("parts")
        require(isinstance(parts, list) and parts, "Archive has no parts")
        offset = 0
        for index, part in enumerate(parts):
            require(type(part.get("index")) is int and part["index"] == index
                    and type(part.get("offset")) is int and part["offset"] == offset,
                    "Part order or offset mismatch")
            require(type(part.get("bytes")) is int and part["bytes"] > 0,
                    "Invalid part byte count")
            relative = part.get("path")
            require(isinstance(relative, str) and relative
                    and not Path(relative).is_absolute()
                    and ".." not in Path(relative).parts
                    and relative == Path(relative).as_posix()
                    and relative not in used_paths, "Invalid or duplicate part path")
            used_paths.add(relative)
            require(isinstance(part.get("sha256"), str)
                    and HEX256.fullmatch(part["sha256"]), "Invalid part SHA256")
            require(isinstance(part.get("git_blob_sha"), str)
                    and HEX160.fullmatch(part["git_blob_sha"]), "Invalid Git blob SHA")
            offset += part["bytes"]
        require(offset == artifact["bytes"], "Archive and part sizes differ")
    return artifacts


def restore(artifact, source, destination):
    target = destination / artifact["name"]
    if target.exists():
        require(target.is_file(), "Existing output is not a regular file")
        require(digest_file(target) == (artifact["bytes"], artifact["sha256"]),
                "Refusing to overwrite a different existing output: " + str(target))
        return {"name": artifact["name"], "status": "ALREADY_VERIFIED",
                "path": str(target), "bytes": artifact["bytes"],
                "sha256": artifact["sha256"]}
    whole = hashlib.sha256()
    total = 0
    descriptor, temporary = tempfile.mkstemp(prefix="." + artifact["name"] + ".",
                                            suffix=".partial", dir=destination)
    temporary = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as output:
            for part in artifact["parts"]:
                path = (source / part["path"]).resolve()
                require(path.is_relative_to(source) and path.is_file(),
                        "Missing part or path outside evidence directory: " + part["path"])
                digest = hashlib.sha256()
                blob = hashlib.sha1()
                blob.update(("blob " + str(part["bytes"]) + "\0").encode("ascii"))
                size = 0
                with path.open("rb") as stream:
                    for block in iter(lambda: stream.read(CHUNK), b""):
                        size += len(block)
                        require(size <= part["bytes"], "Part is larger than recorded")
                        digest.update(block)
                        blob.update(block)
                        whole.update(block)
                        output.write(block)
                require(size == part["bytes"], "Part byte count differs: " + part["path"])
                require(digest.hexdigest() == part["sha256"],
                        "Part SHA256 differs: " + part["path"])
                require(blob.hexdigest() == part["git_blob_sha"],
                        "Part Git blob identity differs: " + part["path"])
                total += size
            require(total == artifact["bytes"] and whole.hexdigest() == artifact["sha256"],
                    "Complete archive identity differs")
            output.flush()
            os.fsync(output.fileno())
        # A concurrent creator cannot be overwritten between the checks above
        # and publication of the verified output.
        os.link(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return {"name": artifact["name"], "status": "RESTORED_AND_VERIFIED",
            "path": str(target), "bytes": total, "sha256": whole.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    options = parser.parse_args()
    source = Path(__file__).resolve().parent
    manifest = json.loads((source / "artifacts.json").read_text(encoding="utf-8"))
    artifacts = validate_manifest(manifest)
    destination = options.output_dir.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    for artifact in artifacts:
        print(json.dumps(restore(artifact, source, destination), sort_keys=True))


if __name__ == "__main__":
    main()
