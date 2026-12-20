#!/usr/bin/env python3
"""Verify the complete runtime100 standalone evidence without executing it."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_name(name):
    path = PurePosixPath(name)
    return bool(name) and not path.is_absolute() and ".." not in path.parts and str(path) == name


def verify(directory):
    manifest = json.loads((directory / "archive-manifest.json").read_bytes())
    require(manifest["schema"] == "heptakernel.disk-init-boot-observe-evidence-archive.v1", "Wrong schema")
    pieces = []
    offset = 0
    for index, row in enumerate(manifest["parts"], 1):
        require(row["name"] == f"evidence.tar.gz.part{index:03d}", "Nonconsecutive part name")
        require(row["offset"] == offset, "Part offset gap or overlap")
        raw = (directory / row["name"]).read_bytes()
        require(len(raw) == row["bytes"] <= 2 * 1024 * 1024, "Part size mismatch")
        require(digest(raw) == row["sha256"], "Part digest mismatch: " + row["name"])
        pieces.append(raw)
        offset += len(raw)
    archive = b"".join(pieces)
    require(len(archive) == manifest["archive"]["bytes"], "Archive size mismatch")
    require(digest(archive) == manifest["archive"]["sha256"], "Archive digest mismatch")
    expected = manifest["members"]
    observed = {}
    selected = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as stream:
        for member in stream:
            require(member.isfile() and safe_name(member.name), "Nonregular or unsafe archive member")
            require(member.name not in observed, "Duplicate archive member")
            require(member.name in expected, "Unexpected archive member: " + member.name)
            raw = stream.extractfile(member).read()
            row = expected[member.name]
            require(len(raw) == member.size == row["bytes"], "Member size mismatch: " + member.name)
            require(digest(raw) == row["sha256"], "Member digest mismatch: " + member.name)
            observed[member.name] = len(raw)
            if member.name.startswith("candidate-source/") or member.name == "local/candidate-source-manifest.json":
                selected[member.name] = raw
    require(set(observed) == set(expected), "Missing archive members")
    require(len(observed) == manifest["member_count"], "Member count mismatch")
    require(sum(observed.values()) == manifest["uncompressed_member_bytes"], "Expanded size mismatch")
    sources = json.loads(selected["local/candidate-source-manifest.json"])["source_files"]
    require(len(sources) == manifest["candidate_source_files"] == 65, "Candidate inventory count mismatch")
    require({"candidate-source/" + row["path"] for row in sources} ==
            {name for name in selected if name.startswith("candidate-source/")}, "Candidate source set mismatch")
    for row in sources:
        raw = selected["candidate-source/" + row["path"]]
        require(len(raw) == row["bytes"] and digest(raw) == row["sha256"], "Candidate source mismatch")
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(blob == row["git_blob_sha1"], "Candidate Git blob mismatch")
    return archive, dict(
        status="PASS", archive_sha256=digest(archive), archive_bytes=len(archive),
        parts=len(pieces), members=len(observed), uncompressed_member_bytes=sum(observed.values()),
        source_candidate_commit=manifest["source_candidate_commit"], candidate_source_files=65,
        standalone_execution_baseline_commit=manifest["standalone_execution_baseline_commit"],
        execution_identity_not_rebased=True, native_executions_added=0, guest_executions_added=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--reconstruct", type=Path, help="Write verified gzip bytes to a new file")
    args = parser.parse_args()
    archive, result = verify(args.directory)
    if args.reconstruct is not None:
        with args.reconstruct.open("xb") as stream:
            stream.write(archive)
        result["reconstructed"] = str(args.reconstruct.resolve())
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
