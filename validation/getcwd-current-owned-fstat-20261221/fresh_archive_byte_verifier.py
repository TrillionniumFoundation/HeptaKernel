#!/usr/bin/env python3
"""Verify retained fresh-source and transport evidence bytes only.
The separate original source/transport CLIs recompute proofs after their exact
filesystem paths, external compiler files and host environment are restored.
This program runs no compiler, native oracle, objdump or guest.
"""
import argparse
import hashlib
import json
import lzma
from pathlib import Path, PurePosixPath
import stat
import tarfile

def require(condition, message):
    if not condition:
        raise ValueError(message)

def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

def digest(path):
    h = hashlib.sha256()
    count = 0
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            h.update(chunk)
            count += len(chunk)
    return {"bytes": count, "sha256": h.hexdigest()}

def same_identity(actual, expected, name):
    require(type(expected["bytes"]) is int and expected["bytes"] >= 0, name + ": invalid size")
    require(actual["bytes"] == expected["bytes"] and actual["sha256"] == expected["sha256"],
            name + ": content identity differs")

class Reader:
    def __init__(self, stream):
        self.stream = stream
        self.sha256 = hashlib.sha256()
        self.count = 0

    def read(self, size=-1):
        data = self.stream.read(size)
        self.sha256.update(data)
        self.count += len(data)
        return data

def read_archive(path, members, expected_archive=None):
    compressed = digest(path)
    if expected_archive is not None:
        same_identity(compressed, expected_archive, "compressed archive")
    expected = set(members)
    for name in expected:
        p = PurePosixPath(name)
        require(not p.is_absolute() and str(p) == name and ".." not in p.parts,
                "unsafe or noncanonical archive member: " + name)
    seen = set()
    with lzma.open(path, "rb") as raw:
        reader = Reader(raw)
        with tarfile.open(fileobj=reader, mode="r|") as archive:
            for member in archive:
                require(member.isfile() and not member.issym() and not member.islnk(),
                        "nonregular member: " + member.name)
                require(member.name in expected and member.name not in seen,
                        "unexpected or duplicate member: " + member.name)
                row = members[member.name]
                require(member.size == row["bytes"], "member size differs: " + member.name)
                if "mode" in row:
                    require(stat.S_IMODE(member.mode) == row["mode"],
                            "member mode differs: " + member.name)
                h = hashlib.sha256()
                count = 0
                stream = archive.extractfile(member)
                require(stream is not None, "member payload missing: " + member.name)
                while chunk := stream.read(1024 * 1024):
                    h.update(chunk)
                    count += len(chunk)
                same_identity({"bytes": count, "sha256": h.hexdigest()}, row, member.name)
                seen.add(member.name)
        while reader.read(1024 * 1024):
            pass
    require(seen == expected, "missing archive members")
    same_identity(digest(path), compressed, "archive changed during readback")
    return {"status": "PASS", "members": len(seen),
            "tar_bytes": reader.count, "tar_sha256": reader.sha256.hexdigest(),
            "compressed": compressed}

def verify(archive, manifest, expected_manifest_sha256, expected_archive_sha256=None,
           tool_archives=None):
    before = Path(manifest).read_bytes()
    require(hashlib.sha256(before).hexdigest() == expected_manifest_sha256,
            "manifest identity differs")
    report = parse(before)
    require(report["schema"] == "heptakernel.owned-getcwd-current-source-transport-archive.v1",
            "unsupported manifest")
    require(report["status"] == "CAPTURED", "incomplete inventory")
    rows = {"payload/" + path.lstrip("/"): row
            for path, row in report["groups"]["evidence"].items()}
    rows["manifest.json"] = {"bytes": len(before), "sha256": expected_manifest_sha256,
                             "mode": 0o644}
    archive_digest = digest(archive)
    if expected_archive_sha256 is not None:
        require(archive_digest["sha256"] == expected_archive_sha256, "archive identity differs")
    result = read_archive(archive, rows, archive_digest)
    result["tools"] = {}
    tool_archives = tool_archives or {}
    require(set(tool_archives) <= set(report["external_tool_archives"]),
            "unknown external tool archive")
    covered = set()
    for name, item in report["external_tool_archives"].items():
        for member, required in item["required_members"].items():
            require(member in item["members"], "required tool archive member missing")
            expected = item["members"][member]
            destination = required["destination"]
            require(destination in report["groups"]["external_tools"], "required tool destination missing")
            stored = report["groups"]["external_tools"][destination]
            for field in ("bytes", "sha256", "mode"):
                require(required[field] == expected[field] == stored[field],
                        "external tool destination identity differs: " + destination)
            covered.add(destination)
    require(covered == set(report["groups"]["external_tools"]),
            "external archives do not cover the required tool paths")
    if tool_archives:
        require(set(tool_archives) == set(report["external_tool_archives"]),
                "supply both pinned tool archives for complete external readback")
    for name, path in sorted(tool_archives.items()):
        item = report["external_tool_archives"][name]
        tool_result = read_archive(path, item["members"], item["archive"])
        require(tool_result["tar_bytes"] == item["tar_bytes"] and
                tool_result["tar_sha256"] == item["tar_sha256"],
                "external archive tar stream differs: " + name)
        result["tools"][name] = tool_result
    require(Path(manifest).read_bytes() == before, "manifest changed during verification")
    result.update(artifact_identity_only=True, fresh_compiler_invocations=0, fresh_guest_executions=0,
                  native_oracle_reexecuted=False,
                  external_tool_archives_checked=bool(tool_archives),
                  self_contained_execution_environment=False,
                  full_linux_acceptance="HOLD")
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--expected-archive-sha256")
    parser.add_argument("--qualified-tools", type=Path)
    parser.add_argument("--compilers13", type=Path)
    args = parser.parse_args()
    tools = {key: value for key, value in
             (("qualified_tools", args.qualified_tools), ("compilers13", args.compilers13))
             if value is not None}
    print(json.dumps(verify(args.archive, args.manifest, args.expected_manifest_sha256,
                            args.expected_archive_sha256, tools), sort_keys=True))

if __name__ == "__main__":
    main()
