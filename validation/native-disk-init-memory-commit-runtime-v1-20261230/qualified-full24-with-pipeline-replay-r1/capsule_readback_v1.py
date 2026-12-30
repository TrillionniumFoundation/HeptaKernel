#!/usr/bin/env python3
"""Read back a split runtime103 evidence capsule; optionally restore to a fresh root.

This is a byte/name/mode admission utility. It never runs a compiler, native
subject, QEMU, a guest, or a semantic qualification gate.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile

BLOCK = 1024 * 1024
PART_LIMIT = 8388480


def require(value, message):
    if not value:
        raise ValueError(message)


def pairs(rows):
    result = {}
    for key, value in rows:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs)


def safe(name):
    require(isinstance(name, str) and name and "\\" not in name and "\0" not in name,
            "invalid member name")
    path = PurePosixPath(name)
    require(not path.is_absolute() and str(path) == name and
            all(p not in ("", ".", "..") for p in path.parts), "unsafe member path")
    return path


def file_identity(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "canonical input required")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "regular input required")
        digest = hashlib.sha256()
        total = 0
        while block := stream.read(BLOCK):
            total += len(block)
            digest.update(block)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in fields), "input changed while read")
    require(total == before.st_size, "short input")
    return {"bytes": total, "sha256": digest.hexdigest()}


class PartStream(io.RawIOBase):
    def __init__(self, directory, rows):
        self.directory, self.rows = directory, rows
        self.current = None
        self.index = 0
        self.total = 0
        self.digest = hashlib.sha256()
        self.part_digest = None
        self.part_bytes = 0

    def readable(self):
        return True

    def read(self, size=-1):
        require(size >= 0, "bounded stream read required")
        chunks = []
        remaining = size
        while remaining:
            if self.current is None:
                if self.index == len(self.rows):
                    break
                row = self.rows[self.index]
                path = self.directory / row["name"]
                self.current = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb")
                require(stat.S_ISREG(os.fstat(self.current.fileno()).st_mode), "regular part required")
                self.part_digest, self.part_bytes = hashlib.sha256(), 0
            block = self.current.read(remaining)
            if block:
                chunks.append(block)
                self.total += len(block)
                self.part_bytes += len(block)
                self.digest.update(block)
                self.part_digest.update(block)
                remaining -= len(block)
            else:
                row = self.rows[self.index]
                require(self.part_bytes == row["bytes"] and
                        self.part_digest.hexdigest() == row["sha256"], "part changed while streaming")
                self.current.close()
                self.current = None
                self.index += 1
        return b"".join(chunks)

    def close(self):
        if self.current is not None:
            self.current.close()
            self.current = None
        super().close()


class CountStream:
    def __init__(self, stream, ceiling):
        self.stream, self.ceiling = stream, ceiling
        self.total, self.digest = 0, hashlib.sha256()

    def read(self, size):
        block = self.stream.read(size)
        self.total += len(block)
        require(self.total <= self.ceiling, "decompressed tar exceeds declared size")
        self.digest.update(block)
        return block


def load(directory):
    directory = Path(directory).resolve(strict=True)
    index = parse((directory / "capsule.json").read_bytes())
    require(index["schema"] == "heptakernel.runtime103-evidence-capsule.v1", "capsule schema")
    require(index["status"] == "BYTE_MODE_READBACK_PASS", "capsule is not admitted")
    rows = index["parts"]
    require(rows and len({r["name"] for r in rows}) == len(rows), "part inventory")
    for number, row in enumerate(rows):
        require(row["name"] == "payload.tar.gz.part-" + str(number).zfill(3), "part order")
        require(0 < row["bytes"] <= PART_LIMIT, "part size bound")
        require(file_identity(directory / row["name"]) ==
                {k: row[k] for k in ("bytes", "sha256")}, "part identity")
    require(sum(r["bytes"] for r in rows) == index["gzip"]["bytes"], "compressed total")
    manifest_row = index["member_manifest"]
    require(manifest_row["name"] == "members.json.gz", "manifest name")
    require(file_identity(directory / manifest_row["name"]) ==
            {k: manifest_row[k] for k in ("bytes", "sha256")}, "member manifest identity")
    with gzip.open(directory / manifest_row["name"], "rb") as stream:
        raw = stream.read(64 * 1024 * 1024 + 1)
    require(len(raw) <= 64 * 1024 * 1024, "member manifest ceiling")
    require(len(raw) == manifest_row["raw_bytes"] and
            hashlib.sha256(raw).hexdigest() == manifest_row["raw_sha256"], "decoded manifest identity")
    manifest = parse(raw)
    require(manifest["schema"] == "heptakernel.runtime103-evidence-members.v1", "member schema")
    members = manifest["members"]
    require(1 <= len(members) <= 100000 and "payload" in members, "member count")
    require(members["payload"]["kind"] == "directory", "root directory")
    for name, row in members.items():
        path = safe(name)
        require(path.parts[0] == "payload", "payload prefix")
        require(row["kind"] in ("file", "directory") and
                type(row["mode"]) is int and 0 <= row["mode"] <= 0o777, "member type/mode")
        if name != "payload":
            require(str(path.parent) in members and
                    members[str(path.parent)]["kind"] == "directory", "parent directory missing")
        if row["kind"] == "file":
            require(type(row["bytes"]) is int and row["bytes"] >= 0 and
                    len(row["sha256"]) == 64, "file identity fields")
    require(sum(r.get("bytes", 0) for r in members.values()) == manifest["payload_bytes"] ==
            index["payload_bytes"], "payload total")
    require(0 < index["tar"]["bytes"] <= 8 * 1024 ** 3, "tar ceiling")
    return directory, index, manifest


def walk_archive(directory, index, manifest, destination=None):
    members = manifest["members"]
    seen = set()
    payload_bytes = 0
    chain = PartStream(directory, index["parts"])
    with chain, gzip.GzipFile(fileobj=chain, mode="rb") as gz:
        counted = CountStream(gz, index["tar"]["bytes"])
        with tarfile.open(fileobj=counted, mode="r|") as archive:
            for member in archive:
                name = member.name
                safe(name)
                require(name in members and name not in seen, "unexpected or duplicate archive member")
                row = members[name]
                require(not member.issparse() and member.mode == row["mode"], "member mode/sparse mismatch")
                require(member.uid == member.gid == member.mtime == 0 and
                        member.uname == member.gname == "", "archive metadata")
                target = None if destination is None else destination.joinpath(*PurePosixPath(name).parts[1:])
                if row["kind"] == "directory":
                    require(member.type == tarfile.DIRTYPE and member.size == 0, "directory type")
                    if target is not None:
                        if name != "payload":
                            target.mkdir(mode=0o700)
                else:
                    require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and
                            member.size == row["bytes"], "file type/size")
                    stream = archive.extractfile(member)
                    require(stream is not None, "file stream missing")
                    digest, total = hashlib.sha256(), 0
                    sink = None
                    if target is not None:
                        sink = os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                                os.O_NOFOLLOW, 0o600), "wb")
                    try:
                        while block := stream.read(BLOCK):
                            total += len(block)
                            digest.update(block)
                            if sink is not None:
                                sink.write(block)
                        require(total == row["bytes"] and digest.hexdigest() == row["sha256"],
                                "archive content identity")
                        if sink is not None:
                            sink.flush()
                            os.fchmod(sink.fileno(), row["mode"])
                    finally:
                        if sink is not None:
                            sink.close()
                    payload_bytes += total
                seen.add(name)
        while block := counted.read(BLOCK):
            require(not any(block), "unexpected bytes after tar terminator")
        require(chain.read(1) == b"", "compressed trailing content")
        require(chain.total == index["gzip"]["bytes"] and
                chain.digest.hexdigest() == index["gzip"]["sha256"], "concatenated gzip identity")
        require(counted.total == index["tar"]["bytes"] and
                counted.digest.hexdigest() == index["tar"]["sha256"], "uncompressed tar identity")
    require(seen == set(members) and payload_bytes == index["payload_bytes"], "complete archive inventory")
    if destination is not None:
        # Parents remain writable until all children have been admitted.
        for name in sorted(members, key=lambda n: (-len(PurePosixPath(n).parts), n)):
            row = members[name]
            if row["kind"] == "directory":
                destination.joinpath(*PurePosixPath(name).parts[1:]).chmod(row["mode"])
    return {"members": len(seen), "files": sum(r["kind"] == "file" for r in members.values()),
            "directories": sum(r["kind"] == "directory" for r in members.values()),
            "payload_bytes": payload_bytes, "all_bytes_names_modes_verified": True,
            "new_compiler_invocations": 0, "new_native_calls": 0, "new_guest_executions": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule", type=Path, required=True)
    parser.add_argument("--extract-to", type=Path,
                        help="optional absent absolute destination; stored absolute report paths are not rewritten")
    args = parser.parse_args()
    directory, index, manifest = load(args.capsule)
    result = walk_archive(directory, index, manifest)
    if args.extract_to is not None:
        destination = args.extract_to
        require(destination.is_absolute() and destination == destination.resolve() and
                destination.parent == destination.parent.resolve(strict=True), "canonical destination parent required")
        require(not os.path.lexists(destination), "restoration destination must be absent")
        destination.mkdir(mode=0o700)
        walk_archive(directory, index, manifest, destination)
        result["restored_to"] = str(destination)
        result["original_absolute_report_root"] = index["original_absolute_root"]
        result["absolute_report_paths_rewritten"] = False
    result["status"] = "BYTE_MODE_READBACK_PASS"
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
