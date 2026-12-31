#!/usr/bin/env python3
"""Restore the fixed complete 24-object stack evidence with bounded streaming buffers."""
import argparse, hashlib, io, json, lzma, os, stat, sys, tarfile
from pathlib import Path, PurePosixPath

BLOCK = 65536
MAX_TAR = 536870912
MANIFEST_SHA256 = "4bf2c504b90df869e2f9cecb0fe428e520e4d1354269e5e523eed94f39b110fd"


def audit(event, args):
    if event.startswith(("subprocess.", "ctypes.", "mmap.", "socket.")) or event in {"os.system", "os.posix_spawn", "os.posix_spawnp"}:
        raise RuntimeError("External execution or transport forbidden: " + event)

def digest(path):
    h = hashlib.sha256()
    n = 0
    with path.open("rb") as f:
        for data in iter(lambda: f.read(BLOCK), b""):
            h.update(data)
            n += len(data)
    return n, h.hexdigest()

def safe(name):
    p = PurePosixPath(name)
    if not name or str(p) != name or p.is_absolute() or any(x in ("", ".", "..") for x in p.parts):
        raise ValueError("Noncanonical archive name: " + repr(name))
    return p

class Parts:
    def __init__(self, paths):
        self.paths = iter(paths)
        self.current = None

    def read(self, n):
        assert 0 < n <= BLOCK
        while True:
            if self.current is None:
                path = next(self.paths, None)
                if path is None:
                    return b""
                self.current = path.open("rb")
            data = self.current.read(n)
            if data:
                return data
            self.current.close()
            self.current = None

    def close(self):
        if self.current is not None:
            self.current.close()
            self.current = None

class SingleXZ(io.RawIOBase):
    def __init__(self, parts):
        self.parts = parts
        self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=268435456)
        self.finished = False
        self.total = 0
        self.sha = hashlib.sha256()

    def readable(self):
        return True

    def read(self, n=-1):
        if n == 0:
            return b""
        if n < 0:
            raise ValueError("Unbounded decompressed read is forbidden")
        if self.finished:
            return b""
        n = min(n, BLOCK)
        while True:
            if self.decoder.eof:
                if self.decoder.unused_data or self.parts.read(1):
                    raise ValueError("Trailing compressed data or concatenated XZ")
                self.finished = True
                return b""
            compressed = self.parts.read(32768) if self.decoder.needs_input else b""
            if not compressed and self.decoder.needs_input:
                raise ValueError("Incomplete XZ stream")
            out = self.decoder.decompress(compressed, max_length=n)
            if out:
                self.total += len(out)
                if self.total > MAX_TAR:
                    raise ValueError("Decompressed archive exceeds fixed bound")
                self.sha.update(out)
                return out

def restore(base, target):
    index_path = base / "manifest.json.xz"
    if digest(index_path) != (110160, "37d4126c66fa06db38f6a273e2dfe1e9eee1742908a131bc3d728014290b4599"):
        raise ValueError("Complete compressed manifest differs")
    compressed_index = Parts([index_path])
    index_reader = SingleXZ(compressed_index)
    try:
        with io.BytesIO() as sink:
            for data in iter(lambda: index_reader.read(BLOCK), b""):
                if sink.tell() + len(data) > 4719240:
                    raise ValueError("Manifest exceeds its fixed decompressed bound")
                sink.write(data)
            index_raw = sink.getvalue()
        if not index_reader.finished or len(index_raw) != 4719240:
            raise ValueError("Incomplete manifest stream")
    finally:
        compressed_index.close()
    index_sha = hashlib.sha256(index_raw).hexdigest()
    if index_sha != MANIFEST_SHA256:
        raise ValueError("Complete pinned manifest differs")
    index = json.loads(index_raw)
    if index["schema"] != "heptakernel.exec-joint-admit-static-stack-capsule.v1":
        raise ValueError("Unexpected capsule schema")
    members = {row["path"]: {k: v for k, v in row.items() if k != "path"} for row in index["members"]}
    if len(members) != len(index["members"]):
        raise ValueError("Duplicate manifest member")
    expected_payload = index["uncompressed_file_bytes"]
    compressed_bytes, compressed_sha = index["archive"]["bytes"], index["archive"]["sha256"]
    if (base / index["archive"]["path"]).is_file():
        parts = [index["archive"]]
    else:
        part_index = json.loads((base / "parts.json").read_bytes())
        if part_index["archive"] != index["archive"]:
            raise ValueError("Part archive identity differs")
        parts = part_index["parts"]
    assert len(members) == index["member_count"]
    for name, row in members.items():
        safe(name)
        if row["kind"] not in ("file", "directory"):
            raise ValueError("Unsupported indexed member kind: " + row["kind"])
        if type(row["mode"]) is not int or row["mode"] & ~0o777:
            raise ValueError("Unsupported member mode")
        if row["kind"] == "file" and (type(row["bytes"]) is not int or row["bytes"] < 0):
            raise ValueError("Invalid member size")
    paths, aggregate, total = [], hashlib.sha256(), 0
    for row in parts:
        safe(row["path"])
        path = base / row["path"]
        size, sha = digest(path)
        if (size, sha) != (row["bytes"], row["sha256"]):
            raise ValueError("Compressed part differs: " + row["path"])
        if "offset" in row and row["offset"] != total:
            raise ValueError("Part offset mismatch")
        with path.open("rb") as f:
            for data in iter(lambda: f.read(BLOCK), b""):
                aggregate.update(data)
        total += size
        paths.append(path)
    if (total, aggregate.hexdigest()) != (compressed_bytes, compressed_sha):
        raise ValueError("Whole compressed archive mismatch")
    target.mkdir(mode=0o700)
    source = Parts(paths)
    reader = SingleXZ(source)
    seen, payload = set(), 0
    try:
        with tarfile.open(fileobj=reader, mode="r|") as archive:
            for member in archive:
                name = member.name.rstrip("/") if member.isdir() else member.name
                safe(name)
                if name in seen or name not in members:
                    raise ValueError("Unexpected or repeated member: " + name)
                row = members[name]
                if member.mode != row["mode"]:
                    raise ValueError("Mode differs: " + name)
                destination = target.joinpath(*PurePosixPath(name).parts)
                if member.isdir():
                    if row["kind"] != "directory" or member.size != 0:
                        raise ValueError("Directory type mismatch: " + name)
                    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
                elif member.isfile():
                    if row["kind"] != "file" or member.size != row["bytes"]:
                        raise ValueError("File size or type mismatch: " + name)
                    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    stream = archive.extractfile(member)
                    assert stream is not None
                    sha, size = hashlib.sha256(), 0
                    with stream, destination.open("xb") as output:
                        for data in iter(lambda: stream.read(BLOCK), b""):
                            sha.update(data)
                            size += len(data)
                            output.write(data)
                    if (size, sha.hexdigest()) != (row["bytes"], row["sha256"]):
                        raise ValueError("Payload mismatch: " + name)
                    os.chmod(destination, row["mode"])
                    payload += size
                else:
                    raise ValueError("Links and special members forbidden: " + name)
                seen.add(name)
            for tail in iter(lambda: archive.fileobj.read(BLOCK), b""):
                if any(tail):
                    raise ValueError("Nonzero trailing tar bytes")
        if not reader.finished:
            if reader.read(BLOCK):
                raise ValueError("Unread decompressed bytes")
        if not reader.finished or reader.total % 512:
            raise ValueError("Incomplete or unaligned tar/XZ stream")
    finally:
        source.close()
    if seen != set(members) or payload != expected_payload:
        raise ValueError("Incomplete member set or payload")
    for name, row in sorted(members.items(), key=lambda x: len(PurePosixPath(x[0]).parts), reverse=True):
        if row["kind"] == "directory":
            os.chmod(target / name, row["mode"])
    actual_files, actual_dirs, readback = set(), set(), []
    for path in target.rglob("*"):
        rel = path.relative_to(target).as_posix()
        mode = path.lstat().st_mode
        if stat.S_ISREG(mode):
            actual_files.add(rel)
        elif stat.S_ISDIR(mode):
            actual_dirs.add(rel)
        else:
            raise ValueError("Unexpected restored filesystem type: " + rel)
    expected_files = {n for n, row in members.items() if row["kind"] == "file"}
    expected_dirs = {n for n, row in members.items() if row["kind"] == "directory"}
    for name in members:
        expected_dirs.update(p.as_posix() for p in PurePosixPath(name).parents if p != PurePosixPath("."))
    if (actual_files, actual_dirs) != (expected_files, expected_dirs):
        raise ValueError("Restored filesystem inventory differs")
    for name, row in members.items():
        path = target / name
        if stat.S_IMODE(path.stat().st_mode) != row["mode"]:
            raise ValueError("Readback mode differs: " + name)
        result = {"path": name, "kind": row["kind"], "mode": row["mode"]}
        if row["kind"] == "file":
            size, sha = digest(path)
            if (size, sha) != (row["bytes"], row["sha256"]):
                raise ValueError("Readback bytes differ: " + name)
            result.update(bytes=size, sha256=sha)
        readback.append(result)
    report = {
        "schema": "heptakernel.exec-joint-admit-bounded-input-restore.v1",
        "status": "PASS", "capsule": "joint-admission-stack-v1", "index_sha256": index_sha,
        "archive_bytes": compressed_bytes, "archive_sha256": compressed_sha,
        "decompressed_tar_bytes": reader.total, "decompressed_tar_sha256": reader.sha.hexdigest(),
        "member_count": len(seen), "regular_file_count": len(expected_files),
        "payload_bytes": payload, "complete_single_xz_stream": True,
        "complete_byte_and_mode_readback": True, "buffer_bound_bytes": BLOCK,
        "external_processes": 0, "subject_executions": 0, "members": readback,
    }
    report_path = target.parent / (target.name + ".readback.json")
    with report_path.open("x") as f:
        json.dump(report, f, sort_keys=True, indent=2)
        f.write("\n")
    print(json.dumps({k: v for k, v in report.items() if k != "members"}, sort_keys=True), flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    base, target = args.capsule.resolve(strict=True), args.output.absolute()
    if target != target.resolve() or target.exists() or not target.parent.is_dir() or target.is_relative_to(base):
        raise ValueError("A fresh canonical output outside the capsule is required")
    sys.addaudithook(audit)
    restore(base, target)

if __name__ == "__main__":
    main()
