#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive already completed generator-data originals; never invoke the producer."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile

ROOT = Path(__file__).absolute().parent
def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path, cap=4 << 20):
    require(path.is_absolute(), "absolute data path")
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), "symlink component")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 <= a.st_size <= cap,
                "bounded unique regular file")
        chunks = []
        left = a.st_size + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            chunks.append(part)
            left -= len(part)
        raw = b"".join(chunks)
        b = os.fstat(fd)
        require((a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
                (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns),
                "stable whole read")
        require(len(raw) == a.st_size, "complete bytes")
        return raw
    finally:
        os.close(fd)

def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        v = memoryview(raw)
        while v:
            n = os.write(fd, v)
            require(n > 0, "nonzero write")
            v = v[n:]
    finally:
        os.close(fd)
    require(read(path) == raw, "complete saved readback")

def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
            "isolated standard-library archival")
    source = read(Path(__file__).absolute())
    contract = json.loads(read(ROOT / "whole-inputs.json"))
    names = [r["local_path"] for r in contract["files"]]
    names += ["whole-inputs.json", "verify-preflight.py", "preflight-result.json",
              "preflight.stdout", "preflight.stderr", "preflight-terminal.json",
              "generation.stdout", "generation.stderr", "generation-terminal.json",
              "verify-generated.py", "postcheck-result.json", "postcheck.stdout",
              "postcheck.stderr", "postcheck-terminal.json"]
    names += ["generated-01/" + r["path"] for r in json.loads(read(ROOT / "postcheck-result.json"))["outputs"]]
    names = sorted(names)
    require(len(names) == len(set(names)) == 49, "complete explicit original file list")
    payloads = {name: read(ROOT / name) for name in names}
    require(sum(map(len, payloads.values())) <= 4 << 20, "bounded complete original bytes")
    rows = [{"path": name, **identity(raw),
             "original_mode": format(stat.S_IMODE((ROOT / name).stat().st_mode), "04o")}
            for name, raw in payloads.items()]
    out = ROOT / "custody"
    require(not out.exists(), "fresh archive destination")
    out.mkdir(mode=0o700)
    memory = io.BytesIO()
    with gzip.GzipFile(fileobj=memory, mode="wb", filename="", mtime=0, compresslevel=9) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, raw in payloads.items():
                item = tarfile.TarInfo(name)
                item.size = len(raw)
                item.mode = 0o600
                item.uid = item.gid = item.mtime = 0
                item.uname = item.gname = ""
                archive.addfile(item, io.BytesIO(raw))
    compressed = memory.getvalue()
    require(len(compressed) <= 2 << 20, "bounded compressed archive")
    with tarfile.open(fileobj=io.BytesIO(compressed), mode="r:gz") as archive:
        members = archive.getmembers()
        require([m.name for m in members] == names, "archive whole inventory and order")
        for member in members:
            require(member.isfile() and member.mode == 0o600 and member.size == len(payloads[member.name]),
                    "archive data-only member type, mode and extent")
            stream = archive.extractfile(member)
            require(stream is not None and stream.read() == payloads[member.name],
                    "all archived bytes round-trip")
    save(out / "original-data.tar.gz", compressed)
    encoded = base64.b64encode(compressed)
    parts = []
    for offset in range(0, len(encoded), 40960):
        name = "original-data.tar.gz.part-" + format(len(parts) + 1, "04d") + ".b64"
        raw = encoded[offset:offset + 40960] + b"\n"
        save(out / name, raw)
        parts.append({"path": name, **identity(raw)})
    reconstructed = base64.b64decode(b"".join(read(out / r["path"]).rstrip(b"\n") for r in parts), validate=True)
    require(reconstructed == compressed, "all base64 parts complete reconstruction")
    for name, raw in payloads.items():
        require(read(ROOT / name) == raw, "all original data postread")
    require(read(Path(__file__).absolute()) == source, "archive method unchanged")
    manifest = {"schema": "heptakernel.ready-next-nine-generator-original-data-archive.v1",
                "status": "ALL_49_COMPLETE_ORIGINAL_DATA_FILES_ARCHIVED_AND_POSTCHECKED",
                "method": identity(source), "source_commit": contract["source_commit"],
                "original_file_count": len(rows), "original_bytes": sum(map(len, payloads.values())),
                "files": rows, "archive": {"path": "original-data.tar.gz", **identity(compressed)},
                "base64_parts": parts, "all_members_whole_bytes_roundtrip": True,
                "all_original_postreads_equal": True, "generator_replays": 0,
                "HIA_compiler_invocations": 0, "native_or_guest_executions": 0}
    raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    save(out / "archive-manifest.json", raw)
    print(json.dumps({"status": manifest["status"], "manifest": identity(raw),
                      "archive": manifest["archive"], "base64_parts": len(parts)}, sort_keys=True))

if __name__ == "__main__":
    main()
