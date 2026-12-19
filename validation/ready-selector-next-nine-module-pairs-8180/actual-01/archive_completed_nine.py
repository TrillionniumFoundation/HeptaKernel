#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Archive frozen new compiler originals as data; never invoke any saved method."""
from pathlib import Path
import base64
import gzip
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile

ROOT = Path("/tmp/heptakernel-8180-next-nine-compile-01")
OUT = Path("/tmp/heptakernel-8180-next-nine-pair-data-peer-r-01/custody")
PINS = {
    "original-execution.json": "7de0a8956adbb063e8bd65fcde3d79c74f4c18f3",
    "campaign-report.json": "f449e73160bef2534e1fdb025e6e75f2cace8a4c",
    "compile-once-v2.py": "95b3c3efb37ada6849afcfa6caca84e9172f755f",
    "compile-plan.json": "e9fcd0e3505d9695e77fcb419fa55caf3f564cad",
    "compiler": "a7b833c667f7c2ccfc7a7a5f603df5d2144bdf62",
}
def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def read(path, cap=2 << 20):
    require(path.is_absolute(), "absolute data path")
    for node in (path, *path.parents):
        require(not node.is_symlink(), "no symlink component")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 <= a.st_size <= cap,
                "unique regular bounded original")
        pieces = []
        left = a.st_size + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            pieces.append(part)
            left -= len(part)
        raw = b"".join(pieces)
        b = os.fstat(fd)
        c = path.lstat()
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
        require(len(raw) == a.st_size and all(getattr(a, k) == getattr(b, k) == getattr(c, k) for k in fields),
                "complete stable original read")
        return raw, stat.S_IMODE(a.st_mode)
    finally:
        os.close(fd)

def inventory():
    require(ROOT.is_dir() and not ROOT.is_symlink(), "fixed frozen original root")
    found = []
    for base, dirs, files in os.walk(ROOT, followlinks=False):
        for name in dirs:
            directory = Path(base) / name
            require(directory.is_dir() and not directory.is_symlink(), "ordinary original directories")
        for name in files:
            path = Path(base) / name
            relative = path.relative_to(ROOT).as_posix()
            require(all(re.fullmatch(r"[A-Za-z0-9_.-]+", x) and x not in (".", "..")
                        for x in relative.split("/")), "safe complete relative archive path")
            found.append(relative)
            require(len(found) <= 256, "bounded complete original inventory")
    require(len(found) >= 130 and len(found) == len(set(found)), "complete unique frozen root files")
    return sorted(found)

def save(path, raw, cap=16 << 20):
    require(len(raw) <= cap, "bounded data output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            require(n > 0, "complete archive write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    after, mode = read(path, cap)
    require(after == raw and mode == 0o600, "whole archive output readback")

def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__, "isolated pure data archiver")
    own, own_mode = read(Path(__file__).absolute())
    names = inventory()
    saved = {name: read(ROOT / name) for name in names}
    require(sum(len(raw) for raw, _mode in saved.values()) <= 32 << 20, "bounded complete originals")
    for name, git_blob in PINS.items():
        require(name in saved and identity(saved[name][0])["git_blob"] == git_blob,
                "fixed frozen campaign anchor " + name)
    original = json.loads(saved["original-execution.json"][0])
    require(original["original_terminal"]["chunk_id"] == "51c18d"
            and original["original_terminal"]["exit_code"] == 0
            and original["initial"]["chunk_id"] == "8fabd2"
            and original["initial"]["session_id"] == 68002, "complete original successful tool chain")
    require(saved["campaign.stderr"][0] == b"", "complete original empty driver stderr")
    require(not OUT.exists(), "fresh data archive directory")
    OUT.mkdir(mode=0o700)
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", filename="", compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name in names:
                raw, _mode = saved[name]
                item = tarfile.TarInfo(name)
                item.mode = 0o600
                item.uid = item.gid = item.mtime = 0
                item.uname = item.gname = ""
                item.size = len(raw)
                archive.addfile(item, io.BytesIO(raw))
    compressed = buf.getvalue()
    require(len(compressed) <= 16 << 20, "bounded complete gzip")
    with tarfile.open(fileobj=io.BytesIO(compressed), mode="r:gz") as archive:
        members = archive.getmembers()
        require([m.name for m in members] == names, "whole archive inventory and order")
        for member in members:
            raw = saved[member.name][0]
            require(member.isfile() and member.mode == 0o600 and member.size == len(raw),
                    "ordinary data-only tar member")
            f = archive.extractfile(member)
            require(f is not None and f.read() == raw, "every full archive member equals its original")
    save(OUT / "original-next-nine-pairs.tar.gz", compressed)
    encoded = base64.b64encode(compressed)
    parts = []
    for start in range(0, len(encoded), 262144):
        name = "original-next-nine-pairs.tar.gz.part-" + format(len(parts) + 1, "04d") + ".b64"
        raw = encoded[start:start + 262144] + b"\n"
        save(OUT / name, raw)
        parts.append({"path": name, **identity(raw)})
    restored = base64.b64decode(b"".join(read(OUT / r["path"])[0].rstrip(b"\n") for r in parts), validate=True)
    require(restored == compressed, "whole Base64 part reconstruction")
    require(inventory() == names, "complete root inventory unchanged after archival")
    for name, (raw, mode) in saved.items():
        after, after_mode = read(ROOT / name)
        require(after == raw and after_mode == mode, "all original bytes and modes postread")
    after, after_mode = read(Path(__file__).absolute())
    require(after == own and after_mode == own_mode, "archival method unchanged")
    rows = [{"path": n, **identity(saved[n][0]), "original_mode": format(saved[n][1], "04o"),
             "tar_copy_mode": "0600"} for n in names]
    manifest = {"schema": "heptakernel.next-nine-first-pairs-complete-data-custody.v1",
                "status": "ALL_FROZEN_ROOT_ORIGINALS_ARCHIVED_AND_WHOLE_BYTES_POSTCHECKED",
                "method": identity(own), "source_snapshot": original["source_snapshot"],
                "original_execution": identity(saved["original-execution.json"][0]),
                "original_file_count": len(rows), "original_file_bytes": sum(r["bytes"] for r in rows),
                "original_pair_files": 108, "original_compiler_calls_recorded": 18,
                "archive": {"path": "original-next-nine-pairs.tar.gz", **identity(compressed)},
                "parts": parts, "files": rows,
                "all_whole_members_roundtrip": True, "all_original_bytes_and_modes_postread": True,
                "complete_root_inventory_postread_equal": True, "whole_Base64_roundtrip": True,
                "archiver_producer_calls": 0, "archiver_compiler_calls": 0,
                "archiver_native_or_guest_executions": 0,
                "tar_members_remain_data_only": True}
    raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("ascii")
    save(OUT / "archive-manifest.json", raw)
    print(json.dumps({"status": manifest["status"], "manifest": identity(raw),
                      "original_files": len(rows), "original_bytes": manifest["original_file_bytes"],
                      "gzip": manifest["archive"], "parts": len(parts),
                      "producer_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
