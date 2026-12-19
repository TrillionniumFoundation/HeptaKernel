#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read fixed archived stack-review bytes as data; never run archive members."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import stat
import sys
import tarfile
import zlib

FIXED = {
    "archive-manifest.json": (1805, "a1606bdcb3cd1fd62d289c48171babbc19c063685be1cf3ff35dc9603b1b4405", "70ec3ad7071951544f4d2d2557374e9ef1b4a583"),
    "archive-members.json": (3879, "ff3b238b9dd04009d0aa930d2a93a882121459f0975ae0504eafd5074a68fefb", "44dcb7918d16c5fe7b3fdd9f086d48d81a85af71"),
    "data-evidence.base64": (185981, "230ba40c6f1c0e0e246aad73232c95e57e58b4079c9eae7a5ec31b04e8f239e0", "dea3d9a9d1526c0690ffb32007ef43eddf702b6a"),
}
SELECTED = {
    "object.data": (73120, "e940a498c0ec37bfcd4875f2ab25d9e08d6bdac2770fa255b83653571c69a4a4", "8bf6013c3dcbc8e5db53f79d1e816caa570f180c"),
    "disassembly.stdout": (656037, "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4", "7ff647b8a6260fb63f47725ada246aca29d72e99"),
}

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }

def pinned(raw, expected, label):
    value = identity(raw)
    need(tuple(value[k] for k in ("bytes", "sha256", "git_blob")) == expected,
         "whole identity mismatch: " + label)
    return value

def stable_read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= limit, "regular bounded input")
        data = bytearray()
        while len(data) <= limit:
            part = os.read(fd, min(65536, limit + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        after = os.fstat(fd)
        keys = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(before, k) == getattr(after, k) for k in keys), "changed open input")
        need(len(data) == before.st_size and len(data) <= limit, "complete bounded input")
        return bytes(data)
    finally:
        os.close(fd)

def unique_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)

def write_copy(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            need(stream.write(raw) == len(raw), "complete data write")
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    need(stat.S_IMODE(path.stat().st_mode) == 0o600, "non-executable private data mode")
    need(stable_read(path, len(raw)) == raw, "complete written data readback")
    return identity(raw)

def main():
    need(len(sys.argv) == 3, "usage: data_reader.py INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY")
    need(sys.implementation.name == "cpython" and sys.platform == "linux", "CPython/Linux data reader")
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and
         sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
         "use python3 -I -S -B")
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 << 20, 4 << 20))
    root = Path(sys.argv[1]).resolve(strict=True)
    out = Path(sys.argv[2])
    need(root.is_dir() and not out.exists() and not out.is_symlink(), "fresh output required")
    method = Path(__file__).resolve(strict=True)
    method_raw = stable_read(method, 1 << 16)
    originals = {}
    for name, expected in FIXED.items():
        raw = stable_read(root / name, expected[0])
        pinned(raw, expected, name)
        originals[name] = raw
    manifest = unique_json(originals["archive-manifest.json"])
    inventory = unique_json(originals["archive-members.json"])
    encoded = originals["data-evidence.base64"]
    need(encoded.endswith(b"\n") and b"\n" not in encoded[:-1], "one full canonical base64 part")
    compact = encoded[:-1]
    pinned(compact, tuple(manifest["base64_without_part_linefeeds"][k] for k in ("bytes", "sha256", "git_blob")), "compact base64")
    compressed = base64.b64decode(compact, validate=True)
    compressed_id = pinned(compressed, tuple(manifest["gzip"][k] for k in ("bytes", "sha256", "git_blob")), "complete gzip")
    need(len(compressed) == 139485 and manifest["tar"]["bytes"] == 983040, "fixed archive extents")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    archive = decoder.decompress(compressed, 983041)
    need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail, "one complete bounded gzip stream with CRC")
    archive_id = pinned(archive, tuple(manifest["tar"][k] for k in ("bytes", "sha256", "git_blob")), "complete tar")
    need(inventory["file_count"] == manifest["member_count"] == 15 and
         inventory["file_bytes"] == manifest["member_bytes"] == 969886, "fixed member totals")
    expected = {}
    for row in inventory["files"]:
        name = row["path"]
        need(type(name) is str and name not in expected and name and not name.startswith("/") and
             "\\" not in name and "\0" not in name and
             all(piece not in ("", ".", "..") for piece in name.split("/")), "unique relative member")
        expected[name] = row
    need(len(expected) == 15, "exact member inventory")
    selected = {}
    observed = []
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as reader:
        for member in reader:
            name = member.name
            need(name in expected and name not in seen and member.isfile() and
                 member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.linkname,
                 "exact regular unique archive member")
            row = expected[name]
            need(member.size == row["bytes"] and 0 <= member.size <= 1 << 20, "whole member extent")
            stream = reader.extractfile(member)
            need(stream is not None, "regular member data stream")
            with stream:
                raw = stream.read(member.size + 1)
            value = pinned(raw, tuple(row[k] for k in ("bytes", "sha256", "git_blob")), name)
            observed.append({"path": name, "tar_mode": member.mode, "original_mode": row["original_mode"], **value})
            seen.add(name)
            if name in SELECTED:
                pinned(raw, SELECTED[name], "selected " + name)
                selected[name] = raw
    need(seen == set(expected) and len(observed) == 15 and
         sum(row["bytes"] for row in observed) == 969886, "all fifteen members verified before output")
    need(set(selected) == set(SELECTED), "both complete data inputs recovered")
    for name, raw in originals.items():
        need(stable_read(root / name, len(raw)) == raw, "original input postread")
    need(stable_read(method, len(method_raw)) == method_raw, "reader method postread")
    out.mkdir(mode=0o700)
    written = {}
    for name, raw in selected.items():
        written[name] = write_copy(out / name, raw)
    written["object.data.base64"] = write_copy(
        out / "object.data.base64", base64.b64encode(selected["object.data"]) + b"\n")
    report = {
        "schema": "heptakernel.ready-stack-original-data-readback.v1",
        "status": "COMPLETE_ARCHIVE_AND_TWO_ORIGINAL_DATA_MEMBERS_VERIFIED",
        "method": identity(method_raw),
        "inputs": {name: identity(raw) for name, raw in originals.items()},
        "gzip": compressed_id,
        "tar": archive_id,
        "verified_member_count": 15,
        "verified_member_bytes": 969886,
        "all_members_verified_before_first_output": True,
        "members": observed,
        "outputs": written,
        "data_reader_runs": 1,
        "old_archive_method_executions": 0,
        "new_disassembler_or_analyzer_runs": 0,
        "compiler_or_target_or_guest_executions": 0,
        "new_machine_stack_bound_qualified": False,
        "scope": "Complete original bytes recovered as private non-executable data; no archived code was imported or executed.",
    }
    raw_report = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    report_id = write_copy(out / "report.json", raw_report)
    print(json.dumps({"status": report["status"], "report": report_id, "outputs": written}, sort_keys=True))

if __name__ == "__main__":
    main()
