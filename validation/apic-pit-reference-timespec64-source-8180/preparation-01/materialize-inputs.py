# SPDX-License-Identifier: MIT
"""New fixed data materialization only; never import or call project modules."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

BASE = Path("/tmp/heptakernel-8180-pit-timespec-preparation-r-01")
TRANSPORT = BASE / "input-transport.json"
ROOT = Path("/tmp/heptakernel-8180-pit-timespec-static-r-01")
EXPECTED = "73c7f4d52c2b953ac15623996b0c5e415e1ecc6c2c35f3ef7e7bd6099327db01"
EXPECTED_BYTES = 248997

def require(value, reason):
    if not value:
        raise ValueError(reason)

def stable(s):
    return {
        "device": s.st_dev, "inode": s.st_ino, "bytes": s.st_size,
        "mode": s.st_mode, "links": s.st_nlink,
        "mtime_ns": str(s.st_mtime_ns), "ctime_ns": str(s.st_ctime_ns),
    }

def ancestors(p):
    for part in reversed(p.parent.parents):
        require(stat.S_ISDIR(part.lstat().st_mode) and not part.is_symlink(), "ancestor")
    require(stat.S_ISDIR(p.parent.lstat().st_mode) and not p.parent.is_symlink(), "parent")

def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }

def whole(p, max_bytes=1048576, copy=False):
    ancestors(p)
    initial = p.lstat()
    require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1, "regular exclusive file")
    if copy:
        require(stat.S_IMODE(initial.st_mode) == 0o600, "copy mode")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(stable(os.fstat(fd)) == stable(initial), "initial open identity")
        chunks = []
        size = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            size += len(block)
            require(size <= max_bytes, "read cap")
            chunks.append(block)
        after = os.fstat(fd)
        require(stable(after) == stable(initial), "descriptor stable")
    finally:
        os.close(fd)
    require(stable(p.lstat()) == stable(initial), "path stable")
    raw = b"".join(chunks)
    require(len(raw) == initial.st_size, "complete size")
    return raw, {"path": str(p), **identity(raw), "stat": stable(initial)}

def fresh_write(p, raw):
    ancestors(p)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(raw)
        while view:
            wrote = os.write(fd, view)
            require(wrote > 0, "write progress")
            view = view[wrote:]
        os.fsync(fd)
    finally:
        os.close(fd)

def strict_object(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def main():
    require(sys.implementation.name == "cpython" and sys.platform == "linux", "runtime")
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode, "isolated flags")
    require(not sys.flags.optimize and __debug__, "assertions")
    original, transport_before = whole(TRANSPORT)
    require(len(original) == EXPECTED_BYTES and hashlib.sha256(original).hexdigest() == EXPECTED, "transport whole pin")
    source_before_raw, source_before = whole(Path(__file__))
    data = json.loads(original.decode("utf-8"), object_pairs_hook=strict_object)
    require(data["schema"] == "heptakernel.pit-timespec64-static-input-transport.v1", "schema")
    require(data["root"] == str(ROOT) and data["files"] == 17 and data["total_bytes"] == 231453, "contract")
    entries = data["entries"]
    require(len(entries) == 17 and len({e["role"] for e in entries}) == 17, "roles")
    require(len({e["relative_path"] for e in entries}) == 17, "paths")
    decoded = []
    for e in entries:
        p = Path(e["relative_path"])
        require(not p.is_absolute() and ".." not in p.parts and "." not in p.parts, "relative path")
        require(p.parent == Path("inputs") or p.parent == Path("."), "allowed parent")
        body = e["text"].encode("utf-8")
        require(identity(body) == {k: e[k] for k in ("bytes", "sha256", "git_blob")}, "decoded whole pin")
        decoded.append((e, body))
    require(sum(len(b) for _, b in decoded) == 231453, "decoded total")
    ancestors(ROOT)
    require(not ROOT.exists() and not ROOT.is_symlink(), "fresh root")
    os.mkdir(ROOT, 0o700)
    os.mkdir(ROOT / "inputs", 0o700)
    first = []
    for e, body in decoded:
        p = ROOT / e["relative_path"]
        fresh_write(p, body)
        reread, rec = whole(p, copy=True)
        require(reread == body, "copy full readback")
        first.append({"role": e["role"], "relative_path": e["relative_path"], "source_identity": identity(body), "copy_first_read": rec})
    final = []
    for (e, body), f in zip(decoded, first):
        reread, rec = whole(ROOT / e["relative_path"], copy=True)
        require(reread == body and rec == f["copy_first_read"], "final copy identity and stat")
        final.append({**f, "copy_final_read": rec, "whole_bytes_and_stable_stat_equal": True})
    after, transport_after = whole(TRANSPORT)
    require(after == original and transport_before == transport_after, "transport afterread")
    self_after, source_after = whole(Path(__file__))
    require(self_after == source_before_raw and source_before == source_after, "materializer afterread")
    fresh = [ROOT / "data-01", ROOT / "static.stdout", ROOT / "static.stderr"]
    require(all(not p.exists() and not p.is_symlink() for p in fresh), "fresh invocation paths")
    report = {
        "schema": "heptakernel.pit-timespec64-static-materialization.v1",
        "status": "SEVENTEEN_FIXED_FILES_MATERIALIZED_DATA_ONLY",
        "root": str(ROOT), "files": 17, "bytes": 231453,
        "transport_before": transport_before, "transport_after": transport_after,
        "materializer_before": source_before, "materializer_after": source_after,
        "file_receipts": final,
        "fresh_paths": [{"path": str(p), "absent": True} for p in fresh],
        "syntax_calls": 0, "checker_calls": 0, "old_method_calls": 0,
        "HIA_compiler_device_target_guest_calls": 0,
    }
    encoded = (json.dumps(report, indent=2) + "\n").encode("utf-8")
    require(len(encoded) <= 131072, "report cap")
    fresh_write(BASE / "materialization.json", encoded)
    check, receipt = whole(BASE / "materialization.json", copy=True)
    require(check == encoded, "report readback")
    print(json.dumps({"status": report["status"], "files": 17, "bytes": 231453, "report": receipt, "checker_calls": 0, "syntax_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        try:
            raw = (json.dumps({"schema": "heptakernel.pit-timespec64-materialization-failure.v1", "status": "FAILED", "type": type(exc).__name__, "message": str(exc)[:8192], "checker_calls": 0, "syntax_calls": 0}, indent=2) + "\n").encode("utf-8")
            fresh_write(BASE / "materialization-failure.json", raw)
        except BaseException:
            pass
        raise
