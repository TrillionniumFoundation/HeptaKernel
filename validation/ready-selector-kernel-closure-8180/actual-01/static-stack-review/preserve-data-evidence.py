# SPDX-License-Identifier: GPL-2.0-only
"""Archive completed static-review evidence as data. No methods or targets run."""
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

ROOT = Path("/tmp/heptakernel-8180-ready-static-stack-k-01")
OUT = ROOT / "publication"
FILES = (
    "README.md", "analyze-static-stack.py", "analysis-execution.json",
    "analysis.stdout", "analysis.stderr", "disassembler-execution.json",
    "disassembly.stdout", "disassembly.stderr", "exploratory-data-terminals.json",
    "input-identities.json", "object.data", "old-bound-reference.py.txt",
    "source.hepta.txt", "analysis-01/static-stack-review.json",
    "preserve-data-evidence.py",
)
COPIES = {
    "README.md": "README.md",
    "analyze-static-stack.py": "analyze-static-stack.py",
    "analysis-execution.json": "analysis-execution.json",
    "analysis.stdout": "analysis.stdout", "analysis.stderr": "analysis.stderr",
    "disassembler-execution.json": "disassembler-execution.json",
    "analysis-01/static-stack-review.json": "static-stack-review.json",
    "preserve-data-evidence.py": "preserve-data-evidence.py",
}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def snapshot(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= 4 * 1024 * 1024, "input extent")
        raw, left = [], before.st_size
        while left:
            value = os.read(fd, min(left, 65536))
            need(value, "short read")
            raw.append(value)
            left -= len(value)
        need(os.read(fd, 1) == b"", "growth")
        after = os.fstat(fd)
        need(snapshot(before) == snapshot(after) ==
             snapshot(os.stat(path, follow_symlinks=False)), "input changed")
        return b"".join(raw), after
    finally:
        os.close(fd)

def save(path, raw):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            size = os.write(fd, view)
            need(size > 0, "short write")
            view = view[size:]
        os.fsync(fd)
    finally:
        os.close(fd)
    need(path.read_bytes() == raw, "saved bytes differ")

def js(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()

def main():
    os.umask(0o077)
    OUT.mkdir(mode=0o700)
    need(not (ROOT / "analysis-01/analysis-failure.json").exists(), "analysis failure marker")
    data, stats = {}, {}
    for name in sorted(FILES):
        raw, st = read(ROOT / name)
        data[name], stats[name] = raw, st
    need(sum(map(len, data.values())) <= 16 * 1024 * 1024, "aggregate extent")
    result = json.loads(data["analysis-01/static-stack-review.json"])
    need(identity(data["analysis-01/static-stack-review.json"])["git_blob"] ==
         "243bf7c490398088552959bbbdbca61bfc45ce20", "fixed result")
    need(identity(data["analyze-static-stack.py"]) == result["analysis_source"], "analysis source")
    for path, expected in result["inputs"].items():
        need(identity(data[path]) == expected, "complete analysis input")
    execution = json.loads(data["analysis-execution.json"])
    need(execution["terminal"]["chunk_id"] == "baa109" and
         execution["terminal"]["exit_code"] == 0 and data["analysis.stderr"] == b"",
         "analysis original terminal and stderr")
    stdout = json.loads(data["analysis.stdout"])
    need(stdout["result"] == identity(data["analysis-01/static-stack-review.json"]) and
         stdout["status"] == result["status"], "analysis stdout result")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, raw in data.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid, info.mtime = len(raw), 0o600, 0, 0, 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(raw))
    tar_raw = buffer.getvalue()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", filename="", mtime=0, compresslevel=9) as handle:
        handle.write(tar_raw)
    gzip_raw = buf.getvalue()
    save(ROOT / "data-evidence.tar.gz", gzip_raw)
    encoded = base64.b64encode(gzip_raw)
    parts = []
    for ordinal, start in enumerate(range(0, len(encoded), 524288), 1):
        name = "data-evidence.tar.gz.base64.part-%04d" % ordinal
        raw = encoded[start:start + 524288] + b"\n"
        save(OUT / name, raw)
        parts.append({"path": name, "ordinal": ordinal, "base64_characters": len(raw) - 1,
                      **identity(raw)})
    combined = b"".join((OUT / item["path"]).read_bytes()[:-1] for item in parts)
    need(combined == encoded, "complete parts reassembly")
    decoded = base64.b64decode(combined, validate=True)
    need(decoded == gzip_raw and gzip.decompress(decoded) == tar_raw, "whole archive readback")
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as archive:
        members = archive.getmembers()
        need([m.name for m in members] == sorted(FILES), "archive exact members")
        for m in members:
            need(m.isfile() and m.mode == 0o600 and m.uid == m.gid == m.mtime == 0 and
                 m.uname == m.gname == "", "archive data metadata")
            need(archive.extractfile(m).read() == data[m.name], "whole archived member")
    for name in data:
        current, st = read(ROOT / name)
        need(current == data[name] and snapshot(st) == snapshot(stats[name]), "full input postread")
    inventory = {"schema": "heptakernel.ready-static-stack-custody-inventory.v1",
                 "file_count": len(data), "file_bytes": sum(map(len, data.values())),
                 "files": [{"path": n, "original_mode": oct(stat.S_IMODE(stats[n].st_mode)),
                            **identity(b)} for n, b in data.items()]}
    inventory_raw = js(inventory)
    save(OUT / "archive-members.json", inventory_raw)
    manifest = {
        "schema": "heptakernel.ready-static-stack-custody-archive.v1",
        "status": "COMPLETE_DATA_EVIDENCE_ARCHIVE_READBACK_PASS",
        "tar": identity(tar_raw), "gzip": identity(gzip_raw),
        "base64_without_part_linefeeds": identity(encoded),
        "parts": parts, "inventory": identity(inventory_raw),
        "member_count": len(data), "member_bytes": sum(map(len, data.values())),
        "whole_members_and_originals_postread": True,
        "analysis_result": identity(data["analysis-01/static-stack-review.json"]),
        "preserver": identity(data["preserve-data-evidence.py"]),
        "new_analyzer_or_compiler_or_target_executions": 0,
        "system_disassembler_binary_in_archive": False,
        "system_disassembler_whole_identity_retained": True,
    }
    save(OUT / "archive-manifest.json", js(manifest))
    for source, destination in COPIES.items():
        save(OUT / destination, data[source])
    print(json.dumps({"status": manifest["status"], "files": len(data),
                      "bytes": inventory["file_bytes"], "archive": identity(gzip_raw),
                      "parts": len(parts), "target_executions": 0}, sort_keys=True), flush=True)

if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        failure = {"status": "PRESERVATION_FAILED", "type": type(error).__name__,
                   "message": str(error)}
        try:
            save(OUT / "preservation-failure.json", js(failure))
        except BaseException as secondary:
            print(repr(secondary), file=sys.stderr)
        print(json.dumps(failure), file=sys.stderr, flush=True)
        raise
