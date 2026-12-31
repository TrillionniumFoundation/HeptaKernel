#!/usr/bin/env python3
"""Seal the completed atomic32 conditional first build; never execute a subject."""
from __future__ import annotations
import gzip
import hashlib
import io
import json
import pathlib
import stat
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent
DEST = ROOT / "sealed"
NAMES = ("baseline", "build-r1", "builder-specialization.diff", "launch.stderr",
         "launch.stdout", "operation", "run_build_v1.py", "seal_build_v1.py", "source")
BUILD_SHA = "42ddae66b5c38e0e2f0d8ecae702ff5d4c0a08c8d615db3df33cfbae77f4c7e7"
OP_SHA = "cb21b816409beed14234006aaad7680485726519fa82d9304fd3225c97d97cf2"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def identify(path):
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=digest(data),
                git_sha1=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())

def save(path, value):
    with path.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2)+"\n")

def inventory():
    result = []
    for name in NAMES:
        base = ROOT / name
        paths = [base] + (sorted(base.rglob("*")) if base.is_dir() else [])
        for path in paths:
            info = path.lstat()
            row = dict(path=path.relative_to(ROOT).as_posix(), mode=stat.S_IMODE(info.st_mode))
            if stat.S_ISDIR(info.st_mode):
                row.update(type="directory", bytes=0)
            else:
                assert stat.S_ISREG(info.st_mode), row
                data = path.read_bytes()
                row.update(type="file", bytes=len(data), sha256=digest(data),
                           git_sha1=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())
            assert not info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX), row
            result.append(row)
    assert len({row["path"] for row in result}) == len(result)
    return sorted(result, key=lambda row: row["path"])

def main():
    assert __debug__, "archive verification requires assertions"
    assert digest((ROOT/"build-r1/report.json").read_bytes()) == BUILD_SHA
    assert digest((ROOT/"operation/report.json").read_bytes()) == OP_SHA
    operation = json.loads((ROOT/"operation/report.json").read_bytes())
    assert operation["status"] == "PASS"
    assert operation["hia_compiler_invocations"] == 2
    assert operation["hia_compiler_invocations_known"] is True
    assert all(operation[key] == 0 for key in (
        "c_compiler_invocations", "native_subject_calls", "native_reference_calls",
        "guest_executions", "compiler_rebootstrap_invocations"))
    before = inventory()
    DEST.mkdir(mode=0o700)
    archive = DEST/"atomic32-conditional-first-build.tar.gz"
    with archive.open("xb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0, compresslevel=6) as packed:
            with tarfile.open(fileobj=packed, mode="w|", format=tarfile.PAX_FORMAT) as output:
                for row in before:
                    member = tarfile.TarInfo(row["path"])
                    member.mode = row["mode"]
                    member.mtime = 0
                    member.uid = member.gid = 0
                    member.uname = member.gname = ""
                    if row["type"] == "directory":
                        member.type = tarfile.DIRTYPE
                        output.addfile(member)
                    else:
                        data = (ROOT/row["path"]).read_bytes()
                        assert len(data) == row["bytes"] and digest(data) == row["sha256"], row
                        member.size = len(data)
                        output.addfile(member, io.BytesIO(data))
    expected = {row["path"]: row for row in before}
    seen = set()
    with tarfile.open(archive, "r:gz") as reader:
        for member in reader:
            assert member.name in expected and member.name not in seen, member.name
            seen.add(member.name)
            row = expected[member.name]
            assert member.mode == row["mode"] and member.size == row["bytes"], row
            assert member.uid == member.gid == 0
            assert member.mtime == 0 and member.uname == member.gname == ""
            if row["type"] == "directory":
                assert member.isdir(), row
            else:
                assert member.isfile(), row
                data = reader.extractfile(member).read()
                assert len(data) == row["bytes"] and digest(data) == row["sha256"], row
                assert data == (ROOT/member.name).read_bytes(), row
    assert seen == set(expected)
    assert inventory() == before, "original tree changed during archive/readback"
    index = DEST/"archive-index.json"
    save(index, dict(schema="heptakernel.linux-atomic32-conditional-first-build-index.v1",
                     original_root=str(ROOT), archive=identify(archive), members=before))
    files = [row for row in before if row["type"] == "file"]
    mode_counts = {}
    for row in before:
        mode = row["type"]+":"+oct(row["mode"])
        mode_counts[mode] = mode_counts.get(mode, 0)+1
    report = dict(schema="heptakernel.linux-atomic32-conditional-first-build-archive-readback.v1",
                  status="PASS", archive=identify(archive), index=identify(index),
                  files=len(files), directories=len(before)-len(files), members=len(before),
                  payload_bytes=sum(row["bytes"] for row in files), mode_counts=mode_counts,
                  original_tree_unchanged=True, all_member_bytes_read_back=True,
                  all_member_modes_read_back=True, build_report=identify(ROOT/"build-r1/report.json"),
                  operation_report=identify(ROOT/"operation/report.json"), sealer=identify(pathlib.Path(__file__)),
                  new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
                  new_native_subject_calls=0, new_native_reference_calls=0, new_guests=0)
    save(DEST/"readback-report.json", report)
    print(json.dumps(report, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
