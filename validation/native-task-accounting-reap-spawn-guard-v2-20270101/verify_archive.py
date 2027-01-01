#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify this evidence archive without extraction or target execution."""
from __future__ import annotations
import argparse,hashlib,json,sys,tarfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
def digest(stream):
    result=hashlib.sha256();count=0
    while data:=stream.read(1024*1024):result.update(data);count+=len(data)
    return count,result.hexdigest()
def verify(directory):
    directory=Path(directory).resolve()
    manifest=json.loads((directory/"archive-manifest.json").read_bytes())
    assert manifest["schema"]=="heptakernel.task-accounting-reap-spawn-guard-archive.v2"
    row=manifest["archive"];archive=directory/row["path"]
    assert archive.parent==directory and not archive.is_symlink() and archive.is_file()
    with archive.open("rb") as stream:assert digest(stream)==(row["bytes"],row["sha256"])
    rows=manifest["files"];seen=set();total=0
    with tarfile.open(archive,"r:xz") as stream:
        for member in stream:
            assert member.isfile() and not member.issym() and member.name not in seen and member.name in rows
            path=Path(member.name);assert not path.is_absolute() and ".." not in path.parts
            wanted=rows[member.name]
            assert member.size==wanted["bytes"] and member.mode==wanted["mode"]
            extracted=stream.extractfile(member);assert extracted is not None
            assert digest(extracted)==(wanted["bytes"],wanted["sha256"])
            seen.add(member.name);total+=member.size
    assert seen==set(rows) and len(seen)==manifest["files_total"] and total==manifest["payload_bytes"]
    return dict(status="PASS",archive=archive.name,archive_sha256=row["sha256"],files=len(seen),
        payload_bytes=total,extracted_files=0,subject_entry_calls=0,compiler_executions=0,library_loads=0,guest_executions=0)
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory",type=Path,default=Path(__file__).resolve().parent)
    print(json.dumps(verify(parser.parse_args().directory),sort_keys=True))
