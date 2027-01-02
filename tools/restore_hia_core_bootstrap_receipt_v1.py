#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the exact retained Core binary and original bootstrap receipt."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
CAPSULE=ROOT/"validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3"
ARCHIVE=CAPSULE/"raw-evidence.tar.xz"
MANIFEST=CAPSULE/"manifest.json"
LOCK=ROOT/"compatibility/hia-toolchain-lock.json"
ARCHIVE_PIN=(1320364,"faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f")
MANIFEST_PIN=(302334,"2ccd575a2e57c9725686e289710b7610ab0019f947290b0befc3d68d21bada1f")
LOCK_SHA256="d1a2c7ca6c87b0159ffcc10216588f6b02dbfb4de7f5e364aff5b78793d6f420"
PREFIX="qualified-tools/core/"
PINS={
 "bootstrap-report.json":(2235,"70c289633b8c2c4d05205575800881068a549458f8bbcf983638858485a4935c",0o600),
 "native-compiler-rebuilt-2":(673903,"87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54",0o755),
}
SCHEMA="heptakernel.hia-core-bootstrap-receipt-restoration.v1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def strict_json(raw):
    def pairs(rows):
        result={}
        for key,value in rows:
            assert key not in result,("duplicate JSON key",key)
            result[key]=value
        return result
    return json.loads(raw,object_pairs_hook=pairs)

def identity(path):
    path=Path(path)
    assert path.is_absolute() and path.resolve()==path and not path.is_symlink()
    before=path.stat()
    assert stat.S_ISREG(before.st_mode)
    raw=path.read_bytes();after=path.stat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_mode)==(
        after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_mode)
    assert len(raw)==before.st_size
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(before.st_mode))

def bootstrap_facts(document,lock):
    assert document["schema"]=="heptakernel.hia-bootstrap.v1" and document["status"]=="PASS"
    assert document["native_compiler_sha256"]==lock["compiler_sha256"]==PINS["native-compiler-rebuilt-2"][1]
    assert type(document["native_compiler_bytes"]) is int
    assert document["native_compiler_bytes"]==PINS["native-compiler-rebuilt-2"][0]
    assert document["compiler_source_sha256"]==lock["compiler_source_sha256"]
    assert document["source"]["commit"]==lock["commit"]
    assert document["source"]["worktree_clean"] is True
    rows=document["standalone_rebuilds"]
    assert type(rows) is list and len(rows)==2
    for index,row in enumerate(rows,1):
        assert type(row["generation"]) is int and row["generation"]==index
        assert type(row["exit_code"]) is int and row["exit_code"]==0
        assert row["sha256"]==lock["compiler_sha256"] and row["environment"]=={"PATH":""}
    assert document["toolchain_lock_sha256"]==LOCK_SHA256
    assert document["compiler_correctness_formally_proved"] is False
    assert document["full_upstream_cold_qualification"] is False
    assert document["kernel_full_linux_closure"] is False
    return dict(original_source_commit=document["source"]["commit"],
        original_bootstrap_output=document["output"],standalone_rebuilds=rows,
        complete_old_bootstrap_tree_restored=False,original_receipt_bytes_preserved=True,
        new_bootstraps=0,new_hia_compilers=0,new_subject_calls=0,new_guest_executions=0,
        full_upstream_cold_qualification=False,full_linux_acceptance="HOLD")

def inspect_capsule():
    archive_id,manifest_id,lock_id=identity(ARCHIVE),identity(MANIFEST),identity(LOCK)
    assert (archive_id["bytes"],archive_id["sha256"])==ARCHIVE_PIN
    assert (manifest_id["bytes"],manifest_id["sha256"])==MANIFEST_PIN
    assert lock_id["sha256"]==LOCK_SHA256
    document=strict_json(MANIFEST.read_bytes());expected=document["members"]
    assert type(expected) is dict and len(expected)==455
    selected={};seen=set();members=set();total=0
    with tarfile.open(ARCHIVE,"r:xz") as archive:
        for item in archive:
            name=item.name
            assert name not in members
            members.add(name)
            assert name and not name.startswith("/") and all(part not in ("",".","..") for part in name.split("/"))
            assert item.isfile(),("unexpected archive type",name)
            assert name in expected
            row=expected[name];raw=archive.extractfile(item).read()
            assert type(row["bytes"]) is int and item.size==len(raw)==row["bytes"]
            assert item.mode==row["mode"] and sha(raw)==row["sha256"],name
            assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"]
            seen.add(name);total+=len(raw)
            if name.startswith(PREFIX):
                short=name.removeprefix(PREFIX);assert short in PINS and short not in selected
                assert (len(raw),sha(raw),item.mode)==PINS[short]
                selected[short]=raw
    assert seen==set(expected) and set(selected)==set(PINS)
    assert identity(ARCHIVE)==archive_id and identity(MANIFEST)==manifest_id and identity(LOCK)==lock_id
    facts=bootstrap_facts(strict_json(selected["bootstrap-report.json"]),strict_json(LOCK.read_bytes()))
    return dict(archive=archive_id,manifest=manifest_id,toolchain_lock=lock_id,
                checked_regular_members=len(seen),checked_payload_bytes=total,
                selected_members=[PREFIX+name for name in sorted(PINS)],
                restorer=identity(Path(__file__).resolve()),qualification=facts),selected

def output_path(value):
    path=Path(os.path.abspath(value))
    assert path.is_absolute() and path.resolve()==path
    assert not path.is_relative_to(ROOT) and not ROOT.is_relative_to(path)
    return path

def report_for(output,inputs):
    assert output.stat().st_mode&0o777==0o700
    assert (output/"core").stat().st_mode&0o777==0o700
    expected={"core",*(str(Path("core")/name) for name in PINS)}
    paths={p.relative_to(output).as_posix() for p in output.rglob("*") if p!=output/"report.json"}
    assert paths==expected and not any(p.is_symlink() for p in output.rglob("*"))
    files={}
    for name,pin in PINS.items():
        row=identity(output/"core"/name)
        assert (row["bytes"],row["sha256"],row["mode"])==pin
        files["core/"+name]=row
    return dict(schema=SCHEMA,status="PASS",output=str(output),inputs=inputs,files=files,
                compiler_path=str(output/"core/native-compiler-rebuilt-2"),
                original_profiles_modified=False,original_receipt_rewritten=False,
                restored_files=2,new_hia_compilers=0,new_native_gate_calls=0,
                new_subject_calls=0,new_guest_executions=0,new_library_loads=0)

def restore(value):
    output=output_path(value);assert not output.exists()
    inputs,selected=inspect_capsule()
    output.mkdir(parents=True,exist_ok=False,mode=0o700)
    (output/"core").mkdir(mode=0o700)
    for name,raw in selected.items():
        path=output/"core"/name
        with path.open("xb") as stream:stream.write(raw)
        path.chmod(PINS[name][2])
    report=report_for(output,inputs)
    (output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    assert verify(output)==report
    return report

def verify(value):
    output=output_path(value)
    report_path=output/"report.json"
    assert not report_path.is_symlink()
    original=strict_json(report_path.read_bytes())
    inputs,_=inspect_capsule()
    expected=report_for(output,inputs)
    assert original==expected
    return original

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output")
    mode.add_argument("--verify-only")
    args=parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    def audit(event,arguments):
        assert event not in ("subprocess.Popen","os.system","ctypes.dlopen"),event
        assert not event.startswith(("os.exec","os.spawn","os.posix_spawn")),event
    sys.addaudithook(audit)
    result=verify(args.verify_only) if args.verify_only else restore(args.output)
    print(json.dumps(dict(status=result["status"],operation="SAVED" if args.verify_only else "RESTORED",
        compiler_path=result["compiler_path"],restored_files=2,new_hia_compilers=0,
        new_native_gate_calls=0,new_subject_calls=0,new_guest_executions=0,new_library_loads=0),sort_keys=True))

if __name__=="__main__":
    main()
