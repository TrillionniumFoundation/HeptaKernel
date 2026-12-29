#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain sorting qualification files in a content-addressed, read-only archive."""
from __future__ import annotations
import argparse, hashlib, io, json, os, stat, tarfile
from pathlib import Path
if not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-sort-words-retained-evidence.v1"
SOURCE_FILES=(
 "src/linux_sort_words_v1.hepta",
 "compatibility/native-linux-sort-words-v1-abi.json",
 "compatibility/native-linux-sort-words-v1-linux-source-lock.json",
 "tools/author_linux_sort_words_v1.py",
 "tests/linux_sort_words_v1_cases.py",
 "tests/test_linux_sort_words_v1_native.py",
 "tests/replay_linux_sort_words_v1.py",
 "tools/linux_sort_words_v1.mk",
 "docs/native-linux-sort-words-v1.md",
 "tests/linux_reference/native_sort_words_v1_oracle.c",
 "tests/linux_reference/sort_words_v1_shim/linux/types.h",
 "tests/linux_reference/sort_words_v1_shim/linux/export.h",
 "tests/linux_reference/sort_words_v1_shim/linux/sched.h",
 "tests/linux_reference/sort_words_v1_locked/lib/sort.c",
 "tests/linux_reference/sort_words_v1_locked/include/linux/sort.h",
 "tests/linux_reference/sort_words_v1_locked/include/linux/types.h",
 "tools/retain_linux_sort_words_v1.py",
)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def dumps(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
def strict(raw):
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError("Duplicate key")
            value[key]=item
        return value
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def raw_regular(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError("Expected ordinary independently owned file: "+str(path))
    raw=path.read_bytes()
    after=path.lstat()
    if (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError("File changed while reading: "+str(path))
    return raw
def identity(path):
    raw=raw_regular(path)
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git(raw))
def save(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as stream:stream.write(raw)
def allowed_path(path,roots):
    if not path.is_absolute() or str(path)!=str(path.resolve()) or ".." in path.parts:
        raise ValueError("Noncanonical retained path: "+str(path))
    if not any(path.is_relative_to(root) for root in roots):
        raise ValueError("Path outside explicit evidence roots: "+str(path))
def package(work,output):
    work=work.resolve();output=output.resolve()
    if not ROOT.is_relative_to(work):raise ValueError("Author repository must be inside acquisition work")
    output.mkdir(parents=True,exist_ok=False)
    profiles=work.parent/"toolchains-v2/profiles"
    roots=(work,profiles/"core",profiles/"disjoint")
    files={};system={};objects={}
    def add(path,expected=None):
        path=Path(path)
        if str(path).startswith("/usr/"):
            # The report's identity is retained; system executables are prerequisites.
            raw=path.read_bytes()
            row=dict(path=str(path),bytes=len(raw),sha256=sha(raw))
            if expected is not None and any(row[k]!=expected[k] for k in row):
                raise ValueError("Changed system prerequisite")
            system[str(path)]=row
            return
        allowed_path(path,roots)
        raw=raw_regular(path)
        row=dict(bytes=len(raw),sha256=sha(raw),git_blob=git(raw),object="objects/"+sha(raw))
        if expected is not None and (row["bytes"]!=expected["bytes"] or row["sha256"]!=expected["sha256"]):
            raise ValueError("Changed frozen identity: "+str(path))
        if str(path) in files and files[str(path)]!=row:raise ValueError("Inconsistent file")
        files[str(path)]=row
        if row["sha256"] in objects and objects[row["sha256"]]!=raw:raise ValueError("Object collision")
        objects[row["sha256"]]=raw
    def walk(value):
        if isinstance(value,dict):
            if set(("path","bytes","sha256"))<=set(value):add(value["path"],value)
            for item in value.values():walk(item)
        elif isinstance(value,list):
            for item in value:walk(item)
    native_path=work/"native-r1/report.json"
    replay_path=work/"replay-r2/report.json"
    native=strict(raw_regular(native_path));replay=strict(raw_regular(replay_path))
    if native["status"]!="PASS" or replay["status"]!="PASS":raise ValueError("Qualification is incomplete")
    if (native["ordinary_calls"],native["protected_calls"],native["linux_oracle_calls"],len(native["controls"]))!=(4336,32,4112,3):
        raise ValueError("Unexpected qualification counts")
    if replay["new_subject_calls"] or replay["new_compiler_calls"] or replay["new_library_loads"] or replay["new_linux_oracle_calls"]:
        raise ValueError("Saved replay executed a target")
    for folder in ("build-r1","native-r1","replay-r1","replay-r1-inputs","replay-r2","terminal-provenance","package-r1-inputs"):
        directory=work/folder
        if not directory.is_dir():raise ValueError("Missing evidence directory "+folder)
        for path in sorted(directory.rglob("*")):
            if path.is_symlink():raise ValueError("Symlink in evidence")
            if path.is_file():add(path)
    for name in ("author-r1.json","author-check-r2.json","stage-r1.json",
                 "native-r1-command.json","replay-r1-command.json","replay-r2-command.json",
                 "replay-r1-make.stdout","replay-r1-make.stderr",
                 "replay-r2-make.stdout","replay-r2-make.stderr",
                 "evidence-input-inventory-r1.json","prior-hia-primitives-native.py"):
        add(work/name)
    for name in SOURCE_FILES:add(ROOT/name)
    for name in ("core","disjoint"):
        for path in sorted((profiles/name).rglob("*")):
            if path.is_symlink():raise ValueError("Symlink in qualified compiler profile")
            if path.is_file():add(path)
    # Only qualified acquisition records describe current dependencies.
    # Historical staging and failed-attempt records retain their original
    # preimage identities; they are not claims about the current path contents.
    walk(native);walk(replay)
    build_reports=[work/"build-r1/report.json"]+[
        Path(row["build"]["path"]) for row in native["controls"]]
    for path in build_reports:
        walk(strict(raw_regular(path)))
        walk(strict(raw_regular(path.parent/"link.json")))
    for name,row in native["inputs"].items():
        add(ROOT/name,row)
        snapshot=work/"native-r1/source-inputs"/name
        if raw_regular(snapshot)!=raw_regular(ROOT/name):raise ValueError("Source snapshot differs")
    terminal=strict(raw_regular(work/"terminal-provenance/statuses.json"))
    for name,expected in (("build",0),("native",0),("replay-r1",2),("replay-r2",0)):
        item=terminal[name]
        if item["exit_code"]!=expected or not item["output_complete"] or item["timed_out"]:
            raise ValueError("Incomplete terminal evidence: "+name)
    manifest=dict(schema=SCHEMA,files=files,system_prerequisites=system,
                  original_work_root=str(work),original_repository_root=str(ROOT),
                  subject_calls=native["subject_calls"],linux_reference_calls=native["linux_oracle_calls"],
                  incorrect_implementation_calls=3,scope=native["scope"],
                  portability="Content-complete owned inputs with original paths; system tools remain pinned prerequisites. No automatic extraction or relocation.")
    manifest_raw=dumps(manifest);save(output/"manifest.json",manifest_raw)
    archive=output/"evidence.tar.xz"
    with tarfile.open(archive,"x:xz",preset=6,format=tarfile.USTAR_FORMAT) as stream:
        for name,raw in [("manifest.json",manifest_raw)]+[("objects/"+key,objects[key]) for key in sorted(objects)]:
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
            stream.addfile(info,io.BytesIO(raw))
    expected={"manifest.json":manifest_raw,**{"objects/"+key:raw for key,raw in objects.items()}}
    seen=set()
    with tarfile.open(archive,"r:xz") as stream:
        for member in stream:
            if not member.isfile() or member.name not in expected or member.name in seen:
                raise ValueError("Unexpected archive member")
            raw=stream.extractfile(member).read()
            if raw!=expected[member.name]:raise ValueError("Archive content differs")
            seen.add(member.name)
    if seen!=set(expected):raise ValueError("Archive member set differs")
    for path,row in files.items():
        if raw_regular(Path(path))!=objects[row["sha256"]]:raise ValueError("Frozen file changed after packaging")
    save(output/"native-report.json",raw_regular(native_path))
    save(output/"saved-replay-report.json",raw_regular(replay_path))
    save(output/"first-replay-failure.json",raw_regular(work/"replay-r1/report.json"))
    save(output/"terminal-statuses.json",raw_regular(work/"terminal-provenance/statuses.json"))
    for path in sorted((work/"terminal-provenance").glob("*.stdout")):save(output/path.name,raw_regular(path))
    for path in sorted((work/"terminal-provenance").glob("*.stderr")):save(output/path.name,raw_regular(path))
    source_rows={name:identity(ROOT/name) for name in SOURCE_FILES}
    summary=dict(schema=SCHEMA,status="PASS",files=len(files),unique_objects=len(objects),
                 logical_bytes=sum(row["bytes"] for row in files.values()),
                 unique_bytes=sum(len(raw) for raw in objects.values()),archive=identity(archive),
                 manifest=identity(output/"manifest.json"),source_files=source_rows,
                 qualification={"ordinary":4336,"protected":32,"subject":4368,"linux_reference":4112,"incorrect":3},
                 static_stack_required_bytes=26320,static_stack_budget_bytes=65536,
                 saved_replay_new_target_calls=0,preserved_failed_replay=True,
                 all_archive_members_byte_compared=True,all_owned_originals_unchanged=True,
                 scope=native["scope"])
    save(output/"summary.json",dumps(summary))
    publication=dict(schema="heptakernel.linux-sort-words-publication.v1",
                     files=[dict(repository_path=name,**row) for name,row in source_rows.items()]+
                     [dict(repository_path=str(path.relative_to(ROOT)),**identity(path)) for path in sorted(output.iterdir()) if path.is_file()])
    save(work/"publication-inventory-r1.json",dumps(publication))
    print(json.dumps({k:v for k,v in summary.items() if k not in ("source_files","scope")},sort_keys=True))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args();package(args.work,args.output)
if __name__=="__main__":main()
