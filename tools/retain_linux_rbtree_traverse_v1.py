#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain ordinary rbtree qualification files in a content-addressed, read-only archive."""
from __future__ import annotations
import argparse, hashlib, io, json, os, re, stat, tarfile
from pathlib import Path
if not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-rbtree-traverse-retained-evidence.v1"
SOURCE_FILES=tuple([
  "src/linux_rbtree_traverse_v1.hepta",
  "compatibility/native-linux-rbtree-traverse-v1-abi.json",
  "compatibility/native-linux-rbtree-traverse-v1-linux-source-lock.json",
  "tools/author_linux_rbtree_traverse_v1.py",
  "tests/linux_rbtree_traverse_v1_cases.py",
  "tests/test_linux_rbtree_traverse_v1_native.py",
  "tests/replay_linux_rbtree_traverse_v1.py",
  "tools/linux_rbtree_traverse_v1.mk",
  "docs/native-linux-rbtree-traverse-v1.md",
  "tests/linux_reference/native_rbtree_traverse_v1_oracle.c",
  "tests/linux_reference/rbtree_traverse_v1_locked/Documentation/core-api/rbtree.rst",
  "tests/linux_reference/rbtree_traverse_v1_locked/include/linux/rbtree.h",
  "tests/linux_reference/rbtree_traverse_v1_locked/include/linux/rbtree_augmented.h",
  "tests/linux_reference/rbtree_traverse_v1_locked/include/linux/rbtree_types.h",
  "tests/linux_reference/rbtree_traverse_v1_locked/lib/rbtree.c",
  "tests/linux_reference/rbtree_traverse_v1_locked/lib/rbtree_test.c",
  "tests/linux_reference/rbtree_traverse_v1_shim/linux/compiler.h",
  "tests/linux_reference/rbtree_traverse_v1_shim/linux/container_of.h",
  "tests/linux_reference/rbtree_traverse_v1_shim/linux/export.h",
  "tests/linux_reference/rbtree_traverse_v1_shim/linux/rcupdate.h",
  "tests/linux_reference/rbtree_traverse_v1_shim/linux/stddef.h",
  "tools/retain_linux_rbtree_traverse_v1.py"
])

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
def canonical(name):
    if type(name) is not str or not name.startswith("/") or name=="/" or "\0" in name:
        raise ValueError("Expected canonical absolute path")
    if any(part in ("",".","..") for part in name[1:].split("/")) or str(Path(name))!=name:
        raise ValueError("Noncanonical path component")
    return Path(name)
def require(value,message):
    if not value:raise ValueError(message)
def allowed_path(path,roots):
    canonical(str(path))
    require(path==path.resolve(),"Symlink in retained path")
    require(any(path.is_relative_to(root) for root in roots),"Path outside explicit evidence roots: "+str(path))
def verify_archive(path,expected_sha256=None):
    path=Path(path).resolve();original=identity(path)
    if expected_sha256 is not None:require(original["sha256"]==expected_sha256,"Archive SHA differs")
    objects=None;manifest=None;seen=set();total=0
    with tarfile.open(path,"r:xz") as archive:
        for index,member in enumerate(archive):
            require(member.type==tarfile.REGTYPE and member.isfile() and not member.pax_headers,
                    "Nonordinary archive member")
            require(member.name not in seen and member.uid==0 and member.gid==0 and
                    member.mtime==0 and member.mode==0o644,"Archive metadata differs")
            seen.add(member.name)
            if index==0:
                require(member.name=="manifest.json" and 0<member.size<=64*1024*1024,"Invalid first manifest")
                manifest=strict(archive.extractfile(member).read())
                require(manifest["schema"]==SCHEMA,"Wrong archive schema")
                roots=[canonical(name) for name in manifest["owned_roots"]]
                canonical(manifest["original_work_root"]);canonical(manifest["original_repository_root"])
                require(roots and len(set(roots))==len(roots),"Invalid owned roots")
                objects={}
                for name,row in manifest["files"].items():
                    p=canonical(name)
                    require(any(p.is_relative_to(root) for root in roots),"Logical file escapes roots")
                    require(set(row)=={"bytes","sha256","git_blob","object"} and
                            type(row["bytes"]) is int and row["bytes"]>=0,"Invalid file record")
                    require(re.fullmatch("[0-9a-f]{64}",row["sha256"]) and
                            re.fullmatch("[0-9a-f]{40}",row["git_blob"]),"Invalid file identities")
                    require(row["object"]=="objects/"+row["sha256"],"Wrong object name")
                    if row["object"] in objects:require(objects[row["object"]]==row,"Inconsistent shared payload")
                    objects[row["object"]]=row
                for name,row in manifest["system_prerequisites"].items():
                    require(canonical(name).is_relative_to(Path("/usr")) and row["path"]==name and
                            type(row["bytes"]) is int and row["bytes"]>=0 and
                            re.fullmatch("[0-9a-f]{64}",row["sha256"]),"Invalid system prerequisite")
                continue
            require(member.name in objects,"Unexpected archive object")
            row=objects[member.name];require(member.size==row["bytes"],"Wrong member size")
            stream=archive.extractfile(member);h=hashlib.sha256()
            g=hashlib.sha1(b"blob "+str(member.size).encode()+b"\0");size=0
            while True:
                chunk=stream.read(1024*1024)
                if not chunk:break
                h.update(chunk);g.update(chunk);size+=len(chunk)
            require(size==member.size and h.hexdigest()==row["sha256"] and
                    g.hexdigest()==row["git_blob"],"Payload identity differs")
            total+=size
    require(manifest is not None and seen=={"manifest.json",*objects},"Incomplete member set")
    require(identity(path)==original,"Archive changed during reading")
    return dict(schema=SCHEMA,status="PASS",archive=original,
                logical_files=len(manifest["files"]),unique_objects=len(objects),
                logical_bytes=sum(row["bytes"] for row in manifest["files"].values()),
                unique_bytes=total,all_members_read=True,extracted_files=0,
                new_target_calls=0,new_compiler_calls=0,qualification=manifest["qualification"])

def package(work,output):
    work=work.resolve();output=output.resolve()
    require(ROOT.is_relative_to(work),"Repository must be inside acquisition work")
    require(output.is_relative_to(ROOT/"validation"),"Output must be inside repository validation")
    output.mkdir(parents=True,exist_ok=False)
    profiles=work.parent/"toolchains-v2/profiles"
    roots=(work,profiles/"core",profiles/"disjoint")
    files={};system={};objects={}
    def add(path,expected=None):
        path=canonical(str(path))
        require(path==path.resolve(),"Retained path contains a symlink")
        if path.is_relative_to(Path("/usr")):
            raw=path.read_bytes();row=dict(path=str(path),bytes=len(raw),sha256=sha(raw))
            if expected is not None:require(all(row[k]==expected[k] for k in row),"Changed system prerequisite")
            system[str(path)]=row;return
        allowed_path(path,roots);raw=raw_regular(path)
        row=dict(bytes=len(raw),sha256=sha(raw),git_blob=git(raw),object="objects/"+sha(raw))
        if expected is not None:
            require(row["bytes"]==expected["bytes"] and row["sha256"]==expected["sha256"],
                    "Changed frozen identity: "+str(path))
        if str(path) in files:require(files[str(path)]==row,"Inconsistent file")
        files[str(path)]=row
        if row["sha256"] in objects:require(raw_regular(objects[row["sha256"]])==raw,"Payload collision")
        else:objects[row["sha256"]]=path
    def walk(value):
        if isinstance(value,dict):
            if {"path","bytes","sha256"}<=set(value):add(value["path"],value)
            for item in value.values():walk(item)
        elif isinstance(value,list):
            for item in value:walk(item)
    native_path=work/"native-r1/report.json";replay_path=work/"root-verify-r1/report.json"
    native=strict(raw_regular(native_path));replay=strict(raw_regular(replay_path))
    require(native["status"]=="PASS" and replay["status"]=="PASS","Incomplete qualification")
    require((native["ordinary_calls"],native["protected_calls"],native["subject_calls"],
             native["linux_oracle_calls"],native["incorrect_variant_calls"])==
            (17291,114,17405,12311,3),"Unexpected native counts")
    require((replay["saved_ordinary_calls"],replay["saved_protected_calls"],
             replay["saved_linux_oracle_calls"],replay["saved_incorrect_calls"])==
            (17291,114,12311,3),"Unexpected replay counts")
    require(replay["static_builds_recomputed"]==4 and replay["malformed_record_rejections"]==20,
            "Incomplete static or negative verification")
    for key in ("new_subject_calls","new_compiler_calls","new_library_loads","new_linux_oracle_calls"):
        require(replay[key]==0,"Saved replay executed a target")
    guard=replay["execution_guard"]
    require(len(guard["blocked_execution_probes"])==4 and
            guard["decoder_processes"]==guard["decoder_posix_spawns"] and
            len(guard["decoder_processes"])==4,"Incomplete execution guard")
    folders=["build-r1","build-r2","native-r1","root-verify-r1","terminal-provenance","failed-source-r1","c-compile-probe-r1"]
    review_path=work/"root-verify-r1/report.json"
    require(review_path.is_file(),"Final root saved replay is required for this frozen package")
    review=strict(raw_regular(review_path));require(review["status"]=="PASS","Root replay is incomplete")
    if "root-verify-r1" not in folders:folders.append("root-verify-r1")
    for folder in folders:
        directory=work/folder;require(directory.is_dir(),"Missing evidence directory "+folder)
        for path in sorted(directory.rglob("*")):
            require(not path.is_symlink(),"Symlink in evidence")
            if path.is_file():add(path)
    for path in sorted(work.iterdir()):
        if path.is_file() and path.name!="publication-inventory-r1.json":add(path)
    for name in SOURCE_FILES:add(ROOT/name)
    for name in ("core","disjoint"):
        for path in sorted((profiles/name).rglob("*")):
            require(not path.is_symlink(),"Symlink in qualified compiler profile")
            if path.is_file():add(path)
    walk(native);walk(replay)
    for path in [work/"build-r2/report.json"]+[Path(row["build"]["path"]) for row in native["controls"]]:
        build=strict(raw_regular(path));require(build["status"]=="COMPILED","Unqualified build")
        for item in build["stack"].values():
            require(type(item["body_bytes"]) is int and item["body_bytes"]>0 and
                    item["required_stack_bytes"]==3*(item["body_bytes"]+8)+4096 and
                    item["required_stack_bytes"]<=65536,"Stack policy differs")
        if path==work/"build-r2/report.json":
            require(all(item["body_bytes"]==8904 and item["required_stack_bytes"]==30832
                        for item in build["stack"].values()),"Correct source stack differs")
        walk(build);walk(strict(raw_regular(path.parent/"link.json")))
    for name,row in native["inputs"].items():
        add(ROOT/name,row)
        require(raw_regular(work/"native-r1/source-inputs"/name)==raw_regular(ROOT/name),"Source snapshot differs")
    terminal={}
    for name,wanted in (("native",0),("replay",0),("corrected_build",0),("failed_build",1)):
        receipt=strict(raw_regular(work/"terminal-provenance"/(name+".json")))
        status=receipt["status"];streams=receipt["output"];terminal[name]=receipt
        require(status["exit_code"]==wanted and status["output_complete"] and not status["timed_out"],
                "Incomplete terminal observation")
        for channel in ("stdout","stderr"):
            row=streams[channel];raw=bytes.fromhex(row["bytes_hex"])
            require(row["offset"]==0 and row["eof"] and row["size"]==row["next_offset"]==len(raw) and
                    raw.decode()==row["text"] and status["log_bytes"][channel]["stored"]==len(raw),
                    "Incomplete original process stream")
    failed=strict(raw_regular(work/"build-r1/report.json"))
    require(failed["status"]=="FAIL" and failed["subject_calls"]==0,"Missing initial compilation failure")
    old_source=raw_regular(work/"failed-source-r1/src/linux_rbtree_traverse_v1.hepta")
    require(sha(old_source)==failed["source"]["sha256"],"Missing failed source preimage")
    new_source=raw_regular(ROOT/"src/linux_rbtree_traverse_v1.hepta")
    require(re.sub(rb"\bb\d+_(\w+)",rb"\1",new_source)==old_source,"Block-parameter inverse differs")
    require(sha(new_source)=="9c286356c78b6702dc1010106b1e08d269761811b347eb14053ec829e9f8de72",
            "Frozen successful source changed")
    qualification=dict(ordinary=17291,protected=114,subject=17405,linux_reference=12311,
                       incorrect=3,all_HIA_navigation_calls=17408)
    manifest=dict(schema=SCHEMA,files=files,system_prerequisites=system,owned_roots=list(map(str,roots)),
                  original_work_root=str(work),original_repository_root=str(ROOT),
                  qualification=qualification,scope=native["scope"],retained_folders=folders,
                  portability="Complete owned bytes with original paths; system tools remain pinned prerequisites. No extraction or relocation.")
    manifest_raw=dumps(manifest);save(output/"manifest.json",manifest_raw)
    archive=output/"evidence.tar.xz"
    with tarfile.open(archive,"x:xz",preset=6,format=tarfile.USTAR_FORMAT) as stream:
        rows=[("manifest.json",None,manifest_raw)]+[("objects/"+key,objects[key],None) for key in sorted(objects)]
        for name,path,inline in rows:
            raw=inline if path is None else raw_regular(path)
            if path is not None:require(sha(raw)==name[8:],"Payload changed before packing")
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
            stream.addfile(info,io.BytesIO(raw))
    verified=verify_archive(archive)
    for name,row in files.items():
        raw=raw_regular(Path(name))
        require(len(raw)==row["bytes"] and sha(raw)==row["sha256"],"Original changed after packing")
    save(output/"native-report.json",raw_regular(native_path))
    save(output/"saved-replay-report.json",raw_regular(replay_path))
    save(output/"process-observations.json",dumps(terminal))
    save(output/"terminal-statuses.json",dumps({name:row["status"] for name,row in terminal.items()}))
    source_rows={name:identity(ROOT/name) for name in SOURCE_FILES}
    summary=dict(**verified,manifest=identity(output/"manifest.json"),source_files=source_rows,
                 standalone_peak_bytes=8912,required_policy_bytes=30832,policy_limit_bytes=65536,
                 native_report_sha256=sha(raw_regular(native_path)),
                 saved_replay_report_sha256=sha(raw_regular(replay_path)),
                 all_owned_originals_unchanged=True,scope=native["scope"],
                 malformed_record_rejections=20,blocked_execution_probes=4,
                 frozen_source_unchanged=True,root_saved_review_included=True)
    save(output/"summary.json",dumps(summary))
    readme=("# Native readonly HIA rbtree qualification\n\n"
            "The successful 13,162-byte HIA source remains unchanged; the initial compiler rejection and exact preimages are retained. Actual calls: "
            "17,291 ordinary + 114 protected-page correct-subject calls, "
            "three separately compiled/admitted/loaded incorrect implementation calls, "
            "and 12,311 Linux C reference calls.\n\n"
            "Public Make saved replay passed: four static builds recomputed, "
            "20 malformed-record refusals and four execution-blocking probes. "
            "No new target call, native library load or compiler execution in replay.\n\n"
            "Standalone peak 8,912 bytes; unchanged required policy budget "
            "30,832 / 65,536 bytes. No guest, physical-memory operation or default-runtime adoption. "
            "Full Linux acceptance remains HOLD.\n\n"
            "Archive SHA256: "+summary["archive"]["sha256"]+"\n\n"
            "Archive bytes: "+str(summary["archive"]["bytes"])+". Logical files: "
            +str(summary["logical_files"])+". Unique payloads: "+str(summary["unique_objects"])+".\n\n"
            "All owned payloads and original paths are retained by content. System tools "
            "are explicitly identified pinned prerequisites; no automatic extraction or "
            "relocation is qualified. The public retainer supports read-only "
            "--verify-archive with --expected-sha256. Full ABI, scope, case design and "
            "Make commands are in docs/native-linux-rbtree-traverse-v1.md.\n")
    save(output/"README.md",readme.encode())
    publication=dict(schema="heptakernel.linux-rbtree-traverse-publication.v1",
                     files=[dict(repository_path=name,**row) for name,row in source_rows.items()]+
                     [dict(repository_path=str(path.relative_to(ROOT)),**identity(path))
                      for path in sorted(output.iterdir()) if path.is_file()])
    save(work/"publication-inventory-r1.json",dumps(publication))
    print(json.dumps({k:v for k,v in summary.items() if k not in ("source_files","scope")},sort_keys=True))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-archive",type=Path)
    parser.add_argument("--expected-sha256")
    args=parser.parse_args()
    if args.verify_archive:
        require(args.work is None and args.output is None,"Read-only verification accepts no output destination")
        print(json.dumps(verify_archive(args.verify_archive,args.expected_sha256),sort_keys=True))
    else:
        require(args.work is not None and args.output is not None and args.expected_sha256 is None,
                "Packaging requires --work and --output")
        package(args.work,args.output)
if __name__=="__main__":main()
