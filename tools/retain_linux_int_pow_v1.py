#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain ordinary integer-power qualification files and read-only replay evidence."""
from __future__ import annotations
import argparse, hashlib, io, json, os, re, stat, tarfile
from pathlib import Path
if not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-int-pow-retained-evidence.v1"
SOURCE_FILES=(
 "src/linux_int_pow_v1.hepta",
 "compatibility/native-linux-int-pow-v1-abi.json",
 "compatibility/native-linux-int-pow-v1-linux-source-lock.json",
 "tools/author_linux_int_pow_v1.py",
 "tests/linux_int_pow_v1_cases.py",
 "tests/test_linux_int_pow_v1_native.py",
 "tests/replay_linux_int_pow_v1.py",
 "tools/linux_int_pow_v1.mk",
 "docs/native-linux-int-pow-v1.md",
 "tests/linux_reference/int_pow_v1.c",
 "tests/linux_reference/int_pow_v1_shim/linux/types.h",
 "tests/linux_reference/int_pow_v1_shim/linux/math.h",
 "tests/linux_reference/int_pow_v1_shim/linux/export.h",
 "tests/linux_reference/int_pow_v1_locked/lib/math/int_pow.c",
 "tests/linux_reference/int_pow_v1_locked/include/linux/math.h",
 "tests/linux_reference/int_pow_v1_locked/include/linux/types.h",
 "tests/linux_reference/int_pow_v1_locked/include/linux/export.h",
 "tools/retain_linux_int_pow_v1.py",
)
EXPECTED_ORDINARY=3145
EXPECTED_LINUX_REFERENCE=3148
EXPECTED_BODY_BYTES=1192
EXPECTED_REQUIRED_STACK_BYTES=7696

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
    native_path=work/"native-r1/report.json";replay_path=work/"replay-r1/report.json"
    native=strict(raw_regular(native_path));replay=strict(raw_regular(replay_path))
    require(native["status"]=="PASS" and replay["status"]=="PASS","Incomplete qualification")
    require((native["ordinary_calls"],native["protected_calls"],native["subject_calls"],
             native["linux_oracle_calls"],native["incorrect_variant_calls"])==
            (EXPECTED_ORDINARY,0,EXPECTED_ORDINARY,EXPECTED_LINUX_REFERENCE,3),"Unexpected native counts")
    require((replay["saved_ordinary_calls"],replay["saved_protected_calls"],
             replay["saved_linux_oracle_calls"],replay["saved_incorrect_calls"])==
            (EXPECTED_ORDINARY,0,EXPECTED_LINUX_REFERENCE,3),"Unexpected replay counts")
    require(replay["static_builds_recomputed"]==4 and replay["malformed_record_rejections"]==33,
            "Incomplete static or negative verification")
    for key in ("new_subject_calls","new_compiler_calls","new_library_loads","new_linux_oracle_calls"):
        require(replay[key]==0,"Saved replay executed a target")
    require(native["actual_call_events"]==replay["saved_actual_call_events"]==12592,
            "Actual call-event count differs")
    guard=replay["execution_guard"]
    require(len(guard["blocked_execution_probes"])==4 and
            guard["decoder_processes"]==guard["decoder_posix_spawns"] and
            len(guard["decoder_processes"])==4,"Incomplete execution guard")
    folders=["build-r1","native-r1","replay-r1","terminal-provenance","author-write-r1","workspace-setup-r1"]
    review_path=work/"root-verify-r1/report.json"
    require(review_path.is_file(),"Final root saved replay is required for this frozen package")
    review=strict(raw_regular(review_path));require(review["status"]=="PASS","Root replay is incomplete")
    for key in ("saved_ordinary_calls","saved_protected_calls","saved_linux_oracle_calls",
                "saved_incorrect_calls","saved_actual_call_events","static_builds_recomputed",
                "malformed_record_rejections","new_subject_calls","new_compiler_calls",
                "new_library_loads","new_linux_oracle_calls"):
        require(review[key]==replay[key],"Root replay result differs: "+key)
    root_guard=review["execution_guard"]
    require(len(root_guard["blocked_execution_probes"])==4 and
            root_guard["decoder_processes"]==root_guard["decoder_posix_spawns"] and
            len(root_guard["decoder_processes"])==4,"Incomplete root execution guard")
    folders.append("root-verify-r1")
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
    walk(native);walk(replay);walk(review)
    for path in [Path(native["build_report"]["path"])]+[Path(row["build"]["path"]) for row in native["controls"]]:
        build=strict(raw_regular(path));require(build["status"]=="COMPILED","Unqualified build")
        for item in build["stack"].values():
            require(item["body_bytes"]==EXPECTED_BODY_BYTES and item["required_stack_bytes"]==EXPECTED_REQUIRED_STACK_BYTES,"Stack identity differs")
        walk(build);walk(strict(raw_regular(path.parent/"link.json")))
    for name,row in native["inputs"].items():
        add(ROOT/name,row)
        require(raw_regular(work/"native-r1/source-inputs"/name)==raw_regular(ROOT/name),"Source snapshot differs")
    provenance=strict(raw_regular(work/"terminal-provenance/acquisition.json"))
    for name in ("author","build","catalog","native","replay","root_replay"):
        status=provenance["statuses"][name];streams=provenance["streams"][name]
        start=provenance["starts"][name]
        require(start["job"]["id"]==status["job_id"]==streams["job_id"],"Process job binding differs")
        require(status["exit_code"]==0 and status["output_complete"] and not status["timed_out"],
                "Incomplete terminal observation")
        for channel in ("stdout","stderr"):
            row=streams[channel];raw=bytes.fromhex(row["bytes_hex"])
            require(row["offset"]==0 and row["eof"] and row["size"]==row["next_offset"]==len(raw) and
                    raw.decode()==row["text"] and status["log_bytes"][channel]["stored"]==len(raw),
                    "Incomplete original process stream")
    qualification=dict(ordinary=EXPECTED_ORDINARY,protected=0,subject=EXPECTED_ORDINARY,
                       linux_reference=EXPECTED_LINUX_REFERENCE,incorrect=3,
                       all_HIA_power_calls=EXPECTED_ORDINARY+3)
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
    save(output/"process-observations.json",raw_regular(work/"terminal-provenance/acquisition.json"))
    save(output/"terminal-statuses.json",raw_regular(work/"terminal-provenance/statuses.json"))
    source_rows={name:identity(ROOT/name) for name in SOURCE_FILES}
    summary=dict(**verified,manifest=identity(output/"manifest.json"),source_files=source_rows,
                 standalone_peak_bytes=EXPECTED_BODY_BYTES+8,required_policy_bytes=EXPECTED_REQUIRED_STACK_BYTES,policy_limit_bytes=65536,
                 native_report_sha256=sha(raw_regular(native_path)),
                 saved_replay_report_sha256=sha(raw_regular(replay_path)),
                 all_owned_originals_unchanged=True,scope=native["scope"],
                 malformed_record_rejections=33,blocked_execution_probes=4,
                 frozen_source_unchanged=True,root_saved_review_included=True)
    save(output/"summary.json",dumps(summary))
    readme=("# Native HIA unsigned integer-power qualification\n\n"
            "The complete 1,327-byte HIA source is bound to fixed Linux int_pow. Actual correct HIA calls: "
            +str(EXPECTED_ORDINARY)+". Three separately compiled/admitted/loaded incorrect variants "
            "each have one observed distinguishing call. Original Linux C reference calls: "
            +str(EXPECTED_LINUX_REFERENCE)+". Every raw u64 input and actual return is retained.\n\n"
            "The pure scalar interface has no buffer or protected-page cases. The independent model "
            "uses Python modular pow, with the raw exponent explicitly normalized to 32 bits. "
            "Source-level correctness and termination are proved for the complete numeric domain "
            "in docs/native-linux-int-pow-v1.md.\n\n"
            "Producer and independent root public Make saved replays pass: four static builds recomputed, "
            "33 malformed-record refusals and four execution-blocking probes. Replays make zero new "
            "subject, original-C-oracle, compiler or library-load calls.\n\n"
            "Standalone entry-inclusive stack peak: "+str(EXPECTED_BODY_BYTES+8)+" bytes; required "
            "policy budget: "+str(EXPECTED_REQUIRED_STACK_BYTES)+" / 65,536 bytes. "
            "Default runtime adoption and guest qualification are separate obligations. "
            "Full Linux acceptance remains HOLD.\n\n"
            "Archive SHA256: "+summary["archive"]["sha256"]+"\n\n"
            "Archive bytes: "+str(summary["archive"]["bytes"])+". Logical files: "
            +str(summary["logical_files"])+". Unique payloads: "+str(summary["unique_objects"])+".\n\n"
            "All owned payloads and original paths are retained by content. System tools remain "
            "explicit pinned prerequisites. The public retainer supports read-only --verify-archive "
            "with --expected-sha256. It does not extract or execute archived content.\n")
    save(output/"README.md",readme.encode())
    publication=dict(schema="heptakernel.linux-int-pow-publication.v1",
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
