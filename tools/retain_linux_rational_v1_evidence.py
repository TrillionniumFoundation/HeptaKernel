#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain exact rational qualification bytes, original process observations, and author repair."""
from __future__ import annotations
import argparse, hashlib, io, json, os, re, stat, tarfile
from pathlib import Path
if not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-rational-retained-evidence.v1"
SOURCE_FILES=(
 "tools/author_linux_rational_v1.py",
 "src/linux_rational_v1.hepta",
 "compatibility/native-linux-rational-v1-abi.json",
 "compatibility/native-linux-rational-v1-linux-source-lock.json",
 "compatibility/native-linux-rational-v1-host-reference-lock.json",
 "tests/linux_rational_v1_cases.py",
 "tests/test_linux_rational_v1_native.py",
 "tests/replay_linux_rational_v1.py",
 "tools/linux_rational_v1.mk",
 "tests/linux_reference/rational_v1.c",
 "tests/linux_reference/rational_v1_shim/linux/compiler.h",
 "tests/linux_reference/rational_v1_shim/linux/export.h",
 "tests/linux_reference/rational_v1_shim/linux/minmax.h",
 "tests/linux_reference/rational_v1_shim/linux/limits.h",
 "tests/linux_reference/rational_v1_shim/linux/module.h",
 "tests/linux_reference/rational_v1_shim/linux/rational.h",
 "tests/linux_reference/rational_v1_locked/lib/math/rational.c",
 "tests/linux_reference/rational_v1_locked/include/linux/rational.h",
 "docs/native-linux-rational-v1.md",
 "tools/retain_linux_rational_v1_evidence.py"
)
EXPORT="native_linux_rational_best_approximation64_v1"
OLD_AUTHOR_SHA="2ebee49781b37f479c8ed4c7bbf577b60ac7c99bbef60272c23be6f263f96c5a"
FIXED_AUTHOR_SHA="db4797b21c78e4ed70029935e539caaca6ba08f267d4783419d04eea6d715749"
SOURCE_SHA="50469c3efe850d1ccdd343609040f68bfff09dba91f940e5a9d83e4bfeb4bfa6"
EXPECTED_STACK={EXPORT:{"body_bytes":6184,"required_stack_bytes":22672}}
EXPECTED_COUNTS={"ordinary_calls":7000,"protected_calls":49,"subject_calls":7049,
                 "incorrect_variant_calls":3,"hia_calls_including_incorrect":7052,
                 "linux_wrapper_calls":7052,"linux_getter_calls":7052,
                 "linux_original_algorithm_entries":6858,"ordinary_original_entries":6846,
                 "protected_original_entries":9,"actual_call_events":42312}
EXPECTED_ORDINARY={"numeric":6652,"geometry":192,"short-shape":128,"raw-high-shape":24,"recovery":4}
EXPECTED_PROTECTED={"protected-short":16,"protected-high":24,"protected-tail":8,"protected-head":1}
PINNED_REPORTS={
 "build-r1/report.json":(7806,"1b25254d0f3ebc6655b10443a60e469058c259919010cc514af193bcafe81d62"),
 "native-r1/report.json":(79414,"c1a73b180c30f20144a47ad22b70980931f4bf357981d692d122c2d5f23cbef5"),
 "replay-r1/report.json":(93254,"e0f2292ee23328598fd33046eddaaf7aa98b7346f51197c0e2ee18ce7cf8bcfb"),
 "root-replay-r1/report.json":(93259,"dc79b07178393dd97e8ba096e2323b4bef517b772f3b54ac643f7ded1980656d"),
 "author-check-r2/results-r1/report.json":(20962,"43d7c871686d1d64197cb1e5188cf0b77a01c2345358810a4e5cc20358f4ef96"),
 "cases-reference-selfcheck-r1.json":(4520,"e787c9f2fad088494b460cdcfc605f095dea5056dba07c93a0be648e85ecc028"),
 "root-independent-review-r1.json":(4021,"1044c20611a5267ead05fa6f4f1d1fdc88d3010fb8ebee2b1c6f7cc004355d1d"),
}
PINNED_ACQUISITIONS={
 "author-source-acquisition-r1.json":(178739,"0ee80efc49be08dfde8bdc2ab37061e56f75bae022f2a9204d86a66e7725e1ac"),
 "author-check-r2/acquisition-r1.json":(97527,"1a2aad02aa669eed22bf4c267be6d3c1b6b1e7157c1cd61fec01b0d9529daf9c"),
 "root-production-build-acquisition-r1.json":(102228,"7d3090b5dd0d0a5334cb6b9ecdbd86577e52c5069d757e562dd016fe7a98362e"),
 "root-host-reference-lock-acquisition-r1.json":(27049,"931a356d8872f4283c7bf3b1c57773ce1b534083294068a69ae26692a13317c2"),
 "cases-reference-selfcheck-acquisition-r1.json":(41239,"2e1fce1ac2f05a20a020a79e95337bd1bead27157048b0b30e2e196dd045b950"),
 "terminal-provenance/native-r1.json":(22058,"348b6a24089d2a73fc13aa4c7d0b299b62f3461109edfb2c600c53b42863a2b0"),
 "terminal-provenance/replay-r1.json":(7188,"0cd2a0dc4a1b9a42e24d02636bf7b0733183deeae979dd1d1ec5bd82a148b376"),
 "terminal-provenance/root-replay-r1.json":(27309,"80929b467159fabcf78672095d9f1e446f4a001f010b15b40b683c7ec8936814"),
 "terminal-provenance/harness-preflight-acquisition-r1.json":(29649,"4084a8afd7bc42accd870d696dcd0e97034b4f5f6782614e4dbf5055bf258ce3"),
}
EXPECTED_PRIMARY_JOBS={
 "1a2c1cfe13c-49c7-15e2a":128,
 "1a2c1d26309-49c7-15ec4":0,
 "1a2c1e366bb-49c7-161e1":0,
 "1a2c1e49f8b-49c7-1621c":0,
 "1a2c1e5ed03-49c7-16253":0,
 "1a2c1e9349f-49c7-162f0":0,
 "1a2c1eabfca-49c7-16330":0,
 "1a2c1ed8867-49c7-16394":0,
 "1a2c1ed3e38-49c7-16386":0,
 "1a2c1d9f1bc-49c7-1603f":0,
 "1a2c1e52b02-49c7-16235":0,
}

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


def equal(actual,expected,message):
    require(dumps(actual)==dumps(expected),message)

def pinned(work,name,pins):
    raw=raw_regular(work/name);size,digest=pins[name]
    require(len(raw)==size and sha(raw)==digest,"Pinned observation differs: "+name)
    return strict(raw)

def nested_objects(value):
    result=[];seen=set();texts=set()
    def visit(item,depth):
        if depth>40:raise ValueError("Excessively nested process receipt")
        if isinstance(item,str):
            if item in texts or not item.lstrip().startswith(("{","[")):return
            texts.add(item)
            try:decoded=strict(item)
            except (ValueError,TypeError):return
            visit(decoded,depth+1)
        elif isinstance(item,dict):
            if id(item) in seen:return
            seen.add(id(item));result.append(item)
            for child in item.values():visit(child,depth+1)
        elif isinstance(item,list):
            for child in item:visit(child,depth+1)
    visit(value,0);return result

def process_bindings(documents):
    observed=[]
    for document in documents.values():observed.extend(nested_objects(document))
    starts={};statuses={};streams={}
    for row in observed:
        if isinstance(row.get("job"),dict) and isinstance(row["job"].get("id"),str):
            starts.setdefault(row["job"]["id"],[]).append(row)
        job=row.get("job_id")
        if not isinstance(job,str):continue
        if {"exit_code","output_complete","log_bytes"}<=set(row):
            statuses.setdefault(job,[]).append(row)
        if {"stdout","stderr"}<=set(row) and all(isinstance(row[k],dict) for k in ("stdout","stderr")):
            streams.setdefault(job,[]).append(row)
    verified={}
    for job,exit_code in EXPECTED_PRIMARY_JOBS.items():
        launch=[row for row in starts.get(job,[]) if row["job"].get("launch_state")=="launched"]
        final=[row for row in statuses.get(job,[])
               if row.get("output_complete") is True and row.get("exit_code")==exit_code
               and row.get("timed_out") is False]
        require(launch and final,"Missing complete required process: "+job)
        status=final[-1];selected=None
        for output in streams.get(job,[]):
            good=True
            for channel in ("stdout","stderr"):
                row=output[channel]
                try:raw=bytes.fromhex(row["bytes_hex"])
                except (KeyError,ValueError,TypeError):good=False;break
                if not (row.get("offset")==0 and row.get("eof") is True
                        and row.get("size")==row.get("next_offset")==len(raw)
                        and raw.decode("utf-8")==row.get("text")
                        and status["log_bytes"][channel]["stored"]==len(raw)):
                    good=False;break
            if good:selected=output;break
        require(selected is not None,"Missing complete original stdout/stderr: "+job)
        verified[job]={"start":launch[-1],"status":status,"streams":selected,
                       "expected_exit_code":exit_code}
    all_final={}
    for job,rows in statuses.items():
        complete=[row for row in rows if row.get("output_complete") is True and type(row.get("exit_code")) is int]
        if complete:all_final[job]=complete[-1]
    return {"schema":"heptakernel.rational-original-terminal-observations.v1",
            "verified_required_processes":verified,"observed_complete_terminal_statuses":all_final,
            "preserved_prior_nonzero_processes":{k:v for k,v in all_final.items() if v["exit_code"]!=0},
            "new_target_calls":0,"new_compiler_calls":0,
            "scope":"Original immutable process observations; prior failures are retained and are not relabeled as successes."}

def qualification(work):
    reports={name:pinned(work,name,PINNED_REPORTS) for name in PINNED_REPORTS}
    native=reports["native-r1/report.json"];replay=reports["replay-r1/report.json"]
    review=reports["root-replay-r1/report.json"];repair=reports["author-check-r2/results-r1/report.json"]
    require(native["status"]==replay["status"]==review["status"]=="PASS","Incomplete native or saved qualification")
    for key,value in EXPECTED_COUNTS.items():equal(native[key],value,"Actual native count differs: "+key)
    equal(native["ordinary_categories"],EXPECTED_ORDINARY,"Ordinary categories differ")
    equal(native["protected_categories"],EXPECTED_PROTECTED,"Protected categories differ")
    expected_saved={"saved_ordinary_calls":7000,"saved_protected_calls":49,"saved_incorrect_calls":3,
                    "saved_linux_wrapper_calls":7052,"saved_linux_getter_calls":7052,
                    "saved_original_algorithm_entries":6858,"saved_actual_call_events":42312,
                    "static_builds_recomputed":4,"static_export_paths_recomputed":4,
                    "malformed_record_rejections":62,"new_subject_calls":0,
                    "new_linux_wrapper_calls":0,"new_linux_getter_calls":0,
                    "new_compiler_calls":0,"new_library_loads":0}
    for value in (replay,review):
        for key,count in expected_saved.items():equal(value[key],count,"Saved replay scope differs: "+key)
        guard=value["execution_guard"]
        require(len(guard["blocked_execution_probes"])==4 and
                len(guard["decoder_processes"])==4 and
                guard["decoder_processes"]==guard["decoder_posix_spawns"],
                "Incomplete saved decoder or execution-blocking observations")
        equal(value["scope"],native["scope"],"Saved replay scope differs")
    require(native["scope"]["accepted_views_completely_allocated"] is True and
            native["scope"]["accepted_INT64_MAX_runtime_allocation"] is False and
            native["scope"]["default_runtime_adopted"] is False and
            native["scope"]["guest_calls"]==0,"View or runtime qualification boundary differs")
    require(repair["status"]=="PASS" and repair["old_acceptances"]==repair["fixed_rejections"]==8,
            "Author guard regression incomplete")
    for key in ("four_programs_byte_equal","four_abi_contracts_byte_equal",
                "correct_published_source_and_abi_byte_equal","source_lock_byte_equal",
                "old_qualification_checkout_unchanged"):
        require(repair[key] is True,"Author source equivalence missing: "+key)
    require(len(repair["fixed_author_structural_controls"])==20 and
            all(row["status"]=="REJECTED" for row in repair["fixed_author_structural_controls"]),
            "Fixed author structural controls differ")
    for key in ("compiler_calls","native_calls","guest_calls","numeric_model_calls","git_refs_changed"):
        equal(repair[key],0,"Author regression exceeded pure Python scope")
    old=work/"repo/tools/author_linux_rational_v1.py"
    fixed=ROOT/"tools/author_linux_rational_v1.py"
    require(sha(raw_regular(old))==OLD_AUTHOR_SHA and sha(raw_regular(fixed))==FIXED_AUTHOR_SHA,
            "Old or published author identity differs")
    require(raw_regular(fixed)==raw_regular(work/"author-check-r2/repo/tools/author_linux_rational_v1.py"),
            "Publication does not use the repaired author")
    require(sha(raw_regular(ROOT/"src/linux_rational_v1.hepta"))==SOURCE_SHA,
            "Correct HIA source changed")
    for name in ("src/linux_rational_v1.hepta",
                 "compatibility/native-linux-rational-v1-abi.json",
                 "compatibility/native-linux-rational-v1-linux-source-lock.json"):
        require(raw_regular(ROOT/name)==raw_regular(work/"repo"/name),
                "Published numeric source or contract changed: "+name)
    cases=reports["cases-reference-selfcheck-r1.json"]
    require(cases["status"]=="PASS_PYTHON_CASES_AND_FILE_IDENTITIES" and
            cases["ordinary_numeric_cases"]==6652,"Case qualification differs")
    root_summary=reports["root-independent-review-r1.json"]
    require(root_summary["status"]=="PASS","Root independent review incomplete")
    equal(root_summary["original_author"],identity(old),"Root summary original-author identity differs")
    equal(root_summary["fixed_author"],
          identity(work/"author-check-r2/repo/tools/author_linux_rational_v1.py"),
          "Root summary repaired-author identity differs")
    repair_name="author-check-r2/results-r1/report.json"
    repair_size,repair_sha=PINNED_REPORTS[repair_name]
    equal(root_summary["author_repair"]["report"],
          {"path":repair_name,"bytes":repair_size,"sha256":repair_sha},
          "Root summary repair-report descriptor differs")
    for name in ("author-source-r1.json","author-source-check-r2.json"):
        require(sha(raw_regular(work/name))=="c637f8702cbec3ccff4816eebe78ae25c43792e3b01df90b2bc1dcf921d18939",
                "Original author report differs")
    require(sha(raw_regular(work/"root-reference-lock-freeze-r1.json"))==
            "709f4a1248a519dd8f4c96d39d0b9e56a867f0fd309d84ffd18b7d310cd8a650",
            "Host-reference freeze report differs")
    return reports


def package(work,output):
    work=work.resolve();output=output.resolve()
    require(ROOT==work/"publication-r1/repo","Use the independent publication staging repository")
    require(output.is_relative_to(ROOT/"validation") and not output.exists(),
            "A fresh validation output inside publication staging is required")
    original_repo=work/"repo"
    reports=qualification(work)
    native=reports["native-r1/report.json"];replay=reports["replay-r1/report.json"]
    review=reports["root-replay-r1/report.json"];repair=reports["author-check-r2/results-r1/report.json"]
    documents={name:pinned(work,name,PINNED_ACQUISITIONS) for name in PINNED_ACQUISITIONS}
    terminal=process_bindings(documents)
    process_observations={
        "schema":"heptakernel.rational-complete-process-documents.v1",
        "documents":{name:{"identity":identity(work/name),
                           "original_utf8":raw_regular(work/name).decode("utf-8")}
                     for name in PINNED_ACQUISITIONS},
        "original_unsigned_integer_text_preserved":True,
        "new_target_calls":0,"new_compiler_calls":0,
        "scope":"Byte-preserving original process documents, including the failed clone and preflight attempt."}
    profiles=work.parent/"toolchains-v2/profiles"
    roots=(work,profiles/"core",profiles/"disjoint")
    files={};system={};objects={}
    case_source_rows={row["path"]:row for row in reports["cases-reference-selfcheck-r1.json"]["written_files"]}
    require(len(case_source_rows)==8,"Case source-relative inventory differs")
    relative_case_bindings={}
    def add(path,expected=None):
        path=canonical(str(path));require(path==path.resolve(),"Symlink in retained identity path")
        if path.is_relative_to(Path("/usr")):
            raw=path.read_bytes();row={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
            if expected is not None:
                require(all(row[key]==expected[key] for key in row),"Changed system prerequisite")
            if str(path) in system:equal(system[str(path)],row,"System prerequisite changed during retention")
            system[str(path)]=row;return
        allowed_path(path,roots);raw=raw_regular(path)
        row={"bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),"object":"objects/"+sha(raw)}
        if expected is not None:
            require(row["bytes"]==expected["bytes"] and row["sha256"]==expected["sha256"],
                    "Changed frozen identity: "+str(path))
            if "git_blob" in expected:
                require(row["git_blob"]==expected["git_blob"],"Changed frozen Git identity: "+str(path))
        if str(path) in files:equal(files[str(path)],row,"Retained file changed: "+str(path))
        files[str(path)]=row
        if row["sha256"] in objects:
            require(raw_regular(objects[row["sha256"]])==raw,"Payload collision")
        else:objects[row["sha256"]]=path
    def walk(value):
        if isinstance(value,dict):
            if {"path","bytes","sha256"}<=set(value):
                name=value["path"]
                if Path(name).is_absolute():
                    add(name,value)
                else:
                    require(type(name) is str and all(part not in ("",".","..") for part in name.split("/"))
                            and str(Path(name))==name,"Noncanonical case-relative source path")
                    equal(value,case_source_rows.get(name),"Unbound relative identity record")
                    resolved=original_repo/name
                    add(resolved,value)
                    relative_case_bindings[name]={
                        "original_record":value,"resolved_original_path":str(resolved),
                        "record_source":identity(work/"cases-reference-selfcheck-r1.json"),
                        "resolution":"Exact pinned case written_files row under the frozen original repository"}
            for child in value.values():walk(child)
        elif isinstance(value,list):
            for child in value:walk(child)
    required_folders=("build-r1","native-r1","replay-r1","root-replay-r1","terminal-provenance","author-check-r2")
    for folder in required_folders:require((work/folder).is_dir(),"Missing complete evidence folder: "+folder)
    retained_folders=[]
    for directory in sorted(work.iterdir()):
        if not directory.is_dir() or directory.name in ("repo","publication-r1"):continue
        require(not directory.is_symlink(),"Symlink in acquisition directory")
        retained_folders.append(directory.name)
        for path in sorted(directory.rglob("*")):
            require(not path.is_symlink(),"Symlink in acquisition evidence")
            if path.is_file():add(path)
    for path in sorted(work.iterdir()):
        if path.is_file() and path.name not in ("publication-inventory-r1.json",):add(path)
    for name in SOURCE_FILES:add(ROOT/name)
    for name in ("core","disjoint"):
        require((profiles/name).is_dir(),"Missing qualified compiler profile")
        for path in sorted((profiles/name).rglob("*")):
            require(not path.is_symlink(),"Symlink in qualified compiler profile")
            if path.is_file():add(path)
    for name,report in reports.items():
        if name!="root-independent-review-r1.json":
            walk(report)
        # The root review is a pinned summary, not a generic identity inventory.
        # Its three file descriptors are fully checked by qualification() above.
    require(set(relative_case_bindings)==set(case_source_rows),"Missing exact case-relative source binding")
    build_paths=[Path(native["build_report"]["path"])]+[Path(row["build"]["path"]) for row in native["controls"]]
    require(len(build_paths)==4 and len(set(build_paths))==4,"Four complete builds are required")
    for path in build_paths:
        build=strict(raw_regular(path))
        require(build["status"]=="COMPILED","Unqualified retained build")
        equal(build["stack"],EXPECTED_STACK,"Per-export stack identity differs")
        walk(build);walk(strict(raw_regular(path.parent/"link.json")))
    for name,row in native["inputs"].items():
        add(original_repo/name,row)
        require(raw_regular(work/"native-r1/source-inputs"/name)==raw_regular(original_repo/name),
                "Frozen native input snapshot differs: "+name)
    require(native["inputs"]["tools/author_linux_rational_v1.py"]["sha256"]==OLD_AUTHOR_SHA,
            "Native source closure no longer identifies the original author")
    for name in SOURCE_FILES:
        if name not in ("tools/author_linux_rational_v1.py","docs/native-linux-rational-v1.md",
                        "tools/retain_linux_rational_v1_evidence.py"):
            require(raw_regular(ROOT/name)==raw_regular(original_repo/name),
                    "Publication changed a frozen qualification source: "+name)
    qualified={
        "ordinary_correct_HIA_calls":7000,"protected_correct_HIA_calls":49,
        "total_correct_HIA_calls":7049,"incorrect_HIA_calls":3,"all_HIA_calls":7052,
        "C_wrapper_calls":7052,"C_getter_calls":7052,"wrapper_observed_original_algorithm_entries":6858,
        "actual_attempt_return_events":42312,"ordinary_categories":EXPECTED_ORDINARY,
        "protected_categories":EXPECTED_PROTECTED,"producer_and_root_saved_replays":2,
        "saved_replay_static_builds_each":4,"saved_replay_static_export_paths_each":4,
        "malformed_record_rejections_each":62,"execution_blocking_probes_each":4,
        "new_target_calls_in_retainer":0,"new_compiler_calls_in_retainer":0,
        "old_author_guard_bypasses_accepted":8,"fixed_author_guard_bypasses_rejected":8,
        "fixed_author_structural_rejections":20}
    author_binding={
        "original":identity(original_repo/"tools/author_linux_rational_v1.py"),
        "published":identity(ROOT/"tools/author_linux_rational_v1.py"),
        "regression_report":identity(work/"author-check-r2/results-r1/report.json"),
        "all_four_generated_HIA_and_ABI_bytes_equal":True,"source_lock_bytes_equal":True,
        "saved_replay_uses_original_frozen_source_closure":True,
        "saved_replay_claimed_against_changed_public_author":False}
    manifest={
        "schema":SCHEMA,"files":files,"system_prerequisites":system,"owned_roots":list(map(str,roots)),
        "original_work_root":str(work),"original_repository_root":str(original_repo),
        "publication_repository_root":str(ROOT),"qualification":qualified,"scope":native["scope"],
        "author_source_binding":author_binding,"retained_folders":retained_folders,
        "relative_case_source_bindings":relative_case_bindings,
        "root_review_fixed_field_binding":{
            "source_document":identity(work/"root-independent-review-r1.json"),
            "json_pointer":"/author_repair/report",
            "original_record":reports["root-independent-review-r1.json"]["author_repair"]["report"],
            "verified_target":identity(work/"author-check-r2/results-r1/report.json"),
            "original_and_fixed_author_descriptors_exactly_checked":True,
            "generic_relative_identity_allowlist_extended":False},
        "portability":"Complete owned bytes with original paths; /usr system tools remain pinned prerequisites. No extraction or relocation.",
        "archive_reader_scope":"Full byte identities only; no native, compiler, C/getter, library load or original proof-gate reexecution."}
    output.mkdir(parents=True,exist_ok=False)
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
    save(output/"native-report.json",raw_regular(work/"native-r1/report.json"))
    save(output/"saved-replay-report.json",raw_regular(work/"replay-r1/report.json"))
    save(output/"process-observations.json",dumps(process_observations))
    save(output/"terminal-statuses.json",dumps(terminal))
    source_rows={name:identity(ROOT/name) for name in SOURCE_FILES}
    summary=dict(verified,manifest=identity(output/"manifest.json"),source_files=source_rows,
                 standalone_body_bytes=6184,standalone_entry_peak_bytes=6192,
                 required_policy_bytes=22672,policy_limit_bytes=65536,
                 native_report=identity(work/"native-r1/report.json"),
                 producer_saved_replay=identity(work/"replay-r1/report.json"),
                 root_saved_replay=identity(work/"root-replay-r1/report.json"),
                 author_source_binding=author_binding,scope=native["scope"],
                 all_owned_originals_unchanged=True,root_saved_review_included=True,
                 required_process_bindings=len(terminal["verified_required_processes"]),
                 archive_reader_reexecutes_qualification=False)
    save(output/"summary.json",dumps(summary))

    readme=(
        "# Native HIA LP64 rational approximation qualification\n\n"
        "Correct HIA calls: 7,049 (7,000 ordinary and 49 protected host-memory cases). "
        "Three separately compiled and admitted incorrect implementations have actual distinguishing calls. "
        "Total HIA calls: 7,052. The C wrapper and its separately observed getter each have 7,052 calls; "
        "the wrapper observes 6,858 entries into the unchanged original algorithm. "
        "The complete attempt/return event count is 42,312. These are separate counters.\n\n"
        "All four raw u64 arguments, return statuses, complete resident roots and guards, "
        "actual loaded HIA/C text, original compiler/linker outputs, and protected-process records are retained. "
        "Accepted views have allocations covering their entire declared lengths. The implementation "
        "writes only the first 16 bytes. INT64_MAX is a formal acceptance bound, not an allocated test view. "
        "Above-limit and inaccessible-pointer refusals are labeled raw-ABI negatives.\n\n"
        "The original C and header are preserved byte for byte at Linux commit "
        "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. LP64 unsigned wrap, including 2*t, "
        "is preserved; this is not a claim of ideal global approximation over degenerate inputs.\n\n"
        "Producer and independent root saved replays each pass four original static builds, "
        "four export paths, 62 malformed-record refusals, and four execution-blocking probes. "
        "They make zero new target, C-wrapper, getter, compiler or library-load calls. "
        "The standalone body uses 6,184 bytes; the entry-inclusive peak is 6,192 bytes. "
        "The unchanged stack policy requires 22,672 / 65,536 bytes.\n\n"
        "The final published author is repaired after the qualification acquisition. "
        "An isolated pure-Python regression records eight guard-edge/parameter bypasses accepted by "
        "the original author and refused by the fixed author, with 20 fixed structural refusals. "
        "All four complete generated HIA programs and ABI contracts, plus the source lock, remain "
        "byte identical. Native and saved replay reports remain bound to the frozen original "
        "author and input snapshot. No replay against the changed public-author identity is claimed.\n\n"
        "The first failed shallow local clone and initial Python preflight refusal remain in the "
        "complete original process documents. No observations or large-u64 text were normalized away.\n\n"
        "Archive SHA256: "+summary["archive"]["sha256"]+"\n\n"
        "Archive bytes: "+str(summary["archive"]["bytes"])+". Logical files: "+
        str(summary["logical_files"])+". Unique payloads: "+str(summary["unique_objects"])+".\n\n"
        "The content-addressed archive preserves owned bytes and their original paths; /usr tools "
        "remain explicit pinned prerequisites. Read-only --verify-archive with --expected-sha256 "
        "checks every member without extraction, relocation, target execution, or rerunning the original "
        "qualification/proof gates. Full Linux acceptance remains HOLD; no default adoption, guest, "
        "device integration, or privileged physical-memory operation is established by this batch.\n")
    save(output/"README.md",readme.encode("utf-8"))
    expected_artifacts={"manifest.json","evidence.tar.xz","native-report.json",
                        "saved-replay-report.json","process-observations.json",
                        "terminal-statuses.json","summary.json","README.md"}
    require({path.name for path in output.iterdir()}==expected_artifacts,"Eight-artifact publication differs")
    def publication_row(name,path):
        row=identity(path)
        return {"repository_path":name,"local_path":row["path"],"bytes":row["bytes"],
                "sha256":row["sha256"],"git_blob":row["git_blob"]}
    publication={
        "schema":"heptakernel.linux-rational-publication.v1",
        "files":[publication_row(name,ROOT/name) for name in SOURCE_FILES]+
                [publication_row(str(path.relative_to(ROOT)),path) for path in sorted(output.iterdir())],
        "source_file_count":20,"artifact_count":8,"source_qualification_split":author_binding,
        "all_local_paths_in_publication_staging":True,"git_refs_updated":0}
    save(work/"publication-r1/publication-inventory-r1.json",dumps(publication))
    print(json.dumps({key:value for key,value in summary.items()
                      if key not in ("source_files","scope","author_source_binding")},sort_keys=True))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-archive",type=Path)
    parser.add_argument("--expected-sha256")
    args=parser.parse_args()
    if args.verify_archive:
        require(args.work is None and args.output is None,"Read-only archive verification accepts no destination")
        print(json.dumps(verify_archive(args.verify_archive,args.expected_sha256),sort_keys=True))
    else:
        require(args.work is not None and args.output is not None and args.expected_sha256 is None,
                "Packaging requires --work and --output")
        package(args.work,args.output)
if __name__=="__main__":main()
