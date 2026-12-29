#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain complete frozen kstrtoudec64/kstrtodec64 ordinary host evidence.

This is a data reader and archive writer. It imports only Python standard-library
modules and never imports the retained author, harness, saved reader, original C,
compiler or proof gate. Source-stage observations and prior failures remain
distinct from the one actual native campaign and its two saved replays.
"""
from __future__ import annotations
import argparse, collections, difflib, gzip, hashlib, io, json, os, re, stat, tarfile
from pathlib import Path
if not __debug__: raise SystemExit("Assertions are required")

ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-kstrtodec64-retained-evidence.v1"
PLAN_NAME="retainer-preparation-r1/retention-plan-r3.json"
PLAN_PIN=(281473,"7d879251eee021715b28e261a4e0d526854c0ab407b06838c8d11a7a5c3eb385")
INVENTORY_PIN=(219136,"5cac2bd4be8d533eef8ba646fd3c0fd4094b2b8b60a10f745d2be95992cefedb")
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
SOURCE_COMMIT="dde81f22bb9c10720e69dcb4d22ce198226e72f2"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
RETAINER_NAME="tools/retain_linux_kstrtodec64_v1_evidence.py"
DOC_NAME="docs/native-linux-kstrtodec64-v1.md"
FINAL_DOC_PIN=(16613,"4d160e35a3b7d8eb6c1e36e0201b5b8a29a44a70c06d733025d382830d0c0b28")
NATIVE_NAME="native-r1/report.json"
PRODUCER_NAME="producer-replay-r1/report.json"
ROOT_REPLAY_NAME="root-replay-r1/report.json"
EXPECTED_VARIANTS={
    "correct":(31865,"8c123c9869fba9f291caf900193a869c497721ab4f4112740d98f32b526397a3"),
    "drop-fraction":(31849,"3bb9f261a79d5fe290511250d910f56522b01aa481c0a840181eeb41013b04d7"),
    "retain-scale-high32":(31881,"ae161d48a9294e0a7d14d2cf5d5c8ea02d5899d40fd09779a2abd12d3001ac16"),
    "reject-int64-min":(31865,"430b631d172cfa6caba486d469d218da68f68ee511c26a9900c44b441ed280c8"),
}
EXPECTED_EXPORTS={
    "native_linux_kstrtoudec64_v1":{"effects":14,"parameters":[6,1,7]},
    "native_linux_kstrtodec64_v1":{"effects":14,"parameters":[6,1,7]},
}
EXPECTED_STACK={name:{"body_bytes":10792,"required_stack_bytes":36496}
                for name in EXPECTED_EXPORTS}
EXPECTED_COUNTS={
    "ordinary_calls":4505,"subject_calls":4505,"incorrect_variant_calls":3,
    "total_hia_calls":4508,"linux_wrapper_calls":4508,"linux_getter_calls":4508,
    "linux_original_algorithm_entries":4436,"linux_warning_requests":0,
    "actual_native_entry_calls":13524,"actual_call_events":27048,
    "independent_guarded_allocations":18032,"protected_calls":0,
}
EXPECTED_SAVED={
    "saved_ordinary_calls":4505,"saved_incorrect_calls":3,"saved_total_hia_calls":4508,
    "saved_linux_wrapper_calls":4508,"saved_linux_getter_calls":4508,
    "saved_original_algorithm_entries":4436,"saved_warning_requests":0,
    "saved_actual_native_entry_calls":13524,"saved_actual_call_events":27048,
    "saved_independent_guarded_allocations":18032,"saved_protected_calls":0,
    "static_builds_recomputed":4,"static_export_paths_recomputed":8,
    "malformed_record_rejections":115,"original_C_dependency_files":31,
    "new_subject_calls":0,"new_compiler_calls":0,"new_library_loads":0,
    "new_linux_wrapper_calls":0,"new_linux_getter_calls":0,
}
EXPECTED_PHASES=json.loads(r'''{"incorrect-HIA":3,"incorrect-getter":3,"incorrect-wrapper":3,"ordinary-HIA":4505,"ordinary-getter":4505,"ordinary-wrapper":4505}''')
EXPECTED_SCOPE=json.loads(r'''{"actual_C_dependency_files":31,"allocation_extra_alignment_bytes":7,"complete_readonly_input_and_output_observed":true,"counter_thread_safety_claimed":false,"default_runtime_adopted":false,"extracted_original_decimal_rows":108,"full_linux_acceptance":"HOLD","guard_minimum_bytes_per_side":32,"guarded_live_disjoint_roots":true,"guest_calls":0,"independent_allocations_per_triplet":4,"intermediate_memory_writes_observed":false,"kernel_warning_output_integrated":false,"logical_parameters":[6,1,7],"original_C_aligned_local_initialized_from_complete_output":true,"original_C_local_unconditionally_written_back":true,"original_C_out_value_observed_on_error":true,"original_C_userspace_only":true,"original_entry_admission":"output len8, capture len1..4096, and a NUL; independent of parse status","original_kernel_tests_executed":false,"physical_argument_words":5,"physical_memory_operations":false,"protected_calls":0,"raw_scale_projection_bits":32,"readonly_page_protection":false,"requested_alignments":[0,1,2,3,4,5,6,7],"serial_wrapper_getter_pairing":true,"warning_request_counter_present":false,"warning_upper_word_observed":true,"wrapper_entry_counter_observed":true}''')
EXPECTED_ORDINARY=json.loads(r'''{"accepted":4433,"admitted_error_returns":3702,"by_export":{"native_linux_kstrtodec64_v1":2242,"native_linux_kstrtoudec64_v1":2263},"calls":4505,"changed_output_roots":731,"classifications":{"integer-overflow":351,"no-decimal-digit":1052,"padding-overflow":366,"refused-capture-shape":6,"refused-missing-NUL":6,"refused-output-shape":60,"retained-fraction-overflow":256,"signed-range":136,"success":731,"truncated-tail-syntax":1541},"error_returns":3774,"families":{"all-byte-classes":1530,"capture-over-limit":2,"deterministic-mixed":800,"first-NUL-at-start":2,"fraction-boundary":755,"ignored-NUL-suffix":48,"integer-boundary":886,"literal-priority":44,"long-discarded-fraction":16,"long-integer":14,"long-zero-huge-scale":16,"maximum-capture":2,"maximum-missing-NUL":2,"original-test_dec64_fail":15,"original-test_dec64_ok":33,"original-test_udec64_fail":17,"original-test_udec64_ok":43,"raw-scale-projection":208,"shape-admission":72},"independent_guarded_allocations":18020,"observed_alignment_pairs":{"0/0":71,"0/1":71,"0/2":71,"0/3":71,"0/4":70,"0/5":70,"0/6":70,"0/7":70,"1/0":71,"1/1":71,"1/2":71,"1/3":70,"1/4":70,"1/5":70,"1/6":70,"1/7":70,"2/0":71,"2/1":71,"2/2":71,"2/3":70,"2/4":70,"2/5":70,"2/6":70,"2/7":70,"3/0":71,"3/1":71,"3/2":71,"3/3":70,"3/4":70,"3/5":70,"3/6":70,"3/7":70,"4/0":71,"4/1":71,"4/2":71,"4/3":70,"4/4":70,"4/5":70,"4/6":70,"4/7":70,"5/0":71,"5/1":71,"5/2":71,"5/3":70,"5/4":70,"5/5":70,"5/6":70,"5/7":70,"6/0":71,"6/1":71,"6/2":71,"6/3":70,"6/4":70,"6/5":70,"6/6":70,"6/7":70,"7/0":71,"7/1":71,"7/2":71,"7/3":70,"7/4":70,"7/5":70,"7/6":70,"7/7":70},"original_entries":4433,"refused":72,"success":731,"warning_requests":0}''')
ORIGINAL_FAILED_JOBS={
    "1a2c26e03a9-49c7-1790e":1,
    "1a2c27bea37-49c7-17b18":1,
    "1a2c2936439-49c7-17e1f":1,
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

def assemble_process_channel(reads,channel,size):
    require(type(size) is int and size>=0,"Invalid complete original log size")
    chunks=[]
    for read in reads:
        row=read[channel]
        require(type(row.get("offset")) is int and type(row.get("size")) is int and
                type(row.get("next_offset")) is int and type(row.get("eof")) is bool,
                "Invalid original stream coordinates")
        raw=bytes.fromhex(row["bytes_hex"])
        require(0<=row["offset"]<=row["next_offset"]<=size and
                row["size"]==size and len(raw)==row["next_offset"]-row["offset"] and
                raw.decode("utf-8")==row["text"],
                "Original stream bytes or coordinates differ")
        require(not row["eof"] or row["next_offset"]==size,
                "Original EOF conflicts with complete terminal size")
        chunks.append((row["offset"],raw,row["eof"]))
    require(chunks,"Missing original process stream")
    merged=bytearray()
    for offset,raw,eof in sorted(chunks,key=lambda row:(row[0],-len(row[1]))):
        require(offset<=len(merged),"Gap in original process stream")
        overlap=min(len(raw),len(merged)-offset)
        require(bytes(merged[offset:offset+overlap])==raw[:overlap],
                "Conflicting overlap in original process stream")
        merged.extend(raw[overlap:])
    raw=bytes(merged)
    require(len(raw)==size and any(eof for _,_,eof in chunks),
            "Incomplete original process stream")
    return {"bytes":size,"sha256":sha(raw),"bytes_hex":raw.hex(),"text":raw.decode("utf-8"),
            "assembly":"Contiguous identical-overlap union of original bounded tool reads.",
            "original_read_count":len(chunks)}

def process_bindings(documents,expected_jobs):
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
    for job,exit_code in expected_jobs.items():
        launch=[row for row in starts.get(job,[]) if row["job"].get("launch_state")=="launched"]
        final=[row for row in statuses.get(job,[])
               if row.get("output_complete") is True and row.get("exit_code")==exit_code
               and row.get("timed_out") is False
               and all(row["log_bytes"][channel]["seen"]==row["log_bytes"][channel]["stored"]
                       and row["log_synced"][channel] is True
                       and row["log_truncated"][channel] is False
                       and row["log_errors"][channel] is None
                       for channel in ("stdout","stderr"))]
        require(launch and final,"Missing complete required process: "+job)
        status=final[-1];reads=streams.get(job,[])
        require(reads,"Missing original stdout/stderr reads: "+job)
        assembled={channel:assemble_process_channel(reads,channel,status["log_bytes"][channel]["stored"])
                   for channel in ("stdout","stderr")}
        verified[job]={"start":launch[-1],"status":status,"original_output_reads":reads,
                       "verified_stream_assembly":assembled,"expected_exit_code":exit_code}
    all_final={}
    for job,rows in statuses.items():
        complete=[row for row in rows if row.get("output_complete") is True and type(row.get("exit_code")) is int]
        if complete:all_final[job]=complete[-1]
    return {"schema":"heptakernel.kstrtodec64-original-preparation-observations.v1",
            "verified_required_processes":verified,"observed_complete_terminal_statuses":all_final,
            "preserved_prior_nonzero_processes":{k:v for k,v in all_final.items() if v["exit_code"]!=0},
            "launches_without_complete_terminal_in_selected_documents":sorted(set(starts)-set(all_final)),
            "new_target_calls":0,"new_compiler_calls":0,
            "scope":"Original immutable process observations; prior failures are retained and are not relabeled as successes."}



def pointer_part(value):
    return value.replace("~","~0").replace("/","~1")
def pointer_value(document,pointer):
    require(pointer.startswith("/"),"A fixed nonempty JSON pointer is required")
    current=document
    for part in pointer[1:].split("/"):
        part=part.replace("~1","/").replace("~0","~")
        if isinstance(current,list):
            require(re.fullmatch("0|[1-9][0-9]*",part),"Invalid fixed list index")
            current=current[int(part)]
        else:
            require(isinstance(current,dict) and part in current,"Missing fixed schema field")
            current=current[part]
    return current
def relative_name(value):
    require(type(value) is str and value and not value.startswith("/") and
            all(p not in ("",".","..") for p in value.split("/")) and
            str(Path(value))==value,"Noncanonical relative inventory name")
    return value


def match_file(path,expected):
    actual=identity(path)
    require(actual["bytes"]==expected["bytes"] and actual["sha256"]==expected["sha256"],
            "Frozen file identity differs: "+str(path))
    for key in ("git_blob","computed_git_blob"):
        if key in expected:require(actual["git_blob"]==expected[key],"Frozen Git identity differs: "+str(path))
    return actual

def load_plan(work):
    path=work/PLAN_NAME;raw=raw_regular(path)
    require((len(raw),sha(raw))==PLAN_PIN,"Reviewed retention plan differs")
    plan=strict(raw)
    require(plan["schema"]=="heptakernel.kstrtodec64-retention-plan.v1","Wrong retention plan")
    expected_roots=[work,work.parent/"toolchains-v2/profiles/core",
                    work.parent/"toolchains-v2/profiles/disjoint",
                    work.parent/"ordinary-toolchain-integrity-r1",
                    work.parent/"muladd-div-v1/repo"]
    equal(plan["owned_roots"],list(map(str,expected_roots)),"Owned evidence roots changed")
    require(ROOT==work/"publication-r2/repo","Use the independent final publication-r2 staging repository")
    require(not os.path.lexists(work/"repo/.git"),"Original workspace is a fixed-input snapshot")
    inventory_path=work/"retainer-preparation-r1/input-inventory.json"
    require(plan["inventory"]["path"]==str(inventory_path),"Original inventory location differs")
    raw=raw_regular(inventory_path)
    require((len(raw),sha(raw))==INVENTORY_PIN,"Original full inventory differs")
    inventory=strict(raw)
    require(inventory["files_count"]==540 and inventory["total_bytes"]==19234202,
            "Original evidence inventory totals differ")
    require(len(inventory["files"])==540,"Original evidence inventory length differs")
    names=[row["path"] for row in inventory["files"]]
    require(len(set(names))==len(names),"Duplicate original inventory path")
    for row in inventory["files"]:
        path=canonical(row["path"])
        require(path==work/relative_name(row["relative_path"]),"Original inventory relative path differs")
        match_file(path,row)
    reports={}
    for name,row in plan["reports"].items():
        path=canonical(name)
        require(row["path"]==name,"Pinned report path differs")
        match_file(path,row);reports[name]=strict(raw_regular(path))
    require(len(reports)==72 and len(plan["bindings"])==433,"Reviewed binding inventory differs")
    require(len(plan["source_files"])==46 and len(plan["source_only_files"])==22,
            "Original module/source-only publication counts differ")
    require(len(plan["expected_jobs"])==19,"Original process count differs")
    require({j:v["exit_code"] for j,v in plan["expected_jobs"].items() if v["exit_code"]!=0}
            ==ORIGINAL_FAILED_JOBS,"Historical nonzero process inventory differs")
    return plan,inventory,reports

class Collector:
    def __init__(self,work,plan,reports):
        self.work=work;self.plan=plan
        self.roots=tuple(canonical(p) for p in plan["owned_roots"])
        self.files={};self.system={};self.objects={};self.bindings={};self.field_count=0
        self.expected={}
        for row in plan["bindings"]:
            key=(row["document"],row["pointer"])
            require(key not in self.expected and row["document"] in reports,
                    "Repeated or unpinned exceptional identity binding")
            original=pointer_value(reports[row["document"]],row["pointer"])
            require(original[row["field"]]==row["original_value"],
                    "Exact original path field differs")
            canonical(row["target"]);self.expected[key]=(row,original)

    def add(self,path,expected=None):
        path=canonical(str(path))
        require(path==path.resolve(),"Symlink in retained path")
        if path.is_relative_to(Path("/usr")):
            actual=identity(path)
            if expected is not None:match_file(path,expected)
            if str(path) in self.system:equal(self.system[str(path)],actual,"System prerequisite changed")
            self.system[str(path)]=actual
            return
        allowed_path(path,self.roots)
        raw=raw_regular(path)
        value={"bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),"object":"objects/"+sha(raw)}
        if expected is not None:
            require(value["bytes"]==expected["bytes"] and value["sha256"]==expected["sha256"],
                    "Retained identity differs: "+str(path))
            for key in ("git_blob","computed_git_blob"):
                if key in expected:require(value["git_blob"]==expected[key],"Retained Git identity differs")
        if str(path) in self.files:equal(self.files[str(path)],value,"Owned file changed during collection")
        self.files[str(path)]=value
        if value["sha256"] in self.objects:
            require(raw_regular(self.objects[value["sha256"]])==raw,"Conflicting content-addressed payload")
        else:self.objects[value["sha256"]]=path

    def walk(self,document,value,pointer=""):
        if isinstance(value,dict):
            if {"bytes","sha256"}<=set(value) and ("path" in value or "local_path" in value):
                self.field_count+=1
                key=(document,pointer)
                if key in self.expected:
                    specification,original=self.expected[key]
                    equal(value,original,"Exceptional identity field changed")
                    target=canonical(specification["target"]);self.add(target,value)
                    self.bindings[document+":"+pointer]=dict(
                        source_document=identity(Path(document)),json_pointer=pointer,
                        path_field=specification["field"],original_record=value,
                        verified_target=identity(target),kind=specification["kind"],
                        original_path_field_rewritten=False,
                        resolution="Only this pinned document and JSON pointer use this exact retained target.")
                else:
                    require(type(value.get("path")) is str and Path(value["path"]).is_absolute(),
                            "Unbound relative/implicit identity at "+document+":"+pointer)
                    self.add(value["path"],value)
            for name,child in value.items():
                self.walk(document,child,pointer+"/"+pointer_part(name))
        elif isinstance(value,list):
            for index,child in enumerate(value):self.walk(document,child,pointer+"/"+str(index))

    def finish_bindings(self):
        require(len(self.bindings)==len(self.expected)==433,"Not all reviewed identity bindings were consumed")
        require(self.field_count==2147,"Pinned report identity field count differs")

def report_at(work,reports,name):
    return reports[str(work/name)]

def source_binding(work,plan,reports,collection):
    names=[relative_name(name) for name in plan["source_files"]]
    require(names==sorted(set(names)) and RETAINER_NAME not in names,"Module source list differs")
    for name in names:
        old=work/"repo"/name;match_file(old,plan["original_source_pins"][name])
        collection.add(old,plan["original_source_pins"][name])
        new=ROOT/name
        if name==DOC_NAME:
            actual=identity(new)
            require((actual["bytes"],actual["sha256"])==FINAL_DOC_PIN,"Root final documentation changed")
        else:require(raw_regular(old)==raw_regular(new),"Publication changed frozen source: "+name)
        collection.add(new)
    collection.add(ROOT/RETAINER_NAME)
    commit_record=plan["source_only_commit"]
    match_file(Path(commit_record["path"]),commit_record)
    commit=strict(raw_regular(Path(commit_record["path"])))
    require(commit["sha"]==SOURCE_COMMIT and len(commit["files"])==22,
            "Actual SOURCE_ONLY commit metadata differs")
    published=plan["source_only_files"]
    require(sum(row["bytes"] for row in published.values())==289623,"SOURCE_ONLY byte count differs")
    for name,row in published.items():match_file(Path(row["path"]),row);collection.add(row["path"],row)
    require({row["filename"] for row in commit["files"]}==set(published),
            "Actual SOURCE_ONLY commit file set differs")
    for row in commit["files"]:
        require(row["status"]=="added" and row["sha"]==published[row["filename"]]["git_blob"],
                "Actual SOURCE_ONLY committed blob differs")
    baseline=report_at(work,reports,"build-input-preparation-r2/plan.json")
    require(len(baseline["files"])==50,"Complete fixed baseline count differs")
    for row in baseline["files"]:collection.add(work/"repo"/relative_name(row["path"]),row)
    prepared=report_at(work,reports,"build-input-preparation-r2/report.json")
    require(prepared["status"]=="PASS_FIXED_INPUTS_AND_READONLY_PREFLIGHT" and
            prepared["all_fifty_match_fixed_Git_and_SHA256"] is True and
            prepared["fixed_snapshot_has_git"] is False and prepared["expected_distinct_inputs"]==50,
            "Fixed baseline preparation observation differs")
    for key in ("compiler_calls","guest_calls","native_target_calls","subject_library_loads","extant_files_modified"):
        equal(prepared[key],0,"Fixed-input preparation scope differs: "+key)
    qual_name=work.parent/"toolchains-v2/profiles/disjoint/report.json"
    qualification=reports[str(qual_name)]
    require(qualification["status"]=="PASS" and len(qualification["source_inputs"])==27,
            "Pinned existing compiler-qualification report differs")
    require(set(plan["qualification_source_inputs"])==set(qualification["source_inputs"]),
            "Dynamic qualification source set differs")
    for name,digest in qualification["source_inputs"].items():
        target=work/"repo"/relative_name(name)
        actual=match_file(target,plan["qualification_source_inputs"][name])
        require(type(digest) is str and actual["sha256"]==digest,"Qualification input SHA differs")
        collection.add(target,actual)
    require(len(prepared["prelink24_seven_data_inputs"])==7,"Prelink data input count differs")
    for name,digest in prepared["prelink24_seven_data_inputs"].items():
        actual=identity(work/"repo"/relative_name(name))
        require(actual["sha256"]==digest,"Prelink data input SHA differs")
        collection.add(actual["path"],actual)
    old1=work/"harness-source-r1/repo/tests/test_linux_kstrtodec64_v1_native.py"
    old2=work/"harness-source-r2/repo/tests/test_linux_kstrtodec64_v1_native.py"
    current=work/"repo/tests/test_linux_kstrtodec64_v1_native.py"
    histories=[]
    for a,b,meaning in ((old1,old2,"Use sorted lists for JSON-comparable alignment keys."),
                         (old2,current,"Compare the original source-lock paths in their frozen sorted order.")):
        aa=raw_regular(a).decode("utf-8").splitlines(True)
        bb=raw_regular(b).decode("utf-8").splitlines(True)
        require(aa!=bb,"Historical reviewed harness revision missing")
        histories.append({"before":identity(a),"after":identity(b),"meaning":meaning,
                          "complete_diff":"".join(difflib.unified_diff(aa,bb,fromfile=str(a),tofile=str(b)))})
    for name in ("tests/replay_linux_kstrtodec64_v1.py","tools/linux_kstrtodec64_v1.mk"):
        require(raw_regular(work/"harness-source-r1/repo"/name)==
                raw_regular(work/"harness-source-r2/repo"/name)==raw_regular(work/"repo"/name)==
                raw_regular(ROOT/name),"Reader or Make changed across harness preparation")
    return {
        "original_repository_kind":"Fixed-input snapshot without .git",
        "fixed_baseline_commit":BASE_COMMIT,"fixed_baseline_files":50,
        "compiler_qualification_source_inputs":27,"prelink_data_inputs":7,
        "original_native_input_count":95,"original_source_pins":plan["original_source_pins"],
        "source_only_commit":SOURCE_COMMIT,"source_only_files":22,"source_only_bytes":289623,
        "source_only_commit_metadata":commit_record,
        "source_only_credit_does_not_satisfy_native_qualification":True,
        "native_evidence_publication_is_separate":True,"native_evidence_commit":None,
        "publication_source_files":47,"published_preexisting_sources_except_main_document_byte_identical":True,
        "new_retainer_is_not_an_original_native_input":True,
        "documentation_lineage":{
            "native_input_document":identity(work/"repo"/DOC_NAME),
            "source_only_published_document":identity(work/"publication-r1/repo"/DOC_NAME),
            "final_published_document":identity(ROOT/DOC_NAME)},
        "harness_preparation_revisions":histories,
        "saved_reader_and_make_have_no_post_native_revision":True,
        "reference_wrapper_r1":identity(work/"reference-fixtures-r1/repo/tests/linux_reference/kstrtodec64_v1.c"),
        "reference_wrapper_r2":identity(work/"repo/tests/linux_reference/kstrtodec64_v1.c"),
        "r1_wrapper_compiled_or_used_for_native_qualification":False,
        "r2_initial_local_and_unconditional_writeback_observe_actual_original_out_value":True,
        "r1_report_has_not_been_rewritten_as_r2":True,
        "new_compiler_calls":0,"new_target_calls":0}


def exact_hex(value):
    require(type(value) is str and len(value)%2==0 and re.fullmatch("[0-9a-f]*",value) is not None,
            "Invalid exact lowercase byte string")
    return bytes.fromhex(value)

def exact_u64(value):
    require(type(value) is int and 0<=value<1<<64,"Non-exact u64 carrier")
    return value

def buffer_snapshot(row,initial):
    require(type(row) is dict and set(row)=={
        "role","address","allocation_bytes","root_offset","root_address",
        "root_bytes","alignment","bytes_hex"},"Buffer snapshot schema differs")
    raw=exact_hex(row["bytes_hex"])
    address=exact_u64(row["address"]);root_address=exact_u64(row["root_address"])
    total=row["allocation_bytes"];offset=row["root_offset"];size=row["root_bytes"];alignment=row["alignment"]
    require(all(type(v) is int for v in (total,offset,size,alignment)),
            "Noninteger buffer geometry")
    require(address>0 and len(raw)==total==len(initial)+71 and size==len(initial) and
            32<=offset<=39 and 32<=total-offset-size<=39 and address+total<=1<<64 and
            root_address==address+offset and 0<=alignment<8 and root_address%8==alignment,
            "Recorded resident-buffer geometry differs")
    return raw,offset,size,(address,address+total)

def validate_record_buffers(row):
    captured=exact_hex(row["captured_hex"]);initial=exact_hex(row["initial_output_hex"])
    exact_u64(row["raw_scale"]);spans=[]
    for side in ("hia","linux"):
        observed=row[side];exact_u64(observed["result"])
        before=observed["buffers"]["before"];after=observed["buffers"]["after"]
        require(set(before)==set(after)=={"input","output"},"Recorded buffer pair schema differs")
        equal(before["input"],after["input"],"Read-only input or its guards changed")
        for name,initial_bytes in (("input",captured),("output",initial)):
            old,offset,size,span=buffer_snapshot(before[name],initial_bytes)
            new,new_offset,new_size,_=buffer_snapshot(after[name],initial_bytes)
            equal({k:v for k,v in before[name].items() if k!="bytes_hex"},
                  {k:v for k,v in after[name].items() if k!="bytes_hex"},
                  "Recorded allocation metadata changed")
            require(old[offset:offset+size]==initial_bytes,"Initial whole root differs")
            require(old[:offset]==new[:offset] and old[offset+size:]==new[offset+size:],
                    "Recorded prefix/suffix canary differs")
            if name=="output":
                require(new[offset:offset+size].hex()==observed["output_hex"],"Final output root differs")
            spans.append(span)
    for i,(lo,hi) in enumerate(spans):
        for other_lo,other_hi in spans[i+1:]:
            require(hi<=other_lo or other_hi<=lo,"Recorded live allocations overlap")
    return captured,initial

def journal_binding(work,native):
    phases=collections.Counter();entries=warnings=0;ordinary_count=incorrect_count=event_count=0
    by_export=collections.Counter();classifications=collections.Counter()
    getter="reference_linux_kstrtodec64_observations_v1"
    controls=[strict(raw_regular(Path(row["observation"]["path"]))) for row in native["controls"]]
    def verify_events(events,row,phase,index):
        nonlocal event_count
        for side,kind,entry in (
            ("hia","HIA",row["export"]),
            ("linux","wrapper",row["export"].replace("native_linux_","reference_linux_",1)),
            ("linux","getter",getter)):
            observed=row[side]
            if kind=="getter":
                arguments=[];before=after=None;result=observed["observations"]
            else:
                before=observed["buffers"]["before"];after=observed["buffers"]["after"]
                arguments=[before["input"]["root_address"],len(exact_hex(row["captured_hex"])),
                           row["raw_scale"],before["output"]["root_address"],
                           len(exact_hex(row["initial_output_hex"]))]
                result=observed["result"]
            for value in arguments:exact_u64(value)
            common={"phase":phase+"-"+kind,"index":index,"entry":entry,"arguments":arguments}
            wanted=({"event":"attempt","buffers":before,**common},
                    {"event":"return","result":exact_u64(result),"buffers":after,**common})
            for expected in wanted:
                line=events.readline();require(line.endswith(b"\n"),"Missing complete original call event")
                equal(strict(line),expected,"Raw attempt/return arguments, buffers, result or order differ")
                event_count+=1
            phases[phase+"-"+kind]+=1
    def verify_record(row,phase,index):
        nonlocal entries,warnings
        require(row["index"]==index and row["export"] in EXPECTED_EXPORTS,"Recorded case index/export differs")
        captured,initial=validate_record_buffers(row)
        admitted=int(len(initial)==8 and 1<=len(captured)<=4096 and b"\0" in captured)
        linux=row["linux"];word=exact_u64(linux["observations"])
        require(linux["original_entries"]==(word&0xffffffff)==admitted and
                linux["warning_requests"]==word>>32==0,"Actual adjacent getter observation differs")
        entries+=admitted;warnings+=word>>32
        equal((linux["result"],linux["output_hex"]),
              (row["model"]["return_code"],row["model"]["output_hex"]),
              "Original-C observation differs from its retained independent model")
        require(row["model"]["original_entries"]==admitted,"Admission prediction differs")
        if linux["result"]!=0:require(linux["output_hex"]==initial.hex(),"Original-C error changed output")
        if phase=="ordinary":
            equal((row["hia"]["result"],row["hia"]["output_hex"]),
                  (linux["result"],linux["output_hex"]),"Ordinary HIA and original-C outcomes differ")
            if row["hia"]["result"]!=0:require(row["hia"]["output_hex"]==initial.hex(),"HIA error changed output")
            by_export[row["export"]]+=1;classifications[row["classification"]]+=1
        else:
            require(row["discrepancy_detected"] is True and admitted==1 and
                    (row["hia"]["result"],row["hia"]["output_hex"])!=
                    (linux["result"],linux["output_hex"]),"Incorrect-template witness does not distinguish")
    with gzip.open(native["call_events"]["path"],"rb") as events:
        with gzip.open(native["journal"]["path"],"rb") as observations:
            for index,line in enumerate(observations):
                require(line.endswith(b"\n"),"Incomplete original observation line")
                row=strict(line);verify_record(row,"ordinary",index)
                verify_events(events,row,"ordinary",index);ordinary_count+=1
        for index,row in enumerate(controls):
            require(row["variant"]==native["controls"][index]["variant"],"Control observation variant differs")
            verify_record(row,"incorrect",index);verify_events(events,row,"incorrect",index);incorrect_count+=1
        require(events.read()==b"","Extra original call events")
    require((ordinary_count,incorrect_count,event_count,entries,warnings)==(4505,3,27048,4436,0),
            "Complete journal/event/getter totals differ")
    equal(dict(phases),EXPECTED_PHASES,"Actual event phase counts differ")
    equal(dict(by_export),EXPECTED_ORDINARY["by_export"],"Actual per-export schedule differs")
    equal(dict(classifications),EXPECTED_ORDINARY["classifications"],"Actual case classifications differ")
    return {"ordinary_rows":ordinary_count,"incorrect_rows":incorrect_count,"actual_events":event_count,
            "observed_original_entries":entries,"observed_upper_word_sum":warnings,
            "phase_counts":dict(phases),"four_live_disjoint_allocations_per_triplet":True,
            "all_complete_before_and_after_buffers_bound_to_original_events":True,
            "adjacent_original_C_wrapper_getter_order_verified":True,
            "raw_u64_and_full_byte_strings_preserved":True,
            "qualification_models_or_targets_reexecuted":False}

def native_qualification(work,plan,reports,collection):
    native=report_at(work,reports,NATIVE_NAME)
    require(native["schema"]=="heptakernel.linux-kstrtodec64-native.v1" and
            native["status"]=="PASS" and native["correct_build_reused"] is True,
            "Actual successful native qualification and correct-build reuse are required")
    require(native["build_report"]["path"]==str(work/"build-r1/report.json"),
            "Actual successful correct build path differs")
    for key,value in EXPECTED_COUNTS.items():equal(native[key],value,"Actual native count differs: "+key)
    equal(native["ordinary_summary"],EXPECTED_ORDINARY,"Actual ordinary summary differs")
    equal(native["scope"],EXPECTED_SCOPE,"Actual qualification scope differs")
    equal(native["phase_counts"],EXPECTED_PHASES,"Expected native phase counts differ")
    equal(native["phase_counts_observed"],EXPECTED_PHASES,"Observed native phase counts differ")
    require(len(native["inputs"])==95,"Complete frozen native input closure differs")
    for name,row in native["inputs"].items():
        name=relative_name(name);source=work/"repo"/name;saved=work/"native-r1/source-inputs"/name
        match_file(source,row);match_file(saved,row)
        require(raw_regular(source)==raw_regular(saved),"Native saved source bytes differ")
        collection.add(source,row);collection.add(saved,row)
    reference=native["linux_reference"]
    require(reference["schema"]=="heptakernel.linux-kstrtodec64-host-oracle.v1" and
            reference["status"]=="PASS" and reference["exit_code"]==0 and
            reference["loaded_text_bound_to_elf"] is True and
            reference["upstream_commit"]==LINUX_COMMIT,
            "Actual unchanged-original C reference observation differs")
    host=report_at(work,reports,"repo/compatibility/native-linux-kstrtodec64-v1-host-reference-lock.json")
    expected_C=["reference_linux_kstrtoudec64_v1","reference_linux_kstrtodec64_v1",
                "reference_linux_kstrtodec64_observations_v1"]
    equal(host["host_wrapper"]["exports"],expected_C,"Three original-C wrapper/getter exports differ")
    require(host["reference_revision"]==2 and host["compile_input_count"]==31,
            "The actual qualified original-C wrapper must be revision r2")
    dependencies=reference["dependency_manifest"]
    require(len(reference["files"])==dependencies["resolved_count"]==len(dependencies["inputs"])==31 and
            set(reference["files"])==set(dependencies["inputs"])==
            set(dependencies["relative_inputs"])==set(host["compile_input_layout"]),
            "Actual -MD dependency set differs from the exact thirty-one locked input files")
    equal(reference["dependency_file"],dependencies["file"],"Actual compiler depfile identity differs")
    require(all(flag in reference["argv"] for flag in ("-nostdinc","-MD","-MF")),
            "Locked original-C compile flags differ")
    for name,row in dependencies["inputs"].items():
        name=relative_name(name);expected_path=Path(reference["output"])/name
        require(row["path"]==str(expected_path),"Actual compiler dependency path differs")
        declaration=host["compile_input_layout"][name]
        source=work/"repo"/relative_name(declaration["local_path"])
        match_file(source,declaration);match_file(expected_path,row)
        require(raw_regular(source)==raw_regular(expected_path),"Actual original-C compile input differs")
        collection.add(source,declaration);collection.add(expected_path,row)
    for loaded in (native["loaded_subject"],native["loaded_linux"],
                   *(row["loaded"] for row in native["controls"])):
        require(raw_regular(Path(loaded["before"]["path"]))==
                raw_regular(Path(loaded["after"]["path"])),"Complete loaded text changed")
    require([row["variant"] for row in native["controls"]]==
            ["drop-fraction","retain-scale-high32","reject-int64-min"],
            "Fixed single-target wrong-template inventory differs")
    paths=[Path(native["build_report"]["path"])]+[Path(r["build"]["path"]) for r in native["controls"]]
    require(len(set(paths))==4,"Correct and three incorrect builds must be distinct")
    builds=[]
    for index,path in enumerate(paths):
        build=reports[str(path)];variant="correct" if index==0 else native["controls"][index-1]["variant"]
        require(build["status"]=="COMPILED" and build["subject_calls"]==0 and
                build["subject_library_loads"]==0 and build["guest_executions"]==0 and
                build["subject_compiler_invocations"]==2 and build["gate_compiler_invocations"]==1,
                "Actual retained build observation differs")
        require((build["source"]["bytes"],build["source"]["sha256"])==EXPECTED_VARIANTS[variant],
                "Complete correct/wrong template bytes differ")
        equal(build["exports"],EXPECTED_EXPORTS,"Retained build export ABI differs")
        equal(build["stack"],EXPECTED_STACK,"Original static stack result differs")
        require(build["text_bytes"]==25539 and build["metadata_bytes"]==672 and
                build["prelink"]["code"]==0 and
                build["prelink"]["receipt"]["original_16_object_gate_and_locks_unchanged"] is True,
                "Original build text, metadata or unchanged gate observation differs")
        for stack in build["stack"].values():
            require((stack["body_bytes"]+8)*3+4096==stack["required_stack_bytes"]<=65536,
                    "Original entry-inclusive stack budget changed")
        builds.append({"variant":variant,"report":identity(path),"source":build["source"],
                       "exports":build["exports"],"stack":build["stack"],
                       "subject_compiler_invocations":2,"gate_compiler_invocations":1})
    replay_summaries=[]
    for name in (PRODUCER_NAME,ROOT_REPLAY_NAME):
        value=report_at(work,reports,name)
        require(value["schema"]=="heptakernel.linux-kstrtodec64-replay.v1" and value["status"]=="PASS",
                "Original saved replay did not pass")
        for key,wanted in EXPECTED_SAVED.items():equal(value[key],wanted,"Saved replay count differs: "+key)
        equal(value["scope"],native["scope"],"Saved replay scope differs")
        equal(value["saved_by_export"],EXPECTED_ORDINARY["by_export"],"Saved export schedule differs")
        equal(value["saved_classifications"],EXPECTED_ORDINARY["classifications"],"Saved classifications differ")
        require(value["input"]["path"]==str(work/NATIVE_NAME),"Saved replay uses another native report")
        match_file(work/NATIVE_NAME,value["input"])
        require(value["replay_driver"]["path"]==str(work/"repo/tests/replay_linux_kstrtodec64_v1.py") and
                value["verifier"]["path"]==str(work/"repo/tests/test_linux_kstrtodec64_v1_native.py"),
                "Saved replay does not bind the frozen driver and acquisition harness")
        guard=value["execution_guard"]
        equal(guard["blocked_execution_probes"],
              ["target-library","subprocess-target","direct-spawn-target","wrong-decoder-options"],
              "Saved-only execution refusal probes differ")
        require(len(guard["decoder_processes"])==len(guard["decoder_inputs"])==4,
                "Original saved static decoder count differs")
        equal(guard["decoder_posix_spawns"],guard["decoder_processes"],"Original decoder spawn pairing differs")
        require(len(value["read_inputs"])==333,"Full saved replay read-input closure differs")
        for path,row in value["read_inputs"].items():
            require(row["path"]==path,"Saved read-input key/path differs");collection.add(path,row)
        controls_path=Path(value["malformed_controls"]["path"])
        match_file(controls_path,value["malformed_controls"])
        malformed=strict(raw_regular(controls_path))
        require(type(malformed) is list and len(malformed)==115 and
                len({r["label"] for r in malformed})==115 and
                all(r["rejected"] is True for r in malformed),
                "Original malformed-record refusals differ")
        replay_summaries.append({"report":identity(work/name),"static_builds":4,"static_export_paths":8,
                                "verified_read_inputs":333,"malformed_record_rejections":115,
                                "execution_blocking_probes":4,"new_target_calls":0,"new_compiler_calls":0})
    root_review=report_at(work,reports,"root-native-replay-review-r2.json")
    require(root_review["status"]=="PASS" and root_review["producer_replay_review_pending"] is False and
            root_review["two_saved_replays"]["status"]=="PASS" and
            root_review["source_only_event_relabelled"] is False,
            "Final independent root native/replay review differs")
    equal(root_review["scope"],native["scope"],"Root independent scope differs")
    journals=journal_binding(work,native)
    return native,builds,replay_summaries,journals


def process_evidence(work,plan):
    documents={}
    for name,row in plan["process_documents"].items():
        require(row["path"]==str(work/name),"Original acquisition path differs")
        match_file(work/name,row);documents[name]=strict(raw_regular(work/name))
    expected={job:row["exit_code"] for job,row in plan["expected_jobs"].items()}
    terminal=process_bindings(documents,expected)
    require(not terminal["launches_without_complete_terminal_in_selected_documents"],
            "Original acquired launch lacks its complete terminal result")
    for job,row in terminal["verified_required_processes"].items():
        wanted=plan["expected_jobs"][job];start=row["start"]["job"]
        require(start["idempotency_key"]==wanted["idempotency_key"] and
                start["executable"]==wanted["executable"],"Original job identity differs")
    require(len(terminal["verified_required_processes"])==19 and
            {j:r["exit_code"] for j,r in terminal["preserved_prior_nonzero_processes"].items()}
            ==ORIGINAL_FAILED_JOBS,"Original complete process/failure counts differ")
    preparation={}
    for path in sorted((work/"retainer-preparation-r1").glob("*acquisition*.json")):
        preparation[str(path.relative_to(work))]=strict(raw_regular(path))
    new_jobs={};new_starts={}
    for document in preparation.values():
        for row in nested_objects(document):
            if isinstance(row.get("job"),dict) and isinstance(row["job"].get("id"),str):
                new_starts[row["job"]["id"]]=row
            if isinstance(row.get("job_id"),str) and row.get("output_complete") is True and \
               type(row.get("exit_code")) is int and "log_bytes" in row:
                new_jobs[row["job_id"]]=row["exit_code"]
    require(not (set(new_jobs)&set(expected)),"New retention preparation mixed into original qualification count")
    for job in new_jobs:
        start=new_starts.get(job,{}).get("job",{})
        require(start.get("executable")=="/usr/bin/python3" and
                str(start.get("idempotency_key","")).startswith(("heptakernel-b6de-dec64-retainer","heptakernel-b6de-dec64-retention-")),
                "Unexpected new retention preparation executable or operation key")
    preparation_terminal=process_bindings(preparation,new_jobs) if preparation else None
    combined={
        "schema":"heptakernel.kstrtodec64-complete-process-observations.v1",
        "original_qualification_and_source_processes":terminal,
        "original_process_count":19,"original_nonzero_process_count":3,
        "new_data_only_retention_preparation":preparation_terminal,
        "new_preparation_count_excluded_from_original_count":len(new_jobs),
        "new_target_calls":0,"new_compiler_calls":0,
        "current_package_process_is_not_claimed_as_a_prior_completed_process":True}
    raw_documents={
        "schema":"heptakernel.kstrtodec64-raw-process-documents.v1",
        "original_documents":{name:{"identity":identity(work/name),
                                   "original_utf8":raw_regular(work/name).decode("utf-8")}
                              for name in documents},
        "new_retention_preparation_documents":{
            name:{"identity":identity(work/name),"original_utf8":raw_regular(work/name).decode("utf-8")}
            for name in preparation},
        "original_raw_unsigned_integer_text_preserved":True,
        "original_and_new_process_counts_are_separate":True,
        "original_nonzero_results_preserved_without_relabelling":True,
        "new_target_calls":0,"new_compiler_calls":0}
    return combined,raw_documents

def collect_current_inputs(work,plan,inventory,collection):
    original={row["path"]:row for row in inventory["files"]}
    published={str(ROOT/relative_name(name)) for name in plan["source_files"]}|{str(ROOT/RETAINER_NAME)}
    preparation=work/"retainer-preparation-r1"
    for directory,dirs,names in os.walk(work,followlinks=False):
        dirs.sort();names.sort()
        for name in dirs:require(not (Path(directory)/name).is_symlink(),"Symlink in retained evidence tree")
        for name in names:
            path=Path(directory)/name
            require(not path.is_symlink(),"Symlink in retained evidence")
            if str(path) in original:collection.add(path,original[str(path)])
            elif path.is_relative_to(preparation) or str(path) in published:
                collection.add(path)
            elif path.parent==ROOT/"tools" and re.fullmatch(r"\.hepta-lock-[0-9a-f]{24}",path.name):
                require(raw_regular(path)==b"","Unexpected publication tool lock payload")
                collection.add(path)
            else:raise ValueError("Unreviewed new file outside retention preparation/staging: "+str(path))
    for path,row in plan["external_files"].items():
        require(row["path"]==path,"External identity key/path differs");collection.add(path,row)
    profile_roots=[work.parent/"toolchains-v2/profiles/core",
                   work.parent/"toolchains-v2/profiles/disjoint",
                   work.parent/"ordinary-toolchain-integrity-r1"]
    declared={path for path in plan["external_files"] if any(Path(path).is_relative_to(p) for p in profile_roots)}
    actual=set()
    for folder in profile_roots:
        for directory,dirs,names in os.walk(folder,followlinks=False):
            for name in dirs:require(not (Path(directory)/name).is_symlink(),"Symlink in fixed ordinary profile")
            for name in names:actual.add(str(Path(directory)/name))
    require(actual==declared,"Complete existing profile/recovery inventory changed")
    require(set(original)<=set(collection.files),"Original pre-retention file inventory is incomplete")

def inspect(work):
    work=canonical(str(work.resolve()))
    plan,inventory,reports=load_plan(work)
    collection=Collector(work,plan,reports)
    for name,value in reports.items():collection.walk(name,value)
    lineage=source_binding(work,plan,reports,collection)
    native,builds,replays,journals=native_qualification(work,plan,reports,collection)
    terminal,process_documents=process_evidence(work,plan)
    collect_current_inputs(work,plan,inventory,collection)
    collection.finish_bindings()
    qualification={
        "ordinary_correct_HIA_calls":4505,"incorrect_HIA_calls":3,"all_HIA_calls":4508,
        "C_wrapper_calls":4508,"C_getter_calls":4508,"observed_original_C_algorithm_entries":4436,
        "getter_upper_word_sum":0,"actual_warning_request_counter_present":False,
        "aggregate_HIA_wrapper_getter_entries":13524,"actual_attempt_return_events":27048,
        "independent_guarded_allocations":18032,"source_inputs":95,"actual_C_dependencies":31,
        "actual_C_compilations":1,"actual_static_builds":4,"actual_subject_compiler_calls":8,
        "actual_gate_compiler_calls":4,"exports_per_HIA_build":2,"ordinary_reference_exports":3,
        "saved_replays":2,"static_export_paths_per_replay":8,
        "malformed_record_rejections_per_replay":115,"execution_blocking_probes_per_replay":4,
        "original_processes":19,"original_nonzero_processes":3,
        "source_only_original_test_rows":108,"original_kernel_tests_executed":False,
        "new_compiler_calls_in_retainer":0,"new_native_calls_in_retainer":0,
        "original_proof_gates_or_qualification_models_reexecuted":False}
    manifest={
        "schema":SCHEMA,"files":collection.files,"system_prerequisites":collection.system,
        "owned_roots":list(map(str,collection.roots)),"original_work_root":str(work),
        "original_repository_root":str(work/"repo"),"publication_repository_root":str(ROOT),
        "qualification":qualification,"scope":native["scope"],"source_binding":lineage,
        "reviewed_retention_plan":identity(work/PLAN_NAME),
        "pre_retention_inventory":identity(work/"retainer-preparation-r1/input-inventory.json"),
        "all_pinned_original_reports":plan["reports"],
        "all_pinned_original_process_documents":plan["process_documents"],
        "exact_exception_bindings":collection.bindings,
        "generic_relative_identity_resolution_allowed":False,
        "historical_fields_rewritten":False,"static_builds":builds,"saved_replays":replays,
        "complete_raw_journal_binding":journals,
        "original_process_count":19,"new_retention_preparation_process_count":
            terminal["new_preparation_count_excluded_from_original_count"],
        "all_original_work_files_retained":540,
        "all_retained_files_are_independent_regular_files":True,
        "portability":"Complete owned bytes with original canonical paths; /usr executables remain pinned system prerequisites.",
        "reader_scope":"Read every archive member and hash it. No extraction, relocation, compiler, target, C/getter, library loading, or original proof-gate execution."}
    summary={
        "schema":SCHEMA,"status":"PASS_DATA_ONLY_RETENTION_PLAN",
        "logical_files":len(collection.files),"unique_objects":len(collection.objects),
        "logical_bytes":sum(row["bytes"] for row in collection.files.values()),
        "unique_bytes":sum(collection.files[str(path)]["bytes"] for path in collection.objects.values()),
        "source_files":47,"planned_artifacts":8,"planned_publication_files":55,
        "identity_fields_verified":collection.field_count,"exact_exception_bindings":len(collection.bindings),
        "system_prerequisites":collection.system,"qualification":qualification,
        "per_export_stack":{name:{"body_bytes":10792,"entry_inclusive_bytes":10800,
                                 "required_stack_bytes":36496,"unchanged_limit_bytes":65536}
                            for name in EXPECTED_EXPORTS},
        "source_binding":lineage,"scope":native["scope"],
        "native_report":identity(work/NATIVE_NAME),
        "producer_saved_replay":identity(work/PRODUCER_NAME),
        "root_saved_replay":identity(work/ROOT_REPLAY_NAME),
        "source":identity(ROOT/RETAINER_NAME),
        "retention_plan":identity(work/PLAN_NAME),
        "original_complete_process_count":19,"original_nonzero_process_count":3,
        "new_preparation_process_count":terminal["new_preparation_count_excluded_from_original_count"],
        "new_retention_preparation_nonzero_count":len(terminal["new_data_only_retention_preparation"]["preserved_prior_nonzero_processes"])
            if terminal["new_data_only_retention_preparation"] else 0,
        "all_original_bytes_unchanged":True,"archive_created":False,
        "new_compiler_calls":0,"new_target_calls":0,"new_library_loads":0,"new_guest_calls":0}
    return collection,manifest,summary,terminal,process_documents

def readme(summary):
    return """# kstrtoudec64 / kstrtodec64 retained ordinary host evidence

The archived records bind one actual native campaign and two completed saved
replays to the frozen HIA source, unchanged upstream Linux files, C wrapper r2,
compiler inputs, full machine objects, libraries, loaded text, complete owned
buffers, call events, and original process receipts.

## Qualified observations

- 4,505 ordinary HIA calls and three single-target incorrect-template calls.
- 4,508 HIA calls, 4,508 original-C wrapper calls, and 4,508 adjacent getters.
- 4,436 observed entries into the unchanged original C algorithms. Admission is
  based on capture/output shape and a first NUL, independently of parse success.
- 27,048 actual attempt/return events and 18,032 independent guarded allocations.
- 95 frozen native input files; exactly 31 actual original-C compiler dependencies.
- Four retained HIA builds and two exports each. Both saved readers verified all
  eight export paths; each rejected 115 malformed records and four forbidden
  execution probes.
- Each export has a 10,792-byte static body, 10,800-byte entry-inclusive peak,
  and a 36,496-byte required policy budget against the unchanged 65,536-byte limit.

The upper getter word is fixed zero. There is no actual WARN request counter for
this component. The aligned C local starts with the complete eight output bytes
and is copied back unconditionally after the original call, including errors.
This observes the original function's final out-parameter value; it does not
claim to observe intermediate writes or original unaligned pointer accesses.

## Historical stages and limits

The original 22-file SOURCE_ONLY commit is
dde81f22bb9c10720e69dcb4d22ce198226e72f2. Its 108 extracted static kernel-test rows
were input data, not executed original kernel tests. That event remains separate
from later native qualification.

The original native-input documentation (11,424 bytes), SOURCE_ONLY publication
documentation (12,579 bytes), and final publication documentation (16,613 bytes)
are distinct retained files. The original and intermediate harnesses and the
pre-revision C wrapper/lock remain intact. Wrapper r1 did not expose error-path
out-parameter writes and was not used for the actual native campaign.

All 19 original complete process observations are retained, including three
nonzero preparation/documentation processes. New retainer preparation processes
and their failures are listed separately. No prior failure is relabeled as PASS.
The saved reader and public Make file did not require a post-native revision.

The scope is stable ordinary resident captured-string buffers and disjoint
owned outputs. Protected pages, guest execution, concurrency, default runtime
adoption and full Linux acceptance are not qualified; full acceptance remains
HOLD. The whole raw u64 carriers and byte strings remain in their original files.

## Files and archive verification

The eight outputs are manifest.json, evidence.tar.xz, native-report.json,
saved-replay-report.json, process-observations.json, terminal-statuses.json,
summary.json, and this README. native-report.json and saved-replay-report.json
are exact byte copies. The independent root replay, all original reports,
historical sources, complete raw API/process observations and newly prepared
retainer input files are retained as content-addressed archive payloads.

The manifest maps original absolute paths to complete SHA256/Git-blob-identified
objects. Every archive member is read fully; nothing is extracted or executed.
The system executables under /usr are explicit pinned prerequisites rather than
copied payloads. The archive is not an automatic relocated runnable checkout.

~~~sh
python3 tools/retain_linux_kstrtodec64_v1_evidence.py \\
  --verify-archive validation/native-linux-kstrtodec64-v1-20261228/evidence.tar.xz \\
  --expected-sha256 ARCHIVE_SHA256_FROM_SUMMARY
~~~

Packaging and archive verification run no compiler, original C, HIA target,
saved replay, library loader, guest, or original proof gate.
"""


def package(work,output):
    work=work.resolve();output=output.resolve()
    require(output==ROOT/"validation/native-linux-kstrtodec64-v1-20261228" and not output.exists(),
            "Use the fresh final dec64 validation destination in publication-r2")
    collection,manifest,summary,terminal,process_documents=inspect(work)
    output.mkdir(parents=True,exist_ok=False)
    manifest_raw=dumps(manifest)
    save(output/"manifest.json",manifest_raw)
    archive=output/"evidence.tar.xz"
    with tarfile.open(archive,"x:xz",preset=6,format=tarfile.USTAR_FORMAT) as stream:
        entries=[("manifest.json",None,manifest_raw)]+[
            ("objects/"+digest,collection.objects[digest],None) for digest in sorted(collection.objects)]
        for name,path,inline in entries:
            raw=inline if path is None else raw_regular(path)
            if path is not None:require(sha(raw)==name[8:],"Owned payload changed before packing")
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644
            info.mtime=0;info.uid=info.gid=0
            stream.addfile(info,io.BytesIO(raw))
    verified=verify_archive(archive,identity(archive)["sha256"])
    for name,row in collection.files.items():match_file(Path(name),row)
    for name,row in collection.system.items():match_file(Path(name),row)
    save(output/"native-report.json",raw_regular(work/NATIVE_NAME))
    save(output/"saved-replay-report.json",raw_regular(work/PRODUCER_NAME))
    save(output/"process-observations.json",dumps(process_documents))
    save(output/"terminal-statuses.json",dumps(terminal))
    summary.update(status="PASS",archive_created=True,archive=verified["archive"],
                   all_archive_members_read=True,archive_reader=verified,
                   manifest=identity(output/"manifest.json"),
                   all_owned_originals_unchanged_after_packaging=True)
    save(output/"summary.json",dumps(summary))
    save(output/"README.md",readme(summary).encode("utf-8"))
    artifacts={"manifest.json","evidence.tar.xz","native-report.json",
               "saved-replay-report.json","process-observations.json","terminal-statuses.json",
               "summary.json","README.md"}
    require({p.name for p in output.iterdir()}==artifacts,"Final eight-artifact set differs")
    plan=strict(raw_regular(work/PLAN_NAME))
    source_names=sorted(plan["source_files"]+[RETAINER_NAME])
    def row(name,path):
        actual=identity(path)
        return {"repository_path":name,"local_path":actual["path"],"bytes":actual["bytes"],
                "sha256":actual["sha256"],"git_blob":actual["git_blob"]}
    inventory={
        "schema":"heptakernel.linux-kstrtodec64-publication.v1",
        "files":[row(name,ROOT/name) for name in source_names]+[
            row(str(path.relative_to(ROOT)),path) for path in sorted(output.iterdir())],
        "source_file_count":47,"artifact_count":8,"total_file_count":55,
        "source_only_commit":SOURCE_COMMIT,"native_evidence_commit":None,
        "all_paths_in_final_publication_r2_staging":True,"git_ref_updates":0,
        "scope":summary["scope"],"qualification":summary["qualification"]}
    require(len(inventory["files"])==55,"Final complete publication count differs")
    inventory_path=work/"publication-r2/publication-inventory-r1.json"
    save(inventory_path,dumps(inventory))
    print(json.dumps({"status":"PASS","archive":identity(archive),
                      "archive_all_members_read":True,"logical_files":verified["logical_files"],
                      "unique_objects":verified["unique_objects"],"logical_bytes":verified["logical_bytes"],
                      "unique_bytes":verified["unique_bytes"],"publication_inventory":identity(inventory_path),
                      "source_files":47,"artifact_files":8,"total_publication_files":55,
                      "new_compiler_calls":0,"new_native_calls":0,"git_ref_updates":0},sort_keys=True))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--plan-report",type=Path)
    parser.add_argument("--verify-archive",type=Path)
    parser.add_argument("--expected-sha256")
    args=parser.parse_args()
    if args.verify_archive:
        require(args.work is None and args.output is None and args.plan_report is None,
                "Archive verification does not accept a destination or original work root")
        require(args.expected_sha256 is None or re.fullmatch("[0-9a-f]{64}",args.expected_sha256),
                "Expected archive identity must be a full SHA256")
        print(json.dumps(verify_archive(args.verify_archive,args.expected_sha256),sort_keys=True))
    elif args.plan_report:
        require(args.work is not None and args.output is None and args.expected_sha256 is None,
                "A data-only plan requires --work and --plan-report")
        work=args.work.resolve();destination=args.plan_report.resolve()
        require(destination.parent==work/"retainer-preparation-r1" and
                destination.suffix==".json" and not destination.exists(),
                "Use a fresh retention-preparation plan report")
        collection,manifest,summary,terminal,process_documents=inspect(work)
        preview=destination.with_name(destination.stem+"-manifest.json")
        save(preview,dumps(manifest))
        summary["planned_manifest"]=identity(preview)
        save(destination,dumps(summary))
        print(json.dumps({"status":summary["status"],"report":identity(destination),
                          "planned_manifest":identity(preview),"logical_files":summary["logical_files"],
                          "unique_objects":summary["unique_objects"],"logical_bytes":summary["logical_bytes"],
                          "original_complete_processes":19,"original_nonzero_processes":3,
                          "new_retention_preparation_processes":summary["new_preparation_process_count"],
                          "new_retention_preparation_nonzero":summary["new_retention_preparation_nonzero_count"],
                          "source_files":47,"planned_artifacts":8,"planned_publication_files":55,
                          "archive_created":False,"new_compiler_calls":0,"new_target_calls":0},sort_keys=True))
    else:
        require(args.work is not None and args.output is not None and args.expected_sha256 is None,
                "Packaging requires --work and --output")
        package(args.work,args.output)
if __name__=="__main__":main()
