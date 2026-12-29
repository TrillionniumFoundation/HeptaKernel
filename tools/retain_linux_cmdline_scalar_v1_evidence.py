#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain frozen ordinary memparse/get_option qualification as exact raw bytes.
Pure preflight binds historical files, actual call records, saved guards and process
receipts. Packaging creates a content-addressed archive; the reader hashes every
member without extracting it. No oracle, original verifier, decoder, compiler,
HIA/C/getter, target library, mapping, child or guest is executed by this tool.
"""
from __future__ import annotations
import argparse, collections, gzip, hashlib, io, json, os, re, stat, struct, sys, tarfile, difflib
from pathlib import Path
if not __debug__: raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-cmdline-scalar-retained-evidence.v1"
PLAN_SCHEMA="heptakernel.linux-cmdline-scalar-retention-plan.v1"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
SOURCE_COMMIT="ae6cea15772e17872bd7b92c451bfc6a5f86db61"
SOURCE_TREE="bcda0d2e8afd7130db85b7d5e8e91c724617e8ce"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
RETAINER_PATH="tools/retain_linux_cmdline_scalar_v1_evidence.py"
DOCUMENTATION="docs/native-linux-cmdline-scalar-v1.md"
NATIVE_REPORT="native-r1/report.json"
REPLAY_REPORTS=("producer-replay-r1/report.json","root-replay-r1/report.json")
CATALOG_PINS={
    "retainer-preparation-r1/input-inventory.json": [
        423534,
        "587b5f62aabea0359aa43f6757724ef236a3d605b24904e2591f7f38c6b01945"
    ],
    "retainer-preparation-r1/report-shapes-and-bindings-r2.json": [
        4902123,
        "31bdfe237057b9dc0e8a8a5ca597af55c432536bb913e7ad3dddd2f1304e22b8"
    ],
    "retainer-preparation-r1/process-discovery.json": [
        318640,
        "70fb6147570138a757dc8f89690c189a2fd406b68828f49d63fca769e74f764a"
    ]
}
PRIMARY_PINS={
 NATIVE_REPORT:(311813,"a0ecb913e14ac9387bb85d1f68180bebe084e8e5418c0d5541b226ec750afecf"),
 REPLAY_REPORTS[0]:(237623,"49a25a19c52631fb59e3fc4d8bc07ffe189d653138ff7a01e327c1c75b45f411"),
 REPLAY_REPORTS[1]:(237619,"5075409697f8399d962c9eac420a08874f30122512eb27afb3fff87e3a93f3fe"),
 "source-eval-r1/report.json":(34837,"e572dedea8bcfec7f671dba64e6ff2df8ce60e4bbccd5e9d2345f54db8ffe922"),
 "source-publication-candidate-readback-r1.json":(8258,"571b9b640bc8093c8ac8c4c111ba1eb8bba9dd1d5092db862af58eb124d0571a"),
 "root-native-replay-review-r1.json":(4030,"2e2e16540f84020277a3723a61e095b56ea7fc9f0fc60f186d200846a09a4df8"),
 "root-native-source-review-r2.json":(6559,"ee46d4ba68790b9ee94c3a02fdf45888f6065e1d00785f2ec0c0df1a74fe7403"),
 "publication-r2/repo/"+DOCUMENTATION:(20921,"3cfdc43c75b1738207708bfef30391d02559f426e7ada74e77c675fa33c7dc84"),
}
PRIMARY_ACQUISITION_PINS={
 "terminal-provenance/root-correct-build-r1.json":(15446,"8cab517ff7e6597be9c6f4f8472427cfb831aa3a9fd271f7301eed402cfe344e"),
 "terminal-provenance/root-native-r1.json":(339524,"4d2f7a91fc9073118fe0f05dd0f1f069b1a0e51f6868ed623e759259cb0d34a7"),
 "terminal-provenance/root-root-replay-r1.json":(258951,"23a04fa98a793a8977fb812ae55d37cc8879ecb6ab269f1898b5e5005f41f172"),
 "terminal-provenance/root-producer-replay-r1.json":(267258,"635afed3733215e9302116f92c8d654efaa37fcf734201d87b601bf6b7be363b"),
 "terminal-provenance/producer-public-replay-r1.json":(9553,"fc81a95b7efc39598cd9e7f9644225f506c475a07bb6e80f6637d5dc4e96a196"),
}
EXPECTED_JOBS={
    "1a2c2bd3a69-49c7-18395": 0,
    "1a2c2c756c2-49c7-184e7": 0,
    "1a2c2cb8510-49c7-18561": 0,
    "1a2c2cd24d1-49c7-185a3": 0,
    "1a2c2cd9be4-49c7-185ab": 0,
    "1a2c2ce1cb0-49c7-185bf": 0,
    "1a2c2ceae9c-49c7-185d1": 0,
    "1a2c2cef215-49c7-185d7": 0,
    "1a2c2cf9543-49c7-185ed": 0,
    "1a2c2cfc6d8-49c7-185f1": 0,
    "1a2c2cff830-49c7-185f7": 0,
    "1a2c2d25bae-49c7-1863f": 0,
    "1a2c2d27b3c-49c7-18645": 0,
    "1a2c2d308a2-49c7-1865f": 0,
    "1a2c2d6cf8d-49c7-186dd": 0,
    "1a2c2dbed43-49c7-18773": 0,
    "1a2c2dce2ae-49c7-187a6": 0,
    "1a2c2e39b9c-49c7-188a0": 0,
    "1a2c2e5aecd-49c7-188e7": 0,
    "1a2c2e7970e-49c7-18916": 0,
    "1a2c2e88495-49c7-1893e": 0,
    "1a2c2eb2c6e-49c7-18986": 0,
    "1a2c2ed381b-49c7-189bc": 0,
    "1a2c2eded61-49c7-189e1": 0,
    "1a2c2f0ef26-49c7-18a36": 0,
    "1a2c2f0ff00-49c7-18a3a": 0
}
UNKNOWN_DATA_JOB="1a2c2ce46a5-49c7-185c4"
PRIMARY_JOBS=("1a2c2ed381b-49c7-189bc","1a2c2eded61-49c7-189e1",
              "1a2c2f0ff00-49c7-18a3a","1a2c2f0ef26-49c7-18a36")
MEMPARSE="native_linux_memparse_v1"
GET_OPTION="native_linux_get_option_v1"
EXPORTS={MEMPARSE:{"effects":14,"parameters":[6,7]},
         GET_OPTION:{"effects":14,"parameters":[6,1,7]}}
ORACLE_MAP={MEMPARSE:"reference_linux_memparse_v1",GET_OPTION:"reference_linux_get_option_v1"}
GETTER="reference_linux_cmdline_scalar_observations_v1"
BAD_SHAPE=(1<<64)-256
CASE_FIELDS=("id","family","export","captured_hex","want_value","initial_output_hex")
VARIANT_SOURCES={
 "correct":"90424ceaf4956b9ecdd5ed8e93ad82a649d083e9faf1731af4d3baf9211be43e",
 "integer-overflow-zero":"05c14de27a3fe4c8f690636f6a26af7b75729b2be827bcaa07fd6a5c53e24701",
 "consume-bare-suffix":"3d4f8aad005a9701d024a184ea5b087e2494772a40b71b06318094c7861a4306",
 "keep-no-digit-output":"43e5c3b62f253dfbf9541d0410f45988e5c0064740f0ca685b656174fa1dc6a2"}
EXPECTED_NATIVE_COUNTS={
 "ordinary_calls":6381,"geometry_calls":96,"reuse_calls":10,"protected_calls":37,
 "subject_calls":6524,"incorrect_variant_calls":3,"total_hia_calls":6527,
 "linux_wrapper_calls":6527,"linux_getter_calls":6527,"linux_original_algorithm_entries":6132,
 "linux_warning_requests":0,"actual_native_entry_calls":19581,"actual_call_events":39162,
 "between_call_update_events":7,"independent_guarded_allocations":26080}
EXPECTED_PHASES={phase+"-"+kind:count for phase,count in
 (("ordinary",6381),("geometry",96),("reuse",10),("protected",37),("incorrect",3))
 for kind in ("HIA","wrapper","getter")}
CURRENT_READER_PIN=(31241,"ccd58d4fecc24caf6872859b22207526047b78c368ed108690c2186cc4819e71")
OLD_HARNESS_PIN=(58984,"b5b7842fe52c293cb1e515e84a1c2d88956f303a474e0ad2cdb93e709a907525")
CURRENT_HARNESS_PIN=(58991,"765f11ee3502445e5e33270f5c87ec48b150b28cf5a3b6c327c780f87aa3459e")
NATIVE_SOURCE_FILES=("tests/test_linux_cmdline_scalar_v1_native.py",
 "tests/linux_cmdline_scalar_v1_memory.py","tests/replay_linux_cmdline_scalar_v1.py",
 "tools/linux_cmdline_scalar_v1.mk")
ARTIFACTS={"manifest.json","evidence.tar.xz","native-report.json","saved-replay-report.json",
 "process-observations.json","terminal-statuses.json","summary.json","README.md"}
WRITE_ROOT=None

def execution_guard(event, arguments):
    if event == "subprocess.Popen" or event.startswith("os.exec") or event.startswith("os.spawn") or event in (
        "os.posix_spawn", "os.system", "os.fork", "os.forkpty", "ctypes.dlopen",
        "ctypes.dlsym", "ctypes.call_function", "ctypes.call_method", "socket.connect"):
        raise PermissionError("This retainer only reads and writes data: " + event)

sys.addaudithook(execution_guard)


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
    require(WRITE_ROOT is not None,"Data-write root has not been established")
    path=canonical(str(path))
    allowed_path(path,(WRITE_ROOT,))
    path.parent.mkdir(parents=True,exist_ok=True)
    allowed_path(path,(WRITE_ROOT,))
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
    return {"schema":"heptakernel.cmdline-scalar-original-preparation-observations.v1",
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


def exact_u64(value, label):
    require(type(value) is int and 0 <= value < 1 << 64, "Invalid exact u64: " + label)
    return value

def bytes_hex(value):
    require(type(value) is str and len(value) % 2 == 0 and
            re.fullmatch("[0-9a-f]*", value) is not None, "Noncanonical byte string")
    return bytes.fromhex(value)

def match_identity(raw, expected, label):
    require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"],
            "Frozen bytes differ: " + label)
    for key in ("git_blob", "computed_git_blob"):
        if key in expected:
            require(git(raw) == expected[key], "Frozen Git identity differs: " + label)

def fixed_json(work, name, inventory):
    relative_name(name)
    require(name in inventory, "Unlisted original report: " + name)
    raw = raw_regular(work / name)
    match_identity(raw, inventory[name], name)
    return strict(raw)

def file_identity_fields(value):
    return (isinstance(value, dict) and {"bytes", "sha256"} <= set(value)
            and ("path" in value or "local_path" in value))

def identities_in_document(value, pointer=""):
    if isinstance(value, dict):
        if file_identity_fields(value):
            yield pointer, value
        for name, child in value.items():
            yield from identities_in_document(child, pointer + "/" + pointer_part(name))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from identities_in_document(child, pointer + "/" + str(index))

class Collector:
    def __init__(self,work):
        self.work=canonical(str(work));self.repo=work/"repo"
        self.roots=(work,work.parent/"toolchains-v2/profiles/core",
                    work.parent/"toolchains-v2/profiles/disjoint")
        self.files={};self.system={};self.objects={};self.relative={};self.historical={}
        self.reference_count=0
    def add(self,path,expected=None):
        path=canonical(str(path))
        if path.is_relative_to(Path("/usr")):
            raw=path.read_bytes()
            row={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
            if expected is not None:match_identity(raw,expected,str(path))
            if str(path) in self.system:equal(self.system[str(path)],row,"System prerequisite drift")
            self.system[str(path)]=row
            return raw
        allowed_path(path,self.roots);raw=raw_regular(path)
        if expected is not None:match_identity(raw,expected,str(path))
        row={"bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),"object":"objects/"+sha(raw)}
        if str(path) in self.files:equal(self.files[str(path)],row,"Owned bytes changed during retention")
        self.files[str(path)]=row
        if row["sha256"] in self.objects:
            require(raw_regular(self.objects[row["sha256"]])==raw,"Payload identity collision")
        else:self.objects[row["sha256"]]=path
        return raw
    def walk_absolute(self,document,value):
        for pointer,row in identities_in_document(value):
            require(type(row.get("path")) is str and row["path"].startswith("/"),
                    "Unbound nested identity "+document+":"+pointer)
            self.add(row["path"],row)
    def bind_catalog(self,reports,catalog):
        require(catalog["unresolved"]==[] and len(catalog["identity_references"])==4330,
                "Frozen exact-reference catalog is incomplete")
        expected={(r["document"],r["pointer"]):r for r in catalog["identity_references"]}
        require(len(expected)==4330,"Duplicate catalog document/pointer")
        observed={(document,pointer):row for document,value in reports.items()
                  for pointer,row in identities_in_document(value)}
        require(set(observed)==set(expected),"Original identity field locations changed")
        counts=collections.Counter()
        for key,original in observed.items():
            row=expected[key];equal(row["record"],original,"Original identity field changed")
            require(row["original_path_preserved"] is True,"Original path was rewritten")
            target=canonical(row["target"]["path"])
            raw=self.add(target,row["target"]);match_identity(raw,original,key[0]+":"+key[1])
            kind=row["resolution"]
            require(kind in ("exact-declared-or-document-relative","exact-retained-historical-payload"),
                    "Unreviewed identity resolution")
            counts[kind]+=1
            binding={"source_document":identity(self.work/key[0]),"json_pointer":key[1],
                     "original_record":original,"retained_target":row["target"],
                     "resolution":"Exact SHA-pinned catalog document/pointer/target; no live fallback.",
                     "original_path_field_rewritten":False}
            if kind=="exact-retained-historical-payload":
                self.historical[key[0]+":"+key[1]]=binding
            elif original.get("path")!=str(target):
                self.relative[key[0]+":"+key[1]]=binding
            self.reference_count+=1
        equal(dict(counts),{"exact-declared-or-document-relative":4231,
                           "exact-retained-historical-payload":99},"Reference kind counts differ")
        require(len(self.historical)==99 and self.reference_count==4330,
                "Not every fixed identity field was bound")

def elf_text(raw):
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and len(raw) >= 64,
            "Expected ordinary little-endian ELF64 artifact")
    machine = struct.unpack_from("<H", raw, 18)[0]
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    entsize, count, strings = struct.unpack_from("<HHH", raw, 58)
    require(machine == 62 and entsize == 64 and 0 < count < 65535
            and 0 <= strings < count and shoff + count * entsize <= len(raw),
            "Invalid retained ELF section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * entsize)
                for i in range(count)]
    string = sections[strings]
    require(string[4] + string[5] <= len(raw), "Invalid ELF string table")
    names = raw[string[4]:string[4] + string[5]]
    matches = []
    for section in sections:
        nameoff = section[0]
        require(nameoff < len(names), "Invalid section name offset")
        end = names.find(b"\0", nameoff)
        require(end >= nameoff, "Missing ELF section-name terminator")
        if names[nameoff:end] == b".text":
            require(section[4] + section[5] <= len(raw), "Truncated ELF text")
            matches.append((section[3], raw[section[4]:section[4] + section[5]]))
    require(len(matches) == 1, "Expected exactly one retained text section")
    return matches[0]

def verify_loaded(collection, row):
    library = collection.add(row["library"]["path"], row["library"])
    before = collection.add(row["before"]["path"], row["before"])
    after = collection.add(row["after"]["path"], row["after"])
    address, text = elf_text(library)
    require(before == after == text, "Saved loaded text differs from complete ELF bytes")
    exact_u64(row["load_address"], "recorded historical load address")
    return {"library": row["library"], "section_address": address,
            "text_bytes": len(text), "text_sha256": sha(text),
            "new_library_loads": 0}

def json_lines(collection, row):
    raw = collection.add(row["path"], row)
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
        for line in stream:
            require(line.endswith(b"\n") and line.strip(), "Incomplete or empty saved JSONL row")
            yield strict(line)

def counted_json_lines(collection, row):
    count = 0
    for _ in json_lines(collection, row):
        count += 1
    return count



def record_memory(target, record, side, protected=False):
    memory = target["buffers"]
    require(set(memory) == {"before", "after"}, "Incomplete saved root observations")
    before, after = memory["before"], memory["after"]
    wanted = {"input", "output"}
    require(set(before) == set(after) == wanted, "Saved root set differs")
    captured = bytes_hex(record["captured_hex"])
    initial = bytes_hex(record["initial_output_hex"])
    final_output = bytes_hex(target["output_hex"])
    spans = []
    for kind in sorted(wanted):
        old, new = before[kind], after[kind]
        require(set(old) == set(new), "Root metadata fields differ")
        equal({k: v for k, v in old.items() if k != "bytes_hex"},
              {k: v for k, v in new.items() if k != "bytes_hex"},
              "Root address or geometry changed during call")
        first, last = bytes_hex(old["bytes_hex"]), bytes_hex(new["bytes_hex"])
        expected_input = captured if kind == "input" else initial
        expected_output = captured if kind == "input" else final_output
        require(old["role"] == side + "-" + kind and
                old["root_bytes"] == len(expected_input) == len(expected_output),
                "Saved root role or resident extent differs")
        offset = old["root_offset"]
        require(type(offset) is int and 0 <= offset <= len(first) and
                offset + len(expected_input) <= len(first) == len(last),
                "Saved accessible root lies outside complete observation")
        require(first[offset:offset + len(expected_input)] == expected_input and
                last[offset:offset + len(expected_output)] == expected_output,
                "Saved root bytes disagree with actual complete allocation")
        require(first[:offset] == last[:offset] and
                first[offset + len(expected_input):] == last[offset + len(expected_output):],
                "Saved guard or suffix bytes changed")
        if kind == "input":
            require(first == last, "Recorded original input changed")
        exact_u64(old["root_address"], "root address")
        if protected:
            require(old["page_bytes"] == old["observed_page_bytes"] == 4096 and
                    old["mapping_bytes"] == 12288 and len(first) == 4096 and
                    old["observed_page_address"] == old["mapping_address"] + 4096 and
                    old["root_address"] == old["observed_page_address"] + offset and
                    old["root_alignment"] == old["root_address"] % 8 and
                    old["inaccessible_guard_pages_observed"] is False,
                    "Saved protected mapping geometry differs")
            spans.append((old["mapping_address"], old["mapping_address"] + 12288))
        else:
            require(old["allocation_bytes"] == len(first) == old["root_bytes"] + 71 and
                    old["root_address"] == old["address"] + offset and
                    old["alignment"] == old["root_address"] % 8 and
                    32 <= offset <= 39 and len(first) - offset - len(expected_input) >= 32,
                    "Saved ordinary allocation geometry differs")
            spans.append((old["address"], old["address"] + len(first)))
    return spans

def ordinary_arguments(record,target):
    before=target["buffers"]["before"]
    args=[before["input"]["root_address"],len(bytes_hex(record["captured_hex"]))]
    if record["export"]==GET_OPTION:args.append(record["want_value"])
    args.extend((before["output"]["root_address"],len(bytes_hex(record["initial_output_hex"]))))
    for value in args:exact_u64(value,"ordinary physical argument")
    return args

def event_pair(events, phase, index, entry, arguments, result, before=None, after=None):
    expected = {
        "event": "attempt", "phase": phase, "index": index, "entry": entry,
        "arguments": arguments, "buffers": before}
    equal(next(events, None), expected, "Original attempt event is missing or reordered")
    expected.update(event="return", buffers=after, result=result)
    equal(next(events, None), expected, "Original return event is missing or reordered")

def triplet_events(events, phase, index, record, protected=False):
    for side, suffix, entry in (
        ("hia", "HIA", record["export"]),
        ("linux", "wrapper", ORACLE_MAP[record["export"]])):
        target = record[side]
        args = target["arguments"] if protected else ordinary_arguments(record, target)
        event_pair(events, phase + "-" + suffix, index, entry, args, target["result"],
                   target["buffers"]["before"], target["buffers"]["after"])
    event_pair(events, phase + "-getter", index, GETTER, [], record["linux"]["observations"])

def observed_record(record,index,incorrect=False,protected=False):
    require(type(record["index"]) is int and record["index"]==index and record["export"] in EXPORTS,
            "Saved call order or export differs")
    captured=bytes_hex(record["captured_hex"]);initial=bytes_hex(record["initial_output_hex"])
    want=exact_u64(record["want_value"],"full raw want_value")
    if record["export"]==MEMPARSE:require(want==0,"memparse must retain its zero non-ABI placeholder")
    model=record["model"];exact_u64(model["return_code"],"saved independent return")
    model_output=bytes_hex(model["output_hex"])
    require(len(model_output)==len(initial),"Saved independent output length differs")
    if protected:
        ilen=exact_u64(record["declared_input_length"],"full declared input length")
        olen=exact_u64(record["declared_output_length"],"full declared output length")
    else:ilen,olen=len(captured),len(initial)
    shape=(1<=ilen<=4096 and olen==16 and (record["export"]==MEMPARSE or want in (0,1)))
    admitted=shape and b"\0" in captured
    require(type(model["original_entries"]) is int and model["original_entries"]==int(admitted),
            "Saved admission does not follow complete roots, flag and first NUL")
    if not admitted:
        require(model["return_code"]==BAD_SHAPE and model_output==initial,
                "Saved refused adapter result or output differs")
    else:
        nul=captured.index(0)
        if record["export"]==MEMPARSE:
            require(model["return_code"]==0 and int.from_bytes(model_output[8:16],"little")<=nul,
                    "Saved memparse result/cursor exceeds its first-NUL domain")
        else:
            require(model["return_code"] in (0,1,2,3) and
                    int.from_bytes(model_output[:8],"little")<=nul and
                    model_output[12:16]==initial[12:16],"Saved option return/cursor/tail differs")
            if want==0 or nul==0:
                require(model_output[8:12]==initial[8:12],"Unrequested or empty-input value changed")
    for side in ("hia","linux"):
        target=record[side];exact_u64(target["result"],side+" saved return")
        expected_result,expected_output=model["return_code"],model["output_hex"]
        if incorrect and side=="hia":
            expected_result,expected_output=incorrect["wrong_return_code"],incorrect["wrong_output_hex"]
        require(target["result"]==expected_result and target["output_hex"]==expected_output,
                "Actual saved result differs from the saved independent expectation")
    linux=record["linux"];exact_u64(linux["observations"],"observed getter word")
    require(linux["observations"]==linux["original_entries"]==int(admitted) and
            linux["warning_requests"]==0,"Actual serial getter or fixed upper word differs")
    if incorrect:
        require(record["discrepancy_detected"] is True and admitted and
                (record["hia"]["result"],record["hia"]["output_hex"])!=
                (linux["result"],linux["output_hex"]),"Actual incorrect witness did not differ")
    spans=[]
    for side in ("hia","linux"):spans.extend(record_memory(record[side],record,side,protected))
    spans.sort()
    require(len(spans)==4 and all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),
            "Actual HIA/C roots are not separately owned")
    return len(spans),int(admitted)

def verify_reuse_update(record, previous, events):
    transition = record["transition"]
    require(set(transition) == {"hia", "linux"}, "Missing saved same-allocation update")
    for side in ("hia", "linux"):
        change = transition[side]
        require(set(change) == {"before", "after"}, "Unexpected update fields")
        equal(change["before"], previous[side]["buffers"]["after"],
              "Reuse update does not start at the previous actual postimage")
        equal(change["after"], record[side]["buffers"]["before"],
              "Next actual call does not start at the recorded update postimage")
        before, after = change["before"], change["after"]
        require(set(before) == set(after), "Reuse update changed root set")
        if "output" in before:
            equal(before["output"], after["output"],
                  "Same-allocation reuse reset the output or its guards")
        left, right = before["input"], after["input"]
        equal({k: v for k, v in left.items() if k != "bytes_hex"},
              {k: v for k, v in right.items() if k != "bytes_hex"},
              "Reuse update replaced an allocation or changed its geometry")
        old, new = bytes_hex(left["bytes_hex"]), bytes_hex(right["bytes_hex"])
        offset, size = left["root_offset"], left["root_bytes"]
        require(old[:offset] == new[:offset] and old[offset + size:] == new[offset + size:],
                "Reuse update changed input guards")
        require(new[offset:offset + size] == bytes_hex(record["captured_hex"]),
                "Reuse update does not contain the next full captured input")
    equal(next(events, None), {
        "phase": "reuse-input-update", "index": record["index"],
        "event": "observed", "buffers": transition},
        "Separate between-call update event is missing or reordered")

def support_events_from_saved_mapping(row):
    ordered = [row[side]["buffers"]["before"][kind]
               for side in ("hia", "linux") for kind in ("input", "output")
               if kind in row[side]["buffers"]["before"]]
    result = []
    for value in ordered:
        address = value["mapping_address"]
        result.extend([
            {"entry": "mmap", "arguments": [0, 12288, 3, 34, -1, 0], "result": address},
            {"entry": "mprotect", "arguments": [address, 4096, 0], "result": 0},
            {"entry": "mprotect", "arguments": [address + 8192, 4096, 0], "result": 0}])
    for side in ("hia", "linux"):
        for kind in ("input", "output"):
            if kind in row[side]["buffers"]["before"]:
                value = row[side]["buffers"]["before"][kind]
                result.append({"entry": "mprotect",
                    "arguments": [value["observed_page_address"], 4096, value["protection_during_target"]],
                    "result": 0})
        for kind in ("input", "output"):
            if kind in row[side]["buffers"]["before"]:
                value = row[side]["buffers"]["before"][kind]
                result.append({"entry": "mprotect",
                    "arguments": [value["observed_page_address"], 4096, 3], "result": 0})
    for value in reversed(ordered):
        result.append({"entry": "munmap",
            "arguments": [value["mapping_address"], value["mapping_bytes"]], "result": 0})
    return result

def bind_protected_records(collection,native):
    records=native["protected"]["records"]
    require(len(records)==37,"Incomplete protected-child set")
    count=entries=mappings=shape_refusals=nul_refusals=0;pids=set()
    for index,item in enumerate(records):
        require(item["index"]==index,"Protected schedule order differs")
        directory=collection.work/"native-r1/protected"/("%02d"%index)
        require(Path(item["child"]["path"])==directory/"child.json" and
                Path(item["process"]["path"])==directory/"process.json","Wrong protected directory")
        child=strict(collection.add(item["child"]["path"],item["child"]))
        process=strict(collection.add(item["process"]["path"],item["process"]))
        require({p.name for p in directory.iterdir()}=={
          "child.json","process.json","child.stdout","child.stderr","call-events.jsonl.gz",
          "inherited-hia.before.text","inherited-hia.after.text",
          "inherited-linux.before.text","inherited-linux.after.text"},"Nine-file child inventory differs")
        require(process["exit_code"]==process["wait_status"]==0 and process["timed_out"] is False and
                process["timeout_seconds"]==20 and type(process["pid"]) is int and
                process["pid"]>0 and process["pid"] not in pids,"Original child did not exit normally")
        pids.add(process["pid"])
        for channel in ("stdout","stderr"):
            require(Path(process[channel]["path"])==directory/("child."+channel),"Wrong child stream")
            require(collection.add(process[channel]["path"],process[channel])==b"","Child stream is not empty")
        require(child["status"]=="PASS" and child["index"]==index,"Incomplete protected observation")
        equal(child["spec"],item["spec"],"Parent/child specification differs")
        spec=child["spec"];captured=bytes_hex(spec["captured_hex"]);initial=bytes_hex(spec["initial_output_hex"])
        for key in ("declared_input_length","declared_output_length","want_value"):
            exact_u64(spec[key],key)
        for key in ("raw_abi_no_access_negative","missing_NUL_output_no_access_negative"):
            require(type(spec[key]) is bool,"Incorrect negative-category flag")
        shape=(1<=spec["declared_input_length"]<=4096 and spec["declared_output_length"]==16 and
               (spec["export"]==MEMPARSE or spec["want_value"] in (0,1)))
        missing=shape and b"\0" not in captured
        require(spec["raw_abi_no_access_negative"] is (not shape) and
                spec["missing_NUL_output_no_access_negative"] is missing,
                "Raw shape/flag and missing-NUL categories are conflated")
        if shape:
            require(spec["declared_input_length"]==len(captured) and
                    spec["declared_output_length"]==len(initial),"Nominally accepted views are not resident")
        row=dict(spec,index=index,hia=child["hia"],linux=child["linux"],model=child["model"])
        allocations,original_entries=observed_record(row,index,protected=True)
        for side in ("hia","linux"):
            target=child[side];roots=target["buffers"]["before"]
            args=[roots["input"]["root_address"],spec["declared_input_length"]]
            if spec["export"]==GET_OPTION:args.append(spec["want_value"])
            args.extend((roots["output"]["root_address"],spec["declared_output_length"]))
            equal(target["arguments"],args,"Protected full physical arguments differ")
            for kind,value in roots.items():
                protection=(0 if not shape or (missing and kind=="output") else 1 if kind=="input" else 3)
                require(value["protection_during_target"]==protection,"Saved page protection differs")
        equal(child["support_events"],support_events_from_saved_mapping(child),
              "Original ordinary mmap/mprotect/munmap event sequence differs")
        equal(child["phase_counts"],{"protected-HIA":1,"protected-wrapper":1,"protected-getter":1},
              "Protected entry counts differ")
        scope=child["scope"]
        require(scope["inherited_ordinary_libraries"] is True and
                scope["new_target_library_loads"]==scope["guest_calls"]==0 and
                scope["physical_memory_operations"] is False and
                scope["system_mapping_handle"]=="ctypes.CDLL(None)" and
                scope["accessible_page_bytes_fully_observed"] is True and
                scope["raw_abi_negative"] is ((not shape) or missing),"Protected scope differs")
        for name in ("loaded_subject","loaded_linux"):
            verify_loaded(collection,child[name])
            equal(child[name]["library"],native[name]["library"],"Child inherited another library")
        events=iter(json_lines(collection,child["events"]))
        triplet_events(events,"protected",index,row,protected=True)
        require(next(events,None) is None,"Trailing protected event")
        collection.walk_absolute(str(directory.relative_to(collection.work))+"/child.json",child)
        collection.walk_absolute(str(directory.relative_to(collection.work))+"/process.json",process)
        count+=1;mappings+=allocations;entries+=original_entries
        shape_refusals+=int(not shape);nul_refusals+=int(missing)
    result={"calls":count,"child_processes":len(pids),"actual_allocations":mappings,
      "original_entries":entries,"admitted_owned_calls":count-shape_refusals-nul_refusals,
      "raw_abi_shape_flag_no_access_calls":shape_refusals,
      "raw_abi_missing_NUL_no_output_access_calls":nul_refusals,"warning_requests":0,
      "new_target_library_loads":0,"accessible_page_bytes_recorded_before":mappings*4096,
      "accessible_page_bytes_recorded_after":mappings*4096,"inaccessible_guard_bytes_claimed":0}
    equal(result,native["protected_summary"],"Protected report summary differs")
    equal(result,native["protected"]["summary"],"Protected nested summary differs")
    require((count,mappings,entries,shape_refusals,nul_refusals)==(37,148,13,20,4),
            "Protected observed counts differ")
    return result

def bind_native_journals(collection,native):
    source=pinned(collection.work,"source-eval-r1/report.json",PRIMARY_PINS)
    source_records=iter(json_lines(collection,source["journal"]))
    source_events=iter(json_lines(collection,source["events"]))
    def source_association(record,index,incorrect=None):
        old=next(source_records,None)
        require(old is not None and old["index"]==index and
                old["kind"]==("incorrect_source" if incorrect else "ordinary_source"),
                "Original source-call association/order differs")
        fields=CASE_FIELDS+(("variant",) if incorrect else ())
        equal({k:record[k] for k in fields},{k:old["case"][k] for k in fields},
              "Actual native inputs differ from the pinned independent source catalog")
        equal(record["model"],old["independent_expected"],"Independent expected result changed")
        observed=old["observed_source"];case=old["case"]
        expected_result=case["wrong_return_code"] if incorrect else record["model"]["return_code"]
        expected_output=case["wrong_output_hex"] if incorrect else record["model"]["output_hex"]
        require(observed["return_code"]==expected_result and
                observed["output_after_hex"]==expected_output and
                observed["captured_after_hex"]==record["captured_hex"],
                "Original typed-source result changed")
        attempt=next(source_events,None);returned=next(source_events,None)
        require(isinstance(attempt,dict) and isinstance(returned,dict),"Missing typed-source events")
        require(attempt["stage"]=="source_attempt" and returned["stage"]=="source_return" and
                attempt["index"]==returned["index"]==index and
                attempt["kind"]==returned["kind"]==old["kind"],"Typed-source event order differs")
        equal(attempt["case"],case,"Typed-source attempt input differs")
        for key in ("return_code","captured_after_hex","output_after_hex"):
            require(returned[key]==observed[key],"Typed-source return event differs")
        return old
    events=iter(json_lines(collection,native["call_events"]))
    counts=collections.Counter();by_export=collections.Counter();classifications=collections.Counter()
    families=collections.Counter();returns=collections.Counter();alignments=collections.Counter()
    entry_total=allocation_total=ordinary_entries=ordinary_changed=0
    ids=set();tuples=set();geometry=[];reuse=[]
    reuse_order=((0,0),(0,1),(0,2),(1,0),(1,1),(1,2),(2,0),(2,1),(2,2),(2,3))
    for phase,expected_count,reference in (
       ("ordinary",6381,native["journal"]),("geometry",96,native["owned_memory"]["geometry"]),
       ("reuse",10,native["owned_memory"]["reuse"])):
        previous=None
        for index,record in enumerate(json_lines(collection,reference)):
            counts[phase]+=1
            if phase=="reuse":
                require((record["sequence"],record["step"])==reuse_order[index],"Reuse schedule differs")
                if record["step"]==0:
                    require(record["transition"] is None,"Unexpected initial reuse transition")
                    previous=None
                else:
                    require(previous is not None and previous["export"]==record["export"],
                            "Reuse lost the preceding allocation")
                    verify_reuse_update(record,previous,events)
                reuse.append(record)
            elif phase=="geometry":geometry.append(record)
            allocations,entries=observed_record(record,index)
            triplet_events(events,phase,index,record);entry_total+=entries
            if phase!="reuse" or record["step"]==0:allocation_total+=allocations
            if phase=="ordinary":
                source_association(record,index)
                require(record["id"] not in ids,"Duplicate ordinary id");ids.add(record["id"])
                key=tuple(record[k] for k in ("export","captured_hex","want_value","initial_output_hex"))
                require(key not in tuples,"Duplicate complete ordinary input");tuples.add(key)
                by_export[record["export"]]+=1;classifications[record["classification"]]+=1
                families[record["family"]]+=1;returns[str(record["hia"]["result"])]+=1
                roots=record["hia"]["buffers"]["before"]
                alignments[record["export"]+"/"+str(roots["input"]["alignment"])+"/"+
                           str(roots["output"]["alignment"])]+=1
                ordinary_entries+=entries;ordinary_changed+=int(record["hia"]["output_hex"]!=record["initial_output_hex"])
            previous=record
        require(counts[phase]==expected_count,"Incomplete saved "+phase+" journal")
    wrong=source["wrong_source_observations"]
    require(len(wrong)==len(native["controls"])==3,"Incomplete incorrect cases")
    for index,control in enumerate(native["controls"]):
        record=strict(collection.add(control["observation"]["path"],control["observation"]))
        case=wrong[index]["case"]
        require(record["variant"]==control["variant"]==list(VARIANT_SOURCES)[index+1],
                "Incorrect implementation order differs")
        equal(source_association(record,6381+index,incorrect=case),wrong[index],
              "Original incorrect source witness/report differs")
        allocations,entries=observed_record(record,index,incorrect=case)
        triplet_events(events,"incorrect",index,record)
        entry_total+=entries;allocation_total+=allocations;counts["incorrect"]+=1
    require(next(events,None) is None and next(source_records,None) is None and
            next(source_events,None) is None,"Trailing native/source event or observation")
    ordinary={"calls":6381,"admitted_calls":ordinary_entries,"refused_shape_flag_or_NUL":6381-ordinary_entries,
      "returns":dict(returns),"families":dict(families),"by_export":dict(by_export),
      "classifications":dict(classifications),"original_entries":ordinary_entries,"warning_requests":0,
      "changed_output_roots":ordinary_changed,"observed_alignments":dict(alignments),
      "independent_guarded_allocations":6381*4}
    equal(ordinary,native["ordinary_summary"],"Complete ordinary summary differs")
    for export in EXPORTS:
        pairs=[k[len(export)+1:].split("/") for k in alignments if k.startswith(export+"/")]
        require({int(p[0]) for p in pairs}=={int(p[1]) for p in pairs}==set(range(8)),
                "Actual ordinary alignments are incomplete")
    for name,rows in (("geometry",geometry),("reuse",reuse)):
        summary={"calls":len(rows),"by_export":dict(collections.Counter(r["export"] for r in rows)),
          "original_entries":sum(r["linux"]["original_entries"] for r in rows),"warning_requests":0,
          "allocation_observations":4*len(rows)}
        equal(summary,native["owned_memory"][name+"_summary"],"Saved owned-memory summary differs")
    owned={"calls":106,"geometry_calls":96,"reuse_calls":10,"original_entries":72,
           "warning_requests":0,"actual_allocations":396,"between_call_update_events":7}
    equal(owned,native["owned_memory_summary"],"Owned-memory aggregate differs")
    protected=bind_protected_records(collection,native)
    counts["protected"]=protected["calls"];entry_total+=protected["original_entries"]
    allocation_total+=protected["actual_allocations"]
    equal(dict(counts),{"ordinary":6381,"geometry":96,"reuse":10,"incorrect":3,"protected":37},
          "Complete observed call phases differ")
    require(entry_total==6132 and allocation_total==26080,"Actual entry/allocation counts differ")
    return {"saved_journal_calls_checked":6527,"saved_actual_attempt_return_records":39162,
      "saved_main_event_lines":38947,"saved_protected_event_lines":222,
      "saved_between_call_input_updates":7,"same_allocation_sequences":3,"same_allocation_calls":10,
      "protected":protected,"saved_original_entries":entry_total,
      "independent_allocation_occurrences":allocation_total,"source_native_case_associations":6384,
      "source_event_records_checked":12768,"original_replay_or_oracle_reexecuted":False,
      "scope":"Complete recorded root/guard bytes and event associations; no new oracle, decoder, HIA, C, library, mapping, child or guest execution."}

def verify_artifact_inventory(collection, directory, rows):
    observed = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "Symlink in original artifact tree")
        if path.is_file() and path != directory / "report.json":
            name = str(path.relative_to(directory))
            observed[name] = {
                key: identity(path)[key] for key in ("path", "bytes", "sha256")}
    equal(observed, rows, "Complete original artifact inventory differs")
    for row in rows.values():
        collection.add(row["path"], row)

def bind_builds(collection, native):
    ordered = [("correct", native["build_report"])] + [
        (row["variant"], row["build"]) for row in native["controls"]]
    require([name for name, _ in ordered] == list(VARIANT_SOURCES),
            "Correct/incorrect build ordering differs")
    builds = []
    for variant, record in ordered:
        build = strict(collection.add(record["path"], record))
        require(build["schema"] == "heptakernel.hia-primitives-native.v1" and
                build["status"] == "COMPILED" and
                build["subject_compiler_invocations"] == 2 and
                build["gate_compiler_invocations"] == 1 and
                build["subject_calls"] == build["subject_library_loads"] ==
                build["guest_executions"] == 0 and build["full_linux_acceptance"] == "HOLD",
                "Saved static build status or scope differs")
        equal(build["exports"], EXPORTS, "Saved static physical ABI differs")
        require(build["source"]["sha256"] == VARIANT_SOURCES[variant],
                "Saved variant source differs")
        expected_stack={MEMPARSE:{"body_bytes":4344,"required_stack_bytes":17152},
                        GET_OPTION:{"body_bytes":5000,"required_stack_bytes":19120}}
        equal(build["stack"], expected_stack, "Saved static stack record differs")
        for row in build["stack"].values():
            require(3 * (row["body_bytes"] + 8) + 4096 ==
                    row["required_stack_bytes"] <= 65536, "Original stack policy changed")
        require(build["prelink"]["code"] == 0 and build["prelink"]["seals"] == 15 and
                build["prelink"]["receipt"]["undefined_symbols"] == [] and
                build["prelink"]["receipt"]["loaded_complete_text_unchanged"] is True,
                "Saved original admission receipt differs")
        directory = Path(build["output"])
        require(directory == Path(record["path"]).parent,
                "Build output and pinned report disagree")
        verify_artifact_inventory(collection, directory, build["artifacts"])
        collection.walk_absolute(str(Path(record["path"]).relative_to(collection.work)), build)
        source = collection.add(build["source"]["path"], build["source"])
        require(raw_regular(directory / "objects/subject.hepta") == source,
                "Exact compiler source snapshot differs")
        obj = collection.add(build["object"]["path"], build["object"])
        require(obj == raw_regular(directory / "objects/subject.compile-0.stdout") ==
                raw_regular(directory / "objects/subject.compile-1.stdout"),
                "Two retained subject compiles differ")
        for name in ("objects/subject.compile-0.stderr", "objects/subject.compile-1.stderr",
                     "admission/gate.stderr", "link.stdout", "link.stderr"):
            require(raw_regular(directory / name) == b"", "Saved build stream is not empty")
        require(raw_regular(directory / "admission/gate.stdout") ==
                raw_regular(directory / "admission/gate.o"), "Saved gate compiler stream differs")
        require(elf_text(collection.add(build["library"]["path"], build["library"]))[1] ==
                elf_text(obj)[1], "Complete object/library text differs")
        require(len(elf_text(obj)[1]) == build["text_bytes"] and build["metadata_bytes"] == 672,
                "Saved text/metadata size differs")
        if variant == "correct":
            require(build["text_bytes"] == 16292 and len(obj) == 17768 and
                    build["library"]["bytes"] == 26200, "Correct object/library size differs")
        builds.append({
            "variant": variant, "report": record, "source": build["source"],
            "object": build["object"], "library": build["library"],
            "stack": build["stack"], "exports": build["exports"],
            "subject_compiler_invocations": 2, "gate_compiler_invocations": 1})
    return builds

def elf_dynamic_symbols(raw):
    elf_text(raw)
    shoff=struct.unpack_from("<Q",raw,40)[0]
    entsize,count,strings=struct.unpack_from("<HHH",raw,58)
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+i*entsize) for i in range(count)]
    names_row=sections[strings];names=raw[names_row[4]:names_row[4]+names_row[5]]
    data={}
    for row in sections:
        end=names.find(b"\0",row[0]);require(end>=row[0],"Invalid ELF section name")
        name=names[row[0]:end].decode("ascii")
        if name in (".dynsym",".dynstr"):
            require(row[4]+row[5]<=len(raw) and name not in data,"Truncated/duplicate dynamic section")
            data[name]=raw[row[4]:row[4]+row[5]]
    require(set(data)=={".dynsym",".dynstr"} and len(data[".dynsym"])%24==0,
            "Missing complete ordinary dynamic table")
    exports=[];undefined=[];strings=data[".dynstr"]
    for at in range(0,len(data[".dynsym"]),24):
        name,info,visibility,section,value,size=struct.unpack_from("<IBBHQQ",data[".dynsym"],at)
        require(name<len(strings),"Dynamic symbol name outside string table")
        end=strings.find(b"\0",name);require(end>=name,"Missing symbol terminator")
        text=strings[name:end].decode("ascii")
        if info>>4 in (1,2):
            if section and visibility in (0,3):exports.append(text)
            if not section and text:undefined.append(text)
    return {"exports":sorted(exports),"undefined":undefined}

def bind_C_reference(collection,native):
    reference=native["linux_reference"]
    require(reference["status"]=="PASS" and reference["exit_code"]==0 and
            reference["upstream_commit"]==LINUX_COMMIT and
            reference["loaded_text_bound_to_elf"] is True,"Original C build receipt differs")
    lock_path=collection.repo/"compatibility/native-linux-cmdline-scalar-v1-host-reference-lock.json"
    host=strict(collection.add(lock_path))
    require(host["reference_revision"]==2 and host["required_actual_C_dependency_files"]==25 and
            host["whole_vsprintf_translation_unit_compiled"] is False,"Reference stage/scope differs")
    files=reference["files"];manifest=reference["dependency_manifest"]
    require(len(files)==len(manifest["inputs"])==manifest["resolved_count"]==25,
            "Actual C compile input count differs")
    equal(manifest["inputs"],files,"Actual depfile/captured C layout differs")
    require(set(files)==set(host["compile_input_layout"]),"Frozen and actual C input paths differ")
    require(len(manifest["raw_tokens"])==25 and sorted(manifest["relative_inputs"])==sorted(files),
            "Actual depfile token count differs")
    directory=collection.work/"native-r1/linux-reference"
    require(Path(reference["output"])==directory,"Wrong actual C output directory")
    for name,row in files.items():
        require(row["path"]==str(directory/relative_name(name)),"Wrong copied C path")
        local=host["compile_input_layout"][name]
        original=collection.add(collection.repo/relative_name(local["local_path"]),local)
        require(collection.add(row["path"],row)==original,"Original C copied bytes differ")
    dep=collection.add(reference["dependency_file"]["path"],reference["dependency_file"])
    tokens=dep.decode("utf-8").replace("\\\n"," ").split()
    require(tokens and tokens[0]=="heptakernel-cmdline-scalar-reference:","Wrong actual -MD target")
    equal(tokens[1:],manifest["raw_tokens"],"Raw original -MD tokens differ")
    resolved=sorted(str(Path(token).resolve()) for token in tokens[1:])
    equal(resolved,manifest["resolved_paths"],"Actual C resolved dependency set differs")
    require(all(Path(path).is_relative_to(directory) for path in resolved),"C depfile escaped output")
    expected_argv=[reference["compiler"]["path"]]+host["required_compile_flags"]+[
        part.format(output=str(directory)) for part in host["compile_recipe_suffix"]]
    equal(reference["argv"],expected_argv,"Original complete C argv differs")
    equal(reference["environment"],{"LC_ALL":"C","PATH":"/usr/bin:/bin"},"C environment differs")
    require(all(flag in reference["argv"] for flag in (
        "-funsigned-char","-nostdinc","-nostdlib","-fvisibility=hidden","-Wl,--no-undefined",
        "-ffunction-sections","-fdata-sections","-Wl,--gc-sections","-MD")),
        "C environment/linkage gate flag is absent")
    for channel in ("stdout","stderr"):
        require(collection.add(reference[channel]["path"],reference[channel])==b"","C compiler stream changed")
    library=collection.add(reference["library"]["path"],reference["library"])
    require(collection.add(reference["loaded_text"]["path"],reference["loaded_text"])==
            elf_text(library)[1],"Saved C loaded text differs from complete ELF")
    symbols=elf_dynamic_symbols(library)
    equal(symbols["exports"],sorted([*ORACLE_MAP.values(),GETTER]),"Unexpected C dynamic export")
    equal(symbols["undefined"],[],"C reference has an undefined import")
    region_rows=[]
    require(len(host["compiled_regions"])==2,"Wrong exact vsprintf region count")
    for region in host["compiled_regions"]:
        original=collection.add(collection.repo/relative_name(region["source_local_path"]))
        require(len(original)==region["source_bytes"] and sha(original)==region["source_sha256"] and
                git(original)==region["source_git_blob"],"Complete vsprintf original changed")
        part=collection.add(collection.repo/relative_name(region["local_path"]))
        start,size=region["byte_offset"],region["bytes"]
        require(type(start) is int and type(size) is int and 0<=start<start+size<=len(original) and
                original[start:start+size]==part and sha(part)==region["sha256"] and
                git(part)==region["region_git_blob"],"Exact compiled original byte region differs")
        region_rows.append(region)
    require([r["function"] for r in region_rows]==["simple_strntoull","simple_strtoull"],
            "Wrong original function-region order")
    equal(host["compiled_originals"],["lib/cmdline.c","lib/ctype.c","lib/kstrtox.c"],
          "Whole original C include set differs")
    require(host["reference_output_observation"]["wanted_int_copied_back_for_every_admitted_call_including_empty"]
            is True and host["reference_output_observation"][
            "empty_preservation_is_observed_not_enforced_by_copyback_filter"] is True,
            "Original empty wanted-int observation was filtered")
    collection.walk_absolute("native-r1/linux-reference/report.json",reference)
    return {"actual_depfile":reference["dependency_file"],"actual_input_files":25,"copied_files":files,
      "original_host_lock":identity(lock_path),"dynamic_exports":symbols["exports"],"undefined_imports":[],
      "recorded_C_compiler_invocations":1,"new_C_compiler_invocations_in_retainer":0,
      "whole_original_C_includes":host["compiled_originals"],"compiled_original_regions":region_rows,
      "whole_vsprintf_translation_unit_compiled":False,"complete_vsprintf_original_retained":True}

def bind_replays(collection,native,reports,builds):
    expected_counts={
      "saved_ordinary_calls":6381,"saved_geometry_calls":96,"saved_reuse_calls":10,"saved_protected_calls":37,
      "saved_incorrect_calls":3,"saved_total_hia_calls":6527,"saved_linux_wrapper_calls":6527,
      "saved_linux_getter_calls":6527,"saved_original_algorithm_entries":6132,"saved_warning_requests":0,
      "saved_actual_native_entry_calls":19581,"saved_actual_call_events":39162,
      "saved_between_call_update_events":7,"saved_independent_guarded_allocations":26080,
      "static_builds_recomputed":4,"static_export_paths_recomputed":8,"original_C_dependency_files":25,
      "malformed_record_rejections":180,"new_subject_calls":0,"new_linux_wrapper_calls":0,
      "new_linux_getter_calls":0,"new_compiler_calls":0,"new_library_loads":0,
      "new_target_child_processes":0}
    results=[]
    for name in REPLAY_REPORTS:
        replay=reports[name]
        require(replay["schema"]=="heptakernel.linux-cmdline-scalar-replay.v1" and
                replay["status"]=="PASS","Original public replay did not pass")
        equal(replay["input"],{k:identity(collection.work/NATIVE_REPORT)[k]
                              for k in ("path","bytes","sha256")},"Replay native-report binding differs")
        for key,value in expected_counts.items():
            require(type(replay[key]) is int and replay[key]==value,"Replay count differs: "+key)
        require("new_child_processes" not in replay,"Target/static child scopes were conflated")
        equal(replay["saved_by_export"],native["ordinary_summary"]["by_export"],"Replay export summary differs")
        equal(replay["saved_classifications"],native["ordinary_summary"]["classifications"],
              "Replay classification summary differs")
        require(len(replay["read_inputs"])==666,"Complete replay observed-file set differs")
        for key,row in replay["read_inputs"].items():
            require(row["path"]==key,"Replay observed path alias differs");collection.add(key,row)
        equal(replay["scope"],native["scope"],"Replay changed observed scope")
        require((replay["replay_driver"]["bytes"],replay["replay_driver"]["sha256"])==CURRENT_READER_PIN,
                "Native/replay reader identity differs")
        equal(replay["replay_driver"],native["inputs"]["tests/replay_linux_cmdline_scalar_v1.py"],
              "Native inputs did not pin the actual public reader")
        equal(replay["verifier"],native["inputs"]["tests/test_linux_cmdline_scalar_v1_native.py"],
              "Native inputs did not pin the actual verifier")
        controls=strict(collection.add(replay["malformed_controls"]["path"],replay["malformed_controls"]))
        require(isinstance(controls,list) and len(controls)==180 and
                len({r["label"] for r in controls})==180 and
                all(r["rejected"] is True and isinstance(r["error"],str) and r["error"] and
                    "malformed_record" in r for r in controls),"Malformed-record refusal evidence differs")
        guard=replay["execution_guard"]
        equal(guard["blocked_execution_probes"],[
          "target-library","subprocess-target","direct-spawn-target","wrong-decoder-options"],
          "Saved execution-refusal probes differ")
        equal(guard["decoder_processes"],guard["decoder_posix_spawns"],
              "Static decoder request/spawn observations differ")
        require(len(guard["decoder_inputs"])==len(guard["decoder_processes"])==4,
                "Static decoder count differs")
        for index,build in enumerate(builds):
            address,text=elf_text(collection.add(build["library"]["path"],build["library"]))
            equal(guard["decoder_inputs"][index],{"address":address,"bytes":len(text),"sha256":sha(text)},
                  "Static decoder did not use complete retained text")
            argv=guard["decoder_processes"][index]
            expected=[replay["decoder"]["path"],"-D","-z","-w","-b","binary","-m","i386:x86-64",
                      "-M","intel","--insn-width=16","--adjust-vma="+str(address)]
            require(argv[:-1]==expected and type(argv[-1]) is str and
                    argv[-1].startswith(str(collection.work.parent/"tmp")+"/hepta-boot-stack-") and
                    argv[-1].endswith("/text.bin"),"Static decoder argv differs")
        results.append({"report":identity(collection.work/name),"malformed_records":replay["malformed_controls"],
          "read_inputs":666,"malformed_rejections":180,"static_decoder_processes":4,
          "static_builds":4,"static_export_paths":8,"blocked_execution_probes":4,
          "new_HIA_C_getter_compiler_library_calls_in_original_replay":0,
          "new_target_child_processes_in_original_replay":0,"replay_reexecuted_by_retainer":False})
    return results

def bind_source_history(collection,reports,native):
    workspace=reports["workspace-r1.json"]
    require(workspace["workspace_kind"]=="independent-fixed-input-snapshot" and
            workspace["fixed_baseline_commit"]==BASE_COMMIT and workspace["git_checkout"] is False and
            len(workspace["fixed_inputs"])==50 and len(workspace["originals"])==17 and
            workspace["compiler_calls"]==workspace["native_calls"]==0,"Fixed source snapshot differs")
    for row in workspace["fixed_inputs"]:
        require(row["commit"]==BASE_COMMIT and row["repository"]=="TrillionniumFoundation/HeptaKernel",
                "Fixed baseline origin differs")
        raw=collection.add(collection.repo/relative_name(row["path"]),row)
        require(raw==collection.add(row["copied"]["path"],row["copied"]),"Fixed baseline copy differs")
    publication=reports["source-publication-candidate-readback-r1.json"]
    require(publication["status"]=="PASS" and publication["commit"]==SOURCE_COMMIT and
            publication["files_count"]==26 and publication["total_bytes"]==447379 and
            publication["all_remote_bytes_equal_local"] is True and
            publication["new_compiler_calls"]==publication["new_native_calls"]==0,
            "Original SOURCE_ONLY publication differs")
    source_names=[];published=[]
    for row in publication["files"]:
        name=relative_name(row["path"]);path=collection.repo/name
        collection.add(path,row)
        require(row["all_remote_bytes_equal_local"] is True,"Incomplete source commit readback")
        source_names.append(name);published.append({"repository_path":name,**identity(path)})
    require(len(set(source_names))==26,"Repeated SOURCE_ONLY path")
    host=strict(collection.add(collection.repo/"compatibility/native-linux-cmdline-scalar-v1-host-reference-lock.json"))
    additions=[host["host_wrapper"]["local_path"],host["documentation"]["local_path"],
      "compatibility/native-linux-cmdline-scalar-v1-host-reference-lock.json",
      *(r["local_path"] for r in host["host_shims"].values()),*NATIVE_SOURCE_FILES]
    require(len(additions)==23 and len(set(additions))==23,"Reference/native source set differs")
    source_names=sorted(set(source_names)|set(additions));require(len(source_names)==49,"Final module set differs")
    old_path=collection.work/"harness-source-r1/repo/tests/test_linux_cmdline_scalar_v1_native.py"
    old=collection.add(old_path);new=collection.add(collection.repo/NATIVE_SOURCE_FILES[0])
    require((len(old),sha(old))==OLD_HARNESS_PIN and (len(new),sha(new))==CURRENT_HARNESS_PIN and
            old.count(b"new_child_processes=0")==1 and
            old.replace(b"new_child_processes=0",b"new_target_child_processes=0")==new,
            "Pre-native main harness change was not the exact one-field scope correction")
    for name in NATIVE_SOURCE_FILES[1:]:
        require(collection.add(collection.work/"harness-source-r1/repo"/name)==
                collection.add(collection.repo/name),"Another pre-native harness file changed")
    previous_wrapper=collection.add(collection.work/"host-reference-r1/repo"/host["host_wrapper"]["local_path"])
    current_wrapper=collection.add(collection.repo/host["host_wrapper"]["local_path"])
    require(previous_wrapper.count(b"want_value && nul != 0")==1 and
            previous_wrapper.replace(b"want_value && nul != 0",b"want_value")==current_wrapper,
            "The exact original-C output observation correction differs")
    source=reports["source-eval-r1/report.json"]
    require(source["status"]=="PASS_SOURCE_ONLY" and source["ordinary_source_calls"]==6381 and
            source["incorrect_source_calls"]==3 and source["source_call_count"]==6384 and
            source["event_count"]==12768,"Typed-source observation count differs")
    for key in ("compiler_calls","native_calls","original_C_calls","subject_library_loads","guest_calls"):
        require(source["scope"][key]==0,"Typed-source interpretation was relabeled native")
    synthetic=reports["harness-synthetic-preflight-r1.json"]
    require(synthetic["status"]=="PASS_PURE_SYNTHETIC_PREFLIGHT" and
            synthetic["scope"]=="PURE_SYNTHETIC_READER_PREFLIGHT" and
            synthetic["ordinary_records"]==6381 and synthetic["geometry_records"]==96 and
            synthetic["reuse_records"]==10 and synthetic["protected_specification_records"]==37 and
            synthetic["incorrect_records"]==3 and synthetic["rejection_controls"]==180 and
            synthetic["actual_native_evidence_created"] is False,"Synthetic unit preflight was relabeled")
    for key in ("compiler_calls","native_calls","original_C_calls","target_library_loads","child_processes"):
        require(synthetic[key]==0,"Synthetic fixtures claimed actual execution")
    borrowed=reports["harness-synthetic-preflight-r1/borrowed-parser-data/manifest.json"]
    require(borrowed["status"]=="PASS_DATA_RETENTION_ONLY" and
            borrowed["ordinary_cmdline_qualification_claimed"] is False and
            len(borrowed["files"])==2,"Borrowed raw ELF scope differs")
    for row in borrowed["files"]:
        raw=collection.add(row["retained"]["path"],row["retained"])
        match_identity(raw,row["original"],"Borrowed synthetic parser-data bytes")
    docs=[identity(collection.work/"source-docs-r1"/DOCUMENTATION),
          identity(collection.repo/DOCUMENTATION),identity(ROOT/DOCUMENTATION)]
    require([r["bytes"] for r in docs]==[11301,12913,20921] and
            len({r["sha256"] for r in docs})==3,"Distinct documentation stages were conflated")
    require(DOCUMENTATION not in native["inputs"] and
            "docs/native-linux-cmdline-scalar-v1-host-reference.md" in native["inputs"],
            "Main prose/host-contract runtime distinction differs")
    return {"original_snapshot":identity(collection.work/"workspace-r1.json"),"complete_git_clone":False,
      "fixed_baseline_inputs":50,"complete_Linux_originals":17,"source_only_commit":SOURCE_COMMIT,
      "source_only_tree":SOURCE_TREE,"source_only_files":published,
      "original_source_publication_report":identity(collection.work/"source-publication-candidate-readback-r1.json"),
      "main_prose_not_in_runtime_97_inputs":True,"documentation_stages":docs,
      "pre_native_main_harness_scope_change":{"old":identity(old_path),"new":identity(collection.repo/NATIVE_SOURCE_FILES[0]),
        "only_change":"new_child_processes=0 -> new_target_child_processes=0"},
      "C_reference_observation_revision":2,"reader_changed_after_native_qualification":False,
      "typed_source_report":identity(collection.work/"source-eval-r1/report.json"),
      "typed_source_calls":6384,"typed_source_calls_are_not_native_calls":True,
      "synthetic_reader_preflight":identity(collection.work/"harness-synthetic-preflight-r1.json"),
      "synthetic_records_are_not_native_evidence":True,"borrowed_ELF_scope":"raw parser data only",
      "native_evidence_publication_commit":None,"source_names":source_names}

def qualification(collection,reports):
    native=reports[NATIVE_REPORT]
    require(native["schema"]=="heptakernel.linux-cmdline-scalar-native.v1" and native["status"]=="PASS" and
            native["correct_build_reused"] is True and native["output"]==str(collection.work/"native-r1"),
            "Original native report/status differs")
    for key,value in EXPECTED_NATIVE_COUNTS.items():
        require(type(native[key]) is int and native[key]==value,"Original native count differs: "+key)
    equal(native["phase_counts"],EXPECTED_PHASES,"Original phase counts differ")
    equal(native["phase_counts_observed"],EXPECTED_PHASES,"Actual phase observations differ")
    require(len(native["inputs"])==97 and len(native["artifacts"])==539,"Original closure counts differ")
    for name,row in native["inputs"].items():
        path=collection.repo/relative_name(name);require(row["path"]==str(path),"Native source path differs")
        require(collection.add(path,row)==collection.add(collection.work/"native-r1/source-inputs"/name),
                "Frozen native source snapshot differs")
    verify_artifact_inventory(collection,collection.work/"native-r1",native["artifacts"])
    scope=native["scope"]
    for key,value in {
      "default_runtime_adopted":False,"guest_calls":0,"physical_memory_operations":False,
      "full_linux_acceptance":"HOLD","warning_request_counter_present":False,
      "warning_upper_word_observed":True,"intermediate_memory_writes_observed":False,
      "accepted_view_lengths_fully_resident":True,"counter_thread_safety_claimed":False,
      "input_admitted_length_minimum":1,"input_admitted_length_maximum":4096,
      "output_admitted_length_exact":16,"terminating_NUL_required":True,
      "actual_C_dependency_files":25,"whole_vsprintf_translation_unit_compiled":False,
      "complete_vsprintf_original_retained":True,"original_kernel_tests_executed":False,
      "original_consumer_executed":False,"original_random_generator_calls":0,
      "original_C_empty_int_write_observable":True,
      "original_C_requested_int_unconditionally_written_back":True}.items():
        require(type(scope[key]) is type(value) and scope[key]==value,"Original scope differs: "+key)
    equal(scope["full_u64_want_value"],[0,1],"Flag admission changed")
    history=bind_source_history(collection,reports,native)
    builds=bind_builds(collection,native)
    for row in [native["loaded_subject"],native["loaded_linux"]]+[r["loaded"] for r in native["controls"]]:
        verify_loaded(collection,row)
    reference=bind_C_reference(collection,native)
    records=bind_native_journals(collection,native)
    replays=bind_replays(collection,native,reports,builds)
    return {"original_native_counts":EXPECTED_NATIVE_COUNTS,"record_associations":records,
      "static_builds":builds,"original_subject_compiler_invocations":8,
      "original_gate_compiler_invocations":4,"original_C_compiler_invocations":1,
      "actual_C_reference":reference,"source_history":history,"saved_replays":replays,"scope":scope,
      "new_compiler_calls":0,"new_target_calls":0,"new_C_calls":0,"new_getter_calls":0,
      "new_library_loads":0,"new_mapping_calls":0,"new_target_child_processes":0,
      "new_static_decoder_processes":0,"new_guest_calls":0,
      "original_oracle_or_verifier_reexecuted":False}

def collect_tree(collection, directory, excluded=()):
    require(directory.is_dir() and not directory.is_symlink(),
            "Missing ordinary evidence directory: " + str(directory))
    for path in sorted(directory.rglob("*")):
        if any(path == excluded_path or path.is_relative_to(excluded_path)
               for excluded_path in excluded):
            continue
        require(not path.is_symlink(), "Symlink in full retained evidence tree")
        if path.is_file():
            collection.add(path)

def load_catalogs(work,collection):
    catalogs={name:pinned(work,name,CATALOG_PINS) for name in CATALOG_PINS}
    inventory=catalogs["retainer-preparation-r1/input-inventory.json"]
    require(inventory["files_count"]==len(inventory["files"])==1082 and
            inventory["total_bytes"]==51231803 and len(inventory["profile_files"])==8,
            "Frozen original work/profile inventory differs")
    files={}
    for row in inventory["files"]:
        name=relative_name(row["relative_path"])
        require(name not in files and row["path"]==str(work/name),"Original inventory path differs")
        files[name]=row;collection.add(work/name,row)
    for row in inventory["profile_files"]:collection.add(row["path"],row)
    shapes=catalogs["retainer-preparation-r1/report-shapes-and-bindings-r2.json"]
    process=catalogs["retainer-preparation-r1/process-discovery.json"]
    require(len(shapes["document_names"])==len(set(shapes["document_names"]))==301,
            "Original report-document inventory differs")
    equal(shapes["negative_payload_documents"],[
      "harness-synthetic-preflight-r1/synthetic-malformed-controls.json",
      "producer-replay-r1/malformed-record-controls.json",
      "root-replay-r1/malformed-record-controls.json"],"Negative-record payload set differs")
    require(len(shapes["opaque_data_documents"])==1 and
            shapes["opaque_data_documents"][0]["path"]==
            "harness-synthetic-preflight-r1/borrowed-parser-data/existing-build-report.json",
            "Borrowed parser-data report scope differs")
    reports={name:fixed_json(work,name,files) for name in shapes["document_names"]}
    for pins in (PRIMARY_PINS,PRIMARY_ACQUISITION_PINS):
        for name,(size,digest) in pins.items():
            raw=collection.add(work/name)
            require(len(raw)==size and sha(raw)==digest,"Pinned primary raw record differs: "+name)
    for name in CATALOG_PINS:collection.add(work/name)
    collection.bind_catalog(reports,shapes)
    equal(process["complete_processes"],EXPECTED_JOBS,"Historical complete durable job set differs")
    require(process["unclosed"]==[UNKNOWN_DATA_JOB] and len(process["process_documents"])==17,
            "Historical unresolved data-writer scope differs")
    documents={name:fixed_json(work,name,files) for name in process["process_documents"]}
    terminal=process_bindings(documents,EXPECTED_JOBS)
    require(len(terminal["verified_required_processes"])==26 and
            terminal["launches_without_complete_terminal_in_selected_documents"]==[UNKNOWN_DATA_JOB],
            "Complete/unknown original process sets differ")
    require(UNKNOWN_DATA_JOB not in terminal["observed_complete_terminal_statuses"] and
            UNKNOWN_DATA_JOB not in terminal["verified_required_processes"],
            "Unknown historical data-writer terminal was invented")
    require(all(job in terminal["verified_required_processes"] for job in PRIMARY_JOBS),
            "A primary correct-build/native/replay job is incomplete")
    require(terminal["preserved_prior_nonzero_processes"]=={},
            "Unexpected original process failure in the frozen qualification inventory")
    terminal["explicit_unknown_data_writer"]={
      "job_id":UNKNOWN_DATA_JOB,"status":"UNKNOWN","authoritative_terminal_available":False,
      "role":"Historical public Git-tree data acquisition writer; not a compiler/native job.",
      "original_missing_job_errors_preserved":True,"later_exact_data_recovery_is_a_separate_process":True,
      "success_inferred_from_later_recovery":False}
    terminal["protected_fork_children_are_not_durable_h_jobs"]=37
    return reports,process["process_documents"],terminal

def source_publication_plan(work,qualified,collection):
    names=qualified["source_history"]["source_names"]+[RETAINER_PATH]
    require(len(names)==len(set(names))==50,"Expected 49 module files plus the new retainer")
    rows=[]
    for name in names:
        source=ROOT/name if name in (DOCUMENTATION,RETAINER_PATH) else work/"repo"/name
        raw=collection.add(source);target=ROOT/relative_name(name)
        allowed_path(target,(ROOT,))
        rows.append({"repository_path":name,"source_path":str(source),"publication_path":str(target),
          "bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),"present_before_packaging":target.exists()})
        if target.exists():require(raw_regular(target)==raw,"Existing publication file differs")
    return rows

def process_compact(terminal):
    return {
        job: {"expected_exit_code": row["expected_exit_code"],
              "idempotency_key": row["start"]["job"]["idempotency_key"],
              "streams": {
                  name: {key: row["verified_stream_assembly"][name][key]
                         for key in ("bytes", "sha256", "original_read_count")}
                  for name in ("stdout", "stderr")}}
        for job, row in terminal["verified_required_processes"].items()}

def preflight(work,output):
    global WRITE_ROOT
    work=canonical(str(work));output=canonical(str(output))
    allowed_path(work,(work,));WRITE_ROOT=work
    require(ROOT==work/"publication-r2/repo","Use independent final publication-r2 staging")
    allowed_path(output,(work/"retainer-preparation-r2",))
    require(not output.exists(),"Use a fresh preflight output directory")
    output.mkdir(parents=True,exist_ok=False);allowed_path(output,(WRITE_ROOT,))
    save(output/"retainer-source.py",raw_regular(Path(__file__)))
    failure={"schema":PLAN_SCHEMA,"status":"FAIL_PREFLIGHT","new_target_calls":0,
             "new_compiler_calls":0,"archive_created":False,"publication_copied":False}
    try:
        collection=Collector(work);reports,documents,terminal=load_catalogs(work,collection)
        qualified=qualification(collection,reports)
        source_plan=source_publication_plan(work,qualified,collection)
        collect_tree(collection,work,excluded=(output,))
        for profile in collection.roots[1:]:collect_tree(collection,profile)
        for path,row in collection.files.items():match_identity(raw_regular(Path(path)),row,path)
        for path,row in collection.system.items():match_identity(Path(path).read_bytes(),row,path)
        plan={"schema":PLAN_SCHEMA,"status":"READY_FOR_ROOT_REVIEW",
          "retainer_source":identity(Path(__file__)),"work_root":str(work),"publication_root":str(ROOT),
          "initial_original_file_inventory":identity(work/"retainer-preparation-r1/input-inventory.json"),
          "initial_original_files":1082,"initial_original_bytes":51231803,
          "observed_files":collection.files,"system_prerequisites":collection.system,
          "owned_roots":[str(p) for p in collection.roots],"source_publication_plan":source_plan,
          "source_file_count":50,"artifact_count":8,"planned_publication_file_count":58,
          "qualification":qualified,"explicit_relative_field_bindings":collection.relative,
          "historical_identity_bindings":collection.historical,
          "original_identity_references_checked":4330,"generic_relative_identity_paths_allowed":False,
          "process_documents":{name:identity(work/name) for name in documents},
          "original_durable_processes":process_compact(terminal),"original_complete_durable_processes_count":26,
          "unknown_data_writer":terminal["explicit_unknown_data_writer"],
          "protected_fork_children_are_separate":37,
          "original_raw_JSON_and_u64_bytes_preserved":True,"signed_mmap_fd_minus_one_preserved":True,
          "preflight_scope":"Saved bytes and record associations only; no archive/copy, original oracle/verifier, decoder, compiler, target, library, mapping, child or guest execution.",
          "archive_created":False,"publication_copied":False,"new_target_calls":0,
          "new_compiler_calls":0,"new_static_decoder_processes":0,"new_target_child_processes":0,"git_refs_updated":0}
        path=output/"retention-plan.json";save(path,dumps(plan))
        report={"schema":PLAN_SCHEMA,"status":"PASS_PREFLIGHT","plan":identity(path),
          "retainer_source":identity(Path(__file__)),"original_reports":301,"original_identity_references":4330,
          "explicit_relative_fields":len(collection.relative),"historical_identity_bindings":99,
          "original_complete_durable_processes":26,"unknown_data_writer":UNKNOWN_DATA_JOB,
          "protected_fork_children":37,"observed_logical_files":len(collection.files),
          "observed_logical_bytes":sum(r["bytes"] for r in collection.files.values()),
          "unique_payloads":len(collection.objects),"planned_source_files":50,"planned_artifacts":8,
          "planned_publication_files":58,"original_native_counts":EXPECTED_NATIVE_COUNTS,
          "replay_reports":qualified["saved_replays"],"record_associations":qualified["record_associations"],
          "archive_created":False,"publication_copied":False,"new_compiler_calls":0,"new_HIA_C_getter_calls":0,
          "new_library_mapping_guest_calls":0,"new_target_child_processes":0,
          "new_static_decoder_processes":0,"git_refs_updated":0}
        save(output/"preflight-report.json",dumps(report))
        print(json.dumps({k:v for k,v in report.items() if k not in
             ("replay_reports","record_associations","original_native_counts")},sort_keys=True))
    except BaseException as error:
        failure["error"]=repr(error);save(output/"preflight-failure.json",dumps(failure));raise

def restore_plan_collection(plan):
    work=canonical(plan["work_root"])
    require(plan["schema"]==PLAN_SCHEMA and plan["status"]=="READY_FOR_ROOT_REVIEW",
            "A completed reviewed preflight plan is required")
    require(ROOT==canonical(plan["publication_root"])==work/"publication-r2/repo",
            "Wrong independent publication staging")
    match_identity(raw_regular(Path(__file__)),plan["retainer_source"],"Reviewed retainer source")
    require(plan["source_file_count"]==50 and plan["artifact_count"]==8 and
            plan["planned_publication_file_count"]==58 and plan["archive_created"] is False and
            plan["publication_copied"] is False,"Reviewed publication scope differs")
    collection=Collector(work);equal([str(p) for p in collection.roots],plan["owned_roots"],"Plan roots differ")
    for name,row in plan["observed_files"].items():collection.add(name,row)
    for name,row in plan["system_prerequisites"].items():collection.add(name,row)
    collection.relative=plan["explicit_relative_field_bindings"]
    collection.historical=plan["historical_identity_bindings"]
    require(len(collection.historical)==99 and plan["original_identity_references_checked"]==4330,
            "Fixed historical identity table differs")
    return collection

def readme(summary):
    counts=summary["qualification"]["original_native_counts"]
    archive=summary["archive"]
    return f"""# Ordinary HIA command-line scalar qualification

This package retains the completed `memparse` and `get_option` adapter campaign.
The fixed Linux source commit is `{LINUX_COMMIT}`. The original SOURCE_ONLY
publication is `{SOURCE_COMMIT}`; its 26 files and 447,379 complete bytes remain
retained. The final native documentation is a separately staged revision.

## Actual calls and stored memory

| Observation | Count |
| --- | ---: |
| Ordinary numeric/cursor cases | 6,381 |
| Additional real alignment/geometry calls | 96 |
| Same-allocation calls across three sequences | 10 |
| Protected-boundary fork calls | 37 |
| Correct HIA calls | 6,524 |
| Actual incorrect-implementation witness calls | 3 |
| Total HIA calls | 6,527 |
| Original C wrapper calls | 6,527 |
| Immediately paired getter calls | 6,527 |
| Entries into the original C algorithms | 6,132 |
| Attempt/return event records | 39,162 |
| Separate observed between-call input updates | 7 |
| Independent ordinary/protected allocations | 26,080 |

Every recorded HIA/C root and its accessible guards is retained before and after
its call. The 37 actual fork children retain nine files each, including their
complete stdout/stderr, normal-zero wait status, actual mapping/protection
requests/results, full central-page bytes, inherited library text and call events.
These are 13 admitted calls, 20 raw shape/flag no-access cases and four missing-NUL
no-output-access cases. The 148 central pages retain 606,208 bytes before and
606,208 bytes after. Inaccessible guard-page contents are never claimed observed.
Raw declared lengths, full-width option flags and the signed mmap fd of -1 remain
distinct from physically resident roots.

The three incorrect variants were each separately double-compiled, admitted,
loaded and called once. Their observed wrong outputs are preserved; they are
not counted as successful correct implementations. Source interpretation and
the synthetic reader unit fixtures are distinct earlier stages and contribute
zero native calls. The synthetic fixtures borrow one existing UUID ELF and its
report as immutable parser data; they do not claim UUID build qualification.

## Build, C and saved replay closure

The unchanged policy remains `3 * (entry-inclusive peak) + 4096 <= 65536`.
All four actual builds have memparse body 4,344 bytes, entry-inclusive peak 4,352
and required budget 17,152; get_option body 5,000, peak 5,008 and required budget
19,120. The correct build was reused explicitly. The saved evidence retains all
eight subject compiler outputs, four original admission-gate compiler outputs,
complete libraries, exact loaded text and original logs.

The C build has exactly 25 actual `-MD` dependencies, three dynamic exports and
no undefined import. Complete original cmdline.c, kstrtox.c and ctype.c are included.
Only two byte-exact regions from vsprintf.c are compiled: simple_strntoull at
offset 2,057, length 610, and simple_strtoull at offset 2,939, length 147.
The full 92,468-byte vsprintf.c is also retained. The package does not label it a
whole compiled translation unit. The r2 C wrapper observes the requested int
after every admitted get_option call, including empty input, and preserves the
original r1 correction history.

Both actual public saved replays passed against 666 observed input files.
Each recomputed four original static builds/eight export paths, rejected 180
malformed records and blocked four execution probes. Each used four explicitly
allowed static decoder child processes with paired Python 3.14 spawn records.
Each created zero new target children and zero new HIA/C/getter calls, compiler
calls or target-library loads. The retainer itself invokes no decoder, verifier,
oracle, compiler, target, library, mapping, child or guest.

## Original process facts

The frozen original process inventory contains 26 complete durable h jobs.
The 37 target fork children are separate records, not durable h process jobs.
Historical data-writer `{UNKNOWN_DATA_JOB}` remains **UNKNOWN**: its launch and
missing-job errors are preserved, but no authoritative terminal is available.
A later exact data recovery is recorded separately and is not used to infer the
missing terminal. This uncertainty belongs to a source-data acquisition writer;
the correct build, native campaign and both public replay jobs have complete
authoritative terminal observations and complete original stdout/stderr bytes.
Retainer-preparation attempts and any failures are retained as separate data
provenance.

The original snapshot has no .git and contains 50 fixed baseline inputs plus
17 complete Linux originals. All 97 native runtime inputs remain byte-identical.
Every original JSON payload, including full u64 arguments and signed system-call
arguments, is stored verbatim. Relative/historical identities resolve only through
a frozen document/JSON-pointer/target table; no public-reader hash search or path
rewriting is used.

## Archive identity and verification

- Archive: `evidence.tar.xz`
- Bytes: {archive["bytes"]}
- SHA-256: `{archive["sha256"]}`
- Logical files: {summary["logical_files"]}
- Unique payloads: {summary["unique_objects"]}
- Logical bytes: {summary["logical_bytes"]}
- Unique bytes: {summary["unique_bytes"]}

The manifest and every archive object are completely read and checked by both
SHA-256 and Git blob identity. The verifier does not extract any member:

```sh
python3 tools/retain_linux_cmdline_scalar_v1_evidence.py \
  --verify-archive validation/native-linux-cmdline-scalar-v1-20261228/evidence.tar.xz \
  --expected-sha256 {archive["sha256"]}
```

The original producer and independent root replay reports, all raw acquisition
documents, pre-native revisions, pure/source fixtures and actual native artifacts
are retained in the archive. Eight publication artifacts accompany 50 source and
documentation files. This is ordinary host adapter qualification. No consumer,
kernel warning path, guest, default kernel runtime or full Linux acceptance is
qualified by this package; the existing full-acceptance state remains HOLD.
"""

def package(plan_path,output,extra_evidence):
    global WRITE_ROOT
    plan_path=canonical(str(plan_path));plan_raw=raw_regular(plan_path);plan=strict(plan_raw)
    collection=restore_plan_collection(plan);work=collection.work;WRITE_ROOT=work
    output=canonical(str(output));allowed_path(output,(ROOT/"validation",))
    require(not output.exists(),"Packaging requires a fresh validation output")
    require(plan_path.is_relative_to(work/"retainer-preparation-r2"),"Use the reviewed preflight plan")
    collection.add(plan_path)
    for row in plan["source_publication_plan"]:
        source=canonical(row["source_path"]);target=canonical(row["publication_path"])
        require(target==ROOT/relative_name(row["repository_path"]),"Publication target differs from plan")
        allowed_path(target,(ROOT,))
        raw=collection.add(source,row)
        if target.exists():require(raw_regular(target)==raw,"Existing final source differs")
        else:save(target,raw)
        collection.add(target,row)
    collect_tree(collection,work/"retainer-preparation-r2")
    for path in extra_evidence:
        path=canonical(str(path));allowed_path(path,(work,))
        require(not any(path==root or path.is_relative_to(root) for root in (
            work/"repo",work/"native-r1",work/"build-r1",ROOT)),
            "Extra evidence must be separately named acquisition/review material")
        if path.is_dir():collect_tree(collection,path)
        else:collection.add(path)
    documents={name:strict(collection.add(work/relative_name(name),row))
               for name,row in plan["process_documents"].items()}
    terminal=process_bindings(documents,EXPECTED_JOBS)
    equal(process_compact(terminal),plan["original_durable_processes"],"Original process observations changed")
    require(terminal["launches_without_complete_terminal_in_selected_documents"]==[UNKNOWN_DATA_JOB] and
            UNKNOWN_DATA_JOB not in terminal["observed_complete_terminal_statuses"],
            "Historical unknown terminal was relabeled")
    terminal["explicit_unknown_data_writer"]=plan["unknown_data_writer"]
    terminal["protected_fork_children_are_not_durable_h_jobs"]=37
    observations={"schema":"heptakernel.cmdline-scalar-complete-process-documents.v1",
      "documents":{name:{"identity":identity(work/name),"original_utf8":raw_regular(work/name).decode("utf-8")}
                   for name in plan["process_documents"]},
      "original_complete_durable_processes":26,"unknown_data_writer":plan["unknown_data_writer"],
      "protected_fork_children_separately_retained":37,"original_u64_text_not_reformatted":True,
      "signed_mmap_fd_minus_one_preserved":True,"original_request_and_API_documents_retained_as_recorded":True,
      "new_target_calls":0,"new_compiler_calls":0,"retention_preparation_receipts_retained_in_archive":True}
    qualified=plan["qualification"]
    manifest={"schema":SCHEMA,"files":collection.files,"system_prerequisites":collection.system,
      "owned_roots":[str(p) for p in collection.roots],"original_work_root":str(work),
      "original_repository_root":str(work/"repo"),"publication_repository_root":str(ROOT),
      "qualification":qualified,"scope":qualified["scope"],"preflight_plan":identity(plan_path),
      "relative_field_bindings":collection.relative,"historical_identity_bindings":collection.historical,
      "generic_relative_identity_paths_allowed":False,"original_raw_unsigned_and_signed_integer_text_preserved":True,
      "unknown_historical_data_job":plan["unknown_data_writer"],"new_target_calls":0,"new_compiler_calls":0,
      "new_target_child_processes":0,"new_static_decoder_processes":0,
      "archive_reader_scope":"All byte identities without extraction or original proof/oracle/decoder/native execution."}
    output.mkdir(parents=True,exist_ok=False);allowed_path(output,(ROOT/"validation",))
    manifest_raw=dumps(manifest);save(output/"manifest.json",manifest_raw)
    archive_path=output/"evidence.tar.xz";allowed_path(archive_path,(ROOT/"validation",))
    with tarfile.open(archive_path,"x:xz",preset=6,format=tarfile.USTAR_FORMAT) as archive:
        entries=[("manifest.json",None,manifest_raw)]+[
          ("objects/"+digest,collection.objects[digest],None) for digest in sorted(collection.objects)]
        for name,path,inline in entries:
            raw=inline if path is None else raw_regular(path)
            if path is not None:require(sha(raw)==name[8:],"Payload changed before archive write")
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
            archive.addfile(info,io.BytesIO(raw))
    verified=verify_archive(archive_path)
    for name,row in collection.files.items():match_identity(raw_regular(Path(name)),row,"Original after packaging: "+name)
    require(raw_regular(plan_path)==plan_raw,"Reviewed preflight plan changed")
    save(output/"native-report.json",raw_regular(work/NATIVE_REPORT))
    save(output/"saved-replay-report.json",raw_regular(work/REPLAY_REPORTS[0]))
    save(output/"process-observations.json",dumps(observations));save(output/"terminal-statuses.json",dumps(terminal))
    summary=dict(verified,manifest=identity(output/"manifest.json"),preflight_plan=identity(plan_path),
      native_report=identity(work/NATIVE_REPORT),producer_saved_replay=identity(work/REPLAY_REPORTS[0]),
      root_saved_replay=identity(work/REPLAY_REPORTS[1]),final_source_files=plan["source_publication_plan"],
      explicit_relative_identity_fields=len(collection.relative),historical_identity_bindings=99,
      original_identity_references_checked=4330,original_complete_durable_processes=26,
      unknown_data_writer=plan["unknown_data_writer"],protected_fork_children=37,
      source_file_count=50,artifact_count=8,publication_file_count=58,
      original_reports_and_bytes_unchanged=True,original_oracle_or_verifier_reexecuted=False)
    save(output/"summary.json",dumps(summary));save(output/"README.md",readme(summary).encode("utf-8"))
    require({p.name for p in output.iterdir()}==ARTIFACTS,"Eight-artifact set differs")
    def publication_row(name,path):
        row=identity(path)
        return {"repository_path":name,"local_path":row["path"],"bytes":row["bytes"],
                "sha256":row["sha256"],"git_blob":row["git_blob"]}
    inventory={"schema":"heptakernel.linux-cmdline-scalar-publication.v1",
      "files":[publication_row(row["repository_path"],Path(row["publication_path"]))
               for row in plan["source_publication_plan"]]+[
               publication_row(str(path.relative_to(ROOT)),path) for path in sorted(output.iterdir())],
      "source_file_count":50,"artifact_count":8,"file_count":58,"source_only_commit":SOURCE_COMMIT,
      "native_evidence_commit":None,"all_local_paths_in_publication_staging":True,
      "original_snapshot_unchanged":True,"git_refs_updated":0}
    require(len(inventory["files"])==len({r["repository_path"] for r in inventory["files"]})==58,
            "Final publication path count differs")
    inventory_path=work/"publication-r2/publication-inventory-r1.json";save(inventory_path,dumps(inventory))
    print(json.dumps({"status":"PASS","archive":identity(archive_path),"summary":identity(output/"summary.json"),
      "inventory":identity(inventory_path),"logical_files":verified["logical_files"],
      "unique_objects":verified["unique_objects"],"logical_bytes":verified["logical_bytes"],
      "unique_bytes":verified["unique_bytes"],"publication_files":58,"new_target_calls":0,
      "new_compiler_calls":0,"git_refs_updated":0},sort_keys=True))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--preflight-output", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--extra-evidence", type=Path, action="append", default=[])
    parser.add_argument("--verify-archive", type=Path)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    if args.verify_archive:
        require(args.work is None and args.preflight_output is None and args.plan is None and
                args.output is None and not args.extra_evidence,
                "Archive verification accepts no destinations or source roots")
        print(json.dumps(verify_archive(args.verify_archive, args.expected_sha256), sort_keys=True))
    elif args.preflight_output:
        require(args.work is not None and args.plan is None and args.output is None and
                args.expected_sha256 is None and not args.extra_evidence,
                "Pure preflight requires --work and a fresh --preflight-output")
        preflight(args.work, args.preflight_output)
    else:
        require(args.plan is not None and args.output is not None and args.work is None and
                args.expected_sha256 is None,
                "Packaging requires the reviewed --plan and fresh --output")
        package(args.plan, args.output, args.extra_evidence)

if __name__ == "__main__":
    main()
