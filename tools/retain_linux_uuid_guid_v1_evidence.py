#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain the complete frozen ordinary UUID/GUID qualification as raw bytes.
Preflight validates existing records and writes a plan without creating an archive.
Packaging copies final publication sources and creates eight evidence artifacts.
The archive reader hashes every member without extraction or target execution.
No original verifier, decoder, compiler, C/HIA function, library or guest is run.
"""
from __future__ import annotations
import argparse, collections, gzip, hashlib, io, json, os, re, stat, struct, sys, tarfile
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions are required")

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.linux-uuid-guid-retained-evidence.v1"
PLAN_SCHEMA = "heptakernel.linux-uuid-guid-retention-plan.v1"
BASE_COMMIT = "e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
SOURCE_COMMIT = "5348be2ba7d9f8edcb1a3f2a5c5b63d87f9ecbde"
SOURCE_TREE = "f0d7ec2f924d4c20f0e379f693f349dbd78c3982"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
RETAINER_PATH = "tools/retain_linux_uuid_guid_v1_evidence.py"
DOCUMENTATION = "docs/native-linux-uuid-guid-v1.md"
NATIVE_REPORT = "native-r1/report.json"
REPLAY_REPORTS = ("producer-replay-r1/report.json", "root-replay-r1/report.json")
CATALOG_PINS = {
    "retainer-preparation-r1/input-inventory.json": (
        237657, "a1cbd8828b00bea1c0b9cb92888edd379b886b4ea75be88bc22420dd4930ddf8"),
    "retainer-preparation-r1/report-shapes-and-bindings.json": (
        1584226, "d8e80551ac88028ff645707220c446adfa79e21b8e3a1ff0bc2764ed6ea4618a"),
    "retainer-preparation-r1/process-and-relative-discovery.json": (
        358900, "4ac808b5f827ca41bcc21177ec0f43f66957389d604e73a8ea61cb73e3fd6829"),
}
PRIMARY_PINS = {
    NATIVE_REPORT: (212642, "d4af2b0fe9c66aa06a03ebac053f7f87727a285230b632e1a8d81212ae246f09"),
    REPLAY_REPORTS[0]: (183025, "7298226c0b53e21b8fb0bd1824a58d17b29c236fd53d0deda4ea240c6524f128"),
    REPLAY_REPORTS[1]: (183021, "ea13771cbf247471370f7ff671cdfcb7961042597dc12af531015ccc88ad9b00"),
    "source-eval-r1/report.json": (33533, "2c0dd321750a27e09771e7cfd0c8bee5208123f8bb42083ffaf378f48e8d3060"),
    "root-native-replay-review-r1.json": (3752, "704620bca8e46bce4dc7e8f3eab8c276425e56e6c5b176568f8dde5e1b6f29ad"),
    "publication-r2/repo/" + DOCUMENTATION: (21054, "8bf35b7b4fdcdc9088f3a8addca82e42a78b64096d4a576c56d62fa9241f9a7b"),
    "retainer-preparation-r1/initial-discovery-acquisition-r1.json": (
        125798, "79d056d86f040478ef6d18b45f3495872bda5fb67613606a7bc72d62a3b0f146"),
}
PRIMARY_ACQUISITION_PINS = {
    "terminal-provenance/root-correct-build-r1.json": (
        15309, "3258ed2bfb2b397188dbec77fd9f7630d2c17771650a201e4796d23689faf6f7"),
    "terminal-provenance/root-native-r1.json": (
        235981, "7fb6f0054c3e979f689abab9fbfbee304023844971c79019257cdd8e596b5a47"),
    "terminal-provenance/root-root-replay-r1.json": (
        201715, "0bbaa42d1d5a78151d7165767031057c915c8260d1df850f3c559890a383db35"),
    "terminal-provenance/root-producer-replay-r1.json": (
        199765, "5bdddab9a2f45dcd79f6e761513962a75b19b5eed0ed5e4ccbaf9c20d2fb3904"),
    "terminal-provenance/producer-public-replay-r1.json": (
        9582, "46d06a6f1e433ab412905c8fd53012bab8928badc5dbdef8638d1e8ef1c5fe35"),
}
EXPECTED_JOBS = {
    "1a2c279b8a6-49c7-17ab8": 0, "1a2c27b10e3-49c7-17af6": 0,
    "1a2c280dd09-49c7-17bcb": 0, "1a2c2839a98-49c7-17c2f": 0,
    "1a2c29152e0-49c7-17de9": 0, "1a2c2936438-49c7-17e1b": 0,
    "1a2c29596ad-49c7-17e6b": 0, "1a2c2963413-49c7-17e76": 0,
    "1a2c2a71df7-49c7-18095": 0, "1a2c2a97624-49c7-180ea": 0,
    "1a2c2ab42e1-49c7-18128": 0, "1a2c2ad341c-49c7-1817d": 0,
    "1a2c2adf6df-49c7-18192": 0, "1a2c2ae084e-49c7-18196": 0,
    "1a2c2b87a5b-49c7-182f5": 0, "1a2c2b9590c-49c7-18316": 0,
    "1a2c2bbf40d-49c7-1836e": 0, "1a2c2bd0e2d-49c7-1838e": 0,
}
EXPECTED_PRIMARY_STREAMS = {
    "1a2c2b87a5b-49c7-182f5": (659, 0),
    "1a2c2b9590c-49c7-18316": (1387, 0),
    "1a2c2bbf40d-49c7-1836e": (1484, 0),
    "1a2c2bd0e2d-49c7-1838e": (1492, 0),
}
VALID = "native_linux_uuid_is_valid_v1"
UUID = "native_linux_uuid_parse_v1"
GUID = "native_linux_guid_parse_v1"
EXPORTS = {
    VALID: {"effects": 10, "parameters": [6]},
    UUID: {"effects": 14, "parameters": [6, 7]},
    GUID: {"effects": 14, "parameters": [6, 7]},
}
ORACLE_MAP = {
    VALID: "reference_linux_uuid_is_valid_v1",
    UUID: "reference_linux_uuid_parse_v1",
    GUID: "reference_linux_guid_parse_v1",
}
GETTER = "reference_linux_uuid_guid_observations_v1"
VARIANT_SOURCES = {
    "correct": "44eaa3240ec55474e8e1d1277d35cd7f4adf5836998b220e7b0ac3052c231b51",
    "drop-hyphen-validation": "ffdfc49470413eec93f68f9e7b3a542cc7a31b9900c3df20184c9d85671aae9b",
    "guid-no-swap": "e63e732c39438900de8754911040069c96ef1113d8115e6c94cc6f7a64078368",
    "write-before-validation": "a3a4945dc33bbd1f74929d394960368a254000c32bfcbfc2c9932e10868104b4",
}
EXPECTED_NATIVE_COUNTS = {
    "ordinary_calls": 13951, "geometry_calls": 72, "reuse_calls": 9,
    "protected_calls": 25, "subject_calls": 14057, "incorrect_variant_calls": 3,
    "total_hia_calls": 14060, "linux_wrapper_calls": 14060,
    "linux_getter_calls": 14060, "linux_original_algorithm_entries": 13909,
    "linux_warning_requests": 0, "actual_native_entry_calls": 42180,
    "actual_call_events": 84360, "between_call_update_events": 6,
    "independent_guarded_allocations": 36520,
}
EXPECTED_PHASES = {
    phase + "-" + kind: count
    for phase, count in (
        ("ordinary", 13951), ("geometry", 72), ("reuse", 9),
        ("protected", 25), ("incorrect", 3))
    for kind in ("HIA", "wrapper", "getter")
}
HISTORICAL_READER_BINDINGS = {
    ("harness-preflight-r1.json", "/owned_sources/tests~1replay_linux_uuid_guid_v1.py"),
    ("harness-preflight-r1.json", "/source_inputs/tests~1replay_linux_uuid_guid_v1.py"),
    ("harness-reader-preflight-r1/report.json", "/exact_public_reader"),
}
HISTORICAL_READER = "harness-source-r1/tests/replay_linux_uuid_guid_v1.py"
OLD_READER_PIN = (28159, "986853aa03cd12683adfa12f1706f6fb2afb9b7c7c3c134dbd5c7e417125a167")
CURRENT_READER_PIN = (28815, "823d2fd03e97ebd9eb650b710fea56eb38a4693fa640d65aa210e767ea1ca3ca")
PUBLISHED_DOCUMENT_FIELDS = {
    ("publication-r1/final-source-github-blobs-r1.json", "/files/2"),
    ("publication-r1/root-post-publication-r1.json", "/files/4"),
    ("publication-r1/root-post-publication-r1.json", "/original_API_acquisition/files/4/expected"),
}
EXPECTED_RELATIVE_COUNTS = {
    "harness-preflight-r1.json": 50, "harness-preflight-r2.json": 50,
    "publication-fixtures-source-only-r1.json": 17,
    "publication-r1/final-source-github-blobs-r1.json": 17,
    "publication-r1/root-post-publication-r1.json": 64,
    "reference-fixtures-sourcecheck-r1.json": 16,
    "repo/compatibility/native-linux-uuid-guid-v1-host-reference-lock.json": 44,
    "repo/compatibility/native-linux-uuid-guid-v1-linux-source-lock.json": 9,
    "repo/tests/fixtures/linux_uuid_guid_v1/original-parser-test-vectors.json": 1,
    "source-github-blobs-r1.json": 13, "workspace-r1.json": 50,
}
NATIVE_SOURCE_FILES = (
    "tests/test_linux_uuid_guid_v1_native.py",
    "tests/linux_uuid_guid_v1_memory.py",
    "tests/replay_linux_uuid_guid_v1.py",
    "tools/linux_uuid_guid_v1.mk",
)
ARTIFACTS = {
    "manifest.json", "evidence.tar.xz", "native-report.json",
    "saved-replay-report.json", "process-observations.json",
    "terminal-statuses.json", "summary.json", "README.md",
}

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
    return {"schema":"heptakernel.uuid-guid-original-preparation-observations.v1",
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
    def __init__(self, work):
        self.work = canonical(str(work))
        self.repo = work / "repo"
        self.roots = (
            work, work.parent / "toolchains-v2/profiles/core",
            work.parent / "toolchains-v2/profiles/disjoint")
        self.files = {}
        self.system = {}
        self.objects = {}
        self.relative = {}
        self.historical = {}
        self.reference_count = 0

    def add(self, path, expected=None):
        path = canonical(str(path))
        if path.is_relative_to(Path("/usr")):
            raw = path.read_bytes()
            row = {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}
            if expected is not None:
                require(all(row[key] == expected[key] for key in row),
                        "Pinned system prerequisite changed")
            if str(path) in self.system:
                equal(self.system[str(path)], row, "System prerequisite changed during read")
            self.system[str(path)] = row
            return raw
        allowed_path(path, self.roots)
        raw = raw_regular(path)
        if expected is not None:
            match_identity(raw, expected, str(path))
        row = {"bytes": len(raw), "sha256": sha(raw), "git_blob": git(raw),
               "object": "objects/" + sha(raw)}
        if str(path) in self.files:
            equal(self.files[str(path)], row, "Owned file changed during retention")
        self.files[str(path)] = row
        if row["sha256"] in self.objects:
            require(raw_regular(self.objects[row["sha256"]]) == raw,
                    "Different payloads share an identity")
        else:
            self.objects[row["sha256"]] = path
        return raw

    def walk_absolute(self, document, value):
        for pointer, row in identities_in_document(value):
            require(type(row.get("path")) is str and row["path"].startswith("/"),
                    "Unbound identity outside the frozen field catalog: " +
                    document + ":" + pointer)
            self.add(row["path"], row)

    def bind_catalog(self, reports, catalog):
        require(len(catalog["identity_references"]) == 2573 and
                len(catalog["relative"]) == 331 and
                len(catalog["historical_conflicts"]) == 3,
                "Pinned identity field inventory differs")
        expected = {(row["document"], row["pointer"]): row["record"]
                    for row in catalog["identity_references"]}
        require(len(expected) == 2573, "Repeated identity field")
        observed = {(document, pointer): row
                    for document, value in reports.items()
                    for pointer, row in identities_in_document(value)}
        require(set(observed) == set(expected), "Complete original identity field locations differ")
        for key in observed:
            equal(observed[key], expected[key], "Complete original identity field value differs")
        relative = {(row["document"], row["pointer"]): row["record"]
                    for row in catalog["relative"]}
        historical = {(row["document"], row["pointer"]): row
                      for row in catalog["historical_conflicts"]}
        require(set(historical) == HISTORICAL_READER_BINDINGS,
                "Historical reader locations differ")
        relative_counts = collections.Counter(document for document, _ in relative)
        equal(dict(relative_counts), EXPECTED_RELATIVE_COUNTS,
              "Fixed relative-field counts differ")
        for key, original in observed.items():
            document, pointer = key
            if key in historical:
                row = historical[key]
                require(row["matching_retained_files"] == [HISTORICAL_READER],
                        "Historical reader target differs")
                require(original["path"] == str(self.repo / "tests/replay_linux_uuid_guid_v1.py")
                        and (original["bytes"], original["sha256"]) == OLD_READER_PIN,
                        "Historical reader identity differs")
                target = self.work / HISTORICAL_READER
                self.add(target, original)
                self.historical[document + ":" + pointer] = {
                    "source_document": identity(self.work / document),
                    "json_pointer": pointer, "original_record": original,
                    "retained_original": identity(target),
                    "historical_path_field_rewritten": False,
                    "current_reader_claimed_equal_to_old": False}
            elif key in relative:
                equal(relative[key], original, "Relative field changed")
                path_field = ("path" if isinstance(original.get("path"), str)
                              and not original["path"].startswith("/") else "local_path")
                name = relative_name(original[path_field])
                if key in PUBLISHED_DOCUMENT_FIELDS:
                    require(name == DOCUMENTATION and original["bytes"] == 14504 and
                            original["sha256"] ==
                            "12899dd50c68f956899fa00dc52e00a5a9fc11fb578fd452011d717f0cbecde3",
                            "Original source-publication documentation differs")
                    target = self.work / "publication-r1/repo" / name
                else:
                    target = self.repo / name
                if isinstance(original.get("local_path"), str) and original["local_path"].startswith("/"):
                    require(original["local_path"] == str(target),
                            "Explicit original local path conflicts with fixed binding")
                self.add(target, original)
                self.relative[document + ":" + pointer] = {
                    "source_document": identity(self.work / document),
                    "json_pointer": pointer, "path_field": path_field,
                    "original_record": original, "verified_target": identity(target),
                    "resolution": "Only this SHA-pinned document and exact JSON pointer are admitted."}
            else:
                require(type(original.get("path")) is str and original["path"].startswith("/"),
                        "Unexpected implicit or relative identity")
                self.add(original["path"], original)
            self.reference_count += 1
        require(len(self.relative) == 331 and len(self.historical) == 3 and
                self.reference_count == 2573,
                "Not every original identity reference was bound")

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
    wanted = {"input"} if record["export"] == VALID else {"input", "output"}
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

def ordinary_arguments(record, target):
    before = target["buffers"]["before"]
    args = [before["input"]["root_address"], len(bytes_hex(record["captured_hex"]))]
    if record["export"] != VALID:
        args.extend([before["output"]["root_address"], len(bytes_hex(record["initial_output_hex"]))])
    for value in args:
        exact_u64(value, "ordinary physical argument")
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

def observed_record(record, index, incorrect=False, protected=False):
    require(record["index"] == index and record["export"] in EXPORTS,
            "Saved call index or export differs")
    model = record["model"]
    exact_u64(model["return_code"], "saved model return")
    bytes_hex(model["output_hex"])
    require(type(model["original_entries"]) is int and model["original_entries"] in (0, 1),
            "Saved model admission is not zero or one")
    for side in ("hia", "linux"):
        target = record[side]
        exact_u64(target["result"], side + " saved return")
        expected_result, expected_output = model["return_code"], model["output_hex"]
        if incorrect and side == "hia":
            expected_result, expected_output = incorrect["wrong_return_code"], incorrect["wrong_output_hex"]
        require(target["result"] == expected_result and target["output_hex"] == expected_output,
                "Recorded result differs from its saved independent expectation")
    linux = record["linux"]
    exact_u64(linux["observations"], "getter word")
    require(linux["observations"] == linux["original_entries"] ==
            model["original_entries"] and linux["warning_requests"] == 0,
            "Original admission observation or fixed upper word differs")
    if incorrect:
        require(record["discrepancy_detected"] is True and
                (record["hia"]["result"], record["hia"]["output_hex"]) !=
                (linux["result"], linux["output_hex"]) and model["original_entries"] == 1,
                "Compiled incorrect control lacks its actual distinguishing observation")
    spans = []
    for side in ("hia", "linux"):
        spans.extend(record_memory(record[side], record, side, protected))
    spans.sort()
    require(all(first[1] <= second[0] for first, second in zip(spans, spans[1:])),
            "Recorded independently owned roots overlap")
    return len(spans), linux["original_entries"]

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

def bind_protected_records(collection, native):
    records = native["protected"]["records"]
    require(len(records) == 25, "Incomplete original protected-child set")
    count = entries = mappings = raw_negatives = 0
    pids = set()
    for index, item in enumerate(records):
        require(item["index"] == index, "Protected schedule index differs")
        directory = collection.work / "native-r1/protected" / ("%02d" % index)
        require(Path(item["child"]["path"]) == directory / "child.json" and
                Path(item["process"]["path"]) == directory / "process.json",
                "Protected process record escaped its exact directory")
        child = strict(collection.add(item["child"]["path"], item["child"]))
        process = strict(collection.add(item["process"]["path"], item["process"]))
        require({p.name for p in directory.iterdir()} == {
            "child.json", "process.json", "child.stdout", "child.stderr",
            "call-events.jsonl.gz", "inherited-hia.before.text", "inherited-hia.after.text",
            "inherited-linux.before.text", "inherited-linux.after.text"},
            "Protected-child complete nine-file inventory differs")
        require(process["exit_code"] == process["wait_status"] == 0 and
                process["timed_out"] is False and process["timeout_seconds"] == 20 and
                type(process["pid"]) is int and process["pid"] > 0 and
                process["pid"] not in pids, "Original fork child did not exit normally")
        pids.add(process["pid"])
        for channel in ("stdout", "stderr"):
            require(Path(process[channel]["path"]) == directory / ("child." + channel),
                    "Wrong protected-child stream path")
            require(collection.add(process[channel]["path"], process[channel]) == b"",
                    "Unexpected original protected-child stream bytes")
        require(child["status"] == "PASS" and child["index"] == index,
                "Incomplete original protected observation")
        equal(child["spec"], item["spec"], "Protected schedule and child differ")
        spec = child["spec"]
        require(type(spec["raw_abi_no_access_negative"]) is bool, "Invalid raw-negative flag")
        for key in ("declared_input_length", "declared_output_length"):
            exact_u64(spec[key], key)
        admitted = (36 <= spec["declared_input_length"] <= (1 << 63) - 1 and
                    (spec["export"] == VALID or
                     16 <= spec["declared_output_length"] <= (1 << 63) - 1))
        require(admitted != spec["raw_abi_no_access_negative"],
                "Raw-ABI refusal confused with an admitted resident allocation")
        if admitted:
            require(spec["declared_input_length"] == len(bytes_hex(spec["captured_hex"])) and
                    (spec["export"] == VALID or
                     spec["declared_output_length"] == len(bytes_hex(spec["initial_output_hex"]))),
                    "Accepted view is not fully resident in the saved allocation")
        row = dict(spec, index=index, hia=child["hia"], linux=child["linux"],
                   model=child["model"])
        observed_allocations, original_entries = observed_record(row, index, protected=True)
        for side in ("hia", "linux"):
            target = child[side]
            args = [target["buffers"]["before"]["input"]["root_address"],
                    spec["declared_input_length"]]
            if spec["export"] != VALID:
                args.extend([target["buffers"]["before"]["output"]["root_address"],
                             spec["declared_output_length"]])
            equal(target["arguments"], args, "Full raw protected ABI arguments differ")
            for kind, value in target["buffers"]["before"].items():
                expected_protection = (0 if spec["raw_abi_no_access_negative"]
                                       else 1 if kind == "input" else 3)
                require(value["protection_during_target"] == expected_protection,
                        "Saved protection differs from the original schedule")
        equal(child["support_events"], support_events_from_saved_mapping(child),
              "Original mmap/mprotect/munmap request/results differ")
        equal(child["phase_counts"], {
            "protected-HIA": 1, "protected-wrapper": 1, "protected-getter": 1},
            "Protected call phase count differs")
        scope = child["scope"]
        require(scope["inherited_ordinary_libraries"] is True and
                scope["new_target_library_loads"] == scope["guest_calls"] == 0 and
                scope["physical_memory_operations"] is False and
                scope["system_mapping_handle"] == "ctypes.CDLL(None)" and
                scope["accessible_page_bytes_fully_observed"] is True and
                scope["raw_abi_negative"] == spec["raw_abi_no_access_negative"],
                "Original protected scope differs")
        for key, main_key in (("loaded_subject", "loaded_subject"), ("loaded_linux", "loaded_linux")):
            verify_loaded(collection, child[key])
            equal(child[key]["library"], native[main_key]["library"],
                  "Protected child did not inherit the recorded target library")
        events = iter(json_lines(collection, child["events"]))
        triplet_events(events, "protected", index, row, protected=True)
        require(next(events, None) is None, "Trailing protected event")
        collection.walk_absolute(str(directory.relative_to(collection.work)) + "/child.json", child)
        collection.walk_absolute(str(directory.relative_to(collection.work)) + "/process.json", process)
        count += 1
        mappings += observed_allocations
        entries += original_entries
        raw_negatives += int(spec["raw_abi_no_access_negative"])
    result = {
        "calls": count, "child_processes": len(pids), "actual_allocations": mappings,
        "original_entries": entries, "admitted_owned_calls": count - raw_negatives,
        "raw_abi_shape_no_access_calls": raw_negatives, "warning_requests": 0,
        "new_target_library_loads": 0, "accessible_page_bytes_recorded_before": mappings * 4096,
        "accessible_page_bytes_recorded_after": mappings * 4096,
        "inaccessible_guard_bytes_claimed": 0}
    equal(result, native["protected_summary"], "Protected saved summary differs")
    equal(result, native["protected"]["summary"], "Protected nested summary differs")
    require(count == 25 and mappings == 86 and entries == 9 and raw_negatives == 16,
            "Protected qualification count differs")
    return result

def bind_native_journals(collection, native):
    source_report = pinned(collection.work, "source-eval-r1/report.json", PRIMARY_PINS)
    wrong_source_rows = source_report["wrong_source_observations"]
    require(len(wrong_source_rows) == 3 and
            [row["case"]["variant"] for row in wrong_source_rows] == list(VARIANT_SOURCES)[1:],
            "Pinned original control-case inventory differs")
    events = iter(json_lines(collection, native["call_events"]))
    count_by_phase = collections.Counter()
    entry_total = allocation_total = 0
    by_export = collections.Counter()
    classifications = collections.Counter()
    for phase, expected_count, reference in (
        ("ordinary", 13951, native["journal"]),
        ("geometry", 72, native["owned_memory"]["geometry"]),
        ("reuse", 9, native["owned_memory"]["reuse"])):
        previous = None
        for index, record in enumerate(json_lines(collection, reference)):
            count_by_phase[phase] += 1
            if phase == "reuse":
                require(record["sequence"] == index // 3 and record["step"] == index % 3,
                        "Same-allocation sequence order differs")
                if record["step"] == 0:
                    require(record["transition"] is None, "Unexpected initial reuse transition")
                    previous = None
                else:
                    require(previous is not None and previous["export"] == record["export"],
                            "Reuse changes export or loses preceding observation")
                    verify_reuse_update(record, previous, events)
            allocations, entries = observed_record(record, index)
            triplet_events(events, phase, index, record)
            entry_total += entries
            if phase != "reuse" or record["step"] == 0:
                allocation_total += allocations
            if phase == "ordinary":
                by_export[record["export"]] += 1
                classifications[record["classification"]] += 1
            previous = record
        require(count_by_phase[phase] == expected_count, "Saved journal row count differs: " + phase)
    for index, control in enumerate(native["controls"]):
        row = strict(collection.add(control["observation"]["path"], control["observation"]))
        require(row["variant"] == control["variant"], "Incorrect control label differs")
        witness = wrong_source_rows[index]
        case = witness["case"]
        fields = ("id", "family", "export", "captured_hex", "initial_output_hex", "variant")
        equal({key: row[key] for key in fields}, {key: case[key] for key in fields},
              "Native control does not match its pinned original case")
        equal(row["model"], witness["independent_expected"],
              "Native control and original independent expectation differ")
        allocations, entries = observed_record(row, index, incorrect=case)
        triplet_events(events, "incorrect", index, row)
        entry_total += entries
        allocation_total += allocations
        count_by_phase["incorrect"] += 1
    require(next(events, None) is None, "Unexpected trailing main journal event")
    require(count_by_phase["incorrect"] == 3, "Incomplete compiled incorrect controls")
    protected = bind_protected_records(collection, native)
    count_by_phase["protected"] = protected["calls"]
    entry_total += protected["original_entries"]
    allocation_total += protected["actual_allocations"]
    equal(dict(by_export), native["ordinary_summary"]["by_export"], "Ordinary export counts differ")
    equal(dict(classifications), native["ordinary_summary"]["classifications"],
          "Ordinary classifications differ")
    require(entry_total == 13909 and allocation_total == 36520,
            "Actual entry or independently owned allocation count differs")
    equal(dict(count_by_phase), {
        "ordinary": 13951, "geometry": 72, "reuse": 9, "incorrect": 3, "protected": 25},
        "Complete saved call phase counts differ")
    return {
        "saved_journal_calls_checked": 14060,
        "saved_actual_attempt_return_records": 84360,
        "saved_main_event_lines": 84216,
        "saved_protected_event_lines": 150,
        "saved_between_call_input_updates": 6,
        "same_allocation_sequences": 3, "same_allocation_calls": 9,
        "protected": protected, "saved_original_entries": entry_total,
        "independent_allocation_occurrences": allocation_total,
        "original_replay_or_oracle_reexecuted": False,
        "scope": "Byte-record associations and complete recorded before/after roots; no new original oracle, HIA, C, library, mapping or child execution."}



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
        body = 5192 if variant == "write-before-validation" else 5160
        expected_stack = {
            VALID: {"body_bytes": 2440, "required_stack_bytes": 11440},
            UUID: {"body_bytes": body, "required_stack_bytes": 3 * (body + 8) + 4096},
            GUID: {"body_bytes": body, "required_stack_bytes": 3 * (body + 8) + 4096}}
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
        require(len(elf_text(obj)[1]) == build["text_bytes"] and build["metadata_bytes"] == 992,
                "Saved text/metadata size differs")
        if variant == "correct":
            require(build["text_bytes"] == 6022 and len(obj) == 7872 and
                    build["library"]["bytes"] == 18384, "Correct object/library size differs")
        builds.append({
            "variant": variant, "report": record, "source": build["source"],
            "object": build["object"], "library": build["library"],
            "stack": build["stack"], "exports": build["exports"],
            "subject_compiler_invocations": 2, "gate_compiler_invocations": 1})
    return builds

def bind_C_reference(collection, native):
    reference = native["linux_reference"]
    require(reference["status"] == "PASS" and reference["exit_code"] == 0 and
            reference["upstream_commit"] == LINUX_COMMIT and
            reference["loaded_text_bound_to_elf"] is True,
            "Original C build receipt differs")
    host_lock = strict(collection.add(
        collection.repo / "compatibility/native-linux-uuid-guid-v1-host-reference-lock.json"))
    files = reference["files"]
    manifest = reference["dependency_manifest"]
    require(len(files) == len(manifest["inputs"]) == manifest["resolved_count"] == 19,
            "Actual original C input count differs")
    equal(manifest["inputs"], files, "Actual depfile and copied C input inventory differ")
    require(len(manifest["raw_tokens"]) == 19 and
            sorted(manifest["relative_inputs"]) == sorted(files),
            "Actual depfile token count differs")
    directory = Path(reference["output"])
    require(directory == collection.work / "native-r1/linux-reference",
            "Wrong original C artifact directory")
    dependency = collection.add(reference["dependency_file"]["path"], reference["dependency_file"])
    tokens = dependency.decode("utf-8").replace("\\\n", " ").split()
    require(tokens and tokens[0] == "heptakernel-uuid-guid-reference:",
            "Actual original C depfile target differs")
    equal(tokens[1:], manifest["raw_tokens"], "Original -MD bytes and retained tokens differ")
    resolved = sorted(str(Path(token).resolve()) for token in tokens[1:])
    equal(resolved, manifest["resolved_paths"], "Original C dependency resolution differs")
    require(all(Path(path).is_relative_to(directory) for path in resolved),
            "Original C dependency escaped its captured directory")
    for row in files.values():
        collection.add(row["path"], row)
    for flag in ("-funsigned-char", "-nostdinc", "-nostdlib", "-fvisibility=hidden",
                 "-Wl,--no-undefined", "-MD"):
        require(flag in reference["argv"], "Original C build flag is absent")
    require(reference["argv"][0] == reference["compiler"]["path"] and
            reference["environment"] == {"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            "Original C compiler/environment receipt differs")
    for key in ("stdout", "stderr"):
        require(collection.add(reference[key]["path"], reference[key]) == b"",
                "Unexpected original C compiler stream")
    require(collection.add(reference["loaded_text"]["path"], reference["loaded_text"]) ==
            elf_text(collection.add(reference["library"]["path"], reference["library"]))[1],
            "Original C loaded bytes and ELF differ")
    collection.walk_absolute("native-r1/linux-reference/report.json", reference)
    require(native["scope"]["actual_C_dependency_files"] == 19 and
            native["scope"]["original_C_local_unconditionally_written_back"] is True,
            "Original C output observation contract differs")
    return {
        "actual_depfile": reference["dependency_file"], "actual_input_files": 19,
        "copied_files": files, "original_host_lock": identity(
            collection.repo / "compatibility/native-linux-uuid-guid-v1-host-reference-lock.json"),
        "recorded_C_compiler_invocations": 1,
        "new_C_compiler_invocations_in_retainer": 0,
        "whole_original_C_and_explicit_shims_preserved": True}

def bind_replays(collection, native, reports, builds):
    results = []
    for name in REPLAY_REPORTS:
        replay = reports[name]
        require(replay["schema"] == "heptakernel.linux-uuid-guid-replay.v1" and
                replay["status"] == "PASS", "Original saved replay did not pass")
        equal(replay["input"], {
            key: identity(collection.work / NATIVE_REPORT)[key]
            for key in ("path", "bytes", "sha256")}, "Replay references different native report")
        for key, value in {
            "saved_ordinary_calls": 13951, "saved_geometry_calls": 72,
            "saved_reuse_calls": 9, "saved_protected_calls": 25,
            "saved_incorrect_calls": 3, "saved_total_hia_calls": 14060,
            "saved_linux_wrapper_calls": 14060, "saved_linux_getter_calls": 14060,
            "saved_original_algorithm_entries": 13909, "saved_warning_requests": 0,
            "saved_actual_native_entry_calls": 42180, "saved_actual_call_events": 84360,
            "saved_between_call_update_events": 6, "saved_independent_guarded_allocations": 36520,
            "static_builds_recomputed": 4, "static_export_paths_recomputed": 12,
            "original_C_dependency_files": 19, "malformed_record_rejections": 154,
            "new_subject_calls": 0, "new_linux_wrapper_calls": 0,
            "new_linux_getter_calls": 0, "new_compiler_calls": 0,
            "new_library_loads": 0, "new_child_processes": 0}.items():
            require(type(replay[key]) is int and replay[key] == value,
                    "Saved replay count differs: " + key)
        require(len(replay["read_inputs"]) == 526, "Saved replay read-input count differs")
        for key, row in replay["read_inputs"].items():
            require(row["path"] == key, "Replay observed path alias differs")
            collection.add(key, row)
        equal(replay["scope"], native["scope"], "Replay changed native scope")
        require((replay["replay_driver"]["bytes"], replay["replay_driver"]["sha256"]) ==
                CURRENT_READER_PIN, "Replay did not use the reader pinned by native qualification")
        equal(replay["replay_driver"], native["inputs"]["tests/replay_linux_uuid_guid_v1.py"],
              "Saved reader/current native source mismatch")
        controls = strict(collection.add(replay["malformed_controls"]["path"],
                                         replay["malformed_controls"]))
        require(isinstance(controls, list) and len(controls) == 154,
                "Malformed-record evidence is incomplete")
        guard = replay["execution_guard"]
        equal(guard["blocked_execution_probes"], [
            "target-library", "subprocess-target", "direct-spawn-target", "wrong-decoder-options"],
            "Execution probes differ")
        equal(guard["decoder_processes"], guard["decoder_posix_spawns"],
              "Static decoder request/spawn observations differ")
        require(len(guard["decoder_inputs"]) == len(guard["decoder_processes"]) == 4,
                "Static decoder observation count differs")
        for index, build in enumerate(builds):
            address, text = elf_text(collection.add(build["library"]["path"], build["library"]))
            equal(guard["decoder_inputs"][index], {
                "address": address, "bytes": len(text), "sha256": sha(text)},
                "Static decoder did not bind the retained complete text")
            argv = guard["decoder_processes"][index]
            expected = [replay["decoder"]["path"], "-D", "-z", "-w", "-b", "binary",
                        "-m", "i386:x86-64", "-M", "intel", "--insn-width=16",
                        "--adjust-vma=" + str(address)]
            require(argv[:-1] == expected and type(argv[-1]) is str and
                    argv[-1].startswith(str(collection.work.parent / "tmp") + "/hepta-boot-stack-") and
                    argv[-1].endswith("/text.bin"),
                    "Pinned static decoder argv differs")
        results.append({
            "report": identity(collection.work / name), "malformed_records": replay["malformed_controls"],
            "read_inputs": 526, "malformed_rejections": 154, "static_decoders": 4,
            "static_builds": 4, "static_export_paths": 12, "blocked_execution_probes": 4,
            "new_subject_calls_in_original_replay": 0,
            "new_linux_wrapper_calls_in_original_replay": 0,
            "new_linux_getter_calls_in_original_replay": 0,
            "new_compiler_calls_in_original_replay": 0,
            "new_target_library_loads_in_original_replay": 0,
            "new_target_child_processes_in_original_replay": 0,
            "replay_reexecuted_by_retainer": False})
    return results

def bind_source_history(collection, reports, native):
    workspace = reports["workspace-r1.json"]
    require(workspace["kind"] == "independent-fixed-input-snapshot" and
            workspace["base_commit"] == BASE_COMMIT and
            workspace["git_repository_present"] is False and
            workspace["complete_git_clone"] is False and
            workspace["baseline_file_count"] == 50 and
            workspace["original_file_count"] == 8 and workspace["donor_file_count"] == 1,
            "Fixed snapshot history differs")
    publication = reports["publication-r1/root-post-publication-r1.json"]
    require(publication["status"] == "PASS" and publication["commit"] == SOURCE_COMMIT and
            publication["tree"] == SOURCE_TREE and publication["parent"] ==
            "dde81f22bb9c10720e69dcb4d22ce198226e72f2" and
            publication["file_count"] == 32 and publication["full_bytes"] == 196659 and
            publication["all_complete_bytes_equal"] is True,
            "Original SOURCE_ONLY publication differs")
    scope = publication["scope"]
    require(scope["compiler_calls_at_publication"] == scope["native_calls_at_publication"] == 0,
            "Original SOURCE_ONLY stage was relabeled")
    source_names = []
    original_publication_files = []
    for row in publication["files"]:
        name = relative_name(row["path"])
        target = (collection.work / "publication-r1/repo" / name
                  if name == DOCUMENTATION else collection.repo / name)
        raw = collection.add(target, row)
        require(row["complete_bytes_equal"] is True, "Incomplete original publication readback")
        source_names.append(name)
        original_publication_files.append({"repository_path": name, **identity(target)})
    require(len(set(source_names)) == 32, "Repeated published source path")
    source_names = sorted(set(source_names) | set(NATIVE_SOURCE_FILES))
    require(len(source_names) == 36, "Complete final component source inventory differs")
    revision = reports["harness-reader-revision-r2.json"]
    require(revision["status"] == "SOURCE_REVISION_ONLY" and
            revision["compiler_calls"] == revision["HIA_target_calls"] ==
            revision["original_C_calls"] == 0,
            "Pre-native reader revision history differs")
    require((revision["old"]["bytes"], revision["old"]["sha256"]) == OLD_READER_PIN and
            (revision["new"]["bytes"], revision["new"]["sha256"]) == CURRENT_READER_PIN,
            "Reader lineage identities differ")
    equal(revision["new"], native["inputs"]["tests/replay_linux_uuid_guid_v1.py"],
          "Native qualification does not bind the final pre-native reader")
    collection.add(revision["old"]["path"], revision["old"])
    collection.add(revision["new"]["path"], revision["new"])
    source = reports["source-eval-r1/report.json"]
    require(source["status"] == "PASS_SOURCE_ONLY" and
            source["ordinary_source_calls"] == 13951 and
            source["incorrect_source_calls"] == 3 and source["source_call_count"] == 13954,
            "Original typed-source results differ")
    for key in ("compiler_calls", "native_calls", "original_C_calls", "subject_library_loads", "guest_calls"):
        require(source["scope"][key] == 0, "Typed source work claimed native execution")
    require(counted_json_lines(collection, source["journal"]) == 13954,
            "Complete original typed-source journal is missing rows")
    original_repo_documentation = identity(collection.repo / DOCUMENTATION)
    published_source_documentation = identity(collection.work / "publication-r1/repo" / DOCUMENTATION)
    final_documentation = identity(ROOT / DOCUMENTATION)
    require(len({original_repo_documentation["sha256"], published_source_documentation["sha256"],
                 final_documentation["sha256"]}) == 3,
            "Three actual historical document stages were conflated")
    require(DOCUMENTATION not in native["inputs"] and
            "docs/native-linux-uuid-guid-v1-host-reference.md" in native["inputs"],
            "Main prose/runtime host-contract source distinction differs")
    return {
        "original_snapshot": identity(collection.work / "workspace-r1.json"),
        "complete_git_clone": False, "fixed_baseline_inputs": 50, "complete_Linux_originals": 8,
        "source_only_commit": SOURCE_COMMIT, "source_only_tree": SOURCE_TREE,
        "source_only_files": original_publication_files,
        "original_source_publication_report": identity(collection.work / "publication-r1/root-post-publication-r1.json"),
        "main_prose_not_in_runtime_84_inputs": True,
        "original_repository_documentation": original_repo_documentation,
        "source_publication_documentation": published_source_documentation,
        "final_native_documentation": final_documentation,
        "pre_native_reader_revision": revision,
        "reader_changed_after_native_qualification": False,
        "historical_reader_fields_resolve_only_to_original_snapshot": 3,
        "typed_source_report": identity(collection.work / "source-eval-r1/report.json"),
        "typed_source_calls": 13954, "typed_source_calls_are_not_native_calls": True,
        "native_evidence_publication_commit": None,
        "source_names": source_names}

def qualification(collection, reports):
    native = reports[NATIVE_REPORT]
    require(native["schema"] == "heptakernel.linux-uuid-guid-native.v1" and
            native["status"] == "PASS" and native["correct_build_reused"] is True and
            native["output"] == str(collection.work / "native-r1"),
            "Original native report differs")
    for key, value in EXPECTED_NATIVE_COUNTS.items():
        require(type(native[key]) is int and native[key] == value,
                "Original native count differs: " + key)
    equal(native["phase_counts"], EXPECTED_PHASES, "Original phase counts differ")
    equal(native["phase_counts_observed"], EXPECTED_PHASES, "Original observed phases differ")
    require(len(native["inputs"]) == 84 and len(native["artifacts"]) == 412,
            "Original source/artifact count differs")
    for name, row in native["inputs"].items():
        source = collection.repo / relative_name(name)
        require(row["path"] == str(source), "Native source path differs")
        raw = collection.add(source, row)
        require(collection.add(collection.work / "native-r1/source-inputs" / name) == raw,
                "Original native source snapshot differs")
    verify_artifact_inventory(collection, collection.work / "native-r1", native["artifacts"])
    scope = native["scope"]
    require(scope["default_runtime_adopted"] is False and scope["guest_calls"] == 0 and
            scope["physical_memory_operations"] is False and
            scope["full_linux_acceptance"] == "HOLD" and
            scope["warning_request_counter_present"] is False and
            scope["warning_upper_word_observed"] is True and
            scope["intermediate_memory_writes_observed"] is False and
            scope["accepted_view_lengths_fully_resident"] is True and
            scope["INT64_MAX_allocation_tested"] is False and
            scope["counter_thread_safety_claimed"] is False,
            "Original memory/counter/integration scope differs")
    history = bind_source_history(collection, reports, native)
    builds = bind_builds(collection, native)
    for row in [native["loaded_subject"], native["loaded_linux"]] + [
            item["loaded"] for item in native["controls"]]:
        verify_loaded(collection, row)
    reference = bind_C_reference(collection, native)
    records = bind_native_journals(collection, native)
    replays = bind_replays(collection, native, reports, builds)
    return {
        "original_native_counts": EXPECTED_NATIVE_COUNTS,
        "record_associations": records, "static_builds": builds,
        "original_subject_compiler_invocations": 8, "original_gate_compiler_invocations": 4,
        "original_C_compiler_invocations": 1, "actual_C_reference": reference,
        "source_history": history, "saved_replays": replays, "scope": scope,
        "new_compiler_calls": 0, "new_target_calls": 0, "new_C_calls": 0,
        "new_getter_calls": 0, "new_library_loads": 0, "new_mapping_calls": 0,
        "new_child_processes": 0, "new_guest_calls": 0,
        "original_oracle_or_verifier_reexecuted": False}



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

def load_catalogs(work, collection):
    catalogs = {name: pinned(work, name, CATALOG_PINS) for name in CATALOG_PINS}
    inventory = catalogs["retainer-preparation-r1/input-inventory.json"]
    require(inventory["files_count"] == len(inventory["files"]) == 633 and
            inventory["total_bytes"] == 29709942,
            "Initial complete original file inventory differs")
    files = {}
    for row in inventory["files"]:
        name = relative_name(row["relative_path"])
        require(name not in files and row["path"] == str(work / name),
                "Initial inventory path differs")
        files[name] = row
        collection.add(work / name, row)
    shapes = catalogs["retainer-preparation-r1/report-shapes-and-bindings.json"]
    process = catalogs["retainer-preparation-r1/process-and-relative-discovery.json"]
    require(len(shapes["document_names"]) == len(set(shapes["document_names"])) == 94,
            "Original report inventory differs")
    reports = {name: fixed_json(work, name, files) for name in shapes["document_names"]}
    for pins in (PRIMARY_PINS, PRIMARY_ACQUISITION_PINS):
        for name, (size, digest) in pins.items():
            raw = collection.add(work / name)
            require(len(raw) == size and sha(raw) == digest, "Pinned primary record differs: " + name)
    for name in CATALOG_PINS:
        collection.add(work / name)
    collection.bind_catalog(reports, shapes)
    equal(process["expected_complete_jobs"], EXPECTED_JOBS,
          "Original durable process set differs")
    require(process["unclosed"] == [] and len(process["process_documents"]) == 17,
            "Initial original process discovery is incomplete")
    documents = {name: fixed_json(work, name, files) for name in process["process_documents"]}
    terminal = process_bindings(documents, EXPECTED_JOBS)
    require(len(terminal["verified_required_processes"]) == 18 and
            terminal["launches_without_complete_terminal_in_selected_documents"] == [],
            "Original durable process streams are not complete")
    for job, lengths in EXPECTED_PRIMARY_STREAMS.items():
        row = terminal["verified_required_processes"][job]
        require(tuple(row["verified_stream_assembly"][channel]["bytes"]
                      for channel in ("stdout", "stderr")) == lengths,
                "Complete primary original process stream size differs")
    require(terminal["preserved_prior_nonzero_processes"] == {},
            "The original eighteen-process UUID campaign had an unexpected failure")
    return reports, process["process_documents"], terminal

def source_publication_plan(work, qualified, collection):
    source_names = qualified["source_history"]["source_names"] + [RETAINER_PATH]
    require(len(source_names) == len(set(source_names)) == 37,
            "Expected 36 module files and the new retainer")
    rows = []
    for name in source_names:
        source = ROOT / name if name in (DOCUMENTATION, RETAINER_PATH) else work / "repo" / name
        raw = collection.add(source)
        target = ROOT / relative_name(name)
        rows.append({
            "repository_path": name, "source_path": str(source),
            "publication_path": str(target), "bytes": len(raw), "sha256": sha(raw),
            "git_blob": git(raw),
            "present_before_packaging": target.exists()})
        if target.exists():
            require(raw_regular(target) == raw,
                    "Existing publication path differs from reviewed source")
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

def preflight(work, output):
    work = canonical(str(work.resolve()))
    output = canonical(str(output.resolve()))
    require(ROOT == work / "publication-r2/repo", "Use independent final publication-r2 source staging")
    require(output.is_relative_to(work / "retainer-preparation-r2") and not output.exists(),
            "Use a fresh retainer preflight directory")
    output.mkdir(parents=True, exist_ok=False)
    save(output / "retainer-source.py", raw_regular(Path(__file__)))
    failure = {"schema": PLAN_SCHEMA, "status": "FAIL_PREFLIGHT", "new_target_calls": 0,
               "new_compiler_calls": 0, "archive_created": False, "publication_copied": False}
    try:
        collection = Collector(work)
        reports, process_documents, terminal = load_catalogs(work, collection)
        qualified = qualification(collection, reports)
        source_plan = source_publication_plan(work, qualified, collection)
        collect_tree(collection, work, excluded=(output,))
        for profile in collection.roots[1:]:
            collect_tree(collection, profile)
        for path, row in collection.files.items():
            match_identity(raw_regular(Path(path)), row, path)
        for path, row in collection.system.items():
            match_identity(Path(path).read_bytes(), row, path)
        plan = {
            "schema": PLAN_SCHEMA, "status": "READY_FOR_ROOT_REVIEW",
            "retainer_source": identity(Path(__file__)),
            "work_root": str(work), "publication_root": str(ROOT),
            "initial_original_file_inventory": identity(work / "retainer-preparation-r1/input-inventory.json"),
            "initial_original_files": 633, "initial_original_bytes": 29709942,
            "observed_files": collection.files, "system_prerequisites": collection.system,
            "owned_roots": [str(path) for path in collection.roots],
            "source_publication_plan": source_plan,
            "source_file_count": 37, "artifact_count": 8, "planned_publication_file_count": 45,
            "qualification": qualified,
            "explicit_relative_field_bindings": collection.relative,
            "historical_reader_identity_bindings": collection.historical,
            "original_identity_references_checked": 2573,
            "generic_relative_identity_paths_allowed": False,
            "process_documents": {
                name: identity(work / name) for name in process_documents},
            "original_durable_processes": process_compact(terminal),
            "original_durable_processes_count": 18,
            "protected_fork_children_are_separate": 25,
            "original_raw_JSON_and_u64_bytes_preserved": True,
            "signed_mmap_fd_minus_one_preserved": True,
            "preflight_scope": "Full existing byte/record binding only; no archive, publication copy, original oracle/verifier, decoder, compiler, HIA/C/getter, library, mapping, child or guest execution.",
            "archive_created": False, "publication_copied": False,
            "new_target_calls": 0, "new_compiler_calls": 0,
            "git_refs_updated": 0}
        plan_path = output / "retention-plan.json"
        save(plan_path, dumps(plan))
        report = {
            "schema": PLAN_SCHEMA, "status": "PASS_PREFLIGHT",
            "plan": identity(plan_path), "retainer_source": identity(Path(__file__)),
            "original_reports": 94, "original_identity_references": 2573,
            "explicit_relative_fields": 331, "historical_reader_bindings": 3,
            "original_complete_durable_processes": 18, "protected_fork_children": 25,
            "observed_logical_files": len(collection.files),
            "observed_logical_bytes": sum(row["bytes"] for row in collection.files.values()),
            "unique_payloads": len(collection.objects),
            "planned_source_files": 37, "planned_artifacts": 8, "planned_publication_files": 45,
            "original_native_counts": EXPECTED_NATIVE_COUNTS,
            "replay_reports": qualified["saved_replays"],
            "record_associations": qualified["record_associations"],
            "archive_created": False, "publication_copied": False,
            "new_compiler_calls": 0, "new_HIA_C_getter_calls": 0,
            "new_library_mapping_child_guest_calls": 0, "git_refs_updated": 0}
        save(output / "preflight-report.json", dumps(report))
        print(json.dumps({
            "status": "PASS_PREFLIGHT", "plan": identity(plan_path),
            "report": identity(output / "preflight-report.json"),
            "retainer_source": identity(Path(__file__)),
            "original_processes": 18, "protected_children": 25,
            "relative_fields": 331, "historical_reader_fields": 3,
            "planned_publication_files": 45, "observed_logical_files": len(collection.files),
            "observed_logical_bytes": sum(row["bytes"] for row in collection.files.values()),
            "new_target_calls": 0, "new_compiler_calls": 0, "archive_created": False}, sort_keys=True))
    except BaseException as error:
        failure["error"] = repr(error)
        save(output / "preflight-failure.json", dumps(failure))
        raise

def restore_plan_collection(plan):
    work = canonical(plan["work_root"])
    require(plan["schema"] == PLAN_SCHEMA and plan["status"] == "READY_FOR_ROOT_REVIEW",
            "A completed reviewed preflight plan is required")
    require(ROOT == canonical(plan["publication_root"]) == work / "publication-r2/repo",
            "Wrong final publication staging")
    match_identity(raw_regular(Path(__file__)), plan["retainer_source"], "Reviewed retainer source")
    require(plan["source_file_count"] == 37 and plan["artifact_count"] == 8 and
            plan["planned_publication_file_count"] == 45 and
            plan["archive_created"] is False and plan["publication_copied"] is False,
            "Preflight publication scope differs")
    collection = Collector(work)
    equal([str(path) for path in collection.roots], plan["owned_roots"], "Plan roots differ")
    for name, row in plan["observed_files"].items():
        collection.add(name, row)
    for name, row in plan["system_prerequisites"].items():
        collection.add(name, row)
    collection.relative = plan["explicit_relative_field_bindings"]
    collection.historical = plan["historical_reader_identity_bindings"]
    require(len(collection.relative) == 331 and len(collection.historical) == 3,
            "Reviewed binding table differs")
    return collection


def readme(summary):
    lines = [
        "# Frozen ordinary UUID/GUID native evidence",
        "",
        "This package preserves complete existing observations and their source/compiler/artifact bytes.",
        "The retainer and its archive reader perform byte and saved-record checks only. They do not run",
        "the original verifier, static decoder, compiler, HIA subject, C wrapper, getter, library,",
        "mmap/mprotect/munmap, target child, guest or kernel consumer.",
        "",
        "## Qualification recorded by the original campaign",
        "",
        "| Observation | Actual original count |",
        "| --- | ---: |",
        "| Ordinary correct HIA calls | 13,951 |",
        "| Geometry calls | 72 |",
        "| Same-allocation calls | 9 |",
        "| Protected host-child calls | 25 |",
        "| All correct HIA calls | 14,057 |",
        "| Compiled incorrect HIA calls | 3 |",
        "| All HIA / original-C wrapper / getter calls, separately | 14,060 each |",
        "| Selected original API entries | 13,909 |",
        "| Attempt/return records | 84,360 |",
        "| Separate between-call input updates | 6 |",
        "| Independently owned allocation occurrences or mappings | 36,520 |",
        "| Frozen native source inputs | 84 |",
        "| Original native artifact files | 412 |",
        "| Actual original-C depfile inputs | 19 |",
        "",
        "The 84,216-line main event journal contains 84,210 attempt/return records and six",
        "input-update records. Twenty-five protected children contribute a further 150",
        "attempt/return records. Updates are not function calls.",
        "",
        "Each saved replay rejected 154 malformed records, rechecked four builds and twelve",
        "export paths, recorded four pinned static decoder invocations and four blocked",
        "execution probes, and retained 526 input identities. These were the original two",
        "saved-result replays. They are not rerun by retention.",
        "The original replay reports retain their legacy new_child_processes=0 field unchanged.",
        "It describes new target/protected children, not all child programs: each original replay",
        "actually ran four separately recorded static decoder programs. Derived summaries keep",
        "static_decoders=4 and label new target-child, subject, wrapper, getter, compiler and",
        "target-library counts separately as zero.",
        "",
        "## Memory and observation boundaries",
        "",
        "The three success/refusal/recovery sequences retain their actual allocations.",
        "Only captured input bytes change in six separately recorded transitions; each transition",
        "starts at the prior actual postimage and ends at the next call's actual preimage.",
        "Outputs, allocation addresses and guards remain continuous.",
        "",
        "The twenty-five fork children retain all nine files per child, including process",
        "wait/exit/timeout results, full stdout/stderr, events and inherited HIA/C before/after text.",
        "Nine calls use admitted fully resident views. Sixteen are explicitly raw-ABI shape",
        "negatives with inaccessible data pages; they are not huge admitted resident views.",
        "Eighty-six ordinary three-page mappings retain all 352,256 accessible middle-page bytes",
        "before and after. Inaccessible guard bytes are not claimed observed. The original",
        "mmap fd=-1 remains a signed integer. These children are separate from the eighteen",
        "original durable h processes, and use inherited target libraries plus the recorded",
        "ctypes.CDLL(None) system mapping handle.",
        "",
        "The getter's upper word is observed as fixed zero. No warning-request counter exists.",
        "Before/after records do not measure intermediate stores or prove concurrency safety.",
        "",
        "## Original stages and immutable identities",
        "",
        "SOURCE_ONLY commit: " + SOURCE_COMMIT + ".",
        "Fixed HeptaKernel input snapshot: " + BASE_COMMIT + "; it has no .git directory.",
        "Fixed Linux original revision: " + LINUX_COMMIT + ".",
        "The original repository prose, original source-publication prose, and final native prose",
        "remain separate complete files. The current reader was corrected before native execution",
        "and is pinned by all 84-input native and replay records. Three historical fields still",
        "bind the complete earlier reader snapshot; their original paths and bytes are not rewritten.",
        "",
        "The author/source interpreter, synthetic reader preparation, actual native campaign,",
        "and actual saved replays retain separate reports and process receipts. Source-only",
        "interpretation and synthetic controls receive no native credit.",
        "The earlier failed retention preflight and its complete source/receipts are also retained.",
        "That control-record schema mismatch was corrected only in the new byte retainer; original",
        "native observations, saved replays and their qualified source snapshot were unchanged.",
        "",
        "## Archive and files",
        "",
        "The eight artifacts are manifest.json, evidence.tar.xz, native-report.json,",
        "saved-replay-report.json, process-observations.json, terminal-statuses.json,",
        "summary.json and this README. The native report and producer replay copies retain",
        "their original bytes. Both producer and root reports and all raw inputs are inside",
        "the archive. All original acquisition JSON, stdout/stderr, journals, protected pages,",
        "source snapshots, compiler outputs and complete C/HIA ELF/text bytes remain recoverable.",
        "",
        "The archive manifest maps each original absolute logical path to a SHA-256-addressed",
        "payload. Deduplication is lossless; original file bytes, lengths and Git blob identities",
        "are checked. The first tar member is manifest.json, followed by every unique payload.",
        "No archive member is extracted by verification. /usr tool binaries remain explicit",
        "pinned system prerequisites; their metadata is not a claim of packaging the whole OS.",
        "",
        "The 331 relative identity fields have exact pinned document/JSON-pointer bindings.",
        "There is no generic permission to resolve relative paths. All three historical reader",
        "conflicts resolve only to their exact retained old file.",
        "",
        "Archive bytes: " + str(summary["archive"]["bytes"]) + ".",
        "Archive SHA-256: " + summary["archive"]["sha256"] + ".",
        "Logical files: " + str(summary["logical_files"]) + ".",
        "Unique payloads: " + str(summary["unique_objects"]) + ".",
        "",
        "Run the standalone full-member reader:",
        "",
        chr(96) * 3 + "sh",
        "/usr/bin/python3.14 -I -S -B tools/retain_linux_uuid_guid_v1_evidence.py \\",
        "  --verify-archive validation/native-linux-uuid-guid-v1-20261228/evidence.tar.xz \\",
        "  --expected-sha256 " + summary["archive"]["sha256"],
        chr(96) * 3,
        "",
        "The command checks every archive member. It does not recreate native qualification",
        "or execute the original proof gate or saved replay.",
        "",
        "Default runtime adoption remains false. The EFI consumer, random generation, syscalls,",
        "physical memory, devices, guest behavior and whole-kernel coverage are not qualified",
        "by this component. Full Linux acceptance remains HOLD.",
        "",
    ]
    return "\n".join(lines)


def package(plan_path, output, extra_evidence):
    plan_path = canonical(str(plan_path.resolve()))
    plan_raw = raw_regular(plan_path)
    plan = strict(plan_raw)
    collection = restore_plan_collection(plan)
    work = collection.work
    output = canonical(str(output.resolve()))
    require(output.is_relative_to(ROOT / "validation") and not output.exists(),
            "Packaging requires a fresh validation output in final publication staging")
    require(plan_path.is_relative_to(work / "retainer-preparation-r2"),
            "Use the reviewed original preflight plan")
    collection.add(plan_path)
    for row in plan["source_publication_plan"]:
        source = canonical(row["source_path"])
        target = canonical(row["publication_path"])
        require(target == ROOT / relative_name(row["repository_path"]),
                "Publication target differs from plan")
        raw = collection.add(source, row)
        if target.exists():
            require(raw_regular(target) == raw, "Existing final publication source differs")
        else:
            save(target, raw)
        collection.add(target, row)
    collect_tree(collection, work / "retainer-preparation-r2")
    for path in extra_evidence:
        path = canonical(str(path.resolve()))
        require(path.is_relative_to(work) and not path.is_relative_to(work / "repo") and
                not path.is_relative_to(work / "native-r1") and
                not path.is_relative_to(work / "build-r1") and
                not path.is_relative_to(ROOT),
                "Extra evidence must be separately named local acquisition/review material")
        if path.is_dir():
            collect_tree(collection, path)
        else:
            collection.add(path)
    documents = {}
    for name, row in plan["process_documents"].items():
        raw = collection.add(work / relative_name(name), row)
        documents[name] = strict(raw)
    terminal = process_bindings(documents, EXPECTED_JOBS)
    equal(process_compact(terminal), plan["original_durable_processes"],
          "Original process observations changed after preflight")
    process_observations = {
        "schema": "heptakernel.uuid-guid-complete-process-documents.v1",
        "documents": {
            name: {"identity": identity(work / name),
                   "original_utf8": raw_regular(work / name).decode("utf-8")}
            for name in plan["process_documents"]},
        "original_durable_processes": 18, "protected_fork_children_separately_retained": 25,
        "original_u64_text_not_reformatted": True, "signed_mmap_fd_minus_one_preserved": True,
        "original_request_and_API_documents_retained_as_recorded": True,
        "new_target_calls": 0, "new_compiler_calls": 0,
        "retention_preparation_receipts_retained_in_archive": True}
    qualified = plan["qualification"]
    manifest = {
        "schema": SCHEMA, "files": collection.files, "system_prerequisites": collection.system,
        "owned_roots": [str(path) for path in collection.roots],
        "original_work_root": str(work), "original_repository_root": str(work / "repo"),
        "publication_repository_root": str(ROOT), "qualification": qualified,
        "scope": qualified["scope"], "preflight_plan": identity(plan_path),
        "relative_field_bindings": collection.relative,
        "historical_reader_identity_bindings": collection.historical,
        "generic_relative_identity_paths_allowed": False,
        "original_raw_unsigned_and_signed_integer_text_preserved": True,
        "new_target_calls": 0, "new_compiler_calls": 0,
        "archive_reader_scope": "Full byte identities, without extraction, original proof, oracle, decoder, target, library, mapping or guest execution."}
    output.mkdir(parents=True, exist_ok=False)
    manifest_raw = dumps(manifest)
    save(output / "manifest.json", manifest_raw)
    archive_path = output / "evidence.tar.xz"
    with tarfile.open(archive_path, "x:xz", preset=6, format=tarfile.USTAR_FORMAT) as archive:
        entries = [("manifest.json", None, manifest_raw)] + [
            ("objects/" + digest, collection.objects[digest], None)
            for digest in sorted(collection.objects)]
        for name, path, inline in entries:
            raw = inline if path is None else raw_regular(path)
            if path is not None:
                require(sha(raw) == name[8:], "Payload changed before archive write")
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            info.mode = 0o644
            info.mtime = 0
            info.uid = info.gid = 0
            archive.addfile(info, io.BytesIO(raw))
    verified = verify_archive(archive_path)
    for name, row in collection.files.items():
        match_identity(raw_regular(Path(name)), row, "Original after packaging: " + name)
    require(raw_regular(plan_path) == plan_raw, "Preflight plan changed during packaging")
    save(output / "native-report.json", raw_regular(work / NATIVE_REPORT))
    save(output / "saved-replay-report.json", raw_regular(work / REPLAY_REPORTS[0]))
    save(output / "process-observations.json", dumps(process_observations))
    terminal["protected_fork_children_are_not_durable_h_jobs"] = 25
    save(output / "terminal-statuses.json", dumps(terminal))
    summary = dict(verified,
        manifest=identity(output / "manifest.json"), preflight_plan=identity(plan_path),
        native_report=identity(work / NATIVE_REPORT),
        producer_saved_replay=identity(work / REPLAY_REPORTS[0]),
        root_saved_replay=identity(work / REPLAY_REPORTS[1]),
        final_source_files=plan["source_publication_plan"],
        explicit_relative_identity_fields=331, historical_reader_bindings=3,
        original_complete_durable_processes=18, protected_fork_children=25,
        source_file_count=37, artifact_count=8, publication_file_count=45,
        original_reports_and_bytes_unchanged=True,
        original_oracle_or_verifier_reexecuted=False)
    save(output / "summary.json", dumps(summary))
    save(output / "README.md", readme(summary).encode("utf-8"))
    require({path.name for path in output.iterdir()} == ARTIFACTS,
            "Eight-artifact publication inventory differs")
    def publication_row(name, path):
        row = identity(path)
        return {"repository_path": name, "local_path": row["path"], "bytes": row["bytes"],
                "sha256": row["sha256"], "git_blob": row["git_blob"]}
    inventory = {
        "schema": "heptakernel.linux-uuid-guid-publication.v1",
        "files": [
            publication_row(row["repository_path"], Path(row["publication_path"]))
            for row in plan["source_publication_plan"]] + [
            publication_row(str(path.relative_to(ROOT)), path)
            for path in sorted(output.iterdir())],
        "source_file_count": 37, "artifact_count": 8, "file_count": 45,
        "source_only_commit": SOURCE_COMMIT, "native_evidence_commit": None,
        "all_local_paths_in_publication_staging": True,
        "original_snapshot_unchanged": True, "git_refs_updated": 0}
    require(len(inventory["files"]) == 45 and
            len({row["repository_path"] for row in inventory["files"]}) == 45,
            "Final publication path set differs")
    inventory_path = work / "publication-r2/publication-inventory-r1.json"
    save(inventory_path, dumps(inventory))
    print(json.dumps({
        "status": "PASS", "archive": identity(archive_path), "summary": identity(output / "summary.json"),
        "inventory": identity(inventory_path), "logical_files": verified["logical_files"],
        "unique_objects": verified["unique_objects"], "logical_bytes": verified["logical_bytes"],
        "unique_bytes": verified["unique_bytes"], "publication_files": 45,
        "new_target_calls": 0, "new_compiler_calls": 0, "git_refs_updated": 0}, sort_keys=True))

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
