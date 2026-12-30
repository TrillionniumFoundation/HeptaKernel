#!/usr/bin/env python3
"""Retain completed bounded IPv4 parser observations as immutable data.

No project module is imported. Packaging consumes an exact reviewed plan.
The standalone archive reader visits every original payload without extraction
or execution. Existing original reports and process acquisitions are pinned.
Preparation uncertainty remains separate from completed native qualification.
"""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
import stat
import sys
import tarfile
from pathlib import Path

SCHEMA = "heptakernel.linux-in4-pton-retained-evidence.v1"
PLAN_SCHEMA = "heptakernel.linux-in4-pton-retention-plan.v1"
PART_SCHEMA = "heptakernel.linux-in4-pton-archive-parts.v1"
PROCESS_SCHEMA = "heptakernel.linux-in4-pton-original-process-observations.v1"
PART_BYTES = 5 * 1024 * 1024
WRITE_ROOT = None
BASE = Path("/home/qq/heptakernel-b6dee9659703")
SOURCE_WORK = BASE / "in4-pton-v1"
C_WORK = BASE / "in4-pton-v1-C-preparation-r1"
WORK = BASE / "in4-pton-v1-native-r1"
REPO = WORK / "repo"
PREP = WORK / "retainer-preparation-r1"
PUBLICATION = WORK / "publication-r1"
DONOR = PREP / "donor-string-token-retainer-v1.py.txt"
DONOR_SHA256 = "b3a5c0aa1782df6f20b034eb03aa001ef9768aa7578388353f5a5e0376e694f5"
RETAINER_PATH = "tools/retain_linux_in4_pton_v1_evidence.py"
DOC_PATH = "docs/native-linux-in4-pton-v1-native-qualification.md"
VALIDATION = "validation/native-linux-in4-pton-v1-20261228"
OWNED = (SOURCE_WORK, C_WORK, WORK)
UUID_FIXTURES = (
 BASE / "uuid-guid-v1/build-r1/report.json",
 BASE / "uuid-guid-v1/build-r1/subject.so")
C_CHECKER_ORIGIN = BASE / "string-token-v1-C-preparation-r1/repo/tools/check_linux_string_token_v1_host_reference.py"
EXTERNAL = (BASE / "toolchains-v2/profiles/core",
            BASE / "toolchains-v2/profiles/disjoint") + UUID_FIXTURES + (C_CHECKER_ORIGIN,)
READ_ROOTS = OWNED + EXTERNAL + (Path("/usr"),)
EXCLUDED = (PREP, PUBLICATION, WORK / "Git-publication-r1")
SOURCE_COMMIT = "1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20"
C_SOURCE_COMMIT = "0ec2cdf1f7d72ac3d4a94e7c4a69bf2789e0bb5a"
UNKNOWN_PREPARATION_JOB = "1a2c48f0de7-49c7-1bd1b"
PREPARATION_REPORTS = json.loads("{\n  \"author\": [\n    \"in4-pton-v1/author-source-r1.json\",\n    14254,\n    \"d36d536fc6fe49674c9e55a396b225d04b64f62680b0c59135ab41321ed4b146\"\n  ],\n  \"source\": [\n    \"in4-pton-v1/source-eval-r1/report.json\",\n    5415,\n    \"4c9342247f58bfc0537cf374468cb62e42e8f613a75f8fb10cd0c8d06e1c5bfa\"\n  ],\n  \"source-inventory\": [\n    \"in4-pton-v1/source-publication-inventory-r1.json\",\n    7166,\n    \"ca2401bea459c0f9ceed181ea80d35138fdc08707b13c53cd68a5cbeacd31cb9\"\n  ],\n  \"C-source\": [\n    \"in4-pton-v1-C-preparation-r1/host-reference-preflight-r1/report.json\",\n    8737,\n    \"0c6bc9c337fc8cb537106d72083bdff12994c619bb61e1f199936aa93df11cb3\"\n  ],\n  \"synthetic\": [\n    \"in4-pton-v1-native-r1/harness-synthetic-preflight-r1.json\",\n    36616,\n    \"944ad079ea6730dfaa8986a0ea83c01b32b668055d2e5909df92e756e5c0ed29\"\n  ],\n  \"handoff\": [\n    \"in4-pton-v1-native-r1/native-harness-handoff-r1.json\",\n    16370,\n    \"943eba8d985a667c8ed40e3b7f2b29d6a38a49b57aa30988c406ec82e61a5a47\"\n  ]\n}")
PREPARATION_RECEIPTS = json.loads("{\n  \"in4-pton-v1/terminal-provenance/root-source-stage-acquisition-r1.json\": [\n    839337,\n    \"a85d159ed114bed0440caf456d37d8812f25beb4ee449706db1e667a770adadf\"\n  ],\n  \"in4-pton-v1/terminal-provenance/root-source-publication-acquisition-r1.json\": [\n    511637,\n    \"59c488f61eaa4af8abd5aac8ccfb8736e5ae41abcdeec90d45f21d2e96cf468d\"\n  ],\n  \"in4-pton-v1-C-preparation-r1/terminal-acquisition-r1.json\": [\n    263636,\n    \"42f8cfc268f82093842a7808c663b3dd94e83830d4629c9c7f9379ef6ef19217\"\n  ],\n  \"in4-pton-v1-C-preparation-r1/root-C-publication-acquisition-r1.json\": [\n    376357,\n    \"294f4f7c98ff810ee2d1d15c8288ea375bd74da2058e368e1c478c01fcef17a2\"\n  ],\n  \"in4-pton-v1-native-r1/native-harness-preparation-r1/terminal-acquisition-r1.json\": [\n    221528,\n    \"d8755cd8acfb32d17fbbff91ee522c5e45323fa34143d2b2b71c3c387dd95c51\"\n  ],\n  \"in4-pton-v1-native-r1/native-harness-preparation-r1/handoff-terminal-acquisition-r1.json\": [\n    27429,\n    \"44f0a2950bdd20734004d875929b89af4f8f220c36b6da3957247c98fe060249\"\n  ],\n  \"in4-pton-v1-native-r1/retainer-discovery-acquisition-r1.json\": [\n    7458,\n    \"9f7b84ca2473e899879199051808ae0d1b6dc6bf4d20bcd7c2fc6a4fa96438af\"\n  ]\n}")
# All numbers below are pinned completed observations, not future schedule estimates.
OBSERVATIONS = json.loads("{\n  \"reports\": {\n    \"build\": [\n      \"in4-pton-v1-native-r1/build-r1/report.json\",\n      7983,\n      \"c171ee20f4603c095a56ad42e8f26e5c304493284aa9f453428043cf2ddfc58b\"\n    ],\n    \"native\": [\n      \"in4-pton-v1-native-r1/native-r1/report.json\",\n      257508,\n      \"f700e1ef86cb1ccc493524396e63eca947ecf26879910e3a0390dacee56ef0d5\"\n    ],\n    \"replay\": [\n      \"in4-pton-v1-native-r1/root-saved-replay-r1/report.json\",\n      223327,\n      \"49c9fa30111e594c3761985db1b3d2e10cc15eaad62e3925be77df6a2d372096\"\n    ]\n  },\n  \"receipts\": {\n    \"in4-pton-v1-native-r1/terminal-provenance/root-build-native-public-replay-r1.json\": [\n      36500,\n      \"ca48353eed867ecaf0d95712b61d0a660909ebf3fbc4cab3f839152707d5c72a\"\n    ],\n    \"in4-pton-v1-native-r1/terminal-provenance/root-complete-native-read-r1.json\": [\n      347903,\n      \"f1fa00a16278a544a57c6a821eb97a86e542849958061dc3f83704e2fbdc793f\"\n    ],\n    \"in4-pton-v1-native-r1/terminal-provenance/root-complete-replay-read-r1.json\": [\n      301931,\n      \"af890cc41fbfedbb31194af796a1a7267c9650eecdc9a2bcd50f3e9dbda57db3\"\n    ],\n    \"in4-pton-v1-native-r1/source-publication-r1/root-harness-publication-acquisition-r1.json\": [\n      1485894,\n      \"d3edd9a20e18b48d46d3810815b686eb85ac6062b7d6a36478884e5e722a3a48\"\n    ]\n  },\n  \"required_jobs\": {\n    \"1a2c42909c6-49c7-1b1fb\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c42e2a5b-49c7-1b278\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c437e4ab-49c7-1b35d\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c43e363d-49c7-1b41c\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c442fb0e-49c7-1b4a4\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c44b713d-49c7-1b565\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c44c37a2-49c7-1b579\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c45d5738-49c7-1b715\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c468bad5-49c7-1b859\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c4697a6a-49c7-1b86e\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c46c9b19-49c7-1b8c8\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c46ea1bc-49c7-1b8fb\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c473f01a-49c7-1b9a8\": [\n      \"correct-build\",\n      0\n    ],\n    \"1a2c4762aa0-49c7-1b9dc\": [\n      \"native-once\",\n      0\n    ],\n    \"1a2c47919ec-49c7-1ba35\": [\n      \"root-public-saved-replay-once\",\n      0\n    ]\n  },\n  \"native_counts\": {\n    \"actual_allocations\": 4780,\n    \"actual_call_events\": 7206,\n    \"actual_native_entry_calls\": 3603,\n    \"between_call_update_events\": 2,\n    \"fixed_zero_upper_word_sum\": 0,\n    \"geometry_calls\": 64,\n    \"incorrect_variant_calls\": 3,\n    \"linux_getter_calls\": 1201,\n    \"linux_original_algorithm_entries\": 1142,\n    \"linux_wrapper_calls\": 1201,\n    \"ordinary_calls\": 1076,\n    \"protected_calls\": 33,\n    \"raw_shape_calls\": 17,\n    \"reuse_calls\": 8,\n    \"subject_calls\": 1198,\n    \"total_hia_calls\": 1201\n  },\n  \"replay_counts\": {\n    \"malformed_record_rejections\": 431,\n    \"new_compiler_calls\": 0,\n    \"new_library_loads\": 0,\n    \"new_linux_getter_calls\": 0,\n    \"new_linux_wrapper_calls\": 0,\n    \"new_subject_calls\": 0,\n    \"new_target_child_processes\": 0,\n    \"original_C_dependency_files\": 12,\n    \"saved_actual_allocations\": 4780,\n    \"saved_actual_call_events\": 7206,\n    \"saved_actual_native_entry_calls\": 3603,\n    \"saved_between_call_update_events\": 2,\n    \"saved_fixed_zero_upper_word_sum\": 0,\n    \"saved_geometry_calls\": 64,\n    \"saved_incorrect_calls\": 3,\n    \"saved_linux_getter_calls\": 1201,\n    \"saved_linux_wrapper_calls\": 1201,\n    \"saved_ordinary_calls\": 1076,\n    \"saved_original_algorithm_entries\": 1142,\n    \"saved_protected_calls\": 33,\n    \"saved_raw_shape_calls\": 17,\n    \"saved_reuse_calls\": 8,\n    \"saved_total_hia_calls\": 1201,\n    \"static_builds_recomputed\": 4,\n    \"static_export_paths_recomputed\": 4\n  },\n  \"build_stacks\": {\n    \"colon-not-terminator\": {\n      \"native_linux_in4_pton_v1\": {\n        \"body_bytes\": 5464,\n        \"required_stack_bytes\": 20512\n      }\n    },\n    \"correct\": {\n      \"native_linux_in4_pton_v1\": {\n        \"body_bytes\": 5464,\n        \"required_stack_bytes\": 20512\n      }\n    },\n    \"octet-limit-256\": {\n      \"native_linux_in4_pton_v1\": {\n        \"body_bytes\": 5464,\n        \"required_stack_bytes\": 20512\n      }\n    },\n    \"skip-failed-end\": {\n      \"native_linux_in4_pton_v1\": {\n        \"body_bytes\": 5464,\n        \"required_stack_bytes\": 20512\n      }\n    }\n  },\n  \"native_artifacts\": 489,\n  \"replay_inputs\": 613,\n  \"source_revision\": \"dad3b2c8c6bfe983e49cd64578aad9a82c3ceb4a\"\n}")
REPORT_PINS = dict(PREPARATION_REPORTS)
RECEIPT_PINS = dict(PREPARATION_RECEIPTS)
REQUIRED_JOBS = {}

# Unchanged reviewed string-util R2 primitive: execution_guard
def execution_guard(event, arguments):
    if event == "subprocess.Popen" or event.startswith("os.exec") or event.startswith("os.spawn") or event in (
        "os.posix_spawn", "os.system", "os.fork", "os.forkpty", "ctypes.dlopen",
        "ctypes.dlsym", "ctypes.call_function", "ctypes.call_method", "socket.connect"):
        raise PermissionError("This retainer only reads and writes data: " + event)

# Unchanged reviewed helpers R5 primitive: sha

# Unchanged reviewed string-util R2 primitive: sha
def sha(raw):return hashlib.sha256(raw).hexdigest()

# Unchanged reviewed helpers R5 primitive: git

# Unchanged reviewed string-util R2 primitive: git
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

# Unchanged reviewed helpers R5 primitive: dumps

# Unchanged reviewed string-util R2 primitive: dumps
def dumps(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()

# Unchanged reviewed helpers R5 primitive: strict

# Unchanged reviewed string-util R2 primitive: strict
def strict(raw):
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError("Duplicate key")
            value[key]=item
        return value
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)

# Unchanged reviewed helpers R5 primitive: raw_regular

# Unchanged reviewed string-util R2 primitive: raw_regular
def raw_regular(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError("Expected ordinary independently owned file: "+str(path))
    raw=path.read_bytes()
    after=path.lstat()
    if (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError("File changed while reading: "+str(path))
    return raw

# Unchanged reviewed helpers R5 primitive: identity

# Unchanged reviewed string-util R2 primitive: identity
def identity(path):
    raw=raw_regular(path)
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git(raw))

# Unchanged reviewed helpers R5 primitive: save

# Unchanged reviewed string-util R2 primitive: save
def save(path,raw):
    require(WRITE_ROOT is not None,"Data-write root has not been established")
    path=canonical(str(path))
    allowed_path(path,(WRITE_ROOT,))
    path.parent.mkdir(parents=True,exist_ok=True)
    allowed_path(path,(WRITE_ROOT,))
    with path.open("xb") as stream:stream.write(raw)

# Unchanged reviewed helpers R5 primitive: canonical

# Unchanged reviewed string-util R2 primitive: canonical
def canonical(name):
    if type(name) is not str or not name.startswith("/") or name=="/" or "\0" in name:
        raise ValueError("Expected canonical absolute path")
    if any(part in ("",".","..") for part in name[1:].split("/")) or str(Path(name))!=name:
        raise ValueError("Noncanonical path component")
    return Path(name)

# Unchanged reviewed helpers R5 primitive: require

# Unchanged reviewed string-util R2 primitive: require
def require(value,message):
    if not value:raise ValueError(message)

# Unchanged reviewed helpers R5 primitive: allowed_path

# Unchanged reviewed string-util R2 primitive: allowed_path
def allowed_path(path,roots):
    canonical(str(path))
    require(path==path.resolve(),"Symlink in retained path")
    require(any(path.is_relative_to(root) for root in roots),"Path outside explicit evidence roots: "+str(path))

# Unchanged reviewed helpers R5 primitive: verify_tar_bytes

# Unchanged reviewed string-util R2 primitive: verify_tar_bytes
def verify_tar_bytes(raw,original):
    objects=None;manifest=None;seen=set();total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as archive:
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
    return dict(schema=SCHEMA,status="PASS",archive=original,
                logical_files=len(manifest["files"]),unique_objects=len(objects),
                logical_bytes=sum(row["bytes"] for row in manifest["files"].values()),
                unique_bytes=total,all_members_read=True,extracted_files=0,
                new_target_calls=0,new_compiler_calls=0,qualification=manifest["qualification"])

# Unchanged reviewed helpers R5 primitive: archive_identity

# Unchanged reviewed string-util R2 primitive: archive_identity
def archive_identity(raw):
    return {"logical_name":"evidence.tar.xz","bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw)}

# Unchanged reviewed helpers R5 primitive: verify_archive

# Unchanged reviewed string-util R2 primitive: verify_archive
def verify_archive(path,expected_sha256=None):
    path=canonical(str(Path(path).absolute()))
    raw=raw_regular(path);source=identity(path)
    if path.name=="archive-parts.json":
        descriptor=strict(raw)
        require(set(descriptor)=={"schema","archive","part_bytes","parts","part_count","reassembly"},
                "Unexpected archive descriptor fields")
        require(descriptor["schema"]==PART_SCHEMA and descriptor["part_bytes"]==PART_BYTES and
                descriptor["reassembly"]=="Concatenate parts in index order without modifying any byte.",
                "Wrong archive part format")
        original=descriptor["archive"]
        require(set(original)=={"logical_name","bytes","sha256","git_blob"} and
                original["logical_name"]=="evidence.tar.xz" and type(original["bytes"]) is int and
                0<original["bytes"]<=512*1024*1024 and re.fullmatch("[0-9a-f]{64}",original["sha256"]) and
                re.fullmatch("[0-9a-f]{40}",original["git_blob"]),"Invalid complete archive identity")
        parts=descriptor["parts"]
        require(type(parts) is list and type(descriptor["part_count"]) is int and descriptor["part_count"]==len(parts)==
                (original["bytes"]+PART_BYTES-1)//PART_BYTES,"Wrong archive part count")
        chunks=[];offset=0;part_identities=[]
        for index,row in enumerate(parts):
            require(set(row)=={"index","name","offset","bytes","sha256","git_blob"} and
                    type(row["index"]) is int and row["index"]==index and row["name"]=="evidence.tar.xz.part-%04d"%index and
                    type(row["offset"]) is int and row["offset"]==offset and type(row["bytes"]) is int and
                    row["bytes"]==min(PART_BYTES,original["bytes"]-offset),
                    "Noncanonical archive part order, path or extent")
            target=path.parent/row["name"];allowed_path(target,(path.parent,))
            chunk=raw_regular(target);match_identity(chunk,row,str(target))
            chunks.append(chunk);part_identities.append(identity(target));offset+=len(chunk)
        assembled=b"".join(chunks)
        equal(archive_identity(assembled),original,"Complete reassembled archive differs")
        require(raw_regular(path)==raw,"Archive descriptor changed during reading")
        for row in part_identities:match_identity(raw_regular(Path(row["path"])),row,row["path"])
    else:
        original=archive_identity(raw);assembled=raw;part_identities=[]
        require(len(raw)<=512*1024*1024,"Archive exceeds this bounded reader's format limit")
    if expected_sha256 is not None:require(original["sha256"]==expected_sha256,"Archive SHA differs")
    result=verify_tar_bytes(assembled,original)
    require(identity(path)==source,"Archive source changed during complete member reading")
    result.update(archive_source=source,archive_parts=part_identities,all_parts_read=True)
    return result

# Unchanged reviewed helpers R5 primitive: equal

# Unchanged reviewed string-util R2 primitive: equal
def equal(actual,expected,message):
    require(dumps(actual)==dumps(expected),message)

# Unchanged reviewed helpers R5 primitive: nested_objects

# Unchanged reviewed string-util R2 primitive: nested_objects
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

# Unchanged reviewed helpers R5 primitive: assemble_process_channel

# Unchanged reviewed string-util R2 primitive: assemble_process_channel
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

# Unchanged reviewed helpers R5 primitive: pointer_part

# Unchanged reviewed string-util R2 primitive: pointer_part
def pointer_part(value):
    return value.replace("~","~0").replace("/","~1")

# Unchanged reviewed helpers R5 primitive: pointer_value

# Unchanged reviewed string-util R2 primitive: pointer_value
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

# Unchanged reviewed helpers R5 primitive: relative_name

# Unchanged reviewed string-util R2 primitive: relative_name
def relative_name(value):
    require(type(value) is str and value and not value.startswith("/") and
            all(p not in ("",".","..") for p in value.split("/")) and
            str(Path(value))==value,"Noncanonical relative inventory name")
    return value

# Unchanged reviewed helpers R5 primitive: match_identity

# Unchanged reviewed string-util R2 primitive: match_identity
def match_identity(raw, expected, label):
    require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"],
            "Frozen bytes differ: " + label)
    for key in ("git_blob", "computed_git_blob"):
        if key in expected:
            require(git(raw) == expected[key], "Frozen Git identity differs: " + label)

# Unchanged reviewed helpers R5 primitive: file_identity_fields

# Unchanged reviewed string-util R2 primitive: file_identity_fields
def file_identity_fields(value):
    return (isinstance(value, dict) and {"bytes", "sha256"} <= set(value)
            and ("path" in value or "local_path" in value))

# Unchanged reviewed helpers R5 primitive: identities_in_document

# Unchanged reviewed string-util R2 primitive: identities_in_document
def identities_in_document(value, pointer=""):
    if isinstance(value, dict):
        if file_identity_fields(value):
            yield pointer, value
        for name, child in value.items():
            yield from identities_in_document(child, pointer + "/" + pointer_part(name))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from identities_in_document(child, pointer + "/" + str(index))

# Unchanged reviewed string-util R2 primitive: Collection
class Collection:
    """Exact original paths are labels; no relocation or executable loading."""
    def __init__(self):
        self.files = {}
        self.objects = {}
        self.system = {}
        self.references = []
        self.documents = {}

    def add(self, path, expected=None):
        path = canonical(str(path))
        allowed_path(path, READ_ROOTS)
        raw = raw_regular(path)
        if expected is not None:
            match_identity(raw, expected, str(path))
        row = dict(bytes=len(raw), sha256=sha(raw), git_blob=git(raw))
        if path.is_relative_to(Path("/usr")):
            row["path"] = str(path)
            if str(path) in self.system:
                equal(row, self.system[str(path)], "System prerequisite changed")
            self.system[str(path)] = row
            return raw
        row["object"] = "objects/" + row["sha256"]
        if str(path) in self.files:
            equal(row, self.files[str(path)], "Retained original changed: " + str(path))
        if row["object"] in self.objects:
            require(self.objects[row["object"]] == raw, "Digest collision")
        self.files[str(path)] = row
        self.objects[row["object"]] = raw
        return raw

    def document(self, path, expected=None):
        raw = self.add(path, expected)
        value = strict(raw)
        self.documents[str(path)] = value
        return value

    def bind(self, document_path, pointer, record, relative_base=None):
        require(type(record.get("bytes")) is int and record["bytes"] >= 0 and
                type(record.get("sha256")) is str and
                re.fullmatch("[0-9a-f]{64}", record["sha256"]),
                "Invalid declared file identity")
        original_name = record.get("path", record.get("local_path"))
        require(type(original_name) is str, "Missing exact original file name")
        if original_name.startswith("/"):
            path = canonical(original_name)
            mode = "original-absolute-path"
        else:
            require(relative_base is not None, "Unspecified relative record: " + pointer)
            path = relative_base / relative_name(original_name)
            mode = "explicit-document-repository-relative-path"
        raw = self.add(path)
        if "byte_offset" in record:
            offset = record["byte_offset"]
            require(type(offset) is int and 0 <= offset <= len(raw) and
                    record["bytes"] <= len(raw) - offset, "Invalid declared original region")
            match_identity(raw[offset:offset+record["bytes"]], record, pointer)
            mode += "-exact-byte-region"
        else:
            match_identity(raw, record, pointer)
        self.references.append(dict(document=str(document_path), pointer=pointer,
                                    recorded_identity=record, target=str(path), binding=mode))
        return raw

    def bind_document(self, path, value, relative_base=None):
        for pointer, row in identities_in_document(value):
            self.bind(path, pointer, row, relative_base)

    def collect_tree(self, directory):
        require(directory.is_dir() and not directory.is_symlink(), "Missing owned root")
        for path in sorted(directory.rglob("*")):
            if any(path == item or path.is_relative_to(item) for item in EXCLUDED):
                continue
            require(not path.is_symlink(), "Symlink in owned evidence")
            if path.is_file():
                self.add(path)

    def stats(self):
        return dict(logical_files=len(self.files),
                    unique_objects=len(self.objects),
                    logical_bytes=sum(v["bytes"] for v in self.files.values()),
                    unique_bytes=sum(len(v) for v in self.objects.values()),
                    system_prerequisites=len(self.system),
                    declared_identity_bindings=len(self.references))

# Unchanged reviewed string-util R2 primitive: exact_counts
def exact_counts(value, counts, label):
    for key, expected in counts.items():
        require(type(value.get(key)) is int and value[key] == expected,
                "Frozen observation count differs: " + label + "/" + key)



def configure_observations():
    require(type(OBSERVATIONS) is dict,
            "Actual root build/native/saved-replay pins have not been frozen; this is a design draft")
    require(set(OBSERVATIONS)=={"reports","receipts","required_jobs","native_counts",
            "replay_counts","build_stacks","native_artifacts","replay_inputs","source_revision"},
            "Unexpected completed-observation lock fields")
    require(set(OBSERVATIONS["reports"])=={"build","native","replay"},
            "Exactly one completed correct build, native run and public saved replay are required")
    for label,row in OBSERVATIONS["reports"].items():
        require(type(row) is list and len(row)==3 and
                type(row[1]) is int and row[1]>0 and re.fullmatch("[0-9a-f]{64}",row[2]),
                "Invalid actual report pin")
        relative_name(row[0]);REPORT_PINS[label]=tuple(row)
    for name,row in OBSERVATIONS["receipts"].items():
        relative_name(name)
        require(type(row) is list and len(row)==2 and type(row[0]) is int and row[0]>0 and
                re.fullmatch("[0-9a-f]{64}",row[1]),"Invalid actual receipt pin")
        RECEIPT_PINS[name]=tuple(row)
    require(OBSERVATIONS["required_jobs"],"Original process linkage is required")
    REQUIRED_JOBS.update({job:tuple(value) for job,value in OBSERVATIONS["required_jobs"].items()})
    require(all(type(job) is str and type(value[0]) is str and type(value[1]) is int
                for job,value in REQUIRED_JOBS.items()),"Invalid original phase expectations")
    require(type(OBSERVATIONS["native_artifacts"]) is int and OBSERVATIONS["native_artifacts"]>0 and
            type(OBSERVATIONS["replay_inputs"]) is int and OBSERVATIONS["replay_inputs"]>0,
            "Completed artifact/read-input counts are missing")

def bind_primary(collection):
    configure_observations()
    documents={}
    for label,(name,size,digest) in REPORT_PINS.items():
        path=BASE/name
        documents[label]=collection.document(path,{"bytes":size,"sha256":digest})
        root=(SOURCE_WORK/"repo" if path.is_relative_to(SOURCE_WORK) else
              C_WORK/"repo" if path.is_relative_to(C_WORK) else REPO)
        collection.bind_document(path,documents[label],root)
    for name,(size,digest) in RECEIPT_PINS.items():
        collection.add(BASE/name,{"bytes":size,"sha256":digest})

    author,source=documents["author"],documents["source"]
    require(author["status"]==source["status"]=="PASS_SOURCE_ONLY",
            "Historical source-only status differs")
    exact_counts(author,dict(structural_refusal_count=6,maximum_call_depth=2,
                 compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0),"author")
    variants=("octet-limit-256","colon-not-terminator","skip-failed-end")
    equal(sorted(author["variants"]),sorted(("correct",)+variants),"Declared template set differs")
    match_identity(collection.add(SOURCE_WORK/"repo/src/linux_in4_pton_v1.hepta"),
                   author["source"],"Original source author output")
    source_counts=dict(total_interpreted_source_calls=1100,ordinary_source_calls=1076,
        logical_invalid_shape_source_calls=17,reused_source_calls=4,
        incorrect_source_calls=3,caller_updates=2,literal_checks=8,
        source_only_virtual_accesses=19303,compiler_calls=0,native_calls=0,
        original_C_calls=0,subject_library_loads=0,guest_calls=0)
    exact_counts(source,source_counts,"source interpretation")
    require(len(source["inputs"])==14 and source["machine_stack_measured"] is False and
            source["complete_trace_reconstruction"] is True and
            source["readonly_source_preserved"] is True and
            source["bounded_refusal_preserves_result"] is True and
            source["Linux_failure_preserves_IPv4_octets_and_publishes_end"] is True and
            source["unchanged_native_stack_budget"]==65536,
            "Source-only observation scope differs")
    source_inventory=documents["source-inventory"]
    require(source_inventory["status"]=="FROZEN_SOURCE_ONLY" and source_inventory["source_files"]==15,
            "Published source-only inventory differs")
    for row in source_inventory["files"]:
        name=relative_name(row["repository_path"])
        require(row["path"]==str(SOURCE_WORK/"repo"/name),"Published original path differs")
        original=collection.add(SOURCE_WORK/"repo"/name,row)
        require(collection.add(REPO/name)==original and collection.add(C_WORK/"repo"/name)==original,
                "A copied source-only input differs")
    require(len(source_inventory["files"])==15,"Source publication count differs")

    c_source=documents["C-source"]
    require(c_source["status"]=="PASS_SOURCE_ONLY" and
            c_source["actual_compiler_dependencies_observed"] is False,
            "Historical C preparation must not become native evidence")
    exact_counts(c_source,dict(planned_compiler_dependency_files=12,complete_original_parents=6,
        exact_original_function_regions=5,exact_original_macro_blocks=1,exact_public_declarations=4,
        frozen_source_input_count=15,new_fixture_file_count=17,
        compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,
        subject_library_loads=0,source_interpreter_calls_in_this_preparation=0),"C source")
    equal(c_source["compiled_whole_original_headers"],[],"Whole original header was not compiled")
    equal(c_source["compiled_whole_original_units"],[],"Whole original translation unit was not compiled")
    require(len(c_source["lexical_include_edges"])==13,"Original planned include edges differ")

    synthetic=documents["synthetic"]
    require(synthetic["status"]=="PASS_PURE_SYNTHETIC_PREFLIGHT" and
            synthetic["actual_native_evidence_created"] is False,"Synthetic scope differs")
    exact_counts(synthetic,dict(ordinary_records=1076,raw_shape_records=17,geometry_records=64,
        reuse_records=8,protected_specification_records=33,incorrect_records=3,
        malformed_record_rejections=431,source_inputs_count=94,compiler_calls=0,
        native_calls=0,original_C_calls=0,target_library_loads=0,child_processes=0,
        mapping_calls=0,static_decoder_processes=0,author_check_calls=0,
        source_interpreter_calls=0),"pure synthetic preflight")
    borrowed=synthetic["borrowed_existing_ELF_only"]
    equal(sorted(borrowed),["library","report"],"Unexpected inert fixture set")
    require(borrowed["report"]["path"]==str(UUID_FIXTURES[0]) and
            borrowed["library"]["path"]==str(UUID_FIXTURES[1]),"Unexpected UUID path")
    old_report=strict(collection.add(UUID_FIXTURES[0],borrowed["report"]))
    old_library=collection.add(UUID_FIXTURES[1],borrowed["library"])
    require(old_report["library"]["path"]==str(UUID_FIXTURES[1]),"Inert library path differs")
    match_identity(old_library,old_report["library"],"Inert ELF file")
    # Deliberately do not recurse through the old report's other recorded inputs.
    handoff=documents["handoff"]
    require(handoff["status"]=="READY_FOR_ROOT_SOURCE_REVIEW" and
            handoff["actual_native_evidence_created"] is False and
            handoff["actual_C_dependency_or_symbols_verified"] is False and
            handoff["correct_build_pending"] is True and handoff["native_campaign_pending"] is True and
            handoff["public_saved_replay_pending"] is True,
            "Historical handoff predictions must remain predictions")
    exact_counts(handoff,dict(complete_native_input_count=94,fixed_input_count=89,
        compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,
        decoder_calls=0,new_subject_library_loads=0,source_interpreter_calls=0),"historical handoff")

    build,native,replay=documents["build"],documents["native"],documents["replay"]
    require(build["status"]=="COMPILED" and native["status"]==replay["status"]=="PASS",
            "Actual completed qualification status differs")
    exact_counts(build,dict(subject_compiler_invocations=2,gate_compiler_invocations=1,
                            subject_calls=0,subject_library_loads=0),"correct build")
    require(build["prelink"]["code"]==0 and len(build["stack"])==1,
            "Original prelink/export admission differs")
    equal(build["stack"],OBSERVATIONS["build_stacks"]["correct"],"Actual correct stack record differs")
    require(all(v["required_stack_bytes"]==3*(v["body_bytes"]+8)+4096 and
                v["required_stack_bytes"]<=65536 for v in build["stack"].values()),
            "Unchanged original stack policy exceeded or changed")
    exact_counts(native,OBSERVATIONS["native_counts"],"actual native")
    exact_counts(replay,OBSERVATIONS["replay_counts"],"actual root public saved replay")
    require(len(native["inputs"])==94 and len(native["artifacts"])==OBSERVATIONS["native_artifacts"] and
            len(replay["read_inputs"])==OBSERVATIONS["replay_inputs"] and len(native["controls"])==3,
            "Actual full input/artifact inventory differs")
    require(native["correct_build_reused"] is True,"Correct build was not explicitly reused")
    require(native["build_report"]["path"]==str(BASE/REPORT_PINS["build"][0]) and
            native["build_report"]["sha256"]==REPORT_PINS["build"][2],"Correct build binding differs")
    for name,row in native["inputs"].items():
        require(row["path"]==str(REPO/relative_name(name)),"Actual native source path differs")
        equal(row,synthetic["source_inputs"][name],"Native source changed after synthetic preflight")
    for name,row in native["artifacts"].items():
        require(row["path"]==str(WORK/"native-r1"/relative_name(name)),
                "Native artifact path remapping")
    for name,row in replay["read_inputs"].items():
        require(row["path"]==name,"Saved replay path remapping")
        collection.add(canonical(name),row)
    require(replay["input"]["path"]==str(WORK/"native-r1/report.json") and
            replay["input"]["sha256"]==REPORT_PINS["native"][2],"Replay input differs")
    guard=replay["execution_guard"]
    require(len(guard["decoder_inputs"])==len(guard["decoder_processes"])==
            len(guard["decoder_posix_spawns"])==4 and len(guard["blocked_execution_probes"])==4,
            "Actual decoder/probe record count differs")
    for key in ("new_compiler_calls","new_library_loads","new_subject_calls",
                "new_linux_wrapper_calls","new_linux_getter_calls","new_target_child_processes"):
        require(type(replay[key]) is int and replay[key]==0,"Saved replay executed targets or compilers")
    equal([row["variant"] for row in native["controls"]],list(variants),"Wrong variant order")
    for control in native["controls"]:
        path=canonical(control["build"]["path"])
        wrong=collection.document(path,control["build"])
        collection.bind_document(path,wrong,REPO)
        require(wrong["status"]=="COMPILED" and len(wrong["stack"])==1,
                "Actual incorrect build admission differs")
        exact_counts(wrong,dict(subject_compiler_invocations=2,gate_compiler_invocations=1,
                              subject_calls=0,subject_library_loads=0),"incorrect build")
        equal(wrong["stack"],OBSERVATIONS["build_stacks"][control["variant"]],
              "Actual incorrect stack record differs")
        require(all(v["required_stack_bytes"]==3*(v["body_bytes"]+8)+4096 and
                    v["required_stack_bytes"]<=65536 for v in wrong["stack"].values()),
                "Incorrect build exceeded unchanged stack policy")
        equal(wrong["source"],control["source"],"Incorrect source identity differs")

    reference=native["linux_reference"]
    require(reference["status"]=="PASS" and reference["exit_code"]==0,
            "Original C reference was not completed")
    require(reference["dependency_manifest"]["resolved_count"]==12 and len(reference["files"])==12,
            "Actual C dependency closure differs")
    host_path=REPO/"compatibility/native-linux-in4-pton-v1-host-reference-lock.json"
    host=collection.document(host_path)
    collection.bind_document(host_path,host,REPO)
    equal(reference["dependency_manifest"]["relative_inputs"],host["required_actual_C_dependency_files"],
          "Original C dependency membership differs")
    equal(sorted(reference["files"]),sorted(host["compile_input_layout"]),"Original C compiled file set differs")
    equal(host["expected_exports"],[
        "reference_linux_in4_pton_v1","reference_linux_in4_pton_observations_v1"],
        "Original C export contract differs")
    equal(host["expected_undefined_imports"],[],"Original C import contract differs")
    for name,row in reference["files"].items():
        expected=host["compile_input_layout"][name]
        original=collection.add(REPO/relative_name(expected["local_path"]),expected)
        require(collection.add(canonical(row["path"]),row)==original,"Actual C input differs from original")
    require(host["source_checker_donor"]["origin"]["path"]==str(C_CHECKER_ORIGIN),
            "The single historical C checker origin path differs")
    retained_checker=REPO/relative_name(host["source_checker_donor"]["retained"]["local_path"])
    require(collection.add(C_CHECKER_ORIGIN)==collection.add(retained_checker),
            "Historical C checker and retained copy differ")
    require(len(host["compiled_regions"])==5 and len(host["compiled_macro_blocks"])==1 and
            host["whole_original_translation_units_compiled"] is False and
            host["whole_original_public_headers_compiled"] is False,
            "Actual original region/whole-source distinction differs")
    require(len(native["protected"]["records"])==OBSERVATIONS["native_counts"]["protected_calls"],
            "Actual protected-child inventory differs")
    summary=dict(
        scope="Identity-bound retention of completed observations; no qualification re-execution.",
        native=OBSERVATIONS["native_counts"],root_public_saved_replay=OBSERVATIONS["replay_counts"],
        native_source_inputs=94,original_native_artifacts=OBSERVATIONS["native_artifacts"],
        original_replay_read_inputs=OBSERVATIONS["replay_inputs"],source_campaign=source_counts,
        historical_synthetic_records=dict(ordinary=1076,raw_shape=17,geometry=64,reuse=8,
            protected_specifications=33,incorrect=3,malformed_refusals=431,
            actual_native_evidence_created=False),
        C_reference=dict(actual_dependency_files=12,dynamic_exports=2,undefined_imports=0,
            exact_original_function_regions=5,exact_original_macro_blocks=1,exact_public_declarations=4,
            complete_original_headers_compiled=0,complete_original_units_compiled=0,
            upper_word_fixed_zero=True,actual_warning_counter=False,
            source_and_destination="Actual original C source and destination roots; admission does not replace original status, octets or end.",
            packet_result="Success publishes four network-order octets and end; ordinary failure preserves prior octets and still publishes actual end. Bounded refusal preserves all twelve bytes.",
            pointer_representation="Target-qualified flat pointer/integer roundtrip; end offset uses unsigned address subtraction.",
            machine_intermediate_stores_observed=False),
        original_static_qualification=dict(builds=4,export_paths=4,stack_policy_bytes=65536,
            subject_compiles=8,gate_compiles=4,stack_records=OBSERVATIONS["build_stacks"]),
        original_replay_execution=dict(static_decoder_processes=4,paired_posix_spawns=4,
            blocked_execution_probes=4,new_target_children=0,additional_producer_replay=False),
        preparation_unknown=dict(job=UNKNOWN_PREPARATION_JOB,qualification_phase=False,
            required_process=False,terminal_inferred_from_files=False,
            original_launch_unknown_and_status_read_errors_retained=True,
            separate_successful_filesystem_data_intake_does_not_replace_unknown=True),
        source_revision=dict(source_only=SOURCE_COMMIT,C_fixture=C_SOURCE_COMMIT,
            native_harness=OBSERVATIONS["source_revision"],live_remote_rechecked_by_retainer=False),
        retained_inert_UUID_files=[str(p) for p in UUID_FIXTURES],
        inert_UUID_scope="Exact two files only, never recursively bound as a qualified old build.",
        retained_C_checker_origin=str(C_CHECKER_ORIGIN),
        default_runtime_adopted=False,full_linux_acceptance="HOLD",
        new_compiler_calls=0,new_target_calls=0,new_source_interpretations=0,
        new_saved_verifier_runs=0,new_decoder_calls=0,extracted_files=0)
    return documents,summary

def source_publication_rows(collection,native):
    names=sorted(name for name in native["inputs"]
                 if "in4_pton_v1" in name or "in4-pton-v1" in name)
    require(len(names)==44,"Exact module and retained donor source inventory differs")
    rows=[]
    for name in names:
        path=REPO/relative_name(name)
        raw=collection.add(path,native["inputs"][name])
        rows.append(dict(repository_path=name,local_path=str(path),bytes=len(raw),
                         sha256=sha(raw),git_blob=git(raw),
                         origin="Exact original qualification input; no content change."))
    for name in (DOC_PATH,RETAINER_PATH):
        path=PUBLICATION/"repo"/name
        raw=collection.add(path)
        rows.append(dict(repository_path=name,local_path=str(path),bytes=len(raw),
                         sha256=sha(raw),git_blob=git(raw),
                         origin="New data-only retention tool or separate native qualification prose; outside the original 94-input closure."))
    require(len({row["repository_path"] for row in rows})==46,"Publication path collision")
    return sorted(rows,key=lambda row:row["repository_path"])

def preparation_extra_paths():
    return (DONOR,PREP/"donor-read-acquisition-r1.json",
            PREP/"intake-acquisition-r1.json",
            PREP/"intake-r1/owned-file-inventory.json",
            PREP/"intake-r1/preparation-document-index.json",
            PREP/"intake-r1/completed-observation-projection.json",
            PREP/"original-phase-discovery-r1.json",
            PREP/"phase-and-contract-acquisition-r1.json",
            PREP/"completed-observation-lock-r1.json",
            PREP/"source-write-r1.json",
            PREP/"local-source-construction-error-r1.json",
            PREP/"source-delta-r1.diff",
            PREP/"retainer-source-acquisition-r1.json")

def select_process_documents(collection):
    """Preserve original receipt JSON as complete UTF-8, not JS-normalized values."""
    result = {}
    for name in sorted(collection.files):
        path = Path(name)
        if path.suffix != ".json":
            continue
        if not any(word in name.lower() for word in
                   ("acquisition", "terminal", "provenance", "original-request",
                    "original-source-process", "root-full-source-review")):
            continue
        raw = collection.objects[collection.files[name]["object"]]
        value = strict(raw)
        result[name] = value
    for name in RECEIPT_PINS:
        require(str(BASE/name) in result, "Required original receipt omitted")
    return result

# Unchanged reviewed string-util R2 primitive: compact_process_bindings
def compact_process_bindings(documents):
    starts, statuses, streams, provenance = {}, {}, {}, {}
    for name, document in documents.items():
        for row in nested_objects(document):
            job = row.get("job")
            if isinstance(job, dict) and isinstance(job.get("id"), str):
                starts.setdefault(job["id"], {})[sha(dumps(row))] = row
                provenance.setdefault(job["id"], set()).add(name)
            job = row.get("job_id")
            if not isinstance(job, str):
                continue
            if {"exit_code","output_complete","log_bytes"} <= set(row):
                statuses.setdefault(job, {})[sha(dumps(row))] = row
                provenance.setdefault(job, set()).add(name)
            if {"stdout","stderr"} <= set(row) and all(isinstance(row[k], dict)
                  and {"offset","next_offset","size","bytes_hex","text","eof"} <= set(row[k])
                  for k in ("stdout","stderr")):
                streams.setdefault(job, {})[sha(dumps(row))] = row
                provenance.setdefault(job, set()).add(name)
    observed = {}
    for job in sorted(set(starts) | set(statuses) | set(streams)):
        launches = list(starts.get(job, {}).values())
        finals = [row for row in statuses.get(job, {}).values()
                  if row.get("output_complete") is True and type(row.get("exit_code")) is int]
        record = dict(original_documents=sorted(provenance[job]),
                      observed_launch_states=sorted({str(r["job"].get("launch_state")) for r in launches}),
                      actual_launch_response_count=len(launches),
                      terminal_observed=bool(finals), original_stream_read_count=len(streams.get(job,{})))
        if not finals:
            record["state"] = "NO_COMPLETE_TERMINAL_IN_RETAINED_DOCUMENTS"
            observed[job] = record
            continue
        require(len({r["exit_code"] for r in finals}) == 1, "Conflicting terminal exits: " + job)
        status = max(finals, key=lambda r:r.get("at_unix_ms",0))
        record["actual_terminal_status"] = status
        try:
            require(status.get("timed_out") is False and status.get("output_durable") is True,
                    "Incomplete or timed-out original process")
            assembled = {}
            reads = list(streams.get(job,{}).values())
            for channel in ("stdout","stderr"):
                size = status["log_bytes"][channel]["stored"]
                require(status["log_bytes"][channel]["seen"] == size and
                        status["log_synced"][channel] is True and
                        status["log_truncated"][channel] is False and
                        status["log_errors"][channel] is None, "Incomplete original terminal log")
                final_reads = [r for r in reads if r[channel]["size"] == size]
                full = assemble_process_channel(final_reads, channel, size)
                complete_raw = bytes.fromhex(full.pop("bytes_hex"))
                for read in reads:
                    part = read[channel]
                    data = bytes.fromhex(part["bytes_hex"])
                    require(type(part["offset"]) is int and type(part["next_offset"]) is int and
                            type(part["size"]) is int and 0 <= part["offset"] <= part["next_offset"] <= part["size"] <= size and
                            len(data) == part["next_offset"]-part["offset"] and
                            data.decode("utf-8") == part["text"] and
                            complete_raw[part["offset"]:part["next_offset"]] == data,
                            "Earlier bounded stream disagrees with full terminal stream")
                full["all_original_reads_consistent"] = True
                assembled[channel] = full
            record["verified_complete_streams"] = assembled
            record["state"] = "COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS"
        except (ValueError, KeyError, TypeError) as error:
            record["state"] = "TERMINAL_KNOWN_STREAM_BINDING_INCOMPLETE"
            record["binding_gap"] = str(error)
        observed[job] = record
    for job, (phase, code) in REQUIRED_JOBS.items():
        require(job in observed, "Missing required original stage: " + job)
        row = observed[job]
        require(row["state"] == "COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS" and
                row["actual_terminal_status"]["exit_code"] == code and
                row["actual_launch_response_count"] > 0,
                "Required original stage lacks its launch, outcome or full logs: " + job)
        row["required_phase"] = phase
        row["expected_original_exit_code"] = code
    return dict(schema=PROCESS_SCHEMA, processes=observed,
                required_process_count=len(REQUIRED_JOBS),
                complete_terminal_count=sum(v["terminal_observed"] for v in observed.values()),
                full_stream_bound_count=sum(v["state"] == "COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS"
                                            for v in observed.values()),
                preserved_nonzero_exits={k:v["actual_terminal_status"]["exit_code"] for k,v in observed.items()
                                         if v["terminal_observed"] and v["actual_terminal_status"]["exit_code"] != 0},
                launch_state_not_rewritten=True, target_children_not_durable_runtime_jobs=True,
                new_compiler_calls=0, new_target_calls=0)

# Unchanged reviewed string-util R2 primitive: process_payload
def process_payload(collection, documents, observations):
    sources = {}
    for name in sorted(documents):
        row = collection.files[name]
        raw = collection.objects[row["object"]]
        sources[name] = dict(identity={k:row[k] for k in ("bytes","sha256","git_blob")},
                             raw_utf8=raw.decode("utf-8"))
    return dumps(dict(schema=PROCESS_SCHEMA, original_documents=sources,
                      process_bindings=observations,
                      byte_preservation="Each raw_utf8 string encodes the complete unmodified original document. Integers inside it retain their original lexical bytes.",
                      new_target_calls=0, new_compiler_calls=0))

# Unchanged reviewed string-util R2 primitive: retention_manifest
def retention_manifest(collection, qualification, plan_identity, additions, observations):
    return dict(schema=SCHEMA, original_work_root=str(WORK),
                original_repository_root=str(REPO),
                owned_roots=[str(p) for p in OWNED+EXTERNAL],
                files=dict(sorted(collection.files.items())),
                system_prerequisites=dict(sorted(collection.system.items())),
                qualification=qualification, retention_plan=plan_identity,
                post_plan_extra_evidence=additions,
                identity_bindings=collection.references,
                original_process_summary=observations,
                format_scope="Every logical original is recoverable from its exact objects/<sha256> payload. System prerequisites under /usr are identified separately and are not falsely described as archived executables.",
                native_observation_bytes_unchanged=True)

# Unchanged reviewed string-util R2 primitive: restore_frozen_plan
def restore_frozen_plan(path, expected_sha256):
    raw = raw_regular(path)
    require(re.fullmatch("[0-9a-f]{64}", expected_sha256) and sha(raw)==expected_sha256,
            "Explicit reviewed plan SHA differs")
    plan = strict(raw)
    require(plan["schema"]==PLAN_SCHEMA and plan["status"]=="FROZEN_DATA_ONLY_PREFLIGHT",
            "Wrong frozen plan schema")
    require(plan["original_work_root"]==str(WORK) and
            plan["original_repository_root"]==str(REPO), "Plan roots differ")
    equal(plan["original_roots"], [str(p) for p in OWNED], "Plan owned roots differ")
    equal(plan["retained_external_roots"], [str(p) for p in EXTERNAL], "External roots differ")
    match_identity(raw_regular(canonical(str(Path(__file__).absolute()))), plan["retainer"], "retainer")
    collection = Collection()
    for name,row in plan["files"].items():
        collection.add(canonical(name), row)
        equal(collection.files[name], row, "Frozen logical-file record differs")
    for name,row in plan["system_prerequisites"].items():
        collection.add(canonical(name), row)
    equal(collection.stats(), {**plan["collection"],"declared_identity_bindings":0},
          "Restored frozen inventory differs")
    # Byte/path identity validation; never a rerun of a module verifier.
    for binding in plan["declared_identity_bindings"]:
        document = collection.document(canonical(binding["document"]))
        equal(pointer_value(document,binding["pointer"]),binding["recorded_identity"],
              "Frozen declared identity field changed")
        target = canonical(binding["target"])
        row = binding["recorded_identity"]
        data = collection.add(target)
        if "byte_offset" in row:
            start=row["byte_offset"]
            require(type(start) is int and 0<=start<=len(data) and
                    row["bytes"]<=len(data)-start, "Frozen region outside original")
            data=data[start:start+row["bytes"]]
        match_identity(data,row,binding["pointer"])
    collection.references = plan["declared_identity_bindings"]
    require(raw_regular(path)==raw, "Plan changed during restoration")
    return plan, collection

# Unchanged reviewed string-util R2 primitive: archive_bytes
def archive_bytes(manifest, collection):
    sink=io.BytesIO()
    with tarfile.open(fileobj=sink, mode="w:xz", format=tarfile.USTAR_FORMAT, preset=6) as stream:
        rows=[("manifest.json",dumps(manifest))]+sorted(collection.objects.items())
        for name,raw in rows:
            member=tarfile.TarInfo(name)
            member.type=tarfile.REGTYPE;member.mode=0o644;member.uid=0;member.gid=0
            member.uname="";member.gname="";member.mtime=0;member.size=len(raw)
            stream.addfile(member,io.BytesIO(raw))
    return sink.getvalue()

# Unchanged reviewed string-util R2 primitive: parts_descriptor
def parts_descriptor(raw):
    whole=archive_identity(raw);parts=[]
    for index,offset in enumerate(range(0,len(raw),PART_BYTES)):
        part=raw[offset:offset+PART_BYTES]
        parts.append(dict(index=index,name="evidence.tar.xz.part-%04d"%index,
                          offset=offset,bytes=len(part),sha256=sha(part),git_blob=git(part)))
    return dict(schema=PART_SCHEMA,archive=whole,part_bytes=PART_BYTES,parts=parts,
                part_count=len(parts),
                reassembly="Concatenate parts in index order without modifying any byte.")



def preflight(output):
    global WRITE_ROOT
    configure_observations()
    output=canonical(str(Path(output).absolute()))
    allowed_path(output,(PREP,))
    require(not output.exists(),"Preflight output must be new")
    WRITE_ROOT=output
    collection=Collection()
    for root in OWNED:
        collection.collect_tree(root)
    require(sha(collection.add(DONOR))==DONOR_SHA256,"Reviewed donor bytes differ")
    for path in preparation_extra_paths():
        collection.add(path)
    documents,qualification=bind_primary(collection)
    sources=source_publication_rows(collection,documents["native"])
    process_documents=select_process_documents(collection)
    observations=compact_process_bindings(process_documents)
    unknown=observations["processes"].get(UNKNOWN_PREPARATION_JOB)
    require(type(unknown) is dict and unknown["terminal_observed"] is False and
            unknown["state"]=="NO_COMPLETE_TERMINAL_IN_RETAINED_DOCUMENTS" and
            UNKNOWN_PREPARATION_JOB not in REQUIRED_JOBS,
            "Preparation UNKNOWN must remain explicit and outside required qualification")
    raw_process=process_payload(collection,process_documents,observations)
    compressed=gzip.compress(raw_process,compresslevel=9,mtime=0)
    require(gzip.decompress(compressed)==raw_process,"Process compression is not lossless")
    process_format=dict(
        schema=PROCESS_SCHEMA,public_filename="process-observations.json.gz",compression="gzip",mtime=0,
        uncompressed=dict(bytes=len(raw_process),sha256=sha(raw_process),git_blob=git(raw_process)),
        compressed=dict(bytes=len(compressed),sha256=sha(compressed),git_blob=git(compressed)),
        original_documents={name:{k:collection.files[name][k] for k in ("bytes","sha256","git_blob")}
                            for name in sorted(process_documents)},
        exact_original_UTF8_and_integer_lexemes_preserved=True)
    plan=dict(schema=PLAN_SCHEMA,status="FROZEN_DATA_ONLY_PREFLIGHT",
        retainer=identity(canonical(str(Path(__file__).absolute()))),
        original_work_root=str(WORK),original_repository_root=str(REPO),
        original_roots=[str(p) for p in OWNED],
        explicitly_excluded_output_roots=[str(p) for p in EXCLUDED],
        retained_external_roots=[str(p) for p in EXTERNAL],
        files=dict(sorted(collection.files.items())),
        system_prerequisites=dict(sorted(collection.system.items())),
        declared_identity_bindings=collection.references,
        pinned_report_documents={label:identity(BASE/value[0]) for label,value in REPORT_PINS.items()},
        source_publication=sources,qualification=qualification,
        original_process_bindings=observations,process_format=process_format,
        collection=collection.stats(),
        package_format=dict(validation_directory=VALIDATION,source_files=46,fixed_artifacts=8,
            archive_part_bytes=PART_BYTES,total_publication_files="46 source files + 8 fixed artifacts + archive part count",
            archive="Deterministic USTAR inside XZ; manifest first, one member per full original SHA256.",
            process_delivery="Lossless gzip with mtime=0, with complete original UTF-8 documents.",
            added_at_package="Exact frozen plan and explicitly supplied new review/acquisition extras only."),
        new_compiler_calls=0,new_native_calls=0,new_source_interpretations=0,
        new_saved_verifier_runs=0,new_decoder_calls=0)
    save(output/"retention-plan.json",dumps(plan))
    save(output/"retainer-source.py",raw_regular(canonical(str(Path(__file__).absolute()))))
    report=dict(schema=PLAN_SCHEMA,status="PASS_DATA_ONLY_PREFLIGHT",
        plan=identity(output/"retention-plan.json"),retainer=plan["retainer"],collection=collection.stats(),
        process_documents=len(process_documents),required_original_processes=observations["required_process_count"],
        original_processes_with_full_streams=observations["full_stream_bound_count"],
        original_processes_with_terminal=observations["complete_terminal_count"],
        preserved_nonzero_exits=observations["preserved_nonzero_exits"],
        unclosed_or_incomplete_original_processes={key:value["state"] for key,value in observations["processes"].items()
            if value["state"]!="COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS"},
        process_uncompressed=process_format["uncompressed"],process_gzip=process_format["compressed"],
        source_files=len(sources),native_counts=OBSERVATIONS["native_counts"],
        root_saved_replay_counts=OBSERVATIONS["replay_counts"],
        new_compiler_calls=0,new_native_calls=0,new_source_interpretations=0,
        new_saved_verifier_runs=0,new_decoder_calls=0,archive_created=False)
    save(output/"preflight-report.json",dumps(report))
    return report

def readme(summary,descriptor):
    retained=summary["retention"];qualification=summary["qualification"]
    native=qualification["native"];replay=qualification["root_public_saved_replay"]
    return f"""# Linux bounded in4_pton: retained original observations

This package preserves the completed ordinary IPv4 parser qualification. The original
SOURCE_ONLY revision is {SOURCE_COMMIT}; the C fixture revision is {C_SOURCE_COMMIT};
the native harness revision is {qualification["source_revision"]["native_harness"]}.
Default runtime adoption remains **false**, and full Linux acceptance remains **HOLD**.

## Completed stages and precise counts

Source interpretation made 1,100 calls and recorded 19,303 virtual accesses. The independent
synthetic record preflight used 1,076 ordinary records, 17 raw-shape records, 64 geometry records,
eight reuse records, 33 protected specifications and three incorrect implementations.
Its 431 malformed records were rejected without executing a compiler, HIA target, C target,
library load, mapping, child or static decoder. Those historical records are not native calls.

The actual native campaign made **{native["total_hia_calls"]} HIA calls**,
**{native["linux_wrapper_calls"]} C wrapper calls** and **{native["linux_getter_calls"]} getter calls**,
with **{native["linux_original_algorithm_entries"]} observed original in4_pton entries**.
The HIA schedule contains {native["ordinary_calls"]} ordinary, {native["raw_shape_calls"]} raw-shape,
{native["geometry_calls"]} geometry, {native["reuse_calls"]} same-allocation,
{native["protected_calls"]} protected-child and {native["incorrect_variant_calls"]} incorrect-template calls.
There are {native["actual_call_events"]} attempt/return events and
{native["between_call_update_events"]} caller-update events. Updates are not target calls.
Full actual roots, guards, packet bytes, raw integer arguments, loaded code, C dependency
files, build logs, protected mappings and child outcomes are retained.

Success writes four network-order octets and the actual end offset. Original parse failure
preserves the old four octets but still writes the actual end offset. Bounded shape, canonical
integer or missing-required-read refusal preserves all twelve packet bytes. The wrapper
calls the original with the real source and destination roots; its getter records actual
top-level entries. The getter's upper word is fixed zero, not a warning counter. Native
intermediate load/store traces are not claimed.

The C reference compiles five exact original function regions and one exact macro block,
plus four exact declaration slices. Twelve complete compiler dependency files, two dynamic
exports and zero undefined imports were verified. Complete original parent files are retained;
no complete original translation unit or public header was compiled.

The sole independent public saved replay read {qualification["original_replay_read_inputs"]}
identity-bound inputs, recomputed four builds and four export paths, rejected
{replay["malformed_record_rejections"]} malformed records and blocked four execution probes.
Its four static decoder subprocesses and four paired spawn observations are separate from
zero new target children, compiler calls, HIA/C/getter calls and library loads.
No additional producer replay was run. Every build retained the original 65,536-byte stack
policy: body 5,464, entry-inclusive peak 5,472, policy requirement 20,512 bytes.

## Preparation uncertainty and retention scope

Read-only preparation job {UNKNOWN_PREPARATION_JOB} returned launch_unknown. Later status/read
requests failed without a terminal result. Its original request, launch and errors are retained;
the terminal remains UNKNOWN and is not a REQUIRED qualification phase. Two subsequent
file-search timeouts are retained too. A separate successful ordinary filesystem intake did
not replace or relabel this unknown process. Completed build/native/replay outcomes remain
bound to their own original authoritative status and full stdout/stderr.

The collector scans exactly three declared IPv4 workspaces. External core/disjoint files are
bound only when actual reports name them; their trees are not scanned. The older UUID scope
is exactly build-r1/report.json and build-r1/subject.so, used as inert synthetic ELF data.
The single historical C-checker source named by the host lock is retained by its exact path.
Neither older workspace is recursively collected or requalified.

There are {retained["logical_files"]} logical files and {retained["unique_objects"]} full
content-addressed payloads, representing {retained["logical_bytes"]} logical bytes.
Every original has its exact absolute-path label, complete size, SHA-256 and Git blob identity.
Equal complete payloads are stored once. Required /usr binaries are identified separately,
rather than described as archived executables.

retention-manifest.json is byte-identical to the first archive member. Later members are
objects/<full SHA256>. process-observations.json.gz losslessly expands to complete original
acquisition documents in raw_utf8 strings and derived process linkage. Every original
integer lexeme remains in its raw document, also retained as an archive member. The format
descriptor binds both compressed and uncompressed bytes. A file's presence is never used
as a substitute for a process result. Protected target children are separate from durable
H process jobs.

## Reassemble and read every member

The complete archive has {descriptor["archive"]["bytes"]} compressed bytes and SHA-256
{descriptor["archive"]["sha256"]}. Its {descriptor["part_count"]} consecutive parts contain
at most 5 MiB each. archive-parts.json binds their ordering, offsets, lengths and identities.

    cat evidence.tar.xz.part-* > evidence.tar.xz
    sha256sum evidence.tar.xz

From the repository root:

    python3 tools/retain_linux_in4_pton_v1_evidence.py \\
      --verify-archive {VALIDATION}/archive-parts.json \\
      --expected-sha256 {descriptor["archive"]["sha256"]}

The standalone byte reader reads every part and member, checks canonical archive metadata
and all complete payload identities, and extracts nothing. It imports no project module
and executes no target, compiler, model, source interpreter, static decoder or saved verifier.
archive-reader-result.json records a data read, not another qualification campaign.
"""

def package(plan_path, plan_sha256, extra_evidence):
    global WRITE_ROOT
    configure_observations()
    WRITE_ROOT=PUBLICATION
    require(not (PUBLICATION/"publication-inventory-r1.json").exists(),
            "A completed publication stage must remain immutable")
    plan_path=canonical(str(Path(plan_path).absolute()))
    allowed_path(plan_path,(PREP,))
    plan,collection=restore_frozen_plan(plan_path,plan_sha256)
    plan_identity=identity(plan_path);collection.add(plan_path,plan_identity)
    additions=[]
    for name in extra_evidence:
        path=canonical(str(Path(name).absolute()))
        allowed_path(path,OWNED)
        require(path!=plan_path and str(path) not in plan["files"],
                "Extra evidence must be an explicitly new review/acquisition file")
        collection.add(path);additions.append(identity(path))
    documents={name:strict(collection.objects[collection.files[name]["object"]])
               for name in plan["process_format"]["original_documents"]}
    observations=plan["original_process_bindings"]
    raw_process=process_payload(collection,documents,observations)
    compressed=gzip.compress(raw_process,compresslevel=9,mtime=0)
    match_identity(raw_process,plan["process_format"]["uncompressed"],"raw process document")
    match_identity(compressed,plan["process_format"]["compressed"],"process gzip")
    require(gzip.decompress(compressed)==raw_process,"Process gzip restoration differs")
    manifest=retention_manifest(collection,plan["qualification"],plan_identity,additions,observations)
    manifest_raw=dumps(manifest)
    raw_archive=archive_bytes(manifest,collection)
    descriptor=parts_descriptor(raw_archive)
    validation=PUBLICATION/"repo"/VALIDATION
    require(not validation.exists(),"Validation output must be new")
    save(validation/"retention-manifest.json",manifest_raw)
    save(validation/"process-observations.json.gz",compressed)
    save(validation/"process-observations-format.json",dumps(plan["process_format"]))
    for row in descriptor["parts"]:
        save(validation/row["name"],raw_archive[row["offset"]:row["offset"]+row["bytes"]])
    save(validation/"archive-parts.json",dumps(descriptor))
    result=verify_archive(validation/"archive-parts.json",descriptor["archive"]["sha256"])
    require(result["logical_files"]==len(collection.files) and
            result["unique_objects"]==len(collection.objects) and
            result["all_members_read"] is True,"Full-member archive check differs")
    save(validation/"archive-reader-result.json",dumps(result))
    summary=dict(schema=SCHEMA,status="PASS_RETAINED_BYTES_AND_COMPLETE_ARCHIVE",
                 qualification=plan["qualification"],retention=collection.stats(),
                 process_documents=len(documents),process_format=plan["process_format"],
                 frozen_plan=plan_identity,extra_evidence=additions,
                 archive=descriptor["archive"],archive_parts=descriptor["parts"],
                 producer_archive_reader=identity(validation/"archive-reader-result.json"),
                 source_files=plan["source_publication"],
                 new_target_calls=0,new_compiler_calls=0,new_source_interpretations=0,
                 new_saved_verifier_runs=0,new_decoder_calls=0,extracted_files=0)
    save(validation/"summary.json",dumps(summary))
    save(validation/"README.md",readme(summary,descriptor).encode())
    for row in plan["source_publication"]:
        src=canonical(row["local_path"]);raw=raw_regular(src);match_identity(raw,row,str(src))
        dst=PUBLICATION/"repo"/relative_name(row["repository_path"])
        if dst.exists():
            require(raw_regular(dst)==raw,"Existing publication source differs")
        else:
            save(dst,raw)
    validation_paths=sorted(p for p in validation.iterdir() if p.is_file())
    checksums="".join(sha(raw_regular(p))+"  "+p.name+"\n" for p in validation_paths).encode()
    save(validation/"checksums.sha256",checksums)
    rows=[]
    for path in sorted((PUBLICATION/"repo").rglob("*")):
        require(not path.is_symlink(),"Unexpected publication symlink")
        if not path.is_file():continue
        row=identity(path);row["local_path"]=row.pop("path")
        row["repository_path"]=str(path.relative_to(PUBLICATION/"repo"))
        rows.append(row)
    require(len(rows)==46+8+len(descriptor["parts"]),"Unexpected publication inventory")
    inventory=dict(schema="heptakernel.linux-in4-pton-publication-inventory.v1",
                   status="FROZEN_DATA_ONLY_PACKAGE",files=rows,file_count=len(rows),
                   total_bytes=sum(r["bytes"] for r in rows),
                   source_files=46,fixed_artifacts=8,archive_parts=len(descriptor["parts"]),
                   archive=descriptor["archive"],source_revision=SOURCE_COMMIT,
                   git_objects_created_by_retainer=0,git_refs_updated=0)
    save(PUBLICATION/"publication-inventory-r1.json",dumps(inventory))
    return dict(status=inventory["status"],inventory=identity(PUBLICATION/"publication-inventory-r1.json"),
                file_count=len(rows),total_bytes=inventory["total_bytes"],
                collection=collection.stats(),archive=descriptor["archive"],
                archive_parts=len(descriptor["parts"]),all_members_read=True,
                new_target_calls=0,new_compiler_calls=0,new_saved_verifier_runs=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    actions=parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--preflight")
    actions.add_argument("--package")
    actions.add_argument("--verify-archive")
    parser.add_argument("--plan-sha256")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--extra-evidence",action="append",default=[])
    args=parser.parse_args()
    sys.addaudithook(execution_guard)
    if args.preflight:
        require(not args.extra_evidence and args.plan_sha256 is None and args.expected_sha256 is None,
                "Unexpected preflight option")
        result=preflight(args.preflight)
    elif args.package:
        require(args.plan_sha256 is not None and args.expected_sha256 is None,
                "Packaging requires the exact reviewed plan SHA")
        result=package(args.package,args.plan_sha256,args.extra_evidence)
    else:
        require(args.plan_sha256 is None and not args.extra_evidence,"Unexpected reader option")
        result=verify_archive(args.verify_archive,args.expected_sha256)
    print(json.dumps(result,sort_keys=True,allow_nan=False))


if __name__=="__main__":
    main()
