#!/usr/bin/env python3
"""Retain bounded string-token observations as complete immutable data.

No project module is imported. Packaging consumes an exact reviewed plan.
The standalone archive reader visits every original payload without extracting
or executing it. Actual original reports and process acquisitions are pinned below; the
retainer only verifies and preserves existing observations.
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

SCHEMA = "heptakernel.linux-string-token-retained-evidence.v1"
PLAN_SCHEMA = "heptakernel.linux-string-token-retention-plan.v1"
PART_SCHEMA = "heptakernel.linux-string-token-archive-parts.v1"
PROCESS_SCHEMA = "heptakernel.linux-string-token-original-process-observations.v1"
PART_BYTES = 5 * 1024 * 1024
WRITE_ROOT = None
BASE = Path("/home/qq/heptakernel-b6dee9659703")
SOURCE_WORK = BASE / "string-token-v1"
C_WORK = BASE / "string-token-v1-C-preparation-r1"
WORK = BASE / "string-token-v1-native-r1"
REPO = WORK / "repo"
PREP = WORK / "retainer-preparation-r1"
PUBLICATION = WORK / "publication-r1"
DONOR = PREP / "donor-string-util-retainer-r2.py.txt"
DONOR_SHA256 = "8e63d4e366cf3bf27b75bef4128a3a65455b254307528727b91cfeea2fdc0cdd"
RETAINER_PATH = "tools/retain_linux_string_token_v1_evidence.py"
DOC_PATH = "docs/native-linux-string-token-v1-native-qualification.md"
VALIDATION = "validation/native-linux-string-token-v1-20261228"
OWNED = (SOURCE_WORK, C_WORK, WORK)
UUID_FIXTURES = (
 BASE / "uuid-guid-v1/build-r1/report.json",
 BASE / "uuid-guid-v1/build-r1/subject.so")
EXTERNAL = (BASE / "toolchains-v2/profiles/core",
            BASE / "toolchains-v2/profiles/disjoint") + UUID_FIXTURES
READ_ROOTS = OWNED + EXTERNAL + (Path("/usr"),)
EXCLUDED = (PREP, PUBLICATION, WORK / "Git-publication-r1")
SOURCE_COMMIT = "724cabd0fac82ddce130a59295d044612ff9389b"
C_SOURCE_COMMIT = "51b04f24d8da90edb90ed55ae539ca96f93d503c"
PREPARATION_REPORTS = {
 "author": ("string-token-v1/author-source-r1.json",14279,"50c487f15bddd9d0868dfe8b25555014e442cb440772b8a9412df967a1e4eea5"),
 "source": ("string-token-v1/source-eval-r1/report.json",5373,"fee0b9d51dced4e9a45de6da730d4c784166cdc40f5530325e05e5a53a072d50"),
 "source-inventory": ("string-token-v1/source-publication-inventory-r2.json",10267,"5ac402855546c78208cbb0d0a1fd2bb4c4456f690d50ca81e3f5cd0f69651660"),
 "C-source": ("string-token-v1-C-preparation-r1/host-reference-preflight-r1/report.json",5136,"23daf7f4cab460ebe1a9608a0bd57eb1d6093f110356cbbda08c6ccb39948260"),
 "C-admission-model": ("string-token-v1-C-preparation-r1/host-reference-preflight-r1/admission-model-report.json",2652,"6da87c0ca8a07eb0d829697fe5e340ea71e65ebf535bfff94cf2e3fb672880a3"),
 "synthetic": ("string-token-v1-native-r1/harness-synthetic-preflight-r1.json",39387,"4931aa364984f14cca63a313e2a07ca636521dda560f02be7cc47b97c13bc3ce"),
 "handoff": ("string-token-v1-native-r1/native-harness-handoff-r1.json",46182,"2470c06dba491397ae44ff57b4061b15dffe465aad6113b14224900855b1b97a"),
}
PREPARATION_RECEIPTS = {
 "string-token-v1/root-source-publication-acquisition-r1.json": (254273,"0a8ff9d2d6e29bd259115dc562bd748c1ca85b9921b192ca83369af39ad0fb7f"),
 "string-token-v1-C-preparation-r1/root-C-publication-acquisition-r1.json": (251906,"549fae30b9c8a61d405a877d7484bd2b1c261ac9980c6765931770f5215071f6"),
 "string-token-v1-C-preparation-r1/terminal-acquisition-r1.json": (341908,"dfe34d96b4d1b56d822f8c605a8f814892b0ca66c94cfebb1379eaa3b49d1368"),
 "string-token-v1-native-r1/native-harness-preparation-r1/handoff-acquisition-r1.json": (20286,"3981274fa872f8b843b2d953fc48ab4d86271273f18d43925c31c86bf02b93e7"),
}
# Filled only after root's actual completed build, native and sole saved replay.
# None is deliberately not a passing qualification record or a count estimate.
OBSERVATIONS = json.loads("{\n  \"build_stacks\": {\n    \"correct\": {\n      \"native_linux_strnchrnul_v1\": {\n        \"body_bytes\": 1336,\n        \"required_stack_bytes\": 8128\n      },\n      \"native_linux_strsep_v1\": {\n        \"body_bytes\": 3240,\n        \"required_stack_bytes\": 13840\n      }\n    },\n    \"search-count-inclusive\": {\n      \"native_linux_strnchrnul_v1\": {\n        \"body_bytes\": 1336,\n        \"required_stack_bytes\": 8128\n      },\n      \"native_linux_strsep_v1\": {\n        \"body_bytes\": 3240,\n        \"required_stack_bytes\": 13840\n      }\n    },\n    \"separator-drop-final-token\": {\n      \"native_linux_strnchrnul_v1\": {\n        \"body_bytes\": 1336,\n        \"required_stack_bytes\": 8128\n      },\n      \"native_linux_strsep_v1\": {\n        \"body_bytes\": 3240,\n        \"required_stack_bytes\": 13840\n      }\n    },\n    \"separator-no-advance\": {\n      \"native_linux_strnchrnul_v1\": {\n        \"body_bytes\": 1336,\n        \"required_stack_bytes\": 8128\n      },\n      \"native_linux_strsep_v1\": {\n        \"body_bytes\": 3240,\n        \"required_stack_bytes\": 13840\n      }\n    }\n  },\n  \"native_artifacts\": 467,\n  \"native_counts\": {\n    \"actual_allocations\": 656,\n    \"actual_call_events\": 978,\n    \"actual_native_entry_calls\": 489,\n    \"between_call_update_events\": 1,\n    \"fixed_zero_upper_word_sum\": 0,\n    \"geometry_calls\": 48,\n    \"incorrect_variant_calls\": 3,\n    \"linux_getter_calls\": 163,\n    \"linux_original_algorithm_entries\": 110,\n    \"linux_wrapper_calls\": 163,\n    \"ordinary_calls\": 56,\n    \"protected_calls\": 32,\n    \"raw_shape_calls\": 12,\n    \"reuse_calls\": 12,\n    \"subject_calls\": 160,\n    \"total_hia_calls\": 163\n  },\n  \"receipts\": {\n    \"string-token-v1-native-r1/source-publication-r1/root-harness-publication-acquisition-r1.json\": [\n      532380,\n      \"1e422c430f1760b8e166636aefaeeeb8df60b97269ab0b9fa0870ab848c870f4\"\n    ],\n    \"string-token-v1-native-r1/terminal-provenance/root-build-native-public-replay-r1.json\": [\n      33767,\n      \"ee4a3baa84b111e0404d36c7a7579090e447dc88ff801542f104454830c34e76\"\n    ],\n    \"string-token-v1-native-r1/terminal-provenance/root-complete-native-read-r1.json\": [\n      357063,\n      \"0a70f318e3610b626c621dbf2c4794eed9c1f3455c3d81307290aa8a9d59fd50\"\n    ],\n    \"string-token-v1-native-r1/terminal-provenance/root-complete-replay-read-r1.json\": [\n      291984,\n      \"d8069dba9989594a754d3b2f3a1cb5c2eeafaa678f4dfe8ae7b889ba1a4ac367\"\n    ]\n  },\n  \"replay_counts\": {\n    \"malformed_record_rejections\": 418,\n    \"new_compiler_calls\": 0,\n    \"new_library_loads\": 0,\n    \"new_linux_getter_calls\": 0,\n    \"new_linux_wrapper_calls\": 0,\n    \"new_subject_calls\": 0,\n    \"new_target_child_processes\": 0,\n    \"original_C_dependency_files\": 8,\n    \"saved_actual_allocations\": 656,\n    \"saved_actual_call_events\": 978,\n    \"saved_actual_native_entry_calls\": 489,\n    \"saved_between_call_update_events\": 1,\n    \"saved_fixed_zero_upper_word_sum\": 0,\n    \"saved_geometry_calls\": 48,\n    \"saved_incorrect_calls\": 3,\n    \"saved_linux_getter_calls\": 163,\n    \"saved_linux_wrapper_calls\": 163,\n    \"saved_ordinary_calls\": 56,\n    \"saved_original_algorithm_entries\": 110,\n    \"saved_protected_calls\": 32,\n    \"saved_raw_shape_calls\": 12,\n    \"saved_reuse_calls\": 12,\n    \"saved_total_hia_calls\": 163,\n    \"static_builds_recomputed\": 4,\n    \"static_export_paths_recomputed\": 8\n  },\n  \"replay_inputs\": 582,\n  \"reports\": {\n    \"build\": [\n      \"string-token-v1-native-r1/build-r1/report.json\",\n      8286,\n      \"60fc2eb9db105b908b0299da11fa3d00bf1828d4b107ba75f681a18a44f0c0d9\"\n    ],\n    \"native\": [\n      \"string-token-v1-native-r1/native-r1/report.json\",\n      264820,\n      \"f305ac1a3f4107f3898ed5542de654e254f5022246a7b5a455aff139eef82e97\"\n    ],\n    \"replay\": [\n      \"string-token-v1-native-r1/root-saved-replay-r1/report.json\",\n      216648,\n      \"161f7257076c2a8cd6e9e65c2b942976379775a8349195cda6ac940e6596d6e9\"\n    ]\n  },\n  \"required_jobs\": {\n    \"1a2c3fd6e48-49c7-1ad8b\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c4015bc1-49c7-1ade4\": [\n      \"retained-original-stage\",\n      1\n    ],\n    \"1a2c403d18a-49c7-1ae2d\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c4091e52-49c7-1ae92\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c40dcc13-49c7-1af1d\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c41374e5-49c7-1afbe\": [\n      \"retained-original-stage\",\n      1\n    ],\n    \"1a2c415f76e-49c7-1afdf\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c416f82f-49c7-1b007\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c421338f-49c7-1b132\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c423367f-49c7-1b166\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c42d0a25-49c7-1b250\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c42dc3b6-49c7-1b264\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c42dd23c-49c7-1b269\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c431f512-49c7-1b2d1\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c432c289-49c7-1b2e9\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c43cbf0c-49c7-1b3ea\": [\n      \"retained-original-stage\",\n      0\n    ],\n    \"1a2c43e5480-49c7-1b41f\": [\n      \"correct-build\",\n      0\n    ],\n    \"1a2c44135ad-49c7-1b470\": [\n      \"native-once\",\n      0\n    ],\n    \"1a2c4453ec8-49c7-1b4e5\": [\n      \"root-public-saved-replay-once\",\n      0\n    ]\n  },\n  \"source_revision\": \"d79f80981b952ae78d32ad193e9abad26780ee59\"\n}\n")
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
    exact_counts(author,dict(structural_refusal_count=11,maximum_call_depth=2,
                 unchanged_native_stack_budget=65536,compiler_calls=0,native_calls=0,
                 original_C_calls=0,subject_library_loads=0,guest_calls=0),"author")
    equal(sorted(author["variants"]),sorted(("correct","search-count-inclusive",
          "separator-no-advance","separator-drop-final-token")),"Declared template set differs")
    match_identity(collection.add(SOURCE_WORK/"repo/src/linux_string_token_v1.hepta"),
                   author["source"],"Original source author output")
    source_counts=dict(total_interpreted_source_calls=83,ordinary_source_calls=56,
        logical_invalid_shape_source_calls=12,reused_source_calls=12,reused_groups=3,
        incorrect_source_calls=3,caller_updates=1,literal_checks=9,
        source_only_virtual_accesses=690,compiler_calls=0,native_calls=0,
        original_C_calls=0,subject_library_loads=0,guest_calls=0)
    exact_counts(source,source_counts,"source interpretation")
    require(len(source["inputs"])==12 and source["machine_stack_measured"] is False and
            source["all_refused_correct_calls_preserve_complete_mutable_roots"] is True,
            "Source-only observation scope differs")
    source_inventory=documents["source-inventory"]
    require(source_inventory["status"]=="PASS_SOURCE_ONLY" and source_inventory["file_count"]==13,
            "Published source-only inventory differs")
    for row in source_inventory["files"]:
        name=relative_name(row["local_path"])
        require(row["path"]==str(SOURCE_WORK/"repo"/name),"Published original path differs")
        original=collection.add(SOURCE_WORK/"repo"/name,row)
        require(collection.add(REPO/name)==original and collection.add(C_WORK/"repo"/name)==original,
                "A copied source-only input differs")
    equal([(row["job_id"],row["exit_code"]) for row in source_inventory["known_preparation_failures"]],
          [("1a2c4015bc1-49c7-1ade4",1),("1a2c41374e5-49c7-1afbe",1)],
          "Original metadata/inventory failures were dropped or relabeled")


    c_source,c_admission=documents["C-source"],documents["C-admission-model"]
    require(c_source["status"]==c_admission["status"]=="PASS_SOURCE_ONLY" and
            c_source["actual_compiler_dependencies_observed"] is False and
            c_admission["actual_original_return_or_stores_observed"] is False and
            c_admission["original_C_admission_observed"] is False,
            "Historical C preparation must not become native evidence")
    exact_counts(c_source,dict(planned_compiler_dependency_files=8,complete_original_parents=4,
                              exact_original_function_regions=4,exact_public_declarations=4,
                              compiler_calls=0,native_calls=0,original_C_calls=0),"C source")
    exact_counts(c_admission,dict(total_admission_checks=13651,compiler_calls=0,
                                 native_calls=0,original_C_calls=0),"C admission model")
    equal(c_source["compiled_whole_original_headers"],[],"Whole original header was not compiled")
    equal(c_source["compiled_whole_original_units"],[],"Whole original translation unit was not compiled")
    require(len(c_source["lexical_include_edges"])==7,"Original planned include edges differ")

    synthetic=documents["synthetic"]
    require(synthetic["status"]=="PASS_PURE_SYNTHETIC_PREFLIGHT" and
            synthetic["actual_native_evidence_created"] is False,"Synthetic scope differs")
    exact_counts(synthetic,dict(ordinary_records=56,raw_shape_records=12,geometry_records=48,
        reuse_records=12,protected_specification_records=32,incorrect_records=3,
        malformed_record_rejections=418,source_inputs_count=85,compiler_calls=0,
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
    require(handoff["status"]=="SOURCE_AND_PURE_SYNTHETIC_PREFLIGHT_PASS_NATIVE_PENDING" and
            handoff["projected_counts_are_observations"] is False,
            "Historical handoff predictions must remain predictions")
    require(len(handoff["source_inputs"])==85,"Frozen pre-native source closure differs")

    build,native,replay=documents["build"],documents["native"],documents["replay"]
    require(build["status"]=="COMPILED" and native["status"]==replay["status"]=="PASS",
            "Actual completed qualification status differs")
    exact_counts(build,dict(subject_compiler_invocations=2,gate_compiler_invocations=1,
                            subject_calls=0,subject_library_loads=0),"correct build")
    require(build["prelink"]["code"]==0 and len(build["stack"])==2,
            "Original prelink/export admission differs")
    equal(build["stack"],OBSERVATIONS["build_stacks"]["correct"],"Actual correct stack record differs")
    require(all(v["required_stack_bytes"]<=65536 for v in build["stack"].values()),
            "Unchanged original stack policy exceeded")
    exact_counts(native,OBSERVATIONS["native_counts"],"actual native")
    exact_counts(replay,OBSERVATIONS["replay_counts"],"actual root public saved replay")
    require(len(native["inputs"])==85 and len(native["artifacts"])==OBSERVATIONS["native_artifacts"] and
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
    variants=("search-count-inclusive","separator-no-advance","separator-drop-final-token")
    equal([row["variant"] for row in native["controls"]],list(variants),"Wrong variant order")
    for control in native["controls"]:
        path=canonical(control["build"]["path"])
        wrong=collection.document(path,control["build"])
        collection.bind_document(path,wrong,REPO)
        require(wrong["status"]=="COMPILED" and len(wrong["stack"])==2,
                "Actual incorrect build admission differs")
        exact_counts(wrong,dict(subject_compiler_invocations=2,gate_compiler_invocations=1,
                              subject_calls=0,subject_library_loads=0),"incorrect build")
        equal(wrong["stack"],OBSERVATIONS["build_stacks"][control["variant"]],
              "Actual incorrect stack record differs")
        require(all(v["required_stack_bytes"]<=65536 for v in wrong["stack"].values()),
                "Incorrect build exceeded unchanged stack policy")
        equal(wrong["source"],control["source"],"Incorrect source identity differs")


    reference=native["linux_reference"]
    require(reference["status"]=="PASS" and reference["exit_code"]==0,
            "Original C reference was not completed")
    require(reference["dependency_manifest"]["resolved_count"]==8 and len(reference["files"])==8,
            "Actual C dependency closure differs")
    host_path=REPO/"compatibility/native-linux-string-token-v1-host-reference-lock.json"
    host=collection.document(host_path)
    collection.bind_document(host_path,host,REPO)
    equal(reference["dependency_manifest"]["relative_inputs"],host["required_actual_C_dependency_files"],
          "Original C dependency membership differs")
    equal(sorted(reference["files"]),sorted(host["compile_input_layout"]),"Original C compiled file set differs")
    equal(host["expected_exports"],[
        "reference_linux_strnchrnul_v1","reference_linux_strsep_v1",
        "reference_linux_string_token_observations_v1"],"Original C export contract differs")
    equal(host["expected_undefined_imports"],[],"Original C import contract differs")
    for name,row in reference["files"].items():
        expected=host["compile_input_layout"][name]
        original=collection.add(REPO/relative_name(expected["local_path"]),expected)
        require(collection.add(canonical(row["path"]),row)==original,"Actual C input differs from original")
    require(len(native["protected"]["records"])==OBSERVATIONS["native_counts"]["protected_calls"],
            "Actual protected-child inventory differs")
    summary=dict(
        scope="Identity-bound retention of completed observations; no qualification re-execution.",
        native=OBSERVATIONS["native_counts"],
        root_public_saved_replay=OBSERVATIONS["replay_counts"],
        native_source_inputs=85,
        original_native_artifacts=OBSERVATIONS["native_artifacts"],
        original_replay_read_inputs=OBSERVATIONS["replay_inputs"],
        source_campaign=source_counts,
        source_only_original_admission_model_checks=13651,
        historical_synthetic_records=dict(ordinary=56,raw_shape=12,geometry=48,reuse=12,
            protected_specifications=32,incorrect=3,malformed_refusals=418,
            actual_native_evidence_created=False),
        C_reference=dict(actual_dependency_files=8,dynamic_exports=3,undefined_imports=0,
            exact_original_function_regions=4,exact_public_declarations=4,
            complete_original_headers_compiled=0,complete_original_units_compiled=0,
            upper_word_fixed_zero=True,actual_warning_counter=False,
            NULL_cursor="The original strsep is actually entered; if the observed local pointer remains NULL, no redundant cursor store is performed.",
            pointer_result="Actual original pointers are converted to relative offsets; actual non-NULL local cursor results are published as eight little-endian bytes.",
            machine_intermediate_stores_observed=False),
        original_static_qualification=dict(builds=4,export_paths=8,stack_policy_bytes=65536,
            subject_compiles=8,gate_compiles=4,stack_records=OBSERVATIONS["build_stacks"]),
        original_replay_execution=dict(static_decoder_processes=4,paired_posix_spawns=4,
            blocked_execution_probes=4,new_target_children=0,additional_producer_replay=False),
        original_preparation_failures=source_inventory["known_preparation_failures"],
        source_revision=dict(source_only=SOURCE_COMMIT,C_fixture=C_SOURCE_COMMIT,
            native_harness=OBSERVATIONS["source_revision"],live_remote_rechecked_by_retainer=False),
        retained_inert_UUID_files=[str(p) for p in UUID_FIXTURES],
        inert_UUID_scope="Exact two files only, never recursively bound as a qualified old build.",
        default_runtime_adopted=False,full_linux_acceptance="HOLD",
        new_compiler_calls=0,new_target_calls=0,new_source_interpretations=0,
        new_saved_verifier_runs=0,new_decoder_calls=0,extracted_files=0)
    return documents,summary

def source_publication_rows(collection,native):
    names=sorted(name for name in native["inputs"]
                 if "string_token_v1" in name or "string-token-v1" in name)
    require(len(names)==35,"Exact module and retained donor source inventory differs")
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
                         origin="New data-only retention tool or separate native qualification prose; outside the original 85-input closure."))
    require(len({row["repository_path"] for row in rows})==37,"Publication path collision")
    return sorted(rows,key=lambda row:row["repository_path"])

def preparation_extra_paths():
    return (DONOR,PREP/"donor-read-acquisition-r1.json",
            PREP/"owned-inventory-acquisition-r1.json",
            PREP/"preparation-report-read-acquisition-r1.json",
            PREP/"retainer-source-acquisition-r1.json",
            PREP/"draft-r1/retainer-source.py",
            PREP/"draft-r1/source-write-report.json",
            PREP/"completed-observation-lock-r1.json",
            PREP/"original-phase-discovery-r1.json",
            PREP/"actual-pins-acquisition-r1.json",
            PREP/"final-r1/source-write-report.json",
            PREP/"final-source-acquisition-r1.json")

# Unchanged reviewed string-util R2 primitive: select_process_documents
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
        package_format=dict(validation_directory=VALIDATION,source_files=37,fixed_artifacts=8,
            archive_part_bytes=PART_BYTES,total_publication_files="37 source files + 8 fixed artifacts + archive part count",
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
    return f"""# Linux bounded string-token: retained original observations

This package preserves source, inputs and outputs for the ordinary bounded
strnchrnul and strsep adapters. The original SOURCE_ONLY revision is
{SOURCE_COMMIT}; its separate original-C fixture revision is {C_SOURCE_COMMIT}.
The native harness revision is {qualification["source_revision"]["native_harness"]}.
Default kernel adoption remains **false** and full Linux acceptance remains **HOLD**.

## Distinct completed stages

The original source interpreter made 83 source calls and recorded 690 virtual
accesses. The pure original-C admission model made 13,651 model checks without
calling C. The synthetic record validator rejected 418 deliberately malformed
records. These source/model/synthetic observations remain distinct from native
execution. Both historical metadata/inventory preparation failures remain
preserved with their actual nonzero process outcomes.

The actual native campaign made **{native["total_hia_calls"]} HIA calls**,
**{native["linux_wrapper_calls"]} C wrapper calls** and
**{native["linux_getter_calls"]} getter calls**, with
**{native["linux_original_algorithm_entries"]} observed original top-level C entries**.
Its schedule contains {native["ordinary_calls"]} ordinary,
{native["raw_shape_calls"]} explicitly labeled raw-shape,
{native["geometry_calls"]} geometry, {native["reuse_calls"]} same-allocation,
{native["protected_calls"]} protected-child and
{native["incorrect_variant_calls"]} deliberately incorrect-implementation calls.
There are {native["actual_call_events"]} actual attempt/return events and
{native["between_call_update_events"]} caller update; the update is not a target call.

Actual HIA/C roots and guards, ongoing cursor objects, caller repair,
protected-page observations, child outcomes, complete loaded texts and original
compile logs remain complete bytes. The C getter's upper word is fixed zero:
it is not a warning counter. Original strsep operates on the actual source
root and publishes its observed cursor. A NULL local cursor that remains NULL
does not cause a redundant cursor store. Native intermediate machine-store
sequences are not claimed.

The C reference compiles four exact original function regions and four exact
public declaration slices. Eight complete compiler dependency files,
three dynamic exports and no undefined imports were required. Neither the
whole original string.c translation unit nor the whole public string.h header
was compiled. Complete original parents remain retained evidence.

The sole independent public saved replay read
{qualification["original_replay_read_inputs"]} identity-bound inputs, recomputed
four builds and eight export paths, rejected {replay["malformed_record_rejections"]}
malformed records and blocked four execution probes. Its four static decoder
subprocesses and paired spawn observations are separate from its zero new
target children, compiler calls, target/C/getter calls and library loads.
No additional producer replay was run. The original 65,536-byte stack policy
was kept for all four builds.

## Scope and complete-byte retention

The collector scans exactly the three declared token workspaces.
It binds external core/disjoint qualification files only when an actual
report names them; it does not scan those external trees.
The old UUID dependency is exactly its build-r1/report.json and
build-r1/subject.so, used solely as inert synthetic ELF data.
The old UUID build was neither requalified nor recursively collected.

There are {retained["logical_files"]} logical files and
{retained["unique_objects"]} complete content-addressed payloads, preserving
{retained["logical_bytes"]} logical bytes. Every logical original keeps its
absolute path as a label with byte length, SHA-256 and Git blob identity.
Equal full payloads are stored once. Required /usr binaries are identified
separately and are not described as archived executables.

The public retention-manifest.json is identical to the first archive member.
All later members are objects/<full SHA256>; no source, observation or integer
field is shortened. process-observations.json.gz losslessly expands to complete
original acquisition documents in raw_utf8 strings and derived process linkage.
Raw documents preserve all original integer lexemes and remain archive members.
The format descriptor binds both compressed and uncompressed complete bytes.
Missing process observations, if any, retain their explicit incomplete state;
a file's existence never substitutes for a process outcome. Protected target
children are not durable H process jobs.

## Reassemble and verify every member

The complete archive contains {descriptor["archive"]["bytes"]} compressed bytes
with SHA-256 {descriptor["archive"]["sha256"]}. Its
{descriptor["part_count"]} consecutive parts each contain at most 5 MiB.
archive-parts.json binds their ordering, offsets, full lengths and hashes.

    cat evidence.tar.xz.part-* > evidence.tar.xz
    sha256sum evidence.tar.xz

From the repository root:

    python3 tools/retain_linux_string_token_v1_evidence.py \\
      --verify-archive {VALIDATION}/archive-parts.json \\
      --expected-sha256 {descriptor["archive"]["sha256"]}

The standalone byte reader reads every part and every member, checks canonical
archive metadata and complete payload identities, and extracts no files.
It imports no project module and invokes no interpreter, oracle, saved verifier,
static proof, decoder, compiler or target. archive-reader-result.json records
the producer's full-member data read; it is not another qualification campaign.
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
    require(len(rows)==37+8+len(descriptor["parts"]),"Unexpected publication inventory")
    inventory=dict(schema="heptakernel.linux-string-token-publication-inventory.v1",
                   status="FROZEN_DATA_ONLY_PACKAGE",files=rows,file_count=len(rows),
                   total_bytes=sum(r["bytes"] for r in rows),
                   source_files=37,fixed_artifacts=8,archive_parts=len(descriptor["parts"]),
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
