#!/usr/bin/env python3
"""Retain completed Linux string-util observations; never execute their subjects.

This standalone data tool has no project imports. Preflight binds immutable
original records. Packaging consumes that exact plan. Archive verification
reads every member without extraction and does not repeat the interpreter,
oracle, static proof, decoder or saved verifier.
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

SCHEMA = "heptakernel.linux-string-util-retained-evidence.v1"
PLAN_SCHEMA = "heptakernel.linux-string-util-retention-plan.v1"
PART_SCHEMA = "heptakernel.linux-string-util-archive-parts.v1"
PROCESS_SCHEMA = "heptakernel.linux-string-util-original-process-observations.v1"
PART_BYTES = 5 * 1024 * 1024
WRITE_ROOT = None
BASE = Path("/home/qq/heptakernel-b6dee9659703")
R1 = BASE / "string-util-v1"
WORK = BASE / "string-util-v2"
REPO = WORK / "repo"
PREPARATION = BASE / "string-util-v2-preparation-r1"
PREP = WORK / "retainer-preparation-r1"
PUBLICATION = WORK / "publication-r1"
SOURCE_STAGE = WORK / "source-publication-r1"
DONOR = PREP / "donor-retainer-r5.py.txt"
RETAINER_PATH = "tools/retain_linux_string_util_v1_evidence.py"
DOC_PATH = "docs/native-linux-string-util-v1.md"
VALIDATION = "validation/native-linux-string-util-v1-r2-20261228"
OWNED = (R1, WORK, PREPARATION)
EXTERNAL = (BASE / "toolchains-v2/profiles/core", BASE / "toolchains-v2/profiles/disjoint",
            BASE / "uuid-guid-v1/build-r1/report.json",
            BASE / "uuid-guid-v1/build-r1/subject.so")
READ_ROOTS = OWNED + EXTERNAL + (Path("/usr"),)
EXCLUDED = (PREP, PUBLICATION)
DONOR_SHA256 = "95520fe5bb68660dbd813773699b358001f0c7183465240ea5229b39f14d7ece"
SOURCE_COMMIT = "98776faa1fb29dcd3c721ca5412d4dde4eacd57b"
SOURCE_TREE = "137dfdf8c17e755a4fb91318d2fe517057c3cf8d"
REPORT_PINS = {
 "r1-source": ("string-util-v1/source-eval-r1/report.json", 23259, "6f51170ee62d014f6a95db7b81df5528bac4e9dc42882d414338f2fa9258f08d"),
 "r1-build": ("string-util-v1/build-r1/report.json", 2155, "7726ae8e79c1d409300d59250cc0a41bac6e4da6ec56a979ce88e03ba198b658"),
 "diagnostics": ("string-util-v1/compile-diagnostics-r1/root-cause-report-r1.json", 27339, "81b19cb07affa868c7d9ebefd4e26235c718d766cb72229e0654ae51750a164e"),
 "workspace": ("string-util-v2/workspace-r1.json", 76097, "f9ebd016daad51ad280a516462cb5f01031a3a40965df171fcc09d6953a615af"),
 "author": ("string-util-v2/author-check-r1/report.json", 40214, "5c0eaeaa0edecfa1d7259d271b28c7de7089e222edce79786fdd5d9ff1479093"),
 "C-source": ("string-util-v2/host-reference-check-r1/report.json", 4932, "6340e757ca351cb688ddaee46c10736a0f984ad8e3046147ca7e34fadcfd92f7"),
 "source": ("string-util-v2/source-eval-r1/report.json", 23259, "94d32f48e918ee1251734d9c60d06d09ac512a44d2b2cdca5ac461063999a6b5"),
 "synthetic": ("string-util-v2/harness-synthetic-preflight-r1.json", 35256, "f4737963097f206220353f1df6abf306ae66a73f159565197fbc0d9b327e8f64"),
 "build": ("string-util-v2/build-r1/report.json", 8451, "c2733e292b2314d0f3542837fa0756c7a84766b75dd8d61224f033feb30981f8"),
 "native": ("string-util-v2/native-r1/report.json", 456838, "78428669837bcc8faa54396c099ea65f6d8456054cc6da131501abd4f35c4a90"),
 "replay": ("string-util-v2/root-replay-r1/report.json", 307500, "9e0792c6d2a5b585a5ce8ff1562c7a6164024db39be012cc0ec123993cd42608"),
}
RECEIPT_PINS = {
 "string-util-v2/terminal-provenance/root-build-native-public-replay-r1.json": (27833, "2fc64188bc7732aad7564e0958b5620da29eb4cc5da31c07a0afffb2670b244a"),
 "string-util-v2/terminal-provenance/root-complete-native-read-r1.json": (615212, "23389cf571736b414b600ce4d6187e8e8a99dafa7a9a88c5d059085b3976ab68"),
 "string-util-v2/terminal-provenance/root-complete-replay-read-r1.json": (414532, "a967b9dc928c668d277237c9a2a262b8d719a82fb57008e2a913462d5feb6c02"),
 "string-util-v2/source-publication-r1/root-publication-acquisition-r1.json": (217583, "8882218a65bc7c762e36fceb2dda6b24db75798c1225de0733702eb77cec96ea"),
 "string-util-v1/harness-source-publication-r1/root-full-source-review-and-build-failure-r1.json": (567188, "3fd3b338ebea7ada0da4fb3a6a613c839e5d3d5dd94049bd2dddae540fc6d685"),
 "string-util-v1/compile-diagnostics-r1/terminal-acquisition-r1.json": (35752, "26319e4b2fdab2d803ccbed1b799aa0b30526524c8aae613ae15a08d545dafdf"),
}
REQUIRED_JOBS = {
 "1a2c3911ace-49c7-19f18": ("R1-source-interpreter", 0),
 "1a2c3c460b6-49c7-1a5c5": ("R1-synthetic-only", 0),
 "1a2c3cb2043-49c7-1a6d4": ("R1-initial-subject-compile-failure", 2),
 "1a2c3f29b01-49c7-1abd2": ("R2-author-only", 0),
 "1a2c3f35170-49c7-1abeb": ("R2-C-source-check-only", 0),
 "1a2c3f339d1-49c7-1abe7": ("R2-source-interpreter", 0),
 "1a2c3f4a393-49c7-1ac25": ("R2-synthetic-only", 0),
 "1a2c3f6c621-49c7-1ac7a": ("R2-correct-build", 0),
 "1a2c3f8bbe1-49c7-1acd4": ("R2-native-once", 0),
 "1a2c3fac974-49c7-1ad22": ("R2-root-public-saved-replay-once", 0),
}
NATIVE_COUNTS = {
 "ordinary_calls":3822, "geometry_calls":264, "reuse_calls":21,
 "protected_calls":67, "incorrect_variant_calls":3, "subject_calls":4174,
 "total_hia_calls":4177, "linux_wrapper_calls":4177, "linux_getter_calls":4177,
 "linux_original_algorithm_entries":3906, "fixed_zero_upper_word_sum":0,
 "actual_native_entry_calls":12531, "actual_call_events":25062,
 "between_call_update_events":6, "catalog_reuse_calls":21, "catalog_reuse_groups":6,
 "independent_guarded_allocations":11080,
}
REPLAY_COUNTS = {
 "malformed_record_rejections":494, "static_builds_recomputed":4,
 "static_export_paths_recomputed":16, "original_C_dependency_files":13,
 "saved_ordinary_calls":3822, "saved_geometry_calls":264, "saved_reuse_calls":21,
 "saved_protected_calls":67, "saved_incorrect_calls":3, "saved_total_hia_calls":4177,
 "saved_linux_wrapper_calls":4177, "saved_linux_getter_calls":4177,
 "saved_original_algorithm_entries":3906, "saved_actual_call_events":25062,
 "saved_actual_native_entry_calls":12531, "saved_between_call_update_events":6,
 "saved_catalog_reuse_calls":21, "saved_catalog_reuse_groups":6,
 "saved_fixed_zero_upper_word_sum":0, "saved_independent_guarded_allocations":11080,
 "new_compiler_calls":0, "new_library_loads":0, "new_linux_getter_calls":0,
 "new_linux_wrapper_calls":0, "new_subject_calls":0, "new_target_child_processes":0,
}

# Unchanged reviewed helpers R5 primitive: execution_guard
def execution_guard(event, arguments):
    if event == "subprocess.Popen" or event.startswith("os.exec") or event.startswith("os.spawn") or event in (
        "os.posix_spawn", "os.system", "os.fork", "os.forkpty", "ctypes.dlopen",
        "ctypes.dlsym", "ctypes.call_function", "ctypes.call_method", "socket.connect"):
        raise PermissionError("This retainer only reads and writes data: " + event)

# Unchanged reviewed helpers R5 primitive: sha
def sha(raw):return hashlib.sha256(raw).hexdigest()

# Unchanged reviewed helpers R5 primitive: git
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

# Unchanged reviewed helpers R5 primitive: dumps
def dumps(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()

# Unchanged reviewed helpers R5 primitive: strict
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
def identity(path):
    raw=raw_regular(path)
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git(raw))

# Unchanged reviewed helpers R5 primitive: save
def save(path,raw):
    require(WRITE_ROOT is not None,"Data-write root has not been established")
    path=canonical(str(path))
    allowed_path(path,(WRITE_ROOT,))
    path.parent.mkdir(parents=True,exist_ok=True)
    allowed_path(path,(WRITE_ROOT,))
    with path.open("xb") as stream:stream.write(raw)

# Unchanged reviewed helpers R5 primitive: canonical
def canonical(name):
    if type(name) is not str or not name.startswith("/") or name=="/" or "\0" in name:
        raise ValueError("Expected canonical absolute path")
    if any(part in ("",".","..") for part in name[1:].split("/")) or str(Path(name))!=name:
        raise ValueError("Noncanonical path component")
    return Path(name)

# Unchanged reviewed helpers R5 primitive: require
def require(value,message):
    if not value:raise ValueError(message)

# Unchanged reviewed helpers R5 primitive: allowed_path
def allowed_path(path,roots):
    canonical(str(path))
    require(path==path.resolve(),"Symlink in retained path")
    require(any(path.is_relative_to(root) for root in roots),"Path outside explicit evidence roots: "+str(path))

# Unchanged reviewed helpers R5 primitive: verify_tar_bytes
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
def archive_identity(raw):
    return {"logical_name":"evidence.tar.xz","bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw)}

# Unchanged reviewed helpers R5 primitive: verify_archive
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
def equal(actual,expected,message):
    require(dumps(actual)==dumps(expected),message)

# Unchanged reviewed helpers R5 primitive: nested_objects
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
def pointer_part(value):
    return value.replace("~","~0").replace("/","~1")

# Unchanged reviewed helpers R5 primitive: pointer_value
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
def relative_name(value):
    require(type(value) is str and value and not value.startswith("/") and
            all(p not in ("",".","..") for p in value.split("/")) and
            str(Path(value))==value,"Noncanonical relative inventory name")
    return value

# Unchanged reviewed helpers R5 primitive: match_identity
def match_identity(raw, expected, label):
    require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"],
            "Frozen bytes differ: " + label)
    for key in ("git_blob", "computed_git_blob"):
        if key in expected:
            require(git(raw) == expected[key], "Frozen Git identity differs: " + label)

# Unchanged reviewed helpers R5 primitive: file_identity_fields
def file_identity_fields(value):
    return (isinstance(value, dict) and {"bytes", "sha256"} <= set(value)
            and ("path" in value or "local_path" in value))

# Unchanged reviewed helpers R5 primitive: identities_in_document
def identities_in_document(value, pointer=""):
    if isinstance(value, dict):
        if file_identity_fields(value):
            yield pointer, value
        for name, child in value.items():
            yield from identities_in_document(child, pointer + "/" + pointer_part(name))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from identities_in_document(child, pointer + "/" + str(index))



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

def exact_counts(value, counts, label):
    for key, expected in counts.items():
        require(type(value.get(key)) is int and value[key] == expected,
                "Frozen observation count differs: " + label + "/" + key)

def bind_primary(collection):
    documents = {}
    for label, (name, size, digest) in REPORT_PINS.items():
        path = BASE / name
        documents[label] = collection.document(path, {"bytes":size, "sha256":digest})
    for name, (size, digest) in RECEIPT_PINS.items():
        collection.add(BASE/name, {"bytes":size, "sha256":digest})
    for label, value in documents.items():
        path = BASE / REPORT_PINS[label][0]
        relative_base = R1/"repo" if path.is_relative_to(R1) else REPO
        collection.bind_document(path, value, relative_base)

    old, source = documents["r1-source"], documents["source"]
    source_counts = dict(source_attempt_count=3846, source_call_count=3846,
                         ordinary_source_calls=3822, same_allocation_source_calls=21,
                         incorrect_source_calls=3, event_count=7698,
                         between_call_update_events=6, unique_load_trace_files=2723)
    for label, doc in (("R1-source",old), ("R2-source",source)):
        require(doc["status"] == "PASS_SOURCE_ONLY", "Source-only status changed")
        exact_counts(doc, source_counts, label)
        require(len(doc["inputs"]) == 16 and len(doc["same_allocation_sequences"]) == 6,
                "Source input or sequence count changed")
        index_path = canonical(doc["load_trace_inventory"]["path"])
        traces = collection.document(index_path, doc["load_trace_inventory"])
        collection.bind_document(index_path, traces)
    equal(source["budgets"], old["budgets"], "Original component budgets changed")

    author = documents["author"]
    require(author["status"] == "PASS_SOURCE_ONLY", "Author status changed")
    exact_counts(author, dict(malformed_source_rejections=27, typed_parser_rejections=21,
                            view_origin_conflict_rejections=1, compiler_calls=0,
                            native_calls=0, original_C_calls=0), "author")
    c_source = documents["C-source"]
    require(c_source["status"] == "PASS_SOURCE_ONLY" and
            c_source["actual_compiler_dependencies_observed"] is False,
            "Pure C source preparation must remain historical")
    exact_counts(c_source, dict(planned_compiler_dependency_files=13,
                               complete_originals=5, exact_original_function_regions=5,
                               compiler_calls=0, native_calls=0, original_C_calls=0), "C-source")

    synthetic = documents["synthetic"]
    borrowed_path = BASE/"uuid-guid-v1/build-r1/report.json"
    require(synthetic["borrowed_existing_ELF_only"]["path"] == str(borrowed_path),
            "Synthetic borrowed-report path differs")
    borrowed = collection.document(borrowed_path, synthetic["borrowed_existing_ELF_only"])
    require(borrowed["library"]["path"] == str(BASE/"uuid-guid-v1/build-r1/subject.so"),
            "Synthetic borrowed-library path differs")
    collection.bind(borrowed_path, "/library", borrowed["library"])
    require(synthetic["status"] == "PASS_PURE_SYNTHETIC_PREFLIGHT" and
            synthetic["actual_native_evidence_created"] is False, "Synthetic scope differs")
    exact_counts(synthetic, dict(ordinary_records=3822, geometry_records=264,
                               reuse_records=21, same_allocation_update_events=6,
                               protected_specification_records=67, incorrect_records=3,
                               rejection_controls=494, source_inputs_count=84,
                               compiler_calls=0, native_calls=0, original_C_calls=0,
                               static_decoder_processes=0, child_processes=0,
                               actual_mapping_calls=0, actual_guard_page_calls=0), "synthetic")

    workspace = documents["workspace"]
    require(workspace["workspace_kind"] == "independent-fixed-input-snapshot" and
            workspace["contains_dot_git"] is False and
            workspace["frozen_R1_files_unchanged"] is True, "Snapshot provenance differs")
    exact_counts(workspace, dict(snapshot_files=85, byte_identical_files=77,
                               changed_files=8, changed_runtime_source_inputs=7,
                               original_RUNTIME_source_inputs_count=84,
                               final_runtime_source_inputs_expected=84), "workspace")
    changed = []
    for row in workspace["files"]:
        name = relative_name(row["repository_path"])
        require(row["original"]["path"] == str(R1/"repo"/name) and
                row["final"]["path"] == str(REPO/name), "Snapshot path remapping")
        left = collection.add(R1/"repo"/name, row["original"])
        right = collection.add(REPO/name, row["final"])
        require(row["byte_identical"] is (left == right), "Snapshot equality flag differs")
        if left != right:
            changed.append(name)
    equal(sorted(changed), sorted(row["repository_path"] for row in workspace["deltas"]),
          "Eight-file delta list differs")
    require(len(changed) == 8, "Changed-file count differs")

    failed = documents["r1-build"]
    require(failed["status"] == "FAIL" and failed["subject_calls"] == 0 and
            failed["error"] == "AssertionError(('subject', 2, b''))",
            "Initial failed subject compilation was relabeled")
    diagnostics = documents["diagnostics"]
    require(diagnostics["status"] == "COMPILER_REJECTION_CAUSE_CONFIRMED",
            "Diagnostic status differs")
    exact_counts(diagnostics, dict(compiler_calls=6, core_gate_calls=0,
                                  decoder_calls=0, target_calls=0, library_loads=0), "diagnostics")
    equal([x["exit_code"] for x in diagnostics["results"]], [0,0,2,0,0,0],
          "Six actual diagnostic outcomes differ")
    for row in diagnostics["results"]:
        stdout = collection.add(Path(row["stdout"]["path"]), row["stdout"])
        stderr = collection.add(Path(row["stderr"]["path"]), row["stderr"])
        require(stderr == b"" and
                (stdout.startswith(b"\x7fELF") if row["exit_code"] == 0 else stdout == b""),
                "Actual diagnostic output bytes differ")
    require(collection.add(Path(diagnostics["minimal_change"]["candidate"]["path"])) ==
            collection.add(REPO/"src/linux_string_util_v1.hepta"),
            "Revised source differs from the diagnosed candidate")
    # Preserve the original count wording AND its explicit correction.
    addendum = R1/"compile-diagnostics-r1/instruction-counts-addendum-r1.json"
    collection.document(addendum)

    build, native, replay = documents["build"], documents["native"], documents["replay"]
    require(build["status"] == "COMPILED" and native["status"] == replay["status"] == "PASS",
            "Completed phase status differs")
    exact_counts(build, dict(subject_compiler_invocations=2, gate_compiler_invocations=1,
                             subject_calls=0, subject_library_loads=0), "correct-build")
    require(build["prelink"]["code"] == 0 and len(build["stack"]) == 4,
            "Original admission or export count differs")
    equal({k:v["required_stack_bytes"] for k,v in build["stack"].items()}, {
        "native_linux_skip_spaces_v1":12352, "native_linux_strim_v1":13456,
        "native_linux_strreplace_v1":11584, "native_linux_sysfs_streq_v1":13264},
        "Original stack observations differ")
    require(all(v["required_stack_bytes"] <= 65536 for v in build["stack"].values()),
            "Original stack policy exceeded")
    require(collection.add(Path(diagnostics["results"][-1]["stdout"]["path"])) ==
            collection.add(Path(build["object"]["path"])),
            "Diagnosed complete object differs from formal object")
    exact_counts(native, NATIVE_COUNTS, "native")
    exact_counts(replay, REPLAY_COUNTS, "root-public-replay")
    require(len(native["inputs"]) == 84 and len(native["artifacts"]) == 784 and
            len(replay["read_inputs"]) == 898 and len(native["controls"]) == 3,
            "Original complete inventory size differs")
    for name, row in native["inputs"].items():
        require(row["path"] == str(REPO/relative_name(name)), "Native source path mismatch")
    for name, row in native["artifacts"].items():
        require(row["path"] == str(WORK/"native-r1"/relative_name(name)),
                "Native artifact path mismatch")
    for name, row in replay["read_inputs"].items():
        require(row["path"] == name, "Replay input path remapped")
        collection.add(canonical(name), row)
    require(replay["input"]["path"] == str(WORK/"native-r1/report.json") and
            replay["input"]["sha256"] == REPORT_PINS["native"][2], "Replay input differs")
    guard = replay["execution_guard"]
    require(len(guard["decoder_inputs"]) == len(guard["decoder_processes"]) ==
            len(guard["decoder_posix_spawns"]) == 4 and
            len(guard["blocked_execution_probes"]) == 4,
            "Original static decoder and blocked-probe observations differ")
    for control in native["controls"]:
        build_path = Path(control["build"]["path"])
        wrong_build = collection.document(build_path, control["build"])
        require(wrong_build["status"] == "COMPILED", "Wrong build not qualified")
        exact_counts(wrong_build, dict(subject_compiler_invocations=2,
                                      gate_compiler_invocations=1,
                                      subject_calls=0, subject_library_loads=0), "wrong-build")
        require(len(wrong_build["stack"]) == 4, "Wrong-build export count differs")
        collection.bind_document(build_path, wrong_build, REPO)

    summary = dict(
        scope="Identity-bound retention of completed observations; no qualification re-execution.",
        native=NATIVE_COUNTS, root_public_saved_replay=REPLAY_COUNTS,
        source_campaigns=dict(R1=source_counts, R2=source_counts,
                              same_original_schedule=True, new_campaigns=0),
        author=dict(structural_rejections=27, typed_rejections=21, origin_conflict_rejections=1),
        C_reference=dict(actual_dependency_files=13, dynamic_exports=5,
                         original_algorithm_entries=3906, upper_word_fixed_zero=True,
                         actual_warning_counter=False,
                         strim="Original C uses a prefix in the same private char[4097] array; only the actual final NUL is published for nonempty input. Empty input has no caller store.",
                         machine_intermediate_stores_observed=False),
        compile_history=dict(R1_initial_subject_compile_exit=2,
                             R1_initial_core_gate_calls=0,
                             separate_diagnostic_compiler_calls=6,
                             diagnostic_exit_codes=[0,0,2,0,0,0],
                             R2_correct_subject_compiles=2, R2_correct_gate_compiles=1,
                             R2_incorrect_builds=3,
                             R2_incorrect_subject_compiles=6, R2_incorrect_gate_compiles=3,
                             complete_qualification_builds=4, static_export_paths=16),
        original_replay_execution=dict(static_decoder_processes=4, paired_posix_spawns=4,
                                       blocked_execution_probes=4, new_target_children=0),
        historical_scope=dict(R1_source_pass_did_not_imply_compiler_pass=True,
                              old_failed_reports_not_rewritten=True,
                              original_diagnostic_four_assignments_wording_preserved=True,
                              accurate_added_instructions_including_branch=5,
                              qualified_source_changes=changed,
                              extra_producer_replay_run=False),
        source_revision=dict(commit=SOURCE_COMMIT, tree=SOURCE_TREE,
                             live_remote_rechecked_by_retainer=False),
        default_runtime_adopted=False, full_linux_acceptance="HOLD",
        new_compiler_calls=0, new_target_calls=0, new_source_interpretations=0,
        new_saved_verifier_runs=0, new_decoder_calls=0, extracted_files=0)
    return documents, summary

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

def source_publication_rows(collection, native):
    names = sorted(name for name in native["inputs"]
                   if "string_util_v1" in name or "string-util-v1" in name)
    require(len(names) == 34, "Module runtime-source inventory differs")
    rows = []
    for name in names:
        path = REPO/name
        raw = collection.add(path, native["inputs"][name])
        rows.append(dict(repository_path=name, local_path=str(path),
                         bytes=len(raw), sha256=sha(raw), git_blob=git(raw),
                         origin="Exact qualified R2 input; no content change."))
    for name in (DOC_PATH, RETAINER_PATH):
        path = PUBLICATION/"repo"/name
        raw = collection.add(path)
        rows.append(dict(repository_path=name, local_path=str(path),
                         bytes=len(raw), sha256=sha(raw), git_blob=git(raw),
                         origin="New evidence-stage prose or data-only retainer; not part of original 84-input native closure."))
    require(len({v["repository_path"] for v in rows}) == 36, "Publication path collision")
    return sorted(rows, key=lambda row:row["repository_path"])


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

def preparation_extra_paths():
    # Explicit finite preparation inputs, never a recursive scan of output stages.
    return (DONOR, PREP/"retainer-source-acquisition-r1.json",
            PREP/"preparation-acquisition-r1.json",
            PREP/"preflight-r1-failure-acquisition.json",
            PREP/"borrowed-dependency-read-r1.json",
            PREP/"retainer-revision-acquisition-r2.json")

def preflight(output):
    global WRITE_ROOT
    output = canonical(str(Path(output).absolute()))
    allowed_path(output, (PREP,))
    require(not output.exists(), "Preflight output must be new")
    WRITE_ROOT = output
    collection = Collection()
    for root in OWNED:
        collection.collect_tree(root)
    require(sha(collection.add(DONOR)) == DONOR_SHA256, "Reviewed donor identity differs")
    for path in preparation_extra_paths():
        collection.add(path)
    documents, qualification = bind_primary(collection)
    sources = source_publication_rows(collection, documents["native"])
    process_documents = select_process_documents(collection)
    observations = compact_process_bindings(process_documents)
    raw_process = process_payload(collection, process_documents, observations)
    compressed = gzip.compress(raw_process, compresslevel=9, mtime=0)
    require(gzip.decompress(compressed) == raw_process, "Process gzip is not lossless")
    process_format = dict(
        schema=PROCESS_SCHEMA, public_filename="process-observations.json.gz",
        compression="gzip", mtime=0,
        uncompressed=dict(bytes=len(raw_process),sha256=sha(raw_process),git_blob=git(raw_process)),
        compressed=dict(bytes=len(compressed),sha256=sha(compressed),git_blob=git(compressed)),
        original_documents={name:{k:collection.files[name][k] for k in ("bytes","sha256","git_blob")}
                            for name in sorted(process_documents)},
        exact_original_UTF8_and_integer_lexemes_preserved=True)
    plan = dict(schema=PLAN_SCHEMA, status="FROZEN_DATA_ONLY_PREFLIGHT",
                retainer=identity(canonical(str(Path(__file__).absolute()))),
                original_work_root=str(WORK), original_repository_root=str(REPO),
                original_roots=[str(p) for p in OWNED],
                explicitly_excluded_output_roots=[str(p) for p in EXCLUDED],
                retained_external_roots=[str(p) for p in EXTERNAL],
                files=dict(sorted(collection.files.items())),
                system_prerequisites=dict(sorted(collection.system.items())),
                declared_identity_bindings=collection.references,
                pinned_report_documents={label:identity(BASE/value[0])
                                         for label,value in REPORT_PINS.items()},
                source_publication=sources, qualification=qualification,
                original_process_bindings=observations, process_format=process_format,
                collection=collection.stats(),
                package_format=dict(validation_directory=VALIDATION,
                                    source_files=36, fixed_artifacts=8,
                                    archive_part_bytes=PART_BYTES,
                                    total_publication_files="36 source files + 8 fixed artifacts + archive part count",
                                    archive="Deterministic USTAR inside XZ; manifest first, one member per full original SHA256.",
                                    process_delivery="Lossless gzip with mtime=0 from the first public package.",
                                    added_at_package="The exact frozen plan and explicitly supplied, identity-recorded review/acquisition extras only."),
                new_compiler_calls=0, new_native_calls=0, new_source_interpretations=0,
                new_saved_verifier_runs=0, new_decoder_calls=0)
    plan_raw = dumps(plan)
    save(output/"retention-plan.json", plan_raw)
    save(output/"retainer-source.py", raw_regular(canonical(str(Path(__file__).absolute()))))
    report = dict(schema=PLAN_SCHEMA, status="PASS_DATA_ONLY_PREFLIGHT",
                  plan=identity(output/"retention-plan.json"),
                  retainer=plan["retainer"], collection=collection.stats(),
                  process_documents=len(process_documents),
                  required_original_processes=observations["required_process_count"],
                  original_processes_with_full_streams=observations["full_stream_bound_count"],
                  original_processes_with_terminal=observations["complete_terminal_count"],
                  preserved_nonzero_exits=observations["preserved_nonzero_exits"],
                  unclosed_or_incomplete_original_processes={
                      key:value["state"] for key,value in observations["processes"].items()
                      if value["state"] != "COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS"},
                  process_uncompressed=process_format["uncompressed"],
                  process_gzip=process_format["compressed"], source_files=len(sources),
                  native_counts=NATIVE_COUNTS, root_saved_replay_counts=REPLAY_COUNTS,
                  new_compiler_calls=0, new_native_calls=0, new_source_interpretations=0,
                  new_saved_verifier_runs=0, new_decoder_calls=0, archive_created=False)
    save(output/"preflight-report.json", dumps(report))
    return report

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

def parts_descriptor(raw):
    whole=archive_identity(raw);parts=[]
    for index,offset in enumerate(range(0,len(raw),PART_BYTES)):
        part=raw[offset:offset+PART_BYTES]
        parts.append(dict(index=index,name="evidence.tar.xz.part-%04d"%index,
                          offset=offset,bytes=len(part),sha256=sha(part),git_blob=git(part)))
    return dict(schema=PART_SCHEMA,archive=whole,part_bytes=PART_BYTES,parts=parts,
                part_count=len(parts),
                reassembly="Concatenate parts in index order without modifying any byte.")

def readme(summary, descriptor):
    counts=summary["retention"]
    return f"""# Linux string-util: retained R1 history and qualified R2 observations

This package preserves the original source, input and output bytes for
skip_spaces, strim, strreplace and sysfs_streq. The qualified source revision
was published at {SOURCE_COMMIT}. It is ordinary host qualification;
default kernel adoption remains **false** and full Linux acceptance remains
**HOLD**.

## Completed original stages

R1 source interpretation passed 3,846 calls. Its first formal disjoint subject
compile nevertheless exited 2 with empty stdout/stderr; the core admission
gate and target were not reached. Six separate diagnostic compiler calls had
exit codes 0, 0, 2, 0, 0, 0. Separating the left and right view-origin join
produced the same complete object as the subsequent formal R2 build.
The old source, failed report, diagnostic inputs/ELFs/logs and the correction
to the diagnostic instruction-count wording are all retained.

R2 kept 77 of 85 snapshot files byte-identical and changed eight, including
identity pins and prose. Its author rejected 27 structural and 21 typed
controls, including the complete old-source origin-join counterexample.
The original 3,846 source calls and synthetic-only campaign remain distinct
from native execution.

The actual native campaign made **4,177 HIA calls**, **4,177 C wrapper calls**
and **4,177 getter calls**: 3,822 ordinary, 264 geometry, 21 same-allocation
reuse, 67 protected-child and three deliberately wrong-variant observations.
The C counter observed **3,906 entries into original algorithms**. Its upper
word is fixed zero and is not a WARN counter. There are **25,062 attempt/return
events plus six caller updates**. Updates are not target calls. The complete
actual roots, guards, mapped-page observations, child outcomes, loaded text,
13 actual C dependencies and all four build artifacts remain original bytes.
Native intermediate machine stores are not claimed; source-interpreter ordered
stores and native before/after roots are different observations.

The sole independent public saved replay bound all **898 read inputs**,
recomputed four builds and 16 export paths, rejected **494 malformed records**
and blocked four execution probes. It ran four static decoder subprocesses
with four paired posix-spawn records and made zero new target, C, getter,
compiler, library-load or protected-target-child calls. No additional producer
replay was run.

## Exact byte retention

There are **{counts["logical_files"]:,} logical files** backed by
**{counts["unique_objects"]:,} complete content-addressed payloads**.
Logical files keep their original absolute path as a label; paths are not
rewritten inside old reports. Every archive payload has its full byte length,
SHA-256 and Git blob identity. Complete /usr prerequisite identities are
listed separately, without claiming their executables are archive members.

The public retention-manifest.json is identical to the first archive member,
manifest.json. Other members are objects/<full SHA256>. Equal payloads are
stored once; every original file can be recovered byte-for-byte.
No observation, failed phase, field or integer has been removed for compression.

The process-observations.json.gz expands to complete original acquisition
documents stored as raw_utf8 strings plus derived process linkage.
Each string preserves the original document's UTF-8 and integer lexemes.
The process-observations-format.json gives compressed and uncompressed
length/SHA-256/Git identities. Gzip mtime is zero. Raw original receipt files
also remain ordinary logical members of the archive. Missing terminal or
launch observations, if any, are explicitly recorded rather than replaced
with invented outcomes. Protected native children are not durable H jobs.

## Reassemble and read every member

The complete XZ stream has {descriptor["archive"]["bytes"]:,} bytes and SHA-256
{descriptor["archive"]["sha256"]}. It is split without changing any byte into
{descriptor["part_count"]} consecutive parts of at most 5 MiB. The descriptor
records their offsets, sizes, SHA-256 and Git blob identities.

    cat evidence.tar.xz.part-* > evidence.tar.xz
    sha256sum evidence.tar.xz

From the repository root, run the standalone byte reader:

    python3 tools/retain_linux_string_util_v1_evidence.py \\
      --verify-archive {VALIDATION}/archive-parts.json \\
      --expected-sha256 {descriptor["archive"]["sha256"]}

This reader validates each complete part, the joined XZ identity, canonical
archive metadata and every complete member. It extracts no files, imports no
project module and runs no interpreter, oracle, static proof, decoder, compiler
or target. The archive-reader-result.json records the package producer's actual
complete-member read. It does not count as another native or public saved
qualification campaign. The summary.json states retained original counts and
retention-only scope; checksums.sha256 covers the public validation files
other than itself.
"""

def package(plan_path, plan_sha256, extra_evidence):
    global WRITE_ROOT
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
        allowed_path(path,(WORK,PREPARATION))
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
    require(len(rows)==36+8+len(descriptor["parts"]),"Unexpected publication inventory")
    inventory=dict(schema="heptakernel.linux-string-util-publication-inventory.v1",
                   status="FROZEN_DATA_ONLY_PACKAGE",files=rows,file_count=len(rows),
                   total_bytes=sum(r["bytes"] for r in rows),
                   source_files=36,fixed_artifacts=8,archive_parts=len(descriptor["parts"]),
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
