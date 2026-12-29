#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain exact reciprocal-division qualification bytes and original process observations."""
from __future__ import annotations
import argparse, hashlib, io, json, os, re, stat, tarfile
from pathlib import Path
if not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-reciprocal-div-retained-evidence.v1"
SOURCE_FILES=[
 "compatibility/native-linux-reciprocal-div-v1-abi.json",
 "compatibility/native-linux-reciprocal-div-v1-linux-source-lock.json",
 "docs/native-linux-reciprocal-div-v1.md",
 "src/linux_reciprocal_div_v1.hepta",
 "tests/linux_reference/reciprocal_div_v1_locked/include/linux/reciprocal_div.h",
 "tests/linux_reference/reciprocal_div_v1_locked/lib/math/reciprocal_div.c",
 "tools/author_linux_reciprocal_div_v1.py",
 "compatibility/native-linux-reciprocal-div-v1-host-reference-lock.json",
 "tests/linux_reciprocal_div_v1_cases.py",
 "tests/linux_reference/reciprocal_div_v1.c",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/types.h",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/bitops.h",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/bug.h",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/export.h",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/limits.h",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/math.h",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/minmax.h",
 "tests/linux_reference/reciprocal_div_v1_shim/linux/reciprocal_div.h",
 "tests/test_linux_reciprocal_div_v1_native.py",
 "tests/replay_linux_reciprocal_div_v1.py",
 "tools/linux_reciprocal_div_v1.mk",
 "tools/retain_linux_reciprocal_div_v1_evidence.py"
]
ORIGINAL_SOURCE_PINS={
 "compatibility/native-linux-reciprocal-div-v1-abi.json": {
  "bytes": 5775,
  "sha256": "b18cdd196fd5c915dcb48cd2a229c2be1508dae95c67bdda5aa94e14888e698a",
  "git_blob": "e5f784b7ad1bcbd7f045646dbf7c5de67fda1bd8"
 },
 "compatibility/native-linux-reciprocal-div-v1-linux-source-lock.json": {
  "bytes": 3316,
  "sha256": "cb18fbfc5b11ec7fc776b51a002c6159c892e62edf90c7682afba7344d8728a8",
  "git_blob": "cbfa9b185aedc7ec5e4711fc971461941fa33bba"
 },
 "docs/native-linux-reciprocal-div-v1.md": {
  "bytes": 11963,
  "sha256": "fe52069f8a91a208fc3d0e3b27a4b0b4656555baebab4d566ebc8345badf0cd8",
  "git_blob": "eaa7fdb39e5734de5ce321ee5c60c0793b38a67f"
 },
 "src/linux_reciprocal_div_v1.hepta": {
  "bytes": 10341,
  "sha256": "a593644125ca18dbd9edcb352191ea36fc6b0ad2646f6ad9fabc667fdf5eabeb",
  "git_blob": "9a0cfe974bcfb3300f0c24f3de47f530e8cdcce6"
 },
 "tests/linux_reference/reciprocal_div_v1_locked/include/linux/reciprocal_div.h": {
  "bytes": 3356,
  "sha256": "617d09a170e68e5d427da8ae30860cd9f2f2504ab5265ac5050bea7f61aa6961",
  "git_blob": "585ce89c0f336d0d5ab6895be6ccf9fe1b0a1c02"
 },
 "tests/linux_reference/reciprocal_div_v1_locked/lib/math/reciprocal_div.c": {
  "bytes": 1513,
  "sha256": "a0e97e0360905b87dc3d7e7d50fe3c4194404724f34ad45abaa29f62ebfb7e4a",
  "git_blob": "6cb4adbb81d27b497d91e538c46cf1359fdbb051"
 },
 "tools/author_linux_reciprocal_div_v1.py": {
  "bytes": 34420,
  "sha256": "96970265be6bcd44003c524d72d194c04e6ce87681f766823e4879fbeadab672",
  "git_blob": "4a36be686f06bc533159b6943817a67d0c5602f6"
 },
 "compatibility/native-linux-reciprocal-div-v1-host-reference-lock.json": {
  "bytes": 7634,
  "sha256": "9fee1dbf3589d78fcf7a801298de8d138711c754eaa4265adb759acbe4cc45f7",
  "git_blob": "af8ceae58c230f1efcc56e9447281a50ebecf82a"
 },
 "tests/linux_reciprocal_div_v1_cases.py": {
  "bytes": 14828,
  "sha256": "54053b576de3d9af24a30334e43a8b3d6a52a222ce8224a9ae69e6374fabcc4e",
  "git_blob": "bddd3ddc1c6a314507633030387205cc048dd6f3"
 },
 "tests/linux_reference/reciprocal_div_v1.c": {
  "bytes": 3182,
  "sha256": "f268c7a26ad17e5fd21f11e0dbb280eab72113ead93d8e9bc77a5b0c9a031e4a",
  "git_blob": "549b2f1e6912ec7554152f89fd6b36eb1a3f6758"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/types.h": {
  "bytes": 234,
  "sha256": "de25e72552cbeac5e569daa0075e22885959881b305f455ab8d3b6526dc7fc9e",
  "git_blob": "80270b5024abd73418843a833ed2ea6f3b98ffff"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/bitops.h": {
  "bytes": 227,
  "sha256": "76bd6fdfdfdd7860ef650bd6f13b58b40a656f3902ce418749995ce94dc374cb",
  "git_blob": "17d710a488d769bcf6469c4d402ae750b35bd224"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/bug.h": {
  "bytes": 363,
  "sha256": "43e27889c891197eaef7a3a7cf976fe5edc32e2ea8d1c4e95584975fbc77ac51",
  "git_blob": "b911c9d9535fbc70d6f6b0afa73bf9f7b5859f9e"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/export.h": {
  "bytes": 161,
  "sha256": "ba6071d4b3f99670b0d8bb4881d84c02dd4c01a40a7a2e990c7458f8542e7284",
  "git_blob": "35776ab12a02255c8baaeb956a6f28882fa432bb"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/limits.h": {
  "bytes": 178,
  "sha256": "9d632edf7ecef9ddbd4a747558e839efc0fe56ce55e798d6787feb35c0bcdd18",
  "git_blob": "2d0733779c7d826d839c40a7c1b0e0da3721e19c"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/math.h": {
  "bytes": 485,
  "sha256": "b06f3338baa171544c7946914ca22512443165a359d2407a147e3f8b809e64d0",
  "git_blob": "d58c2863b896adfba83d3843d61c07a7843829cf"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/minmax.h": {
  "bytes": 463,
  "sha256": "9837ada2d61abb125f8fcd169942222faa7f0ba4746020e7af818d8fd226cddf",
  "git_blob": "feb66c9c13dcd762a5d54a1c564d4861202a5558"
 },
 "tests/linux_reference/reciprocal_div_v1_shim/linux/reciprocal_div.h": {
  "bytes": 277,
  "sha256": "c5ef938cdb749a644bb6eff19d68182e1218f60c276cce3c7fb66fcf7d13301b",
  "git_blob": "22a5ee73c85a7b42cda7e40f89e485f1f9b8f5ba"
 },
 "tests/test_linux_reciprocal_div_v1_native.py": {
  "bytes": 40094,
  "sha256": "e084bcb7348dd8bee5a6d215112458fd0e72e50f393609f33062856120c492d9",
  "git_blob": "500f417d4e4f71deeb9725a965444522e17924c1"
 },
 "tests/replay_linux_reciprocal_div_v1.py": {
  "bytes": 20382,
  "sha256": "a869f4fd97ef61132e737bddcd27bd0d61778e8506b74c191e501af59a7cf0d3",
  "git_blob": "c7c563cd3a8ee185bf82056708ee0711b7c20be4"
 },
 "tools/linux_reciprocal_div_v1.mk": {
  "bytes": 1362,
  "sha256": "38a307d30361453f3f12b4433650eaad6b17bdf30734c2381fea4118648f5523",
  "git_blob": "a876de0cf7a40428f0ac08afc8282d78b20eed4c"
 }
}
EXPECTED_STACK={
 "native_linux_reciprocal_divide_v1": {
  "body_bytes": 1352,
  "required_stack_bytes": 8176
 },
 "native_linux_reciprocal_value_adv_v1": {
  "body_bytes": 3048,
  "required_stack_bytes": 13264
 },
 "native_linux_reciprocal_value_v1": {
  "body_bytes": 2440,
  "required_stack_bytes": 11440
 }
}
EXPECTED_EXPORTS={
 "native_linux_reciprocal_divide_v1": {
  "effects": 8,
  "parameters": [
   1,
   1
  ]
 },
 "native_linux_reciprocal_value_adv_v1": {
  "effects": 8,
  "parameters": [
   1,
   1
  ]
 },
 "native_linux_reciprocal_value_v1": {
  "effects": 8,
  "parameters": [
   1
  ]
 }
}
EXPECTED_COUNTS={
 "actual_call_events": 52434,
 "incorrect_variant_calls": 3,
 "linux_getter_calls": 8739,
 "linux_original_algorithm_entries": 6360,
 "linux_warning_requests": 0,
 "linux_wrapper_calls": 8739,
 "ordinary_calls": 8604,
 "pipeline_calls": 132,
 "pipeline_cases": 66,
 "protected_calls": 0,
 "subject_calls": 8736,
 "total_hia_calls": 8739
}
EXPECTED_ORDINARY={
 "accepted": 6225,
 "by_export": {
  "native_linux_reciprocal_divide_v1": 2815,
  "native_linux_reciprocal_value_adv_v1": 4649,
  "native_linux_reciprocal_value_v1": 1140
 },
 "calls": 8604,
 "families": {
  "advanced-domain-boundaries": 2275,
  "advanced-every-high-divisor-bit": 32,
  "advanced-every-high-precision-bit": 224,
  "advanced-every-precision-byte": 1730,
  "advanced-random-defined": 256,
  "advanced-random-full-raw": 128,
  "basic-every-high-input-bit": 128,
  "basic-power-boundaries": 114,
  "basic-random-full-raw": 384,
  "basic-small-exhaustive": 512,
  "divide-arbitrary-fields": 479,
  "divide-every-high-dividend-bit": 96,
  "divide-every-reserved-bit": 48,
  "divide-every-valid-shift": 168,
  "divide-generated-descriptor-boundaries": 1485,
  "divide-random-defined": 512,
  "divide-shift-refusals": 24,
  "full-raw-corners": 6,
  "incorrect-witness": 3
 },
 "original_entries": 6225,
 "refused": 2379,
 "warning_requests": 0
}
EXPECTED_PIPELINE={
 "builder_calls": 66,
 "calls": 132,
 "cases": 66,
 "divide_calls": 66,
 "families": {
  "actual-builder-to-divide-boundaries": 46,
  "actual-builder-to-divide-full-raw": 20
 },
 "original_entries": 132,
 "warning_requests": 0
}
EXPECTED_PHASES={
 "incorrect-HIA": 3,
 "incorrect-getter": 3,
 "incorrect-wrapper": 3,
 "ordinary-HIA": 8604,
 "ordinary-getter": 8604,
 "ordinary-wrapper": 8604,
 "pipeline-builder-HIA": 66,
 "pipeline-builder-getter": 66,
 "pipeline-builder-wrapper": 66,
 "pipeline-divide-HIA": 66,
 "pipeline-divide-getter": 66,
 "pipeline-divide-wrapper": 66
}
EXPECTED_VARIANTS={
 "advanced-strict-stop": "0efef5a13e3f3764efbd3d7aa00e7e97797e657dfff2a34b0436e0eac73b8243",
 "basic-drop-increment": "9f8530bdb9d856cd642015abb702be6b3fb97d7e25f80e123faabad4f1698187",
 "correct": "a593644125ca18dbd9edcb352191ea36fc6b0ad2646f6ad9fabc667fdf5eabeb",
 "divide-drop-correction": "f904e395a3eca53d4ff52f88d7a4c533caed12675d5cfc8f26a43a245dde0b83"
}

PINNED_REPORTS={
 "build-r1/report.json": [
  8344,
  "600e29372cf6f057b640bd484369c306eac341e40e73dac8247441228831b20a"
 ],
 "native-r1/report.json": [
  82368,
  "a7c18da3e3bd6e4752d34f4263f48d8a64ba2d8b787e175219463fdbb8aaf821"
 ],
 "replay-r1/report.json": [
  96847,
  "93d68b5b889a237a69062dd3181e6149b61bd8c4ba447ac90aa75c11d21cda42"
 ],
 "author-source-r1.json": [
  13001,
  "99bd8dfdfb04f2cfb56cd9926bd12f05fda424e625bbae10e697af26b1c04340"
 ],
 "cases-reference-selfcheck-r1.json": [
  5839,
  "15ac4b19364fdee54cd153907939d60b146d2e59a8346d98c8456a7076e9abba"
 ],
 "harness-preflight-r1.json": [
  21428,
  "266956ba73c988609588534306a9cbd0f62f487662a187d8c20f4a387bba2958"
 ],
 "root-reference-lock-freeze-r1.json": [
  3960,
  "ead69a21583ea1f5308fb7a550fad914501c2f2dae6f6dd627f3a2e859d1891e"
 ],
 "source-handoff-r1.json": [
  4788,
  "463d7cd6fa18a0bc32aeb8ad988c267895b7b8eeb6954c3c0998d9c2ec9bd5e6"
 ],
 "workspace-r1.json": [
  12386,
  "1544d3c9c41f3c51e2f4b53aeb12aff5fd8d1c367601ddfc9fe33bea5174167b"
 ],
 "preparation-r1/report.json": [
  17018,
  "db02ed2ade1b8fb79af5eba735da4c0d9a35320a206c213f1d0b15bf4afe4d8c"
 ],
 "root-replay-r1/report.json": [
  96852,
  "6c6a2042ba0b677f0e9746cc4fd3f0f35326439aadf4ee652678cc2930f5513f"
 ],
 "root-independent-review-r1.json": [
  2371,
  "2c4cf76e87368a09a51a3ef980af666a9fe3d8a2b8da5b268036ffa83be0b12f"
 ]
}
PINNED_ACQUISITIONS={
 "cases-reference-selfcheck-acquisition-r1.json": [
  57499,
  "4d6f4db615776a59a2731d5a2264e775d702e83cf3a916083cd37eacc8d42c5f"
 ],
 "root-host-reference-lock-acquisition-r1.json": [
  30542,
  "ee922dad66fcd69da464fc5b4835fcec9e921783c76f3a846032c423a5670a4f"
 ],
 "root-production-build-acquisition-r1.json": [
  75177,
  "8aae18a7c52c2aa9d151d822f7aa00a1afbead737820eb70a2a67f4f646cb9ee"
 ],
 "terminal-provenance/harness-preflight-acquisition-r1.json": [
  10947,
  "d48009beda00e796ec42d2f61d484e4a2a42092b2bdf2b9ee6ab0b86956dad17"
 ],
 "terminal-provenance/native-r1.json": [
  7794,
  "d7e784be33fb53c1a63437fce2e75d01c0fe2e0a8663efaf472851856786a09e"
 ],
 "terminal-provenance/replay-r1.json": [
  7727,
  "c3f7d83d6453a3760b918fb1dc5ec7e47e624615e7dd330013fb0dc0295f4c80"
 ],
 "terminal-provenance/source-acquisition-r1.json": [
  282932,
  "d85fae942f2dbd4648e8fc082b63a8d571e5a93c9d37e82c439580452c2dcf7f"
 ],
 "terminal-provenance/source-handoff-acquisition-r1.json": [
  21898,
  "3b00377358ed805313f79c8cb7743d5976bb02b6a97a7592dfd0768093fbbe1c"
 ],
 "terminal-provenance/root-replay-r1.json": [
  15070,
  "b4d986dc6ae2944c2e29d0ac87d056a750a0c026d39bcb0597ab10a950e7d295"
 ]
}
EXPECTED_PRIMARY_JOBS={
 "1a2c1f83ad3-49c7-16596": 0,
 "1a2c200e9be-49c7-16730": 0,
 "1a2c1ffc790-49c7-166eb": 0,
 "1a2c20be7c6-49c7-168f6": 0,
 "1a2c20d1383-49c7-1692b": 0,
 "1a2c210ab80-49c7-169d0": 0,
 "1a2c1f21fe2-49c7-1646d": 0,
 "1a2c1f4c8b5-49c7-164f1": 0,
 "1a2c1f6eef7-49c7-1655b": 0,
 "1a2c1fc2e24-49c7-1663e": 0,
 "1a2c2029099-49c7-1677c": 0,
 "1a2c218677c-49c7-16b02": 0
}
PUBLISHED_DOCUMENTATION=(22867,"8e53c6d485d8bb9f597c8110537ab393072d44398d6d6540ea7452f4b58e25e4")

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
               and row.get("timed_out") is False
               and all(row["log_bytes"][channel]["seen"]==row["log_bytes"][channel]["stored"]
                       and row["log_synced"][channel] is True
                       and row["log_truncated"][channel] is False
                       and row["log_errors"][channel] is None
                       for channel in ("stdout","stderr"))]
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
    return {"schema":"heptakernel.reciprocal-div-original-terminal-observations.v1",
            "verified_required_processes":verified,"observed_complete_terminal_statuses":all_final,
            "preserved_prior_nonzero_processes":{k:v for k,v in all_final.items() if v["exit_code"]!=0},
            "new_target_calls":0,"new_compiler_calls":0,
            "scope":"Original immutable process observations; prior failures are retained and are not relabeled as successes."}


def qualification(work):
    reports={name:pinned(work,name,PINNED_REPORTS) for name in PINNED_REPORTS}
    native=reports["native-r1/report.json"]
    require(native["status"]=="PASS" and native["correct_build_reused"] is True,
            "Native qualification or production build reuse differs")
    for key,value in EXPECTED_COUNTS.items():
        equal(native[key],value,"Actual native count differs: "+key)
    equal(native["ordinary_summary"],EXPECTED_ORDINARY,"Ordinary observations differ")
    equal(native["pipeline_summary"],EXPECTED_PIPELINE,"Actual pipeline observations differ")
    equal(native["phase_counts"],EXPECTED_PHASES,"Per-operation call counts differ")
    equal(native["phase_counts_observed"],EXPECTED_PHASES,"Actual event-stream phase counts differ")
    expected_saved={
        "saved_ordinary_calls":8604,"saved_pipeline_cases":66,"saved_pipeline_calls":132,
        "saved_protected_calls":0,"saved_incorrect_calls":3,"saved_linux_wrapper_calls":8739,
        "saved_linux_getter_calls":8739,"saved_original_algorithm_entries":6360,
        "saved_warning_requests":0,"saved_actual_call_events":52434,
        "static_builds_recomputed":4,"static_export_paths_recomputed":12,
        "malformed_record_rejections":75,"new_subject_calls":0,"new_linux_wrapper_calls":0,
        "new_linux_getter_calls":0,"new_compiler_calls":0,"new_library_loads":0}
    for name in ("replay-r1/report.json","root-replay-r1/report.json"):
        value=reports[name]
        require(value["status"]=="PASS","Incomplete saved replay: "+name)
        for key,count in expected_saved.items():
            equal(value[key],count,"Saved replay scope differs: "+name+":"+key)
        equal(value["saved_by_export"],EXPECTED_ORDINARY["by_export"],
              "Saved per-export ordinary counts differ")
        guard=value["execution_guard"]
        require(len(guard["blocked_execution_probes"])==4 and
                len(guard["decoder_processes"])==4 and
                guard["decoder_processes"]==guard["decoder_posix_spawns"],
                "Incomplete decoder or execution-blocking observations")
        equal(value["scope"],native["scope"],"Saved replay scope differs")
    scope=native["scope"]
    for key in ("default_runtime_adopted","physical_memory_operations",
                "kernel_warning_output_integrated","counter_thread_safety_claimed",
                "advanced_descriptor_used_as_basic"):
        require(scope[key] is False,"Qualification boundary differs: "+key)
    for key in ("buffer_root_bytes","guard_bytes","input_buffers","guest_calls",
                "protected_calls","undefined_original_calls_on_refusal"):
        equal(scope[key],0,"Unexpected execution scope: "+key)
    require(scope["full_linux_acceptance"]=="HOLD" and
            scope["original_C_userspace_only"] is True and
            scope["serial_wrapper_getter_pairing"] is True and
            scope["wrapper_entry_counter_observed"] is True and
            scope["warning_request_counter_observed"] is True,
            "Ordinary numerical qualification boundary differs")
    equal(scope["pipeline_kind"],
          "actual basic-builder return to actual divide, separately for HIA and C",
          "The actual returned-descriptor association is missing")
    cases=reports["cases-reference-selfcheck-r1.json"]
    require(cases["status"]=="PASS_PYTHON_CASES_AND_FILE_IDENTITIES" and
            cases["ordinary_numeric_cases"]==8604 and cases["pipeline_cases"]==66,
            "Independent case qualification differs")
    for key in ("new_compiler_invocations","new_original_C_calls","new_subject_calls"):
        equal(cases[key],0,"Case selfcheck exceeded pure Python scope")
    author=reports["author-source-r1.json"]
    require(author["status"]=="PASS" and
            author["static_checks"]["malformed_source_rejection_count"]==16 and
            len(author["static_checks"]["malformed_source_rejections"])==16 and
            all(r["rejected"] is True for r in author["static_checks"]["malformed_source_rejections"]),
            "Source-only structural qualification differs")
    equal(author["static_checks"]["template_sha256"],EXPECTED_VARIANTS,
          "Source-only template identities differ")
    for key in ("compiler_calls","native_calls","guest_calls"):
        equal(author[key],0,"Original author selfcheck executed a target")
    handoff=reports["source-handoff-r1.json"]
    require(handoff["status"]=="SOURCE_CHECKED" and handoff["malformed_source_rejections"]==16,
            "Original source handoff differs")
    equal(handoff["template_variants"],EXPECTED_VARIANTS,"Source handoff template identities differ")
    for name,pin in ORIGINAL_SOURCE_PINS.items():
        p=work/"repo"/name;row=identity(p)
        equal({k:row[k] for k in ("bytes","sha256","git_blob")},pin,
              "Frozen original source differs: "+name)
        if name!="docs/native-linux-reciprocal-div-v1.md":
            require(raw_regular(ROOT/name)==raw_regular(p),
                    "Publication changed frozen qualification bytes: "+name)
    preflight=reports["harness-preflight-r1.json"]
    require(preflight["status"]=="PASS" and preflight["input_closure_count"]==62,
            "Frozen preflight qualification differs")
    for key in ("compiler_calls","library_loads","target_calls"):
        equal(preflight[key],0,"Preflight exceeded source-only scope")
    freeze=reports["root-reference-lock-freeze-r1.json"]
    require(freeze["status"]=="PASS" and
            freeze["complete_original_C_and_header_match_root_GitHub_reads"] is True,
            "Root original-source readback qualification differs")
    for key in ("new_compiler_invocations","new_original_C_calls","new_subject_calls"):
        equal(freeze[key],0,"Host-lock freeze exceeded ordinary file checks")
    review=reports["root-independent-review-r1.json"]
    require(review["status"]=="PASS" and review["root_replay_job"]=="1a2c218677c-49c7-16b02" and
            review["harness"]["status"]=="PASS" and review["harness"]["independent_review_status"]=="PASS",
            "Independent source/harness/replay review differs")
    for key,value in review["root_replay_observed_counters"].items():
        equal(value,reports["root-replay-r1/report.json"][key],"Root review count binding differs")
    for key in ("new_compiler_calls_in_this_retention","new_target_calls_in_this_retention"):
        equal(review[key],0,"Independent review exceeded read-only scope")
    doc=identity(ROOT/"docs/native-linux-reciprocal-div-v1.md")
    require((doc["bytes"],doc["sha256"])==PUBLISHED_DOCUMENTATION,
            "Final reviewed documentation differs")
    return reports

def relative_name(name):
    require(type(name) is str and name and not name.startswith("/") and
            all(p not in ("",".","..") for p in name.split("/")) and
            str(Path(name))==name,"Noncanonical repository-relative path")
    return name

def package(work,output):
    work=work.resolve();output=output.resolve()
    require(ROOT==work/"publication-r1/repo","Use the independent publication staging repository")
    require(output.is_relative_to(ROOT/"validation") and not output.exists(),
            "A fresh validation output inside publication staging is required")
    original_repo=work/"repo"
    reports=qualification(work);native=reports["native-r1/report.json"]
    documents={name:pinned(work,name,PINNED_ACQUISITIONS) for name in PINNED_ACQUISITIONS}
    terminal=process_bindings(documents)
    process_observations={
        "schema":"heptakernel.reciprocal-div-complete-process-documents.v1",
        "documents":{name:{"identity":identity(work/name),
                           "original_utf8":raw_regular(work/name).decode("utf-8")}
                     for name in PINNED_ACQUISITIONS},
        "original_unsigned_integer_text_preserved":True,
        "new_target_calls":0,"new_compiler_calls":0,
        "scope":"Byte-preserving original process documents, including process reconciliation and all original streams."}
    profiles=work.parent/"toolchains-v2/profiles"
    roots=(work,profiles/"core",profiles/"disjoint")
    files={};system={};objects={};relative_bindings={}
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
            for key in ("git_blob","computed_git_blob"):
                if key in expected:
                    require(row["git_blob"]==expected[key],"Changed frozen Git identity: "+str(path))
        if str(path) in files:equal(files[str(path)],row,"Retained file changed: "+str(path))
        files[str(path)]=row
        if row["sha256"] in objects:
            require(raw_regular(objects[row["sha256"]])==raw,"Payload collision")
        else:objects[row["sha256"]]=path
    def walk(value):
        if isinstance(value,dict):
            if {"path","bytes","sha256"}<=set(value):
                require(type(value["path"]) is str and Path(value["path"]).is_absolute(),
                        "Generic identity inventory contains an unbound relative path")
                add(value["path"],value)
            for child in value.values():walk(child)
        elif isinstance(value,list):
            for child in value:walk(child)
    def bind_relative(document,pointer,row,key,expected_name):
        require(row[key]==relative_name(expected_name),"Fixed relative field name differs")
        name=row[key];target=original_repo/name
        add(target,row)
        label=document+":"+pointer
        require(label not in relative_bindings,"Duplicate explicit relative field")
        relative_bindings[label]={
            "source_document":identity(original_repo/document if document.startswith("compatibility/") else work/document),
            "json_pointer":pointer,"path_field":key,"original_record":row,
            "verified_target":identity(target),
            "resolution":"This pinned schema field resolves under the original frozen repository; generic relative paths remain refused."}
    case_doc="cases-reference-selfcheck-r1.json"
    case_rows=reports[case_doc]["written_files"]
    expected_case_names={name for name in ORIGINAL_SOURCE_PINS
                         if name=="tests/linux_reciprocal_div_v1_cases.py" or
                            name=="tests/linux_reference/reciprocal_div_v1.c" or
                            name.startswith("tests/linux_reference/reciprocal_div_v1_shim/")}
    require(len(case_rows)==len(expected_case_names)==10 and
            {r["path"] for r in case_rows}==expected_case_names,"Case source inventory differs")
    for index,row in enumerate(case_rows):
        bind_relative(case_doc,"/written_files/"+str(index),row,"path",row["path"])
    freeze_doc="root-reference-lock-freeze-r1.json";freeze=reports[freeze_doc]
    expected_freeze=expected_case_names|{
        "tests/linux_reference/reciprocal_div_v1_locked/lib/math/reciprocal_div.c",
        "tests/linux_reference/reciprocal_div_v1_locked/include/linux/reciprocal_div.h"}
    require(len(freeze["checked_files"])==12 and
            {r["local_path"] for r in freeze["checked_files"]}==expected_freeze,
            "Host-reference freeze inventory differs")
    for index,row in enumerate(freeze["checked_files"]):
        bind_relative(freeze_doc,"/checked_files/"+str(index),row,"local_path",row["local_path"])
    for key,suffix in (("saved_host_lock","host-reference-lock"),("source_lock","linux-source-lock")):
        bind_relative(freeze_doc,"/"+key,freeze[key],"local_path",
                      "compatibility/native-linux-reciprocal-div-v1-"+suffix+".json")
    source_lock_name="compatibility/native-linux-reciprocal-div-v1-linux-source-lock.json"
    source_lock=strict(raw_regular(original_repo/source_lock_name))
    require(source_lock["repository"]=="gregkh/linux" and
            source_lock["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d" and
            len(source_lock["files"])==2,"Original-source lock differs")
    original_names=expected_freeze-expected_case_names
    require({r["local_path"] for r in source_lock["files"]}==original_names,
            "Original C/header inventory differs")
    for index,row in enumerate(source_lock["files"]):
        bind_relative(source_lock_name,"/files/"+str(index),row,"local_path",row["local_path"])
    bind_relative(source_lock_name,"/borrowed_hia_divider/source",
                  source_lock["borrowed_hia_divider"]["source"],"path","src/linux_lcm_v1.hepta")
    host_lock_name="compatibility/native-linux-reciprocal-div-v1-host-reference-lock.json"
    host_lock=strict(raw_regular(original_repo/host_lock_name))
    bind_relative(host_lock_name,"/source_lock",host_lock["source_lock"],"local_path",source_lock_name)
    bind_relative(host_lock_name,"/host_wrapper",host_lock["host_wrapper"],"local_path",
                  "tests/linux_reference/reciprocal_div_v1.c")
    require(len(host_lock["host_shims"])==8 and
            {r["local_path"] for r in host_lock["host_shims"]}==
            {n for n in expected_case_names if "/reciprocal_div_v1_shim/" in n},
            "Exact host shim inventory differs")
    for index,row in enumerate(host_lock["host_shims"]):
        bind_relative(host_lock_name,"/host_shims/"+str(index),row,"local_path",row["local_path"])
    for key,name in (("included_original","tests/linux_reference/reciprocal_div_v1_locked/lib/math/reciprocal_div.c"),
                     ("included_original_header","tests/linux_reference/reciprocal_div_v1_locked/include/linux/reciprocal_div.h")):
        bind_relative(host_lock_name,"/"+key,host_lock[key],"local_path",name)

    required_folders=("build-r1","native-r1","replay-r1","root-replay-r1",
                      "terminal-provenance","preparation-r1","setup-r1","retainer-preparation-r1")
    for folder in required_folders:
        require((work/folder).is_dir(),"Missing complete evidence folder: "+folder)
    retained_folders=[]
    for directory in sorted(work.iterdir()):
        if not directory.is_dir() or directory.name in ("repo","publication-r1"):continue
        require(not directory.is_symlink(),"Symlink in acquisition directory")
        retained_folders.append(directory.name)
        for path in sorted(directory.rglob("*")):
            require(not path.is_symlink(),"Symlink in acquisition evidence")
            if path.is_file():add(path)
    for path in sorted(work.iterdir()):
        if path.is_file():add(path)
    for name in SOURCE_FILES:add(ROOT/name)
    for name,pin in ORIGINAL_SOURCE_PINS.items():add(original_repo/name,pin)
    for name in ("core","disjoint"):
        require((profiles/name).is_dir(),"Missing qualified compiler profile")
        for path in sorted((profiles/name).rglob("*")):
            require(not path.is_symlink(),"Symlink in qualified compiler profile")
            if path.is_file():add(path)
    # Only these schemas are generic absolute-identity inventories. Source locks,
    # case rows and freeze rows have exact dedicated field bindings above.
    for name in ("build-r1/report.json","native-r1/report.json","replay-r1/report.json",
                 "root-replay-r1/report.json","source-handoff-r1.json","harness-preflight-r1.json",
                 "root-independent-review-r1.json"):
        walk(reports[name])
    build_paths=[Path(native["build_report"]["path"])]+[Path(row["build"]["path"]) for row in native["controls"]]
    require(len(build_paths)==4 and len(set(build_paths))==4,"Four complete builds are required")
    build_summaries=[]
    for index,path in enumerate(build_paths):
        build=strict(raw_regular(path))
        require(build["status"]=="COMPILED" and build["subject_calls"]==0,
                "Unqualified retained static build")
        equal(build["stack"],EXPECTED_STACK,"Per-export stack identity differs")
        equal(build["exports"],EXPECTED_EXPORTS,"Per-export ABI identity differs")
        variant="correct" if index==0 else native["controls"][index-1]["variant"]
        require(variant in EXPECTED_VARIANTS and
                build["source"]["sha256"]==EXPECTED_VARIANTS[variant],
                "Retained variant source differs")
        walk(build);walk(strict(raw_regular(path.parent/"link.json")))
        build_summaries.append({"variant":variant,"report":identity(path),"stack":build["stack"],
                                "source":build["source"],"exports":build["exports"]})
    require(len(native["inputs"])==62,"Original 62-file qualification input closure differs")
    for name,row in native["inputs"].items():
        relative_name(name);add(original_repo/name,row)
        require(raw_regular(work/"native-r1/source-inputs"/name)==raw_regular(original_repo/name),
                "Frozen native input snapshot differs: "+name)
    qualified={
        "ordinary_correct_HIA_calls":8604,"actual_pipeline_cases":66,
        "actual_pipeline_correct_HIA_calls":132,"protected_HIA_calls":0,
        "total_correct_HIA_calls":8736,"incorrect_HIA_calls":3,"all_HIA_calls":8739,
        "C_wrapper_calls":8739,"C_getter_calls":8739,
        "wrapper_observed_original_algorithm_entries":6360,"observed_warning_requests":0,
        "actual_attempt_return_events":52434,"ordinary_summary":EXPECTED_ORDINARY,
        "actual_pipeline_summary":EXPECTED_PIPELINE,"phase_counts":EXPECTED_PHASES,
        "producer_and_root_saved_replays":2,"saved_replay_static_builds_each":4,
        "saved_replay_static_export_paths_each":12,"malformed_record_rejections_each":75,
        "execution_blocking_probes_each":4,"new_target_calls_in_retainer":0,
        "new_compiler_calls_in_retainer":0,"source_only_malformed_template_rejections":16}
    source_binding={
        "original_source_pins":ORIGINAL_SOURCE_PINS,
        "publication_preserves_all_qualified_source_bytes":True,
        "documentation_updated_only_in_publication_staging":True,
        "original_source_only_documentation":identity(original_repo/"docs/native-linux-reciprocal-div-v1.md"),
        "published_documentation":identity(ROOT/"docs/native-linux-reciprocal-div-v1.md"),
        "native_and_saved_replay_input_closure_files":62,
        "qualification_original_source_snapshot":str(work/"native-r1/source-inputs"),
        "saved_replays_bind_original_frozen_repository":True,
        "saved_replay_reexecuted_by_retainer":False}
    manifest={
        "schema":SCHEMA,"files":files,"system_prerequisites":system,
        "owned_roots":list(map(str,roots)),"original_work_root":str(work),
        "original_repository_root":str(original_repo),"publication_repository_root":str(ROOT),
        "qualification":qualified,"scope":native["scope"],"source_binding":source_binding,
        "retained_folders":retained_folders,"relative_field_bindings":relative_bindings,
        "generic_relative_identity_paths_allowed":False,
        "all_original_acquisitions_pinned":PINNED_ACQUISITIONS,
        "all_original_reports_pinned":PINNED_REPORTS,"static_builds":build_summaries,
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
        require(len(raw)==row["bytes"] and sha(raw)==row["sha256"],
                "Original changed after packing")
    save(output/"native-report.json",raw_regular(work/"native-r1/report.json"))
    save(output/"saved-replay-report.json",raw_regular(work/"replay-r1/report.json"))
    save(output/"process-observations.json",dumps(process_observations))
    save(output/"terminal-statuses.json",dumps(terminal))
    source_rows={name:identity(ROOT/name) for name in SOURCE_FILES}
    stacks={name:{"body_bytes":row["body_bytes"],"entry_peak_bytes":row["body_bytes"]+8,
                   "required_policy_bytes":row["required_stack_bytes"],"limit_bytes":65536}
            for name,row in EXPECTED_STACK.items()}
    require(all((r["entry_peak_bytes"]*3+4096)==r["required_policy_bytes"]<=r["limit_bytes"]
                for r in stacks.values()),"Original stack policy differs")
    summary=dict(verified,manifest=identity(output/"manifest.json"),source_files=source_rows,
                 all_four_static_builds=build_summaries,per_export_stack=stacks,
                 native_report=identity(work/"native-r1/report.json"),
                 producer_saved_replay=identity(work/"replay-r1/report.json"),
                 root_saved_replay=identity(work/"root-replay-r1/report.json"),
                 source_binding=source_binding,scope=native["scope"],
                 all_owned_originals_unchanged=True,root_saved_review_included=True,
                 explicit_relative_field_bindings=len(relative_bindings),
                 required_process_bindings=len(terminal["verified_required_processes"]),
                 archive_reader_reexecutes_qualification=False)
    save(output/"summary.json",dumps(summary))
    readme=(
        "# Native HIA reciprocal-division numerical qualification\n\n"
        "Three scalar HIA exports reproduce defined original Linux reciprocal-value, "
        "reciprocal-divide, and advanced reciprocal-value operations. Complete raw u64 "
        "arguments are retained before their declared low-word or low-byte projections. "
        "Rejected original-C undefined-operation domains return the distinct UINT64_MAX "
        "adapter sentinel before entering the original routine.\n\n"
        "Correct HIA calls: 8,736, comprising 8,604 ordinary observations and 132 calls "
        "in 66 actual builder-to-divide cases. Three separately compiled and admitted "
        "incorrect implementations have distinguishing calls. All HIA calls: 8,739. "
        "The separately observed C wrapper and getter each have 8,739 calls. Their "
        "serial observations report 6,360 original-algorithm entries and zero warning "
        "requests. The complete attempt/return event count is 52,434. These counters "
        "describe different operations and are not combined into an inflated total.\n\n"
        "For each actual pipeline case, the HIA divide consumes the descriptor returned "
        "by that case's actual HIA builder, and the C divide consumes its own actual C "
        "builder return. The two actual argument vectors, return values, entry/warning "
        "observations and call events remain in the complete pipeline journal. No model "
        "descriptor replaces either actual returned value. An advanced descriptor is "
        "never presented as a basic descriptor.\n\n"
        "The original C and header at gregkh/linux commit "
        "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d are byte preserved. "
        "The original C is compiled once under eight explicitly locked host shims; "
        "its original header supplies the inline divide algorithm and declarations. "
        "Packing reads individual assigned fields, without reading structure padding. "
        "The numerical contract retains the original unsigned wrap, including the "
        "advanced l=31, precision=0 numerator wrap. The valid C operation domain does "
        "not imply a universal ideal quotient guarantee for arbitrary supplied records "
        "or every advanced precision.\n\n"
        "Producer and independent root saved replays each pass four original static "
        "builds, twelve export paths, 75 malformed-record refusals and four execution "
        "blocking probes. They make zero new subject, C-wrapper, getter, compiler or "
        "library-load calls. All four compiled variants retain the original stack "
        "policy: body/entry/policy bytes are 2,440/2,448/11,440 for the basic builder, "
        "1,352/1,360/8,176 for divide, and 3,048/3,056/13,264 for the advanced builder. "
        "The policy remains three times the entry peak plus 4,096, capped at 65,536.\n\n"
        "The unchanged author binds exactly four complete templates: correct and three "
        "one-site variants. Sixteen source-only malformed-template refusals, full "
        "preparation/source/host-lock acquisitions, all four build graphs, compiler "
        "qualifications, actual loaded HIA/C text, original journals and original "
        "process streams are retained. The separate original source-only documentation "
        "is preserved while the final public documentation records the completed work. "
        "All 62 frozen qualification source inputs remain byte identical. Large u64 "
        "decimal records and original process text are preserved without normalization.\n\n"
        "Archive SHA256: "+summary["archive"]["sha256"]+"\n\n"
        "Archive bytes: "+str(summary["archive"]["bytes"])+". Logical files: "+
        str(summary["logical_files"])+". Unique payloads: "+str(summary["unique_objects"])+".\n\n"
        "The content-addressed archive retains owned bytes and original paths; /usr "
        "tools remain explicit pinned prerequisites. The read-only --verify-archive "
        "mode with --expected-sha256 reads and checks every member without extraction, "
        "relocation, target execution or rerunning original proof gates. This is a "
        "byte-preserving archive check, not another native qualification. Full Linux "
        "acceptance remains HOLD. This batch establishes no default runtime adoption, "
        "guest execution, real kernel warning delivery, device integration, privileged "
        "physical-memory operation or concurrent observation-counter safety.\n")
    save(output/"README.md",readme.encode("utf-8"))
    expected_artifacts={"manifest.json","evidence.tar.xz","native-report.json",
                        "saved-replay-report.json","process-observations.json",
                        "terminal-statuses.json","summary.json","README.md"}
    require({path.name for path in output.iterdir()}==expected_artifacts,
            "Eight-artifact publication differs")
    def publication_row(name,path):
        row=identity(path)
        return {"repository_path":name,"local_path":row["path"],"bytes":row["bytes"],
                "sha256":row["sha256"],"git_blob":row["git_blob"]}
    publication={
        "schema":"heptakernel.linux-reciprocal-div-publication.v1",
        "files":[publication_row(name,ROOT/name) for name in SOURCE_FILES]+
                [publication_row(str(path.relative_to(ROOT)),path) for path in sorted(output.iterdir())],
        "source_file_count":22,"artifact_count":8,"source_binding":source_binding,
        "all_local_paths_in_publication_staging":True,"git_refs_updated":0}
    save(work/"publication-r1/publication-inventory-r1.json",dumps(publication))
    print(json.dumps({key:value for key,value in summary.items()
                      if key not in ("source_files","scope","source_binding","qualification","all_four_static_builds")},
                     sort_keys=True))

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
