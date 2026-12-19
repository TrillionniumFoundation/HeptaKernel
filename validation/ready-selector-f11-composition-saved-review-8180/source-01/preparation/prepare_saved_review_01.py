#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""New materialization and AST-only preparation; never import the saved reader."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback

BASE=Path("/tmp/heptakernel-8180-f11-composition-peer-r-01")
PINS={
    "reader":{"path":str(BASE/"review_f11_composition_v2.py"),"bytes":71954,"sha256":"69a4110716a62eca71c5112ca59ec7a24f247552ee0f0bfe96881b1865235e58","git_blob":"8702c30de9684dee49389ebd9861d1935c5f1f8b"},
    "manifest":{"path":str(BASE/"inputs.json"),"bytes":24314,"sha256":"1b0388551d51f47c0d5e1e5ea07405edc2aaae35efa14ae159f3a004ecec0d58","git_blob":"988773b3bb9b4a36f5db16a65ae0c3b9c5d0b71d"},
    "recipe":{"path":str(BASE/"frozen-recipe.json"),"bytes":19293,"sha256":"fe4141f4f987d9dec82a2ba1a61afe280682f261abcfa37e0c29563079911a42","git_blob":"df1a49cf7f123470b179ea7b09cb6571b225e026"},
    "delta":{"path":str(BASE/"source-correction.json"),"bytes":15678,"sha256":"8d85479c9b10a4b7182f6080a7edf991fcf9d206167ae4b2cb4011259d9d94b1","git_blob":"79a298db620783d2f31a6b98b9f2da71c855cfa3"},
    "draft":{"path":str(BASE/"review_f11_composition.py"),"bytes":67428,"sha256":"a30f71d04fa06fca7244f5bd99b4b605970c44bd4b9f1913f0bd234ce081cd62","git_blob":"3e9e13752b3cc86623d8e43902bb7eb28023f644"}
}

def need(value,message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def tri(pin):
    return {k:pin[k] for k in ("bytes","sha256","git_blob")}

def snapshot(s):
    return {k:str(v) for k,v in {"dev":s.st_dev,"ino":s.st_ino,"size":s.st_size,
                "mode":s.st_mode,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}.items()}

def parents(path):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode),"nonsymlink parent "+str(p))

def read(path,pin,mode=0o600,maximum=16*1024*1024):
    path=Path(path);parents(path);s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and not stat.S_ISLNK(s.st_mode),"regular file "+str(path))
    need(stat.S_IMODE(s.st_mode)==mode and s.st_size==pin["bytes"]<=maximum,"mode/length "+str(path))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        need(snapshot(os.fstat(fd))==snapshot(s),"open identity")
        chunks=[];n=0
        while True:
            part=os.read(fd,min(65536,pin["bytes"]+1-n))
            if not part:
                break
            n+=len(part);need(n<=pin["bytes"],"no input growth")
            chunks.append(part)
        data=b"".join(chunks)
        need(snapshot(os.fstat(fd))==snapshot(s)==snapshot(path.lstat()),"stable read excluding atime")
    finally:
        os.close(fd)
    need(identity(data)==tri(pin),"full hash "+str(path))
    return data,{"path":str(path),**identity(data),"stat":snapshot(s)}

def fresh(path,data):
    parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        at=0
        while at<len(data):
            n=os.write(fd,data[at:]);need(n>0,"write progress");at+=n
        os.fsync(fd)
    finally:
        os.close(fd)
    return read(path,identity(data))[1]

def encode(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")

def definitions(raw,path):
    tree=ast.parse(raw.decode("ascii"),filename=str(path))
    lines=raw.splitlines(keepends=True)
    result={}
    for node in tree.body:
        if isinstance(node,(ast.FunctionDef,ast.ClassDef)):
            need(node.name not in result,"unique declaration")
            result[node.name]=b"".join(lines[node.lineno-1:node.end_lineno])
    return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--self-sha256",required=True)
    args=parser.parse_args()
    before={};report={"schema":"heptakernel.f11-composition-independent-reader-preparation.v1",
                     "status":"INCOMPLETE","reader_or_author_or_target_calls":0}
    try:
        need(sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1
             and sys.flags.optimize==0 and sys.implementation.name=="cpython"
             and sys.platform=="linux","isolated static preparation")
        os.umask(0o077)
        need(Path(__file__).absolute()==BASE/"prepare_saved_review_01.py","exact new preparation path")
        parents(BASE/"inputs.json")
        need(stat.S_IMODE(BASE.lstat().st_mode)==0o700,"private base")
        for name in ("data-01","review-01.stdout","review-01.stderr","preparation-01.json",
                     "preparation-01.failure.json","inputs"):
            path=BASE/name
            need(not path.exists() and not path.is_symlink(),"new output absent "+name)
        own=Path(__file__).read_bytes()
        need(hashlib.sha256(own).hexdigest()==args.self_sha256,"fixed preparation source")
        owned=[Path(v["path"]) for k,v in PINS.items() if k!="draft"]
        owned.extend((BASE/"git-originals/composition-original.json",BASE/"git-originals/failed-original.json",Path(__file__)))
        for p in owned:
            parents(p);s=p.lstat()
            need(stat.S_ISREG(s.st_mode) and not stat.S_ISLNK(s.st_mode),"new staged regular file")
            os.chmod(p,0o600,follow_symlinks=False)
        gitdir=BASE/"git-originals"
        need(stat.S_ISDIR(gitdir.lstat().st_mode) and not gitdir.is_symlink(),"new Git data directory")
        os.chmod(gitdir,0o700)
        raw={}
        for role,pin in PINS.items():
            raw[role],before[role]=read(pin["path"],pin)
        own,own_before=read(Path(__file__),identity(own))
        manifest=json.loads(raw["manifest"]);recipe=json.loads(raw["recipe"]);delta=json.loads(raw["delta"])
        need(manifest["schema"]=="heptakernel.f11-composition-independent-review-inputs.v1"
             and len(manifest["inputs"])==49 and manifest["input_bytes"]==9175837,"fixed manifest")
        need(recipe["method"]==PINS["reader"] and recipe["input_manifest"]==PINS["manifest"],
             "recipe exact source/manifest")
        need(recipe["fixed_inputs"]==manifest["inputs"],"complete recipe input map")
        forward=raw["draft"];reverse=raw["reader"]
        for h in reversed(delta["hunks"]):
            old=h["old_text"].encode("ascii");new=h["new_text"].encode("ascii")
            a=h["old_byte_offset"];b=h["new_byte_offset"]
            need(forward[a:a+len(old)]==old and reverse[b:b+len(new)]==new,"literal diff span")
            forward=forward[:a]+new+forward[a+len(old):]
            reverse=reverse[:b]+old+reverse[b+len(new):]
        need(forward==raw["reader"] and reverse==raw["draft"],"complete forward/reverse source")
        olddefs=definitions(raw["draft"],PINS["draft"]["path"])
        newdefs=definitions(raw["reader"],PINS["reader"]["path"])
        need(len(olddefs)==28 and len(newdefs)==29 and set(newdefs)-set(olddefs)=={"stat_snapshot"},"AST declarations")
        changed={k for k in olddefs if olddefs[k]!=newdefs[k]}
        need(changed=={"whole_read","inspect_bridge","inspect_custody","main"},"only four changed original declarations")
        report["static_source"]={"AST_only":True,"old_definitions":28,"new_definitions":29,
            "new_declaration":"stat_snapshot","changed_original_declarations":sorted(changed),
            "unchanged_original_declarations":sorted(set(olddefs)-changed),
            "nineteen_hunks_exact_forward_and_reverse":True,
            "reader_or_saved_source_imported_or_evaluated":False}
        runtime_before={}
        for pin in recipe["runtime_files"]:
            logical=Path(pin["path"]);resolved=logical.resolve(strict=True)
            need(str(resolved)==pin["resolved"],"fixed runtime resolution")
            _,runtime_before[pin["path"]]=read(resolved,pin,0o755)
            need(os.access(resolved,os.X_OK),"runtime executable bit")
        origins=manifest["source_origins"];inputs=manifest["inputs"]
        source_data={};source_before={}
        for role,pin in inputs.items():
            source_data[role],source_before[role]=read(origins[role]["path"],pin)
        need(sum(len(v) for v in source_data.values())==9175837,"complete 49 source bytes")
        inputdir=BASE/"inputs";inputdir.mkdir(mode=0o700)
        copies_before={}
        for role,pin in inputs.items():
            need(pin["path"]==str(inputdir/(role+".data")),"confined copy")
            copies_before[role]=fresh(Path(pin["path"]),source_data[role])
        source_after={};copies_after={}
        for role,pin in inputs.items():
            after_raw,source_after[role]=read(origins[role]["path"],pin)
            copied,copies_after[role]=read(pin["path"],pin)
            need(after_raw==copied==source_data[role] and source_before[role]==source_after[role]
                 and copies_before[role]==copies_after[role],"complete original/copy postread "+role)
        after={}
        for role,pin in PINS.items():
            data,after[role]=read(pin["path"],pin)
            need(data==raw[role] and before[role]==after[role],"complete source/metadata postread "+role)
        own_after_raw,own_after=read(Path(__file__),identity(own))
        need(own_after_raw==own and own_after==own_before,"preparer complete postread")
        runtime_after={}
        for pin in recipe["runtime_files"]:
            need(str(Path(pin["path"]).resolve(strict=True))==pin["resolved"],"runtime stable resolution")
            _,runtime_after[pin["path"]]=read(pin["resolved"],pin,0o755)
            need(runtime_before[pin["path"]]==runtime_after[pin["path"]],"runtime complete postread")
        need(sorted(p.name for p in inputdir.iterdir())==sorted(role+".data" for role in inputs),"exact 49 data copies")
        absent=[]
        for name in ("data-01","review-01.stdout","review-01.stderr"):
            p=BASE/name;need(not p.exists() and not p.is_symlink(),"final reader paths absent");absent.append(str(p))
        report.update({"status":"WHOLE_MATERIALIZATION_AND_AST_PREPARATION_PASS",
             "source_manifest_and_data_files":51,"source_manifest_and_data_bytes":9272105,
             "source_before":source_before,"source_after":source_after,
             "copies_before":copies_before,"copies_after":copies_after,
             "metadata_before":before,"metadata_after":after,
             "preparation_source_before":own_before,"preparation_source_after":own_after,
             "runtime_before":runtime_before,"runtime_after":runtime_after,
             "fixed_invocation":recipe["invocation"],"fresh_reader_paths":absent,
             "all_complete_source_copy_and_metadata_postreads_equal":True,
             "atime_excluded":True,"reader_invocations":0,"author_or_target_invocations":0,
             "requires_separate_ROOT_first_reader_gate":True})
        rid=fresh(BASE/"preparation-01.json",encode(report))
        print(json.dumps({"status":report["status"],"report":rid,"fixed_files":51,
             "fixed_bytes":9272105,"all_complete_postreads_equal":True,
             "reader_or_author_or_target_calls":0,"fresh_reader_paths":absent},sort_keys=True))
        return 0
    except BaseException as exc:
        report.update({"status":"FAIL","error":{"type":type(exc).__name__,"message":str(exc)},
                       "complete_error":traceback.format_exc(),"no_retry_or_cleanup_performed":True})
        data=encode(report)
        try:
            fresh(BASE/"preparation-01.failure.json",data)
        except BaseException as failure:
            report["failure_retention_error"]={"type":type(failure).__name__,"message":str(failure)}
            data=encode(report)
        sys.stderr.buffer.write(data);sys.stderr.buffer.flush()
        return 1

if __name__=="__main__":
    raise SystemExit(main())
