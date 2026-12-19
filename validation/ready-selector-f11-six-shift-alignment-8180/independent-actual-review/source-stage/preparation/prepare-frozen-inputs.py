#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""New bounded copy and AST-only preparation. Executes no prepared or archived method."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback

BASE=Path("/tmp/heptakernel-8180-f11-six-shift-peer-l-01")
STAGE=Path("/tmp/heptakernel-8180-f11-six-shift-peer-l-01-stage")
CAP=4*1024*1024
TOTAL=9*1024*1024

def need(ok,why):
    if not ok: raise ValueError(why)

def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def trio(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}

def info(s):
    return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_size","st_nlink","st_mtime_ns","st_ctime_ns")}

def pathchain(path):
    for p in reversed((path,)+tuple(path.parents)):
        need(not stat.S_ISLNK(p.lstat().st_mode),"no symlink "+str(p))

def read(path,pin=None):
    path=Path(path); pathchain(path); s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size<=CAP,
         "private bounded ordinary data "+str(path))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        need(info(os.fstat(fd))==info(s),"open stable")
        out=[]; size=0
        while True:
            b=os.read(fd,min(65536,s.st_size+1-size))
            if not b: break
            out.append(b); size+=len(b); need(size<=s.st_size,"read size")
        need(info(os.fstat(fd))==info(s),"fd stable")
    finally: os.close(fd)
    raw=b"".join(out)
    need(len(raw)==s.st_size and info(path.lstat())==info(s),"whole EOF and stable path")
    identity=ident(raw)
    if pin is not None: need(identity==trio(pin),"complete identity "+str(path))
    return raw,{"path":str(path),**identity,"stat":info(s)}

def write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        at=0
        while at<len(raw):
            n=os.write(fd,raw[at:]); need(n>0,"write progress"); at+=n
        os.fsync(fd)
    finally: os.close(fd)
    back,row=read(path,ident(raw)); need(back==raw,"full copied data")
    return row

def pairs(items):
    d={}
    for k,v in items:
        need(k not in d,"duplicate JSON")
        d[k]=v
    return d

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--payload-sha256",required=True)
    args=ap.parse_args()
    os.umask(0o077)
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"-I -S -B")
    own,own_before=read(STAGE/"prepare-frozen-inputs.py")
    payload_raw,payload_before=read(STAGE/"payload.json")
    need(ident(payload_raw)["sha256"]==args.payload_sha256,"whole fixed payload")
    payload=json.loads(payload_raw,object_pairs_hook=pairs)
    need(payload["schema"]=="heptakernel.f11-shift-review-preparation-payload.v1","fixed payload schema")
    need(trio(payload["preparer"])==ident(own),"new copy source pin")
    need(len(payload["inputs"])==29,"exact29 input roles")
    need(not BASE.exists() and not BASE.is_symlink(),"fresh new reviewer base")
    raw={}
    before={}
    for role,row in payload["inputs"].items():
        need(row["target"]==str(BASE/"inputs"/(role+".data")),"fixed one-file input layout")
        if "source_path" in row:
            content,receipt=read(row["source_path"],row)
            before[role]=receipt
        else:
            need(set(row)=={"target","text","bytes","sha256","git_blob"},"inline fixed text envelope")
            content=row["text"].encode("utf-8")
            need(ident(content)==trio(row),"whole Git-read text payload "+role)
            before[role]={"transport":"complete Git-read text payload",**ident(content)}
        raw[role]=content
    for role,name in (("method","review-six-shift-saved-data.py"),("recipe","frozen-recipe.json")):
        row=payload[role]; content=row["text"].encode("utf-8")
        need(ident(content)==trio(row) and row["target"]==str(BASE/name),"complete new source or recipe")
        raw[role]=content
        before[role]={"transport":"complete Git-read text payload",**ident(content)}
    need(sum(len(v) for v in raw.values())<=TOTAL,"total bounded copy")
    tree=ast.parse(raw["method"].decode("ascii"),filename=str(BASE/"review-six-shift-saved-data.py"),mode="exec")
    definitions=[x.name for x in tree.body if isinstance(x,(ast.FunctionDef,ast.ClassDef))]
    need("main" in definitions and "review_saved" in definitions,"new reviewer AST definitions present")
    BASE.mkdir(mode=0o700); (BASE/"inputs").mkdir(mode=0o700)
    copies={}
    for role,content in raw.items():
        row=payload[role] if role in ("method","recipe") else payload["inputs"][role]
        copies[role]=write(Path(row["target"]),content)
    origin_after={}
    for role,row in payload["inputs"].items():
        if "source_path" in row:
            _,receipt=read(row["source_path"],row)
            need(receipt==before[role],"original input full afterread unchanged "+role)
            origin_after[role]=receipt
    copies_after={}
    for role,row in copies.items():
        _,receipt=read(row["path"],row)
        need(receipt==row,"new copy full afterread unchanged "+role)
        copies_after[role]=receipt
    fresh=[BASE/"data-01",BASE/"review-01.stdout",BASE/"review-01.stderr"]
    need(all(not p.exists() and not p.is_symlink() for p in fresh),"all3 outputs still absent")
    need(stat.S_IMODE(BASE.lstat().st_mode)==stat.S_IMODE((BASE/"inputs").lstat().st_mode)==0o700,"private dirs")
    _,own_after=read(STAGE/"prepare-frozen-inputs.py",ident(own))
    _,payload_after=read(STAGE/"payload.json",ident(payload_raw))
    need(own_before==own_after and payload_before==payload_after,"complete new preparation inputs unchanged")
    result={"schema":"heptakernel.f11-six-shift-independent-saved-preparation.v1","status":"PREPARED_NOT_INVOKED",
            "method":ident(raw["method"]),"recipe":ident(raw["recipe"]),"preparer":ident(own),
            "payload":ident(payload_raw),"input_files":29,"input_bytes":sum(len(raw[k]) for k in payload["inputs"]),
            "reader_file_count":30,"reader_bytes":sum(len(raw[k]) for k in payload["inputs"])+len(raw["method"]),
            "prepared_file_count":31,"prepared_bytes":sum(map(len,raw.values())),
            "original_before":before,"original_after":origin_after,"all_original_inputs_afterread_equal":True,
            "copies_before":copies,"copies_after":copies_after,"all_copies_afterread_equal":True,
            "preparer_before":own_before,"preparer_after":own_after,"payload_before":payload_before,"payload_after":payload_after,
            "AST_only":{"parsed_complete_source":True,"definitions":definitions,"module_imports_or_calls":0},
            "fresh_paths":[str(p) for p in fresh],"fresh_paths_absent":True,
            "reviewer_calls":0,"author_or_decoder_or_target_calls":0,"refs_written":0}
    result_raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    need(len(result_raw)<1024*1024,"bounded complete preparation report")
    rid=write(STAGE/"preparation-report.json",result_raw)
    print(json.dumps({"schema":result["schema"],"status":result["status"],"report":trio(rid),
                      "prepared_file_count":31,"reader_file_count":30,"reader_bytes":result["reader_bytes"],
                      "all_copies_afterread_equal":True,"fresh_paths_absent":True,"reviewer_calls":0},sort_keys=True),flush=True)

if __name__=="__main__":
    try: main()
    except BaseException:
        traceback.print_exc()
        raise
