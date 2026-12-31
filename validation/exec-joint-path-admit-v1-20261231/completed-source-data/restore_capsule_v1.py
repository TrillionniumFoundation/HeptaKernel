#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the joint-admission evidence capsule in bounded chunks; optionally extract.

This reader never imports project helpers or executes compilers/subject objects.
It accepts only the pinned member order, complete payload digests and file modes.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,tarfile,tempfile
from pathlib import Path,PurePosixPath
CHUNK=65536

def require(condition,message):
    if not condition:raise ValueError(message)
def safe_name(name):
    require(isinstance(name,str) and bool(name),"empty path")
    p=PurePosixPath(name)
    require(not p.is_absolute() and p.as_posix()==name and all(x not in ("",".","..") for x in p.parts),"unsafe path "+repr(name))
    return p.parts
def regular(path):
    require(stat.S_ISREG(path.lstat().st_mode),"non-regular input "+str(path))
def load_json(path):
    regular(path);raw=path.read_bytes()
    return json.loads(raw),raw
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule-dir",type=Path,default=Path(__file__).resolve().parent)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-only",action="store_true")
    mode.add_argument("--output",type=Path)
    args=parser.parse_args();root=args.capsule_dir.resolve()
    index,_=load_json(root/"publication-index.json")
    require(index["schema"]=="heptakernel.disk-init-exec-joint-admit-publication.v1","publication schema")
    require(index["archive"]==dict(path="evidence.tar.xz",bytes=1397168,sha256="b76a1e455d2683acdcbdfa943c06f87c394df000c749a7c1c3f74574bd6849d0"),"fixed archive identity")
    require(sorted(p.name for p in root.glob("evidence.tar.xz.part-*"))==[p["path"] for p in index["parts"]],"part inventory")
    manifest,raw=load_json(root/"manifest.json")
    require(len(raw)==index["manifest"]["bytes"] and hashlib.sha256(raw).hexdigest()==index["manifest"]["sha256"],"manifest identity")
    require(manifest["schema"]=="heptakernel.disk-init-exec-joint-path-admit-source-capsule.v1","manifest schema")
    require(manifest["archive"]==index["archive"],"archive identity")
    members=manifest["members"]
    require(len(members)==manifest["member_count"],"member count")
    require(sum(m["bytes"] for m in members)==manifest["member_bytes"],"member byte total")
    seen=set()
    for item in members:
        safe_name(item["path"])
        require(item["path"] not in seen,"duplicate manifest member")
        seen.add(item["path"])
        require(type(item["bytes"]) is int and item["bytes"]>=0,"member size")
        require(item["mode"]=="0600","member mode")
        require(len(item["sha256"])==64 and all(c in "0123456789abcdef" for c in item["sha256"]),"member digest")
    destination=None
    # Validate all part identities before creating any extraction directory.
    with tempfile.TemporaryFile(mode="w+b") as joined:
        total=0;whole=hashlib.sha256();names=set()
        for i,part in enumerate(index["parts"]):
            expected="evidence.tar.xz.part-"+str(i).zfill(4)
            require(part["path"]==expected and expected not in names,"part ordering")
            names.add(expected);path=root/expected;regular(path)
            h=hashlib.sha256();count=0
            with path.open("rb") as f:
                while block:=f.read(CHUNK):
                    count+=len(block);h.update(block);whole.update(block);joined.write(block)
            require(count==part["bytes"] and h.hexdigest()==part["sha256"],"part identity "+expected)
            total+=count
        require(total==index["archive"]["bytes"] and whole.hexdigest()==index["archive"]["sha256"],"joined archive identity")
        require(sum(p["bytes"] for p in index["parts"])==total,"part byte total")
        if args.output is not None:
            destination=args.output.absolute()
            require(not destination.exists(),"output must be fresh")
            destination.mkdir(parents=True,mode=0o700,exist_ok=False)
        joined.seek(0);read_count=0;read_bytes=0
        with tarfile.open(fileobj=joined,mode="r|xz") as tar:
            for expected,member in zip(members,tar,strict=True):
                require(member.isfile(),"non-file archive member")
                require(member.name==expected["path"],"member ordering")
                parts=safe_name(member.name)
                require(member.size==expected["bytes"] and member.mode==0o600,"member extent/mode")
                require(member.uid==member.gid==member.mtime==0 and member.uname==member.gname=="","member owner/time")
                require(not member.pax_headers,"unexpected extended attributes")
                source=tar.extractfile(member);require(source is not None,"member stream")
                output=None
                try:
                    if destination is not None:
                        target=destination.joinpath(*parts);target.parent.mkdir(parents=True,exist_ok=True)
                        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                        output=os.fdopen(fd,"wb")
                    h=hashlib.sha256();count=0
                    while block:=source.read(CHUNK):
                        count+=len(block);h.update(block)
                        if output is not None:output.write(block)
                finally:
                    source.close()
                    if output is not None:output.close()
                require(count==expected["bytes"] and h.hexdigest()==expected["sha256"],"member bytes "+member.name)
                if destination is not None:os.chmod(target,0o600)
                read_count+=1;read_bytes+=count
        require(read_count==manifest["member_count"] and read_bytes==manifest["member_bytes"],"complete member readback")
    print(json.dumps(dict(schema="heptakernel.disk-init-exec-joint-admit-restoration.v1",status="PASS",
        verify_only=args.verify_only,member_count=read_count,member_bytes=read_bytes,archive_bytes=total,
        source_data_cases=24,source_input_count=20,chunk_bytes=CHUNK,complete_member_bytes_modes=True,
        output=str(destination) if destination is not None else None,
        native_subject_executions=0,guest_executions=0,runtime_qualified=False,default_runtime_adopted=False),sort_keys=True))

if __name__=="__main__":main()
