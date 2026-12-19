#!/usr/bin/env python3
"""Preserve the eight original PIT compiler-output files as data, without execution."""
from pathlib import Path
import base64, gzip, hashlib, io, json, stat, tarfile
SOURCE = Path("/workspace/scratch/8180d1087e74/source-review-02/root-pit-elapsed-compile-01")
OUT = Path("/workspace/scratch/8180d1087e74/source-review-02/pit-compile-publication-01")
NAMES = ["compiler", "observer.py", "pit-elapsed-timespec64.hepta.in",
         "pit-elapsed-timespec64-1.o", "pit-elapsed-timespec64-1.stderr",
         "pit-elapsed-timespec64-2.o", "pit-elapsed-timespec64-2.stderr", "report.json"]
def require(ok, message):
    if not ok:
        raise ValueError(message)
def ident(b):
    return {"bytes":len(b), "sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(name):
    p=SOURCE/name
    a=p.lstat()
    require(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=1048576, "bounded ordinary original")
    b=p.read_bytes()
    c=p.lstat()
    require((a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns,a.st_mode)==
            (c.st_ino,c.st_size,c.st_mtime_ns,c.st_ctime_ns,c.st_mode) and len(b)==a.st_size,
            "original changed")
    return b,a
require(sorted(p.name for p in SOURCE.iterdir())==sorted(NAMES), "exact original output group")
original={name:read(name) for name in NAMES}
report=json.loads(original["report.json"][0])
require(ident(original["report.json"][0])["git_blob"]=="db59997f607d96530bd9228a3cf5c00d130114f6", "original report")
require(report["status"]=="PASS_COMPILATION_ONLY" and report["actual_compiler_calls"]==2, "original completed state")
require(original["pit-elapsed-timespec64-1.o"][0]==original["pit-elapsed-timespec64-2.o"][0], "complete two-output equality")
require(ident(original["compiler"][0])==report["compiler"] and
        ident(original["observer.py"][0])==report["observer"], "compiler and observer")
for item in report["commands"]:
    prefix="pit-elapsed-timespec64-"+str(item["ordinal"])
    require(item["returncode"]==0 and ident(original[prefix+".o"][0])==item["stdout"] and
            ident(original[prefix+".stderr"][0])==item["stderr"] and
            not original[prefix+".stderr"][0], "original stream identities")
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w",format=tarfile.USTAR_FORMAT) as t:
    for name in NAMES:
        b,st=original[name]
        item=tarfile.TarInfo(name); item.size=len(b); item.mode=stat.S_IMODE(st.st_mode)
        item.uid=item.gid=item.mtime=0; item.uname=item.gname=""
        t.addfile(item,io.BytesIO(b))
tar=buf.getvalue(); gz=gzip.compress(tar,compresslevel=9,mtime=0)
encoded=base64.b64encode(gz)+b"\n"
require(base64.b64encode(base64.b64decode(encoded,validate=False))+b"\n"==encoded,"canonical base64")
decoded=gzip.decompress(base64.b64decode(encoded,validate=False))
require(decoded==tar,"complete gzip decoding")
with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as t:
    members=t.getmembers()
    require([x.name for x in members]==NAMES,"exact complete archive group")
    for member in members:
        b,st=original[member.name]
        require(member.isfile() and member.size==len(b) and member.mode==stat.S_IMODE(st.st_mode) and
                member.uid==member.gid==member.mtime==0 and t.extractfile(member).read()==b,
                "complete archive original equality")
for name,(b,st) in original.items():
    again,after=read(name)
    require(again==b and (st.st_ino,st.st_mtime_ns,st.st_ctime_ns,st.st_mode)==
            (after.st_ino,after.st_mtime_ns,after.st_ctime_ns,after.st_mode), "original reread")
manifest={"schema":"heptakernel.pit-compile-original-archive.v1",
          "status":"COMPLETE_EIGHT_ORIGINALS_SAVED_WITHOUT_SUBJECT_REEXECUTION",
          "files":[{"name":name,**ident(b),"mode_octal":format(stat.S_IMODE(st.st_mode),"04o"),
                    "mtime_ns":str(st.st_mtime_ns),"ctime_ns":str(st.st_ctime_ns)}
                   for name,(b,st) in original.items()],
          "file_count":len(NAMES),"total_original_bytes":sum(len(x[0]) for x in original.values()),
          "tar":ident(tar),"gzip":ident(gz),"canonical_base64":ident(encoded),
          "all_members_complete_byte_equal":True,"original_modes_preserved":True,
          "archive_uid_gid_mtime_zero":True,"archive_extracted":False,
          "compiler_calls":0,"generated_object_entries":0}
def write(name,b):
    with (OUT/name).open("xb") as f: f.write(b)
    require((OUT/name).read_bytes()==b,"saved data readback")
write("original-files.tar.gz.base64.txt",encoded)
write("original-files-manifest.json",(json.dumps(manifest,indent=2)+"\n").encode())
write("candidate.o.base64.txt",base64.b64encode(original["pit-elapsed-timespec64-1.o"][0])+b"\n")
write("report.json",original["report.json"][0])
write("compiler-1.stderr",original["pit-elapsed-timespec64-1.stderr"][0])
write("compiler-2.stderr",original["pit-elapsed-timespec64-2.stderr"][0])
print(json.dumps({"status":manifest["status"],"files":len(NAMES),
                  "original_bytes":manifest["total_original_bytes"],
                  "archive":manifest["canonical_base64"],"compiler_calls":0}))
