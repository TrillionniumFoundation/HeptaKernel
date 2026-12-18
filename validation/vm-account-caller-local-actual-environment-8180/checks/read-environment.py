# SPDX-License-Identifier: GPL-2.0-only
"""Complete local ELF/library reads only. No process or native code is invoked."""
import hashlib
import json
from pathlib import Path
import stat
import struct
import sys

ROOT=Path("/tmp/heptakernel-8180-boot101-saved-review")
PRIOR=ROOT/"local-source-environment-read.json"
OUT=ROOT/"local-actual-environment-profile-02.json"

def need(value,what):
    if not value:
        raise ValueError(what)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
        "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def read(path):
    supplied=Path(path)
    canonical=supplied.resolve(strict=True)
    before=canonical.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size<=64*1024*1024,"bounded regular ELF/config")
    raw=canonical.read_bytes()
    after=canonical.lstat()
    keys=("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns")
    need(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in keys),"stable full bytes")
    return raw,{"supplied_path":str(supplied),"canonical_path":str(canonical),"mode":stat.S_IMODE(after.st_mode),**identity(raw)}

def elf(raw):
    need(raw[:7]==b"\x7fELF\x02\x01\x01" and raw[7] in (0,3) and raw[8:16]==b"\0"*8,
         "ELF64 little endian SYSV or GNU/Linux ABI header")
    kind,machine,version,entry,phoff,shoff,flags,ehsz,phsz,phnum,shsz,shnum,shstr=struct.unpack_from("<HHIQQQIHHHHHH",raw,16)
    need(machine==62 and version==1 and ehsz==64 and phsz==56 and 0<phnum<128 and phoff+phnum*56<=len(raw),"bounded x86_64 program table")
    programs=[struct.unpack_from("<IIQQQQQQ",raw,phoff+i*phsz) for i in range(phnum)]
    for p in programs:
        need(p[2]+p[5]<=len(raw) and p[5]<=p[6],"whole original segment bounds")
    def cstring(data,start,limit):
        need(0<=start<limit<=len(data),"string table bounds")
        end=data.find(b"\0",start,limit)
        need(end>=start,"terminated original ELF string")
        return data[start:end].decode("ascii")
    interps=[p for p in programs if p[0]==3]
    need(len(interps)<=1,"at most one interpreter")
    interpreter=None if not interps else cstring(raw,interps[0][2],interps[0][2]+interps[0][5])
    dynamic=[p for p in programs if p[0]==2]
    need(len(dynamic)==1 and dynamic[0][5]%16==0,"one bounded dynamic table")
    p=dynamic[0];tags=[]
    for offset in range(p[2],p[2]+p[5],16):
        tag,value=struct.unpack_from("<QQ",raw,offset)
        tags.append((tag,value))
        if tag==0:
            break
    need(tags and tags[-1][0]==0,"terminated dynamic table")
    def singleton(tag):
        values=[v for k,v in tags if k==tag]
        need(len(values)==1,"one required dynamic field")
        return values[0]
    address,size=singleton(5),singleton(10)
    loads=[p for p in programs if p[0]==1 and p[3]<=address and address+size<=p[3]+p[5]]
    need(len(loads)==1 and size>0,"entire dynamic string table in one original load segment")
    start=loads[0][2]+address-loads[0][3]
    strings=raw[start:start+size]
    def texts(tag):
        return [cstring(strings,value,len(strings)) for key,value in tags if key==tag]
    needed=texts(1);soname=texts(14);rpath=texts(15);runpath=texts(29)
    need(len(soname)<=1 and len(rpath)<=1 and len(runpath)<=1 and len(needed)==len(set(needed)),"unambiguous original dynamic fields")
    return {"ELF_type":kind,"entry":entry,"interpreter":interpreter,"needed":needed,
            "SONAME":soname[0] if soname else None,"RPATH":rpath,"RUNPATH":runpath,
            "program_headers":len(programs),"dynamic_entries_through_NULL":len(tags)}

prior=json.loads(PRIOR.read_bytes())
rows=[prior["tool"],*prior["libraries"]]
nodes={}
for row in rows:
    path=row["supplied_path"]
    raw,record=read(path)
    record["ELF"]=elf(raw)
    old=row.get("expected")
    record["historical_expected"]=old
    record["historical_bytes_equal"]=None if old is None else {k:record[k] for k in old}==old
    nodes[path]=record
by_soname={}
for path,row in nodes.items():
    name=row["ELF"]["SONAME"]
    if name:
        need(name not in by_soname,"unique captured SONAME")
        by_soname[name]=path
edges=[]
for path,row in nodes.items():
    need(row["ELF"]["RPATH"]==[] and row["ELF"]["RUNPATH"]==[],"no embedded search override in these exact bytes")
    for needed in row["ELF"]["needed"]:
        need(needed in by_soname,"every static DT_NEEDED dependency fully captured")
        target=nodes[by_soname[needed]]
        edges.append({"from":path,"DT_NEEDED":needed,"captured_candidate":by_soname[needed],
                      "canonical_path":target["canonical_path"],
                      "identity":{k:target[k] for k in ("bytes","sha256","git_blob")},
                      "resolution_kind":"static SONAME and actual canonical path, not a claimed live loader trace"})
    interp=row["ELF"]["interpreter"]
    if interp:
        iraw,irecord=read(interp)
        matches=[p for p,r in nodes.items() if r["canonical_path"]==irecord["canonical_path"]]
        need(len(matches)==1 and identity(iraw)=={k:nodes[matches[0]][k] for k in ("bytes","sha256","git_blob")},"whole exact captured interpreter")
        row["actual_interpreter_path"]=irecord
configs={}
for path in [Path("/etc/ld.so.cache"),Path("/etc/ld.so.conf"),Path("/etc/ld.so.preload")]:
    if path.exists():
        raw,row=read(path);configs[str(path)]={**row,"contents_hex":raw.hex() if path.name=="ld.so.preload" else None}
    else:
        configs[str(path)]={"present":False}
conf=Path("/etc/ld.so.conf.d")
if conf.exists():
    for path in sorted(conf.rglob("*")):
        if path.is_file():
            raw,row=read(path);configs[str(path)]={**row,"text":raw.decode("utf-8")}
report={"schema":"heptakernel.vm-account-caller-local-actual-environment-profile.v1",
    "status":"LOCAL_ACTUAL_ENVIRONMENT_SOURCE_AND_BYTE_PROFILE",
    "scope":"Read-only pre-observation profile; no original command or subject has run.",
    "original_inventory":identity(PRIOR.read_bytes()),"nodes":nodes,"recursive_needed_edges":edges,
    "configuration_files":configs,"no_LD_LIBRARY_PATH_or_environment_modification":True,
    "historical_library_set_replaced":False,"system_libraries_modified":False,
    "historical_difference_preserved":[row for row in prior["libraries"] if row.get("whole_expected_bytes_equal") is False],
    "live_loader_resolution":None,"tool_observation_before":None,"tool_observation_after":None,
    "whole_library_reread_after_observation":None,"actual_boot101":None,
    "original_command_starts":0,"new_subject_entries":0,"python_version":sys.version}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
with OUT.open("xb") as stream:
    stream.write(raw)
print(json.dumps({"report":identity(raw),"nodes":len(nodes),"edges":len(edges),"new_processes":0},sort_keys=True))
