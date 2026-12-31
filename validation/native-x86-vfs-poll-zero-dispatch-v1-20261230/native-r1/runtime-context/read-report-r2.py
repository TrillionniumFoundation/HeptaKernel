#!/usr/bin/python3
"""Read a fixed existing runtime report as JSON data; execute no repository code."""
import hashlib, json, os, stat, sys
from pathlib import Path
SOURCE=Path("/home/qian-qi/heptakernel-0095-work/cold-memory-v1/runtime104/report.json")
OUT=Path("/tmp/heptakernel-0095-runtime104-stack-readonly-r1")
EXPECTED_SIZE=7365946
EXPECTED_SHA="09ab48ef240121b8b82d45725584605b07c38e8f31dd80ea0d3b9fc6f44a96c1"
for parent in list(SOURCE.parents)[:-1]:
    if not stat.S_ISDIR(os.lstat(parent).st_mode): raise ValueError("non-directory source parent")
fd=os.open(SOURCE,os.O_RDONLY|os.O_NOFOLLOW)
try:
    before=os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or before.st_size!=EXPECTED_SIZE: raise ValueError("source kind or size")
    chunks=[]
    while True:
        chunk=os.read(fd,1048576)
        if not chunk: break
        chunks.append(chunk)
    after=os.fstat(fd)
finally: os.close(fd)
identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
if identity(before)!=identity(after): raise ValueError("source changed")
raw=b"".join(chunks)
if len(raw)!=EXPECTED_SIZE or hashlib.sha256(raw).hexdigest()!=EXPECTED_SHA: raise ValueError("source identity")
obj=json.loads(raw)
if type(obj) is not dict: raise ValueError("report shape")
base={"schema":"heptakernel.existing-runtime104-json-read.v1","source_file":{"path":str(SOURCE),"bytes":len(raw),"sha256":EXPECTED_SHA,"mode":stat.S_IMODE(before.st_mode),"version":":".join(str(x) for x in identity(before))},"qualification_commit":"66bda445c72f88aca316edae6619a82989ab9dec","new_compilers":0,"new_native_decoders":0,"new_targets":0,"new_guests":0}
mode=sys.argv[1]
if mode=="index":
    result=dict(base,top_level={k:{"type":type(v).__name__,"items":len(v) if isinstance(v,(list,dict,str)) else None,"json_bytes":len(json.dumps(v,ensure_ascii=False).encode())} for k,v in obj.items()})
    name="report-index.json"
elif mode=="index-members":
    keys=sys.argv[2:]
    if not keys or any(k not in obj or not isinstance(obj[k],dict) for k in keys): raise ValueError("dictionary keys required")
    result=dict(base,member_index={parent:{k:{"type":type(v).__name__,"items":len(v) if isinstance(v,(list,dict,str)) else None,"json_bytes":len(json.dumps(v,ensure_ascii=False).encode())} for k,v in obj[parent].items()} for parent in keys})
    name="report-member-index.json"
elif mode=="extract-pointers":
    keys=sys.argv[2:]
    if not keys or len(keys)!=len(set(keys)): raise ValueError("unique pointers required")
    selected={}
    for pointer in keys:
        if not pointer.startswith("/") or "~" in pointer: raise ValueError("simple JSON pointer required")
        value=obj
        for part in pointer[1:].split("/"):
            if not isinstance(value,dict) or part not in value: raise ValueError("missing pointer field")
            value=value[part]
        selected[pointer]=value
    result=dict(base,selected_json_pointers=keys,original_fields=selected)
    name="exact-stack-and-binding-extract.json"
elif mode=="extract":
    keys=sys.argv[2:]
    if not keys or len(keys)!=len(set(keys)) or any(k not in obj for k in keys): raise ValueError("exact top-level keys required")
    result=dict(base,selected_top_level_keys=keys,original_fields={k:obj[k] for k in keys})
    name="stack-and-binding-extract.json"
else: raise ValueError("read mode")
encoded=(json.dumps(result,indent=2,sort_keys=True,ensure_ascii=False)+"\n").encode()
target=OUT/name
fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
try:
    os.fchmod(fd,0o644)
    with os.fdopen(fd,"wb",closefd=False) as f: f.write(encoded);f.flush();os.fsync(f.fileno())
finally: os.close(fd)
if mode in ("index","index-members"): print(json.dumps(result,sort_keys=True))
else: print(json.dumps({"status":"EXISTING_REPORT_FIELDS_COPIED_WITHOUT_EXECUTION","path":str(target),"bytes":len(encoded),"sha256":hashlib.sha256(encoded).hexdigest(),"selected_keys":keys,"source_sha256":EXPECTED_SHA}))
