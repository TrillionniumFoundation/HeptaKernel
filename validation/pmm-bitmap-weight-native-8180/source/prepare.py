#!/usr/bin/env python3
"""Only prepare exact frozen data and check complete custody; no subject invocation."""
from pathlib import Path, PurePosixPath
import base64, hashlib, json, os, stat, sys
MAX_ALL=134217728
MAX_FILE=67108864
PAYLOAD_ID={"bytes":2690159,"sha256":"b41eb60cd73a52c299a192cc48d9f6710b03ae4e8de9b0d9866b42eab5b73171","git_blob":"4362ae4baef3e7a7beb101617da84b40ce1de702"}
ROOT=Path("/workspace/scratch/8180d1087e74/pmm-weight-native-01")
PRE=Path("/workspace/scratch/8180d1087e74/pmm-weight-native-preparation-01")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def need(v,m):
    if not v: raise ValueError(m)
def serial(v):return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode()
def read(p):
    s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_size<=MAX_FILE,"ordinary bounded file "+str(p))
    b=p.read_bytes();need(len(b)==s.st_size,"stable length");return b
def charge(tools,pending=0):
    paths=set()
    for root in (PRE,ROOT):
        if root.exists():
            need(root.resolve()==root and not root.is_symlink(),"canonical root")
            for p in root.rglob("*"):
                need(not p.is_symlink(),"no link")
                if p.is_dir():continue
                paths.add(p)
    paths.update(Path(r["path"]) for r in tools.values())
    rows=[]
    for p in sorted(paths):
        s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_size<=MAX_FILE,"bounded ordinary inventory")
        rows.append({"path":str(p),"bytes":s.st_size,"mode":stat.S_IMODE(s.st_mode)})
    total=sum(r["bytes"] for r in rows)
    need(total+pending<=MAX_ALL,"complete original 128MiB budget")
    return {"maximum_total_bytes":MAX_ALL,"physical_bytes":total,
            "pending_output_bytes":pending,"total_with_pending":total+pending,"files":rows}
raw=read(PRE/"payload.json");need(identity(raw)==PAYLOAD_ID,"whole launch payload")
payload=json.loads(raw)
need(payload["root"]==str(ROOT) and len(payload["files"])==34,"fixed34 and root")
os.umask(0o077)
need(not ROOT.exists() and not ROOT.is_symlink(),"fresh original campaign")
need(ROOT.parent.resolve()==ROOT.parent,"canonical parent")
tools=payload["tools"];before={}
for role,row in tools.items():
    p=Path(row["path"]);b=read(p);need(identity(b)=={k:row[k] for k in ("bytes","sha256","git_blob")},"measured tool "+role)
    need(stat.S_IMODE(p.stat().st_mode)==row["mode"],"tool mode")
    before[role]={"path":str(p),**identity(b),"mode":stat.S_IMODE(p.stat().st_mode)}
need(Path(sys.executable).resolve()==Path(tools["python"]["path"]),"fixed original Python")
initial=charge(tools,sum(x["identity"]["bytes"] for x in payload["files"].values())+1048576)
ROOT.mkdir(mode=0o700); checkout=ROOT/"checkout";checkout.mkdir(mode=0o700)
rows=[]
for name,row in sorted(payload["files"].items()):
    rel=PurePosixPath(name)
    need(not rel.is_absolute() and ".." not in rel.parts and rel.as_posix()==name and "\\" not in name,"safe exact path")
    b=row["text"].encode() if "text" in row else base64.b64decode(row["base64"],validate=True)
    need(identity(b)==row["identity"],"payload member "+name)
    p=checkout/rel;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b)
    p.chmod(0o600);need(read(p)==b and stat.S_IMODE(p.stat().st_mode)==0o600,"whole persisted input")
    rows.append({"path":name,"mode":384,**identity(b)})
need(len(rows)==34 and sum(r["bytes"] for r in rows)==2313011,"complete34 bytes")
result={"schema":"heptakernel.pmm-weight-native-local-preparation.v1","status":"FIXED34_PREPARED",
        "payload":identity(raw),"method":identity(read(Path(__file__))),"root":str(ROOT),
        "checkout":str(checkout),"files":rows,"tools":before,"budget_before":initial,
        "budget_after":charge(tools,1048576),"subject_calls":0}
out=ROOT/"preparation.json"
with out.open("xb") as f:f.write(serial(result))
need(json.loads(read(out))==result,"original preparation full reread")
print(json.dumps({"status":result["status"],"checkout":str(checkout),"files":34,
                  "bytes":2313011,"receipt":identity(read(out)),"budget":charge(tools)["physical_bytes"]},sort_keys=True))
