#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,subprocess
PUB=Path(__file__).resolve().parent
OUT=PUB/"reassembly-check"
OUT.mkdir(mode=0o700)
def identity(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
argv=["/usr/bin/python3","-I","-S","-B",str(PUB/"reassemble.py"),"--manifest",str(PUB/"publication-plan.json"),
    "--parts",str(PUB),"--output",str(OUT/"evidence.tar.xz")]
row=dict(schema="heptakernel.linux-llist-reassembly-recipe-check.v1",status="RUNNING",argv=argv,cwd=str(PUB),
    started=False,exit_code=None,recipe=identity(PUB/"reassemble.py"),manifest=identity(PUB/"publication-plan.json"),
    source="Exact source-split part whose Git SHA identifies the upload payload; this is not a Git download",
    git_downloads=0,new_native_library_calls=0,new_compiler_invocations=0)
def save():(OUT/"receipt.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
save()
p=subprocess.Popen(argv,cwd=PUB,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
row["started"]=True
stdout,stderr=p.communicate(timeout=30);row["exit_code"]=p.returncode
for channel,raw in (("stdout",stdout),("stderr",stderr)):
    path=OUT/channel;path.write_bytes(raw);row[channel]=identity(path)
if p.returncode==0 and stderr==b"":
    summary=json.loads(stdout);row["status"]="PASS" if summary["status"]=="PASS" else "FAIL"
    row["output"]=identity(OUT/"evidence.tar.xz")
else:row["status"]="FAIL"
save()
print(json.dumps(row,sort_keys=True))
raise SystemExit(0 if row["status"]=="PASS" else 1)
