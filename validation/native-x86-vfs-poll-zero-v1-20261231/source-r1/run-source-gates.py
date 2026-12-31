#!/usr/bin/env python3
import hashlib,json,os,pathlib,stat,subprocess,sys,time
ROOT=pathlib.Path("/tmp/heptakernel-0095-poll0-desktop-source-r1")
WORK=ROOT/"worktree"
def identity(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()}
def create(path,data):
    with path.open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
def source_identity():
    original=json.loads((ROOT/"source-stage-report.json").read_bytes())
    rows=[]
    for row in original["files"]:
        p=WORK/row["path"];s=p.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise ValueError("source file type")
        actual={"path":row["path"],"mode":stat.S_IMODE(s.st_mode),**identity(p.read_bytes())}
        if actual!=row:raise ValueError("source changed: "+row["path"])
        rows.append(actual)
    return rows
before=source_identity()
OUT=ROOT/"source-gates-r1"
OUT.mkdir(mode=0o700)
commands=[
 ["author",["/usr/bin/python3","-I","-B",str(WORK/"tools/author_x86_vfs_poll_zero_v1.py"),"--check","--require-integrated","--root",str(WORK)]],
 ["cases",["/usr/bin/python3","-I","-B",str(WORK/"tests/x86_vfs_poll_zero_v1_cases.py"),"--root",str(WORK),"--check-sources","--report",str(OUT/"cases-report.json")]]
]
create(OUT/"request.json",(json.dumps({"commands":commands,"cwd":str(WORK),"before":before},indent=2,sort_keys=True)+"\n").encode())
results=[]
for label,argv in commands:
    started=time.monotonic()
    p=subprocess.run(argv,cwd=WORK,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=False)
    create(OUT/(label+".stdout"),p.stdout)
    create(OUT/(label+".stderr"),p.stderr)
    row={"label":label,"argv":argv,"exit_code":p.returncode,"elapsed_seconds":time.monotonic()-started,"stdout":identity(p.stdout),"stderr":identity(p.stderr)}
    results.append(row)
    if p.returncode!=0:break
after=source_identity()
report={"schema":"heptakernel.poll0.desktop-first-source-gates.v1","status":"PASS" if len(results)==2 and all(r["exit_code"]==0 for r in results) else "FAIL","results":results,"source_files":len(before),"source_bytes":sum(r["bytes"] for r in before),"sources_unchanged":before==after,"native_calls":0,"compiler_processes":0,"original_c_calls":0,"guest_boots":0,"default_runtime_adopted":False}
create(OUT/"report.json",(json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
print(json.dumps(report,sort_keys=True))
raise SystemExit(0 if report["status"]=="PASS" else 1)
