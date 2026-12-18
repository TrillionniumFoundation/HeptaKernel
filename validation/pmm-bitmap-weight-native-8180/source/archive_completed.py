#!/usr/bin/env python3
"""Lossless read-only custody of the already completed six-object native campaign."""
from pathlib import Path
import base64,gzip,hashlib,io,json,os,stat,tarfile
ROOT=Path("/workspace/scratch/8180d1087e74/pmm-weight-native-01")
PRE=Path("/workspace/scratch/8180d1087e74/pmm-weight-native-preparation-01")
MAX_ALL=134217728;MAX_FILE=67108864;MAX_EXPORT=25165824
def need(v,m):
    if not v:raise ValueError(m)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def serial(v):return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode()
def read(p):
    s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_size<=MAX_FILE,"ordinary bounded file")
    b=p.read_bytes();need(len(b)==s.st_size,"complete read");return b
config=json.loads(read(ROOT/"checkout/tools/pmm_bitmap_integrity_weight_native.json"))
report=json.loads(read(ROOT/"output/report.json"))
need(report["status"]=="SIX_ORIGINAL_OBJECTS_PMM_AND_PACKED_GUARDED_12136_PASS","original success")
need(len(report["commands"])==3 and all(c["exit_code"]==0 and c["owned_group_absent"] for c in report["commands"]),"original terminal child groups")
need(report["actual_HIA_compiler_calls"]==0 and report["actual_native_runs"]==1,"exact original counts")
tools=config["measured_tools"]
def budget(pending=0,expanded=0):
    paths=set()
    for root in (ROOT,PRE):
        need(root.resolve()==root and not root.is_symlink(),"canonical custody roots")
        for p in root.rglob("*"):
            need(not p.is_symlink(),"no inventory links")
            if p.is_dir():continue
            paths.add(p)
    paths.update(Path(r["path"]) for r in tools.values())
    rows=[]
    for p in sorted(paths):
        s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_size<=MAX_FILE,"bounded ordinary inventory")
        rows.append({"path":str(p),"mode":stat.S_IMODE(s.st_mode),"bytes":s.st_size})
    n=sum(r["bytes"] for r in rows)
    need(n+expanded+pending<=MAX_ALL,"same complete128MiB budget")
    return {"maximum_total_bytes":MAX_ALL,"physical_bytes":n,"expanded_TAR_charge":expanded,
      "pending_bytes":pending,"total_with_pending":n+expanded+pending,"files":rows}
os.umask(0o077)
before=budget()
rows=[];raws={}
for group,expected in (("checkout",34),("output",58)):
    paths=[]
    for p in (ROOT/group).rglob("*"):
        need(not p.is_symlink(),"no archived link")
        if p.is_dir():continue
        paths.append(p)
    need(len(paths)==expected,"exact complete group")
    for p in sorted(paths):
        b=read(p);name=p.relative_to(ROOT).as_posix();raws[name]=b
        rows.append({"path":name,"mode":stat.S_IMODE(p.stat().st_mode),**identity(b)})
need(len(rows)==92 and len(set(r["path"] for r in rows))==92,"exact92 whole members")
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w",format=tarfile.USTAR_FORMAT) as t:
    for r in rows:
        entry=tarfile.TarInfo(r["path"]);entry.mode=r["mode"];entry.size=r["bytes"]
        entry.uid=entry.gid=entry.mtime=0;entry.uname=entry.gname=""
        t.addfile(entry,io.BytesIO(raws[r["path"]]))
tar=buf.getvalue();need(len(tar)<=MAX_ALL,"bounded original USTAR")
gz=gzip.compress(tar,compresslevel=9,mtime=0)
need(len(gz)<=MAX_EXPORT,"original24MiB export cap")
b64=base64.b64encode(gz)+b"\n"
budget(len(gz)+len(b64)+1048576,len(tar))
for name,b in (("original-data.tar.gz",gz),("original-data.tar.gz.b64",b64)):
    p=ROOT/name
    with p.open("xb") as f:f.write(b)
    need(read(p)==b,"whole persisted transport readback")
persisted=read(ROOT/"original-data.tar.gz")
need(gzip.decompress(persisted)==tar and base64.b64decode(read(ROOT/"original-data.tar.gz.b64"),validate=False)==persisted,"full gzip CRC and canonical B64")
seen=[]
with tarfile.open(fileobj=io.BytesIO(gzip.decompress(persisted)),mode="r:") as t:
    for m in t.getmembers():
        need(m.isfile() and not m.issym() and m.name not in seen and m.uid==m.gid==m.mtime==0 and not m.pax_headers,"exact ordinary USTAR")
        seen.append(m.name);b=t.extractfile(m).read();r=next(r for r in rows if r["path"]==m.name)
        need(m.mode==r["mode"] and identity(b)=={k:r[k] for k in ("bytes","sha256","git_blob")} and b==raws[m.name],"all member bytes and modes")
need(seen==[r["path"] for r in rows],"complete ordered archive inverse")
for r in rows:need(read(ROOT/r["path"])==raws[r["path"]],"original files unchanged")
tool_rows={}
for k,r in tools.items():
    b=read(Path(r["path"]));need(identity(b)=={n:r[n] for n in ("bytes","sha256","git_blob")},"whole tool postread")
    tool_rows[k]={"path":r["path"],"mode":stat.S_IMODE(Path(r["path"]).stat().st_mode),**identity(b)}
outer={}
for name in ("preparation.json","launch-start.json","observer.stdout","observer.stderr","execution.json"):
    p=ROOT/name;outer[name]={"mode":stat.S_IMODE(p.stat().st_mode),**identity(read(p))}
receipt={"schema":"heptakernel.pmm-weight-native-complete-custody.v1","status":"COMPLETE92_ORIGINAL_BYTES_PRESERVED",
 "original_root":str(ROOT),"method":identity(read(Path(__file__))),"report":identity(read(ROOT/"output/report.json")),
 "members":rows,"member_count":92,"payload_bytes":sum(r["bytes"] for r in rows),"original_checkout_files":34,
 "original_output_files":58,"archive":identity(persisted),"canonical_base64":identity(read(ROOT/"original-data.tar.gz.b64")),
 "tar":identity(tar),"whole_archive_and_all_members_reread":True,"outer_originals":outer,"tools_postread":tool_rows,
 "budget_before":before,"budget_after_reserved":budget(1048576,len(tar)),"new_subject_calls":0,
 "original_native_runs":1,"original_HIA_compiler_calls":0,"automatic_retry":False}
out=ROOT/"custody.json"
with out.open("xb") as f:f.write(serial(receipt))
need(json.loads(read(out))==receipt,"custody full persisted readback")
print(json.dumps({"status":receipt["status"],"members":92,"payload_bytes":receipt["payload_bytes"],"archive":receipt["archive"],"base64":receipt["canonical_base64"],"tar":receipt["tar"],"custody":identity(read(out)),"final_budget":budget(0,len(tar))["total_with_pending"]},sort_keys=True))
