#!/usr/bin/env python3
"""Pure saved-byte custody: never execute a subject or original diagnostic."""
import gzip,hashlib,io,json,os,stat,tarfile,time
from pathlib import Path
B=Path(__file__).resolve().parent
P=json.loads((B/"input-plan.json").read_bytes())
OUT=B/"exports"
OUT.mkdir(mode=0o700,exist_ok=False)
MAX=128*1024*1024
FILE=64*1024*1024
RESERVE=1024*1024
peak=0
def need(v,m):
    if not v:raise ValueError(m)
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def regular(p):
    need(p.resolve(strict=True)==p and not p.is_symlink(),"canonical source")
    a=p.stat();need(stat.S_ISREG(a.st_mode) and a.st_size<=FILE,"bounded regular source")
    b=p.read_bytes();z=p.stat()
    need((a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns,a.st_mode)==
         (z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns,z.st_mode),"stable full original")
    return b,stat.S_IMODE(a.st_mode)
fixed={}
def add(name,path):
    need(name not in fixed and not name.startswith("/") and ".." not in Path(name).parts,"unique safe archive path")
    raw,mode=regular(path)
    fixed[name]={"path":str(path),**identity(raw),"mode":mode}
for q in sorted(B.rglob("*")):
    if q.is_file() and not q.is_relative_to(OUT):
        add("attempt-02/"+q.relative_to(B).as_posix(),q)
sr=Path(P["source_root"])
pins=P["fixed_sources"]+[P["encloser"],P["observer"],P["saved_review"]]
for pin in pins:
    add("fixed-sources/"+pin["path"],sr/pin["path"])
    need({k:fixed["fixed-sources/"+pin["path"]][k] for k in ("bytes","sha256","git_blob")}==
         {k:pin[k] for k in ("bytes","sha256","git_blob")},"all39 complete fixed source identities")
old=B.with_name("heptakernel-8180-boot101-failed-stack-diagnostic-01")
history=["diagnose.py","input-plan.json","request.json","static-check.json",
         "diagnostic-failure.json","outer.stdout","outer.stderr"]
for name in history:add("history/attempt-01/"+name,old/name)
outside={str((Path(k)).resolve()) for k,r in
         list(P["actual_environment_profile"]["nodes"].items())+
         list(P["actual_environment_profile"]["configuration_files"].items())
         if r.get("present") is not False}
outside.add(str(Path(P["python"]["path"]).resolve()))
outside.update(str(old/n) for n in history)
def budget(pending=0):
    global peak
    paths=set(outside)
    for root in P["roots"].values():
        for q in Path(root).rglob("*"):
            need(not q.is_symlink(),"no symbolic budget path")
            if q.is_file():paths.add(str(q))
    inv={}
    for n in sorted(paths):
        q=Path(n);a=q.lstat()
        need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=FILE,"all physical regular sizes")
        inv[n]={"bytes":a.st_size,"mode":stat.S_IMODE(a.st_mode)}
    total=sum(r["bytes"] for r in inv.values())
    need(total+pending<=MAX,"whole post-diagnostic custody including compressed output fits128MiB")
    peak=max(peak,total+pending)
    return {"physical_files":len(inv),"physical_bytes":total,"pending_bytes":pending,
            "maximum_bytes":MAX,"inventory":inv}
initial=budget()
class Sink:
    def __init__(self,path):
        self.path=path;self.f=path.open("xb",buffering=0);path.chmod(0o600)
    def write(self,b):
        if b:
            budget(len(b)+RESERVE)
            need(self.f.write(b)==len(b),"whole compressed byte write")
        return len(b)
    def flush(self):self.f.flush()
sink=Sink(OUT/"complete-originals.tar.gz")
with gzip.GzipFile(filename="",fileobj=sink,mode="wb",compresslevel=9,mtime=0) as gz:
    with tarfile.open(fileobj=gz,mode="w|",format=tarfile.USTAR_FORMAT) as tar:
        for name,row in sorted(fixed.items()):
            raw,mode=regular(Path(row["path"]))
            need(identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")} and mode==row["mode"],
                 "every original reread immediately before archiving")
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=mode
            info.uid=info.gid=info.mtime=0;info.uname=info.gname=""
            tar.addfile(info,io.BytesIO(raw))
sink.flush();os.fsync(sink.f.fileno());sink.f.close()
gzraw,_=regular(sink.path)
tarraw=gzip.decompress(gzraw)
need(len(tarraw)<=96*1024*1024 and len(tarraw)%512==0,"bounded complete USTAR")
with tarfile.open(fileobj=io.BytesIO(tarraw),mode="r:") as tar:
    rows=tar.getmembers();need(len(rows)==len(fixed) and len({r.name for r in rows})==len(rows),"exact archive member set")
    for member in rows:
        need(member.isfile() and member.name in fixed,"only retained regular originals")
        raw=tar.extractfile(member).read();row=fixed[member.name]
        need(identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")}
             and member.mode==row["mode"] and member.size==row["bytes"],"whole restored member identity and mode")
        actual,mode=regular(Path(row["path"]))
        need(actual==raw and mode==member.mode,"whole current input equals archived original")
archive=identity(gzraw)
manifest={"schema":"heptakernel.failed-boot101-diagnostic-original-archive.v1",
          "status":"COMPLETE_ORIGINAL_BYTE_ARCHIVE_VERIFIED","members":fixed,
          "member_count":len(fixed),"payload_bytes":sum(r["bytes"] for r in fixed.values()),
          "gzip":archive,"tar":identity(tarraw),"full_gzip_EOF_CRC":True,
          "all_members_full_identity_mode_readback":True,
          "new_objdump_compiler_linker_Analyzer_or_guest_calls":0,
          "first_attempt_original172_bytes_remain_in_unchanged_official_ZIP":True}
raw=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
budget(len(raw)+RESERVE)
q=OUT/"manifest.json";q.write_bytes(raw);q.chmod(0o600)
final=budget()
custody={"schema":"heptakernel.failed-boot101-diagnostic-post-write-custody.v1",
         "status":"SAVED_BYTES_AND_REAL_PHYSICAL_BUDGET_VERIFIED",
         "archive":archive,"manifest":identity(raw),"initial_budget":initial,
         "final_pre_custody_report_budget":final,"peak_charged_bytes":peak,
         "original_report_prewrite_peak_not_relabelled":True,
         "method_input_snapshot_not_reexecuted":True,"formal175_qualification":None,
         "guest_acceptance":None,"raw_originals_deleted_or_truncated":False}
raw=(json.dumps(custody,indent=2,sort_keys=True)+"\n").encode();budget(len(raw)+RESERVE)
q=OUT/"post-write-custody.json";q.write_bytes(raw);q.chmod(0o600)
end=budget()
print(json.dumps({"status":custody["status"],"archive":archive,"members":len(fixed),
 "payload_bytes":manifest["payload_bytes"],"tar":manifest["tar"],
 "manifest":manifest["gzip"] if False else identity((OUT/"manifest.json").read_bytes()),
 "custody":identity(raw),"final_physical_bytes":end["physical_bytes"],
 "peak_charged_bytes":peak,"maximum_bytes":MAX}))
