# SPDX-License-Identifier: GPL-2.0-only
"""Copy fixed original data into a fresh review directory. No subject execution."""
import hashlib, json, os, stat, sys
from pathlib import Path
ROOT = Path("/tmp/heptakernel-8180-next-nine-stack-data-peer-01")
PLAN = {"bytes":7741,"sha256":"5958bc91c9dac3699ce7e0a709b7dd2ff31c7f4888dc4ced3cfb3ee8983d8806","git_blob":"1288627d2ac6710a2e5a35aa73fc1707ff59e8bb"}
def check(ok, why):
    if not ok: raise ValueError(why)
def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                git_blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())
def read(path):
    fd=os.open(path, os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        check(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=2*1024*1024, "bounded regular input")
        blocks=[]; left=a.st_size
        while left:
            part=os.read(fd,min(left,65536)); check(part, "short read")
            blocks.append(part); left-=len(part)
        check(os.read(fd,1)==b"", "input grew")
        b=os.fstat(fd)
        fields=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        check(fields(a)==fields(b)==fields(os.stat(path,follow_symlinks=False)), "changed input")
        return b"".join(blocks)
    finally: os.close(fd)
def save(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(data)
        while v:
            n=os.write(fd,v); check(n>0, "short write"); v=v[n:]
        os.fsync(fd)
    finally: os.close(fd)
    check(read(path)==data, "copy readback")
def dump(value): return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode("ascii")
def main():
    check(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode, "isolated Python")
    os.umask(0o077)
    plan_raw=read(ROOT/"inputs.json"); check(identity(plan_raw)==PLAN, "fixed plan")
    plan=json.loads(plan_raw)
    own=read(Path(__file__).absolute())
    check(plan["root"]==str(ROOT) and plan["input_file_count"]==19 and len(plan["files"])==19, "scope")
    save(ROOT/"preparation-started.json",dump({"plan":PLAN,"method":identity(own)}))
    report={"status":"STARTED","plan":PLAN,"method":identity(own),"files":[],"object_executions":0,
            "old_method_calls":0,"compiler_calls":0,"disassembler_calls":0}
    try:
        expected={r["name"] for r in plan["files"] if r["existing_staged_text"]}
        check({p.name for p in (ROOT/"inputs").iterdir()}==expected, "only five staged fixed texts")
        original={}
        for row in plan["files"]:
            path=Path(row["origin"]); data=read(path)
            check(identity(data)==row["identity"], "whole original identity: "+row["name"])
            original[row["name"]]=data
            target=ROOT/"inputs"/row["name"]
            if row["existing_staged_text"]:
                check(path==target, "staged origin")
                os.chmod(target,0o600,follow_symlinks=False)
            else: save(target,data)
            check(read(target)==data and stat.S_IMODE(target.stat().st_mode)==0o600, "0600 data copy")
            report["files"].append(dict(name=row["name"],origin=row["origin"],**identity(data)))
        for row in plan["files"]:
            check(read(row["origin"])==original[row["name"]], "original postread")
            check(read(ROOT/"inputs"/row["name"])==original[row["name"]], "copy postread")
        check(read(ROOT/"inputs.json")==plan_raw and read(Path(__file__).absolute())==own,"method/plan postread")
        report.update(status="COMPLETE_FIXED_DATA_COPIES_POSTREAD_EQUAL",file_count=19,
                      file_bytes=sum(len(x) for x in original.values()))
        check(report["file_bytes"]==plan["input_bytes"]==1299566,"complete byte total")
        save(ROOT/"preparation.json",dump(report))
        print(json.dumps({"status":report["status"],"files":19,"bytes":report["file_bytes"],"subject_calls":0},sort_keys=True))
    except BaseException as e:
        failure={"type":type(e).__name__,"message":str(e)}
        try: save(ROOT/"preparation-failure.json",dump(failure))
        except BaseException: pass
        raise
if __name__=="__main__": main()
