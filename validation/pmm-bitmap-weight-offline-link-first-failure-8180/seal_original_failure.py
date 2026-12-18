#!/usr/bin/env python3
"""Lossless data-only preservation of the completed failed offline-link attempt."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

TASK=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-01")
PREPARATION=Path("/workspace/scratch/8180d1087e74/pmm-weight-offline-link-source-01")
HERE=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-actual-01")
PYTHON=Path("/usr/bin/python3.13")
MAX_ALL=128*1024*1024
MAX_FILE=64*1024*1024
MAX_ARCHIVE=24*1024*1024
ROOTS=(TASK,PREPARATION,HERE)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def inventory(root, complete=False):
    result={}
    assert root.is_dir() and root.resolve()==root
    for p in sorted(root.rglob("*")):
        st=p.lstat()
        assert not p.is_symlink()
        if stat.S_ISDIR(st.st_mode):continue
        assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=MAX_FILE
        row={"bytes":st.st_size,"mode":stat.S_IMODE(st.st_mode)}
        if complete:row.update(identity(p.read_bytes()))
        result[str(p.relative_to(root))]=row
    return result

def charge(pending=0):
    assert type(pending) is int and pending>=0
    files={}
    for root in ROOTS:
        for relative,row in inventory(root).items():
            key=str(root/relative)
            assert key not in files
            files[key]=row
    assert PYTHON.resolve()==PYTHON and PYTHON.is_file() and not PYTHON.is_symlink()
    files[str(PYTHON)]={"bytes":PYTHON.stat().st_size,"mode":PYTHON.stat().st_mode&511}
    total=sum(r["bytes"] for r in files.values())
    assert len(files)<=256 and total+pending<=MAX_ALL,(len(files),total,pending)
    return {"roots":[str(r) for r in ROOTS],"python":str(PYTHON),
            "physical_files":len(files),"physical_bytes":total,
            "pending_bytes":pending,"total_with_pending":total+pending,"maximum_total_bytes":MAX_ALL}

def save(path,raw):
    assert path.is_relative_to(HERE) and not path.exists() and len(raw)<=MAX_FILE
    charge(len(raw))
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    assert path.read_bytes()==raw
    charge()
    return {"path":str(path),"mode":0o600,**identity(raw)}

class BudgetWriter:
    def __init__(self,raw):self.raw=raw;self.bytes=0
    def write(self,data):
        assert self.bytes+len(data)<=MAX_ARCHIVE
        charge(len(data))
        n=self.raw.write(data)
        assert n==len(data)
        self.bytes+=n
        return n
    def flush(self):self.raw.flush()
    def tell(self):return self.raw.tell()

def archive(root,label):
    rows=inventory(root,True)
    assert 0<len(rows)<=96
    for name in rows:
        assert len((label+"/"+name).encode())<=256
    out=HERE/(label+".tar.gz")
    assert not out.exists()
    charge(1024)
    fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as physical:
        with gzip.GzipFile(filename="",mode="wb",fileobj=BudgetWriter(physical),mtime=0) as gz:
            with tarfile.open(fileobj=gz,mode="w|",format=tarfile.USTAR_FORMAT) as tf:
                for name,row in rows.items():
                    data=(root/name).read_bytes()
                    assert identity(data)=={k:row[k] for k in ("bytes","sha256","git_blob")}
                    info=tarfile.TarInfo(label+"/"+name)
                    info.size=len(data);info.mode=row["mode"];info.mtime=0
                    info.uid=info.gid=0;info.uname=info.gname=""
                    tf.addfile(info,io.BytesIO(data))
        physical.flush();os.fsync(physical.fileno())
    compressed=out.read_bytes()
    assert compressed[:3]==b"\x1f\x8b\x08" and compressed[4:8]==bytes(4)
    tar_bound=sum(512+((r["bytes"]+511)//512)*512 for r in rows.values())+10240
    assert tar_bound<=MAX_FILE
    charge(tar_bound)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed),mode="rb") as gz:
        tar=gz.read(tar_bound+1)
        assert len(tar)<=tar_bound and gz.read(1)==b""
    observed={}
    with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
        for member in tf:
            assert member.isfile() and member.name.startswith(label+"/")
            relative=member.name[len(label)+1:]
            assert relative in rows and relative not in observed
            assert member.mode==rows[relative]["mode"] and member.uid==member.gid==0
            data=tf.extractfile(member).read()
            assert data==(root/relative).read_bytes()
            observed[relative]={"mode":member.mode,**identity(data)}
    assert observed==rows and inventory(root,True)==rows
    tar_id=identity(tar)
    del tar
    b64=base64.b64encode(compressed)+b"\n"
    b64_id=save(HERE/(label+".tar.gz.b64"),b64)
    assert base64.b64decode(b64[:-1],validate=True)==compressed
    manifest={"schema":"heptakernel.pmm-offline-failed-original-archive.v1",
              "original_root":str(root),"member_prefix":label+"/","members":rows,
              "member_count":len(rows),"uncompressed_member_bytes":sum(r["bytes"] for r in rows.values()),
              "original_failure_preserved":True,"files_never_executed_by_this_method":True,
              "gzip":{"path":str(out),"mode":0o600,**identity(compressed)},
              "TAR":tar_id,"canonical_B64":b64_id,"whole_roundtrip":True}
    manifest_id=save(HERE/(label+"-manifest.json"),(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode())
    return {"archive":manifest["gzip"],"canonical_B64":b64_id,"manifest":manifest_id,
            "members":len(rows),"uncompressed_member_bytes":manifest["uncompressed_member_bytes"]}

def main():
    os.umask(0o077)
    old=json.loads((TASK/"output/report.json").read_bytes())
    assert old["status"]=="FAIL" and old["linker_calls"]==1 and len(old["commands"])==1
    assert old["commands"][0]["returncode"]==0 and old["final_child_closure"]["closed"] is True
    assert identity((TASK/"output/report.json").read_bytes())["git_blob"]=="7d509933e64169a45f60fa19fb4ec0a31c74347c"
    initial=charge()
    sealed=[archive(TASK,"original-task"),archive(PREPARATION,"original-preparation")]
    outer={}
    for name in ("original-link-observer.stdout","original-link-observer.stderr",
                 "original-preparation.stdout","original-preparation.stderr",
                 "original-observer-request.json","original-preparation-request.json",
                 "original-preparation-execution.json"):
        raw=(PREPARATION/"data"/name).read_bytes()
        outer[name]=save(HERE/"outer"/name,raw)
    report={"schema":"heptakernel.pmm-weight-offline-first-failure-custody.v1",
            "status":"ORIGINAL_FIRST_LINK_SUCCESS_OBSERVER_FAILURE_FULLY_PRESERVED",
            "original_subject_status":"FAIL","original_ld_returncode":0,
            "original_ld_calls":1,"remaining_ld_calls_started":0,"replayed_ld_calls":0,
            "data_method_subject_calls":0,"data_method":identity(Path(__file__).read_bytes()),
            "original_report":identity((TASK/"output/report.json").read_bytes()),
            "original_image":identity((TASK/"work/build/pmm-bitmap-weight-hw.elf").read_bytes()),
            "original_map":identity((TASK/"work/build/pmm-bitmap-weight-hw.elf.map").read_bytes()),
            "outer_execution":identity((HERE/"original-link-execution.json").read_bytes()),
            "archives":sealed,"outer_files":outer,"initial_budget":initial,"final_budget_before_receipt":charge(),
            "all_original_files_retained":True,"original_empty_workspace_receipt_retained":True}
    result=save(HERE/"custody-report.json",(json.dumps(report,sort_keys=True,indent=2)+"\n").encode())
    print(json.dumps({"status":report["status"],"report":result,"archives":sealed,"final_budget":charge()},sort_keys=True))

if __name__=="__main__":main()
