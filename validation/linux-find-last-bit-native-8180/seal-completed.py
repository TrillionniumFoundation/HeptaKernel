#!/usr/bin/env python3
"""Archive immutable completed last-bit outputs; does not execute any target."""
from pathlib import Path
import base64, gzip, hashlib, io, json, os, stat, tarfile
root=Path("/tmp/heptakernel-8180-find-last-bit-native-01")
destination=Path("/workspace/scratch/8180d1087e74/last-bit-build/custody")
destination.mkdir(mode=0o700)
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
rows=[]
data={}
for path in sorted(root.rglob("*")):
    st=path.lstat()
    assert not path.is_symlink()
    if stat.S_ISDIR(st.st_mode):
        continue
    assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=64*1024*1024
    raw=path.read_bytes()
    final=path.lstat()
    assert (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(final.st_dev,final.st_ino,final.st_size,final.st_mtime_ns,final.st_ctime_ns)
    assert len(raw)==st.st_size
    name=path.relative_to(root).as_posix()
    data[name]=raw
    rows.append({"path":name,"mode":stat.S_IMODE(st.st_mode),**identity(raw)})
assert len(data)==len(rows) and sum(r["bytes"] for r in rows)<128*1024*1024
report=json.loads(data["report.json"])
assert report["status"]=="LINUX_FIND_LAST_BIT_GUARDED_1844_PASS"
assert (report["actual_HIA_compiler_calls"],report["actual_GCC_builds"],report["actual_native_runs"],report["actual_native_entries"])==(2,2,2,1844)
assert len(report["commands"])==7 and all(r["started"] and r["exit_code"]==0 and r["stderr"]["bytes"]==0 for r in report["commands"])
assert data["compile/last-bit.o"]==data["compile/last-bit-compile-1.stdout"]==data["compile/last-bit-compile-2.stdout"]
assert data["streams/native-O0.stdout"]==data["streams/native-O2.stdout"]==data["source/expected-native-stdout.txt"]
for name,want in report["inputs"].items():
    path=Path(name)
    raw=path.read_bytes()
    assert identity(raw)=={k:want[k] for k in ("bytes","sha256","git_blob")}
    assert stat.S_IMODE(path.lstat().st_mode)==want["mode"]
buffer=io.BytesIO()
with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as out:
    for row in rows:
        item=tarfile.TarInfo(row["path"])
        item.size=row["bytes"];item.mode=row["mode"];item.mtime=0
        item.uid=item.gid=0;item.uname=item.gname=""
        out.addfile(item,io.BytesIO(data[row["path"]]))
tar_bytes=buffer.getvalue()
compressed=gzip.compress(tar_bytes,compresslevel=9,mtime=0)
assert gzip.decompress(compressed)==tar_bytes
with tarfile.open(fileobj=io.BytesIO(tar_bytes),mode="r:") as archive:
    members=archive.getmembers()
    assert len(members)==len(rows)
    for item,row in zip(members,rows):
        assert item.isfile() and item.name==row["path"] and item.mode==row["mode"]
        assert archive.extractfile(item).read()==data[row["path"]]
manifest={"schema":"heptakernel.linux-find-last-bit-native-originals.v1","status":"COMPLETE_SAVED_DATA_REVIEW_PASS","root":str(root),"members":rows,"member_count":len(rows),"payload_bytes":sum(r["bytes"] for r in rows),"tar":identity(tar_bytes),"gzip":identity(compressed),"report":identity(data["report.json"]),"target_executions":0,"original_native_entries":1844,"original_output_files_modified":False}
manifest_raw=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
b64=base64.b64encode(compressed)+b"\n"
for name,raw in {"original.tar.gz":compressed,"original.tar.gz.b64":b64,"manifest.json":manifest_raw}.items():
    with (destination/name).open("xb") as f: f.write(raw)
print(json.dumps({"manifest":manifest,"archive_b64":b64.decode(),"manifest_source":manifest_raw.decode(),"report_source":data["report.json"].decode(),"native_stdout":data["streams/native-O0.stdout"].decode(),"object_b64":base64.b64encode(data["compile/last-bit.o"]).decode()}))
