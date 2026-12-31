#!/usr/bin/env python3
"""Archive the already completed original-compiler front-end attempt."""
from pathlib import Path
import hashlib,json,lzma,stat,tarfile
ROOT=Path("/tmp/HeptaKernel-exec-error-frame-532aafcf-v1")
OUT=ROOT/"compile-capsule";OUT.mkdir(exist_ok=False)
selected=[ROOT/"source",ROOT/"attempt-01-compile",ROOT/"compile-transport"]
members=[]
for top in selected:
    for p in [top,*sorted(top.rglob("*"))]:
        assert not p.is_symlink()
        row=dict(path=p.relative_to(ROOT).as_posix(),mode=stat.S_IMODE(p.stat().st_mode))
        if p.is_dir():row.update(kind="directory",bytes=0)
        else:
            assert p.is_file();raw=p.read_bytes();row.update(kind="file",bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        members.append(row)
members.sort(key=lambda x:x["path"]);assert len({r["path"] for r in members})==len(members)
archive=OUT/"exec-error-frame-compile-v1.tar.xz"
with lzma.LZMAFile(archive,"wb",preset=6) as stream:
    with tarfile.open(fileobj=stream,mode="w|",format=tarfile.USTAR_FORMAT) as tar:
        for row in members:
            p=ROOT/row["path"];info=tarfile.TarInfo(row["path"]);info.uid=0;info.gid=0;info.uname="";info.gname="";info.mtime=0;info.mode=row["mode"]
            if row["kind"]=="directory":info.type=tarfile.DIRTYPE;tar.addfile(info)
            else:
                info.size=row["bytes"]
                with p.open("rb") as src:tar.addfile(info,src)
compressed=archive.read_bytes();raw=lzma.decompress(compressed)
report=json.loads((ROOT/"attempt-01-compile/report.json").read_bytes())
assert report["status"]=="COMPILED_STATIC_ABI" and report["compiler_calls"]==2 and report["subject_calls"]==0
index=dict(schema="heptakernel.exec-error-frame-compile-capsule.v1",archive=archive.name,
    archive_bytes=len(compressed),archive_sha256=hashlib.sha256(compressed).hexdigest(),tar_bytes=len(raw),tar_sha256=hashlib.sha256(raw).hexdigest(),
    members=members,member_count=len(members),file_count=sum(r["kind"]=="file" for r in members),payload_bytes=sum(r["bytes"] for r in members),
    source_checkpoint="4a0de3d2e2a96091af2ce612f0f7dabe4396990c",compiler_sha256=report["compiler"]["sha256"],
    source_sha256=report["source_sha256"],object_sha256=report["object"]["object_sha256"],
    status=report["status"],actual_compiler_calls=2,original_exit_streams_included=True,generated_subject_executions=0,guest_executions=0,
    linked=False,closed_graph_qualified=False,source_data_qualified=False,runtime_qualified=False,default_runtime_adopted=False)
data=(json.dumps(index,indent=2,sort_keys=True)+"\n").encode();(OUT/"index.json").write_bytes(data)
print(json.dumps(dict(archive_bytes=len(compressed),archive_sha256=index["archive_sha256"],index_sha256=hashlib.sha256(data).hexdigest(),
    member_count=len(members),file_count=index["file_count"],payload_bytes=index["payload_bytes"],tar_bytes=len(raw)),sort_keys=True))
