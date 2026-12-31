#!/usr/bin/env python3
"""Archive existing owned-byte outputs; no source or machine-code execution."""
from pathlib import Path
import hashlib,json,lzma,os,stat,tarfile
ROOT=Path("/tmp/HeptaKernel-callback-fullwidth-532aafcf-v2")
OUT=ROOT/"capsule"
OUT.mkdir(exist_ok=False)
selected=[ROOT/"source",ROOT/"attempt-01-source-data",ROOT/"history",ROOT/"restore-source-readback.json",ROOT/"restored-source-entries.json"]
members=[]
def identity(p):
    rel=p.relative_to(ROOT).as_posix()
    mode=stat.S_IMODE(p.stat().st_mode)
    assert not p.is_symlink()
    if p.is_dir():return dict(path=rel,kind="directory",mode=mode,bytes=0)
    assert p.is_file()
    raw=p.read_bytes()
    return dict(path=rel,kind="file",mode=mode,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
for top in selected:
    members.append(identity(top))
    if top.is_dir():
        for p in sorted(top.rglob("*")):members.append(identity(p))
assert len({m["path"] for m in members})==len(members)
members.sort(key=lambda m:m["path"])
archive=OUT/"callback-fullwidth-source-data-v1.tar.xz"
with lzma.LZMAFile(archive,"wb",preset=6) as compressed:
    with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.USTAR_FORMAT) as tar:
        for row in members:
            p=ROOT/row["path"];info=tarfile.TarInfo(row["path"])
            info.mode=row["mode"];info.uid=0;info.gid=0;info.uname="";info.gname="";info.mtime=0
            if row["kind"]=="directory":info.type=tarfile.DIRTYPE;tar.addfile(info)
            else:
                info.size=row["bytes"]
                with p.open("rb") as src:tar.addfile(info,src)
compressed=archive.read_bytes();tar_bytes=lzma.decompress(compressed)
index=dict(schema="heptakernel.callback-fullwidth-source-data-capsule.v1",
    archive=archive.name,archive_bytes=len(compressed),archive_sha256=hashlib.sha256(compressed).hexdigest(),
    tar_bytes=len(tar_bytes),tar_sha256=hashlib.sha256(tar_bytes).hexdigest(),
    members=members,member_count=len(members),file_count=sum(m["kind"]=="file" for m in members),
    payload_bytes=sum(m["bytes"] for m in members),source_checkpoint="d90debabdb3bc5e751828bab5ecd0b9b0c6eabb7",
    corrected_documentation_checkpoint="57a66ffa5b23729976758428f9bc65b8e559878f",
    snapshot_note="source/ preserves the exact source restoration used for this attempt, including its older documentation. Corrected current documentation and explicit original-compile loss state live at corrected_documentation_checkpoint.",
    actual_attempt="v2/attempt-01-source-data",status="SOURCE_DATA_PASS",fixed_cases=48,weakening_controls=5,original_width_witnesses=4,
    original_finish_interpretations=21,maximum_shared_instructions=832,shared_instruction_limit=20000,
    original_compile_raw_files_included=False,compiler_rerun=False,runtime_qualified=False,default_runtime_adopted=False,
    generated_subject_executions=0,guest_executions=0)
(OUT/"index.json").write_text(json.dumps(index,indent=2,sort_keys=True)+"\n")
print(json.dumps({k:index[k] for k in ("archive_bytes","archive_sha256","tar_bytes","member_count","file_count","payload_bytes")},sort_keys=True))
