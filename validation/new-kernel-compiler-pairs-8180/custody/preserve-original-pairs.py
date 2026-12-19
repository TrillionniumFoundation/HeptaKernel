#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve already completed compiler observations as data; never invoke them."""
import base64, gzip, hashlib, io, json, os, stat, tarfile
from pathlib import Path

ROOT = Path("/tmp/heptakernel-8180-kernel-compile-01")
NAMES = ["compiler-build-01.stderr","compiler-build-01.stdout","compiler-build-01/compiler","compiler-build-01/input.hepta","compiler-build-01/observer.py","compiler-build-01/output-1","compiler-build-01/output-2","compiler-build-01/report.json","compiler-build-01/spec.json","compiler-build-01/stderr-1","compiler-build-01/stderr-2","compiler-build-original-execution.json","compiler-build-preflight-terminal.json","compiler-build-preflight.py","compiler-build-spec.json","kernel-object-01.stderr","kernel-object-01.stdout","kernel-object-01/compiler","kernel-object-01/input.hepta","kernel-object-01/observer.py","kernel-object-01/output-1","kernel-object-01/output-2","kernel-object-01/report.json","kernel-object-01/spec.json","kernel-object-01/stderr-1","kernel-object-01/stderr-2","kernel-object-original-execution.json","kernel-object-preflight-terminal.json","kernel-object-preflight.py","kernel-object-spec.json","observe-new-compiler-pair.py","observer-initial-source.py","observer-source-history.json","ready-claim-current-input.hepta"]
DEST = ROOT / "pair-preservation-01"

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def read(path):
    before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and not stat.S_ISLNK(before.st_mode)
    assert 0<=before.st_size<=2*1024*1024
    raw=path.read_bytes()
    after=path.lstat()
    assert len(raw)==before.st_size
    assert all(getattr(before,key)==getattr(after,key) for key in
               ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns"))
    return raw

def save(path,raw):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    assert read(path)==raw

def main():
    assert len(NAMES)==len(set(NAMES))
    saved={name:read(ROOT/name) for name in NAMES}
    original_rows=[{"path":name,**identity(raw),
                    "original_mode":oct(stat.S_IMODE((ROOT/name).lstat().st_mode))}
                   for name,raw in saved.items()]
    for directory,kind,outer,output_sha,source_sha in (
        ("compiler-build-01","compiler_exec","0de023",
         "970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4",
         "b6dff397065cd77b8bcf7c517e4a10355ccc4fa63931cca1c4d13b8bbcb5201f"),
        ("kernel-object-01","kernel_object","9afe77",
         "2f41d884c90b644b3eb519d2d1690595e4df32a786e407a4c7f650d0ac9580c7",
         "dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e")):
        report=json.loads(saved[directory+"/report.json"])
        terminal_name=("compiler-build" if kind=="compiler_exec" else "kernel-object")+"-original-execution.json"
        original=json.loads(saved[terminal_name])
        assert original["terminal"]["exit_code"]==0 and original["terminal"]["chunk_id"]==outer
        assert report["kind"]==kind and report["status"]=="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW"
        assert report["actual_compiler_calls"]==2 and report["first_failure"] is None
        assert saved[directory+"/output-1"]==saved[directory+"/output-2"]
        assert identity(saved[directory+"/output-1"])==report["output"]
        assert report["output"]["sha256"]==output_sha
        assert identity(saved[directory+"/input.hepta"])["sha256"]==source_sha
        assert saved[directory+".stderr"]==b""
        assert len(report["commands"])==2
        for number in (1,2):
            command=report["commands"][number-1]
            assert command["returncode"]==0 and command["ordinal"]==number
            assert saved[directory+"/stderr-"+str(number)]==b""
            assert identity(saved[directory+"/output-"+str(number)])==command["stdout"]
            assert identity(saved[directory+"/stderr-"+str(number)])==command["stderr"]
        assert report["kernel_object_executions"]==report["native_units"]==report["guest_boots"]==0
    assert not DEST.exists() and not DEST.is_symlink()
    DEST.mkdir()
    archive_path=DEST/"original-pairs.tar.gz"
    with archive_path.open("xb") as file_stream:
        with gzip.GzipFile(filename="",mode="wb",fileobj=file_stream,mtime=0,compresslevel=9) as zipped:
            with tarfile.open(fileobj=zipped,mode="w",format=tarfile.PAX_FORMAT) as archive:
                for name,raw in saved.items():
                    info=tarfile.TarInfo(name)
                    info.size=len(raw)
                    info.mode=0o600
                    info.mtime=0
                    info.uid=info.gid=0
                    info.uname=info.gname=""
                    archive.addfile(info,io.BytesIO(raw))
    archive_path.chmod(0o600)
    packed=read(archive_path)
    with tarfile.open(fileobj=io.BytesIO(packed),mode="r:gz") as archive:
        members=archive.getmembers()
        assert [x.name for x in members]==NAMES
        assert all(x.isfile() and x.mode==0o600 and x.uid==x.gid==x.mtime==0 for x in members)
        for member in members:
            assert archive.extractfile(member).read()==saved[member.name]
    for name,raw in saved.items():
        assert read(ROOT/name)==raw
    encoded=base64.b64encode(packed).decode("ascii")
    parts=[]
    for index,start in enumerate(range(0,len(encoded),524288),1):
        part_name="original-pairs.tar.gz.part-"+str(index).zfill(4)+".b64"
        part=(encoded[start:start+524288]+"\n").encode("ascii")
        save(DEST/part_name,part)
        parts.append({"path":part_name,**identity(part)})
    assembled=base64.b64decode("".join((DEST/p["path"]).read_text().strip() for p in parts),validate=True)
    assert assembled==packed
    result={"schema":"heptakernel.new-fixed-kernel-compiler-pairs-preservation.v1",
            "status":"COMPLETE_ORIGINAL_PAIRS_ARCHIVED_AND_POSTCHECKED",
            "original_file_count":len(saved),"original_file_bytes":sum(map(len,saved.values())),
            "original_files":original_rows,"archive":{"path":archive_path.name,**identity(packed)},
            "base64_parts":parts,"complete_archive_members_read_back":len(saved),
            "archive_members_mode":"0600 data, independent of original compiler-copy executable mode",
            "new_compiler_calls_by_this_archiver":0,"kernel_object_executions":0,
            "native_units":0,"guest_boots":0,"producer_replays":0}
    save(DEST/"archive-manifest.json",(json.dumps(result,sort_keys=True,indent=2)+"\n").encode("ascii"))
    print(json.dumps({"status":result["status"],"original_files":len(saved),
                      "original_bytes":result["original_file_bytes"],
                      "archive":result["archive"],"parts":len(parts),
                      "manifest":identity(read(DEST/"archive-manifest.json"))},sort_keys=True))

if __name__=="__main__":
    main()
