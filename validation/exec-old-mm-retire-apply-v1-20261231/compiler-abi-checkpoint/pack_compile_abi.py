#!/usr/bin/env python3
"""Pack and completely restore this new ordinary compiler/readonly-ABI evidence."""
import hashlib,json,lzma,stat,tarfile
from pathlib import Path
from restore_compile_abi import restore,single_xz
ROOT=Path("/tmp/HeptaKernel-current-mm-retire-apply-532aafcf-v2")
OUT=ROOT/"compiler-abi-capsule-01"
OUT.mkdir(exist_ok=False)
paths=[]
for folder in ("source","compile-01","abi-readback-01","abi-process-01"):
    paths.extend(p for p in (ROOT/folder).rglob("*") if p.is_file() and p.name!="original-selected-disjoint-compiler")
paths.extend(ROOT/name for name in ("compile_driver.py","readonly_abi.py","abi_process_supervisor.py","operator-compile-process.json","pack_compile_abi.py","restore_compile_abi.py"))
assert len(paths)==len(set(paths))
members=[]
for path in sorted(paths):
    raw=path.read_bytes()
    members.append({"path":str(path.relative_to(ROOT)),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"mode":format(stat.S_IMODE(path.stat().st_mode),"04o")})
archive=OUT/"complete-compiler-abi.tar.xz"
with lzma.open(archive,"wb",preset=6) as compressed,tarfile.open(fileobj=compressed,mode="w|",format=tarfile.USTAR_FORMAT) as tar:
    for row in members:
        info=tarfile.TarInfo(row["path"]);info.size=row["bytes"];info.mode=int(row["mode"],8)
        info.uid=0;info.gid=0;info.mtime=0;info.uname="";info.gname=""
        with (ROOT/row["path"]).open("rb") as stream:tar.addfile(info,stream)
tar_bytes,tar_sha=single_xz(archive)
index={"schema":"heptakernel.exec-old-mm-retire-apply.compiler-abi.capsule.v1",
 "scope":"Complete new stdin/stdout/stderr/objects/ABI controls/pure readers/commands/source and drivers. Original selected compiler bytes are referenced by the existing immutable original capsule.",
 "archive_bytes":archive.stat().st_size,"archive_sha256":hashlib.sha256(archive.read_bytes()).hexdigest(),
 "tar_bytes":tar_bytes,"tar_sha256":tar_sha,"members":members,"unpacked_bytes":sum(r["bytes"] for r in members),
 "excluded_original_compiler":json.loads((ROOT/"compile-01/compiler-identity.json").read_text()),
 "compile_report":json.loads((ROOT/"compile-01/report.json").read_text()),
 "abi_report":json.loads((ROOT/"abi-readback-01/report.json").read_text())}
index_path=OUT/"index.json";index_path.write_text(json.dumps(index,indent=2,sort_keys=True)+"\n")
report=restore(archive,index_path,OUT/"restored")
(OUT/"complete-readback.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"status":report["status"],"archive_bytes":index["archive_bytes"],"archive_sha256":index["archive_sha256"],"members":len(members),"unpacked_bytes":index["unpacked_bytes"],"compiler_launches":index["compile_report"]["compiler_launches"],"object_sha256":index["compile_report"]["object_sha256"],"ordinary_abi_records":len(index["abi_report"]["positive"]["records"]),"external_rel32":len(index["abi_report"]["positive"]["rel32"]),"abi_controls":len(index["abi_report"]["controls"]),"generated_subject_executions":0,"guest_executions":0},sort_keys=True))
