
from pathlib import Path,PurePosixPath
import hashlib,json,stat,tarfile
out=Path("/delivery")
roots={name:Path("/"+name) for name in ("attempt-r2","attempt-r3","qualified-r4")}
for name,root in roots.items():
 execution=json.loads((root/"execution.json").read_bytes())
 assert execution["returncode"]==(0 if name=="qualified-r4" else 1)
qualified=json.loads((roots["qualified-r4"]/"evidence/report.json").read_bytes())
assert qualified["status"]=="PASS" and qualified["actual_cli_commands"]==9 and qualified["expected_refusals"]==5
assert qualified["original_source_count"]==617 and qualified["base_overlay_count"]==82
assert qualified["consumer_count"]==17 and qualified["changed_consumers"]==1
archive=out/"consumer-staging-evidence.tar.xz";rows=[]
with tarfile.open(archive,"w:xz") as pack:
 for label,root in roots.items():
  for path in sorted(root.rglob("*")):
   assert not path.is_symlink()
   if path.is_dir():continue
   assert path.is_file() and path.stat().st_nlink==1
   name=label+"/"+str(path.relative_to(root));raw=path.read_bytes()
   rows.append(dict(name=name,bytes=len(raw),mode=stat.S_IMODE(path.stat().st_mode),sha256=hashlib.sha256(raw).hexdigest()))
   pack.add(path,arcname=name,recursive=False)
actual=[]
with tarfile.open(archive,"r:xz") as pack:
 for member in pack:
  name=PurePosixPath(member.name)
  assert member.isfile() and not member.islnk() and not member.issym() and not name.is_absolute() and ".." not in name.parts
  raw=pack.extractfile(member).read();assert len(raw)==member.size
  actual.append(dict(name=member.name,bytes=member.size,mode=member.mode,sha256=hashlib.sha256(raw).hexdigest()))
assert rows==actual and len({r["name"] for r in rows})==len(rows)
index={"schema":"heptakernel.runtime108-consumer-staging-evidence.v1","members":rows,"member_count":len(rows),"uncompressed_bytes":sum(r["bytes"] for r in rows),"readback":"ALL_BYTES_MODES_SHA256_EQUAL"}
(out/"members.json").write_text(json.dumps(index,indent=2)+"\n")
raw=archive.read_bytes()
summary={"status":"COMPLETE_STAGING_EVIDENCE_PASS","archive_bytes":len(raw),"archive_sha256":hashlib.sha256(raw).hexdigest(),"member_count":len(rows),"uncompressed_bytes":index["uncompressed_bytes"],"actual_cli_commands":9,"successful_commands":4,"expected_refusals":5,"earlier_attempts_preserved":2,"new_hia_compiler_invocations":0,"new_native_subject_calls":0,"new_guest_executions":0,"full_linux_acceptance":"HOLD"}
(out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
for p in out.iterdir():p.chmod(0o644)
print(json.dumps(summary))
