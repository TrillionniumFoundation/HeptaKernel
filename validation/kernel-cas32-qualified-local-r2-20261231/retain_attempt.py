from pathlib import Path
import hashlib,io,json,lzma,stat,tarfile
source=Path("/tmp/heptakernel-a10c-cas32-native-r2")
out=Path(__file__).resolve().parent
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob_sha1":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
files={}; directories={}
for path in sorted(source.rglob("*")):
 if path.is_symlink():raise ValueError("archive source symlink")
 rel=path.relative_to(source).as_posix()
 if path.is_dir():directories[rel]=stat.S_IMODE(path.stat().st_mode)
 elif path.is_file():files[rel]={**ident(path.read_bytes()),"mode":stat.S_IMODE(path.stat().st_mode)}
 else:raise ValueError("special archive source")
buffer=io.BytesIO()
with tarfile.open(fileobj=buffer,mode="w",format=tarfile.PAX_FORMAT) as tar:
 for name,mode in directories.items():
  entry=tarfile.TarInfo(name);entry.type=tarfile.DIRTYPE;entry.mode=mode;tar.addfile(entry)
 for name,row in files.items():
  raw=(source/name).read_bytes()
  if ident(raw)!={k:row[k] for k in ("bytes","sha256","git_blob_sha1")}:raise ValueError("source changed")
  entry=tarfile.TarInfo(name);entry.size=len(raw);entry.mode=row["mode"];tar.addfile(entry,io.BytesIO(raw))
payload=buffer.getvalue();compressed=lzma.compress(payload,preset=6)
path=out/"complete-attempt.tar.xz"
with path.open("xb") as stream:stream.write(compressed)
seen={};seen_dirs={}
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(path.read_bytes())),mode="r:") as tar:
 for member in tar:
  if member.isdir():seen_dirs[member.name.rstrip("/")]=member.mode;continue
  if not member.isfile() or member.name in seen:raise ValueError("archive type/duplicate")
  raw=tar.extractfile(member).read();seen[member.name]={**ident(raw),"mode":member.mode}
if seen!=files or seen_dirs!=directories:raise ValueError("complete archive readback")
index={"schema":"heptakernel.cas32-local-qualified-attempt-archive.v1","source":str(source),"files":files,"directories":directories,"archive":ident(compressed)}
(out/"archive-index.json").write_text(json.dumps(index,sort_keys=True,indent=2)+"\n")
report=json.loads((source/"provider/qualification.json").read_text())
summary={"schema":"heptakernel.cas32-local-qualified-attempt.v1","status":"QUALIFIED_PROVIDER_RETAINED","original_status":report["status"],"original_phase":report["phase"],"original_error":report.get("error"),"process_counts":report["process_counts"],"native_qualified":report["native_qualified"],"native_returns":report["native_returns"],"native_return_count_known":report["native_return_count_known"],"complete_archive":ident(compressed),"regular_files":len(files),"directories":len(directories),"uncompressed_file_bytes":sum(r["bytes"] for r in files.values()),"all_member_bytes_and_modes_checked":True,"actual_native_returns_total":sum(report["native_returns"].values()),"archive_operation_new_native_calls":0,"guest_executions":0}
(out/"attempt-summary.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
for name,origin in [("qualification.json",source/"provider/qualification.json"),("execution.json",source/"process/execution.json"),("probe-disassembly.txt",source/"provider/commands/probe-disassembly/stdout.bin")]:
 with (out/name).open("xb") as stream:stream.write(origin.read_bytes())
print(json.dumps(summary,sort_keys=True))
