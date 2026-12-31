#!/usr/bin/env python3
from pathlib import Path
import base64,hashlib,io,json,lzma,os,stat,tarfile
BASE=Path("/tmp/HeptaKernel-pending-owners-532aafcf-v1");PUB=BASE/"compile-publication"
PUB.mkdir(exist_ok=False)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
selected=[]
for root in [BASE/"source",BASE/"author-attempt-01",BASE/"compile-attempt-01"]:
 for p in sorted(root.rglob("*")):
  if p.is_file():selected.append(p)
selected += [BASE/name for name in ["run-author-01.py","run-compile-01.py","compile-tool-observation.json","restore-original-format.py"]]
rows=[];stream=io.BytesIO()
with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as archive:
 for path in sorted(selected):
  raw=path.read_bytes();name=path.relative_to(BASE).as_posix();mode=stat.S_IMODE(path.stat().st_mode);assert mode in [0o644,0o755]
  row={"path":name,"kind":"file","mode":mode,"bytes":len(raw),"sha256":sha(raw)};rows.append(row)
  member=tarfile.TarInfo(name);member.size=len(raw);member.mode=mode;member.mtime=0;member.uid=member.gid=0
  archive.addfile(member,io.BytesIO(raw))
tar=stream.getvalue();compressed=lzma.compress(tar,format=lzma.FORMAT_XZ,preset=6)
(PUB/"evidence.tar.xz").write_bytes(compressed)
manifest={"schema":"heptakernel.disk-init-exec-frame-reserve-source-capsule.v1","artifact_kind":"heptakernel.exec-pending-owners-compiled-capsule.v1","legacy_schema_purpose":"Unchanged byte/mode restore envelope only; payload is the new source/compile evidence.","archive":{"bytes":len(compressed),"sha256":sha(compressed)},"tar":{"bytes":len(tar),"sha256":sha(tar)},"member_count":len(rows),"uncompressed_file_bytes":sum(r["bytes"] for r in rows),"members":rows,"new_generated_subject_executions":0,"new_guest_executions":0}
(PUB/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
parts=[]
for i,at in enumerate(range(0,len(compressed),131072)):
 raw=compressed[at:at+131072];name=f"evidence.tar.xz.part-{i:03d}.b64";encoded=base64.b64encode(raw)+b"\n"
 (PUB/name).write_bytes(encoded);parts.append({"path":name,"decoded_bytes":len(raw),"sha256":sha(raw),"encoded_bytes":len(encoded),"encoded_sha256":sha(encoded)})
(PUB/"parts.json").write_text(json.dumps({"schema":"heptakernel.exec-pending-owners-compiled-parts.v1","archive":manifest["archive"],"parts":parts},indent=2,sort_keys=True)+"\n")
print(json.dumps({"status":"PACKED","members":len(rows),"payload_bytes":manifest["uncompressed_file_bytes"],"archive":manifest["archive"],"parts":len(parts)},sort_keys=True))
