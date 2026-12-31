from pathlib import Path
import hashlib,json,shutil
root=Path("/tmp/HeptaKernel-joint-admit-static-532aafcf-v1")
build=root/"restored-reserve21/attempt-01/build"
report=json.loads((build/"report.json").read_bytes())
out=[]
assert len(report["source_inputs"])==405
for name,row in report["source_inputs"].items():
 source=build/"inputs"/name;raw=source.read_bytes()
 assert len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["sha256"]
 target=root/"source"/name;target.parent.mkdir(parents=True,exist_ok=True)
 with target.open("xb") as f:f.write(raw)
 target.chmod(0o644)
 assert target.read_bytes()==raw
 out.append(dict(path=name,bytes=len(raw),sha256=row["sha256"],original_frozen_source=str(source)))
(root/"provenance/original405-source-readback.json").write_text(json.dumps(dict(status="PASS",sources=out,compiler_invocations=0,subject_executions=0),indent=2,sort_keys=True)+"\n")
print(json.dumps(dict(status="PASS",sources=len(out),bytes=sum(r["bytes"] for r in out),unchanged_original_capsule=True),sort_keys=True))
