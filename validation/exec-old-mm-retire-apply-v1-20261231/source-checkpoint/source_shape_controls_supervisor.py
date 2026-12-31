import hashlib,json,subprocess,sys
from pathlib import Path
r=Path("/tmp/HeptaKernel-current-mm-retire-apply-532aafcf-v1")
d=r/"source-shape-controls-process"
d.mkdir(exist_ok=False)
a=[sys.executable,str(r/"source_shape_controls.py")]
c={"argv":a,"cwd":str(r),"timeout_seconds":60}
(d/"command.json").write_text(json.dumps(c,indent=2,sort_keys=True)+"\n")
p=subprocess.run(a,cwd=r,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=False)
(d/"stdout").write_bytes(p.stdout);(d/"stderr").write_bytes(p.stderr)
c.update(exit_code=p.returncode,stdout_bytes=len(p.stdout),stdout_sha256=hashlib.sha256(p.stdout).hexdigest(),stderr_bytes=len(p.stderr),stderr_sha256=hashlib.sha256(p.stderr).hexdigest())
(d/"command.json").write_text(json.dumps(c,indent=2,sort_keys=True)+"\n")
print(json.dumps(c,sort_keys=True));raise SystemExit(p.returncode)
