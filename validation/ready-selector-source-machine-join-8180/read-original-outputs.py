from pathlib import Path
import hashlib,json
root=Path("/tmp/heptakernel-8180-source-machine-join-k-01")
out={}
for role,name in [("stdout","data-01.stdout"),("stderr","data-01.stderr"),("report","data-01/join-report.json")]:
 raw=(root/name).read_bytes()
 out[role]={"text":raw.decode("ascii"),"identity":{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}}
assert not (root/"data-01/failure.json").exists()
print(json.dumps(out,sort_keys=True))
