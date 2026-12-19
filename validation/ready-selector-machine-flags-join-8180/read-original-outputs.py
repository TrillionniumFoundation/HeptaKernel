import hashlib,json,pathlib
root=pathlib.Path("/tmp/heptakernel-8180-machine-flags-join-k-01")
names={"report":"data-01/join-report.json","stdout":"data-01.stdout","stderr":"data-01.stderr"}
assert sorted(p.name for p in (root/"data-01").iterdir())==["join-report.json"]
out={}
for role,name in names.items():
 raw=(root/name).read_bytes()
 out[role]={"text":raw.decode("utf-8"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
print(json.dumps(out,ensure_ascii=True))
