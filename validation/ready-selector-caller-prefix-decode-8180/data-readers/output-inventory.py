import hashlib,json,pathlib
root=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-decode-k-01")
assert sorted(p.name for p in (root/"data-01").iterdir())==["prefix-decoded-report.json"]
out={}
for role,name in {"report":"data-01/prefix-decoded-report.json","stdout":"data-01.stdout","stderr":"data-01.stderr"}.items():
 raw=(root/name).read_bytes()
 out[role]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
 if role!="report": out[role]["text"]=raw.decode("utf-8")
print(json.dumps(out,ensure_ascii=True))
