import hashlib,json,pathlib
root=pathlib.Path("/tmp/heptakernel-8180-caller-stack-link-k-01")
assert sorted(p.name for p in (root/"data-01").iterdir())==["stack-link-report.json"]
result={}
for role,name in {"report":"data-01/stack-link-report.json","stdout":"data-01.stdout","stderr":"data-01.stderr"}.items():
 b=(root/name).read_bytes()
 result[role]={"text":b.decode(),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
print(json.dumps(result,ensure_ascii=True))
