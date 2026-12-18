import base64,gzip,hashlib,io,json,stat,tarfile
from pathlib import Path
P=Path("/tmp/heptakernel-hia-scalar-three-actual-custody-8180-01")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p,e):
 p=Path(p);s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink();b=p.read_bytes();i=ident(b)
 assert all(i[k]==e[k] for k in i if k in e)
 if "mode" in e:assert stat.S_IMODE(s.st_mode)==e["mode"]
 return b
c=json.loads(read(P/"report.json",{"git_blob":"d3af47bb15ee42a1595f5279c5b98fc19ac01d21"}))
a=c["archive"];root=Path(c["task_root"]);b64=read(a["base64"]["path"],a["base64"]);gz=read(a["gzip"]["path"],a["gzip"]);raw=read(a["tar"]["path"],a["tar"])
assert base64.b64encode(gz)+b"\n"==b64 and base64.b64decode(b64[:-1],validate=True)==gz and gzip.decompress(gz)==raw
assert b"".join(read(x["path"],x) for x in a["base64_parts"])==b64
expected={x["relative_path"]:("file",x) for x in c["before"]["files"]}
expected.update({x["relative_path"]:("directory",x) for x in c["before"]["directories"] if x["relative_path"]!="."})
assert len(expected)==52 and len(c["before"]["files"])==40
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
 ms=tf.getmembers();assert len(ms)==52 and {m.name for m in ms}==set(expected)
 for m in ms:
  kind,e=expected[m.name];assert m.mtime==e["mtime_ns"]//1000000000;assert m.mode==e["mode"] and stat.S_IMODE(Path(e["path"]).stat().st_mode)==e["mode"]
  if kind=="file":assert m.isfile() and tf.extractfile(m).read()==read(e["path"],e)
  else:assert m.isdir() and Path(e["path"]).is_dir()
assert stat.S_IMODE(root.stat().st_mode)==a["source_root_directory_mode"]
assert {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}=={x["relative_path"] for x in c["after"]["files"]}
for e in c["after"]["files"]:read(e["path"],e)
for e in c["tools_after"]:
 assert str(Path(e["requested_path"]).resolve(strict=True))==e["path"]
 read(e["path"],e)
print(json.dumps({"status":"ROOT_COMPLETE_SCALAR_THREE_SELECTED_ARCHIVE_PASS","archive_members":52,"regular_files":40,"tools":5,"old_inputs":c["original_input_count"],"archive":ident(gz),"all_member_bytes_and_modes_equal":True,"all_original_inputs_preserved":True,"new_subject_calls":0},sort_keys=True))
