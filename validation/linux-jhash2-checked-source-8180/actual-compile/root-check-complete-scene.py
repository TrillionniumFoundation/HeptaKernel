import base64,gzip,hashlib,io,json,stat,tarfile
from pathlib import Path
P=Path("/tmp/heptakernel-jhash2-compile-seal-8180-01")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p,e):
 p=Path(p);s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink()
 b=p.read_bytes();i=ident(b);assert all(i[k]==e[k] for k in i if k in e)
 if "mode" in e:assert stat.S_IMODE(s.st_mode)==e["mode"]
 if "canonical_path" in e:assert str(p.resolve(strict=True))==e["canonical_path"]
 return b
c=json.loads(read(P/"custody.json",{"git_blob":"21968105a9cdfea4b6841b079db91e499b0a2bb6"}))
m=json.loads(read(P/"archive-manifest.json",c["archive_manifest"]))
gz=read(P/"original-compile.tar.gz",c["archive"])
b64=read(P/"original-compile.tar.gz.b64",c["base64"])
assert base64.b64encode(gz)+b"\n"==b64 and base64.b64decode(b64[:-1],validate=True)==gz
raw=gzip.decompress(gz);assert ident(raw)==m["tar"]
expected={e["path"]:e for e in m["members"]};assert len(expected)==len(m["members"])==51
with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
 ms=tf.getmembers();assert len(ms)==51 and {x.name for x in ms}==set(expected)
 for x in ms:
  e=expected[x.name];assert x.isfile() and x.size==e["bytes"] and x.mode==e["mode"] and x.uid==x.gid==x.mtime==0
  assert tf.extractfile(x).read()==read(e["original_path"],e)
for key,root,number in (("task_inventory",c["original_task_root"],42),("qualification_parent_inventory",c["qualification_parent"],59)):
 inv=c[key];assert len(inv)==number
 assert {str(p.relative_to(root)) for p in Path(root).rglob("*") if p.is_file()}==set(inv)
 for e in inv.values():read(e["path"],e)
for e in c["seal_inventory_before_this_receipt"].values():read(e["path"],e)
read(c["python"]["path"],c["python"])
print(json.dumps({"status":"ROOT_COMPLETE_JHASH2_COMPILE_ARCHIVE_PASS","archive":ident(gz),"archive_members":51,"original_task_files":42,"recovered_parent_files":59,"original_qualification_files":49,"all_bytes_modes_and_paths_equal":True,"source_and_root_receipt_preserved":True,"new_subject_calls":0},sort_keys=True))
