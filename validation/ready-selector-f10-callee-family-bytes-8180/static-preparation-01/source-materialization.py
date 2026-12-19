import os, stat, hashlib, json
from pathlib import Path
root=Path("/tmp/heptakernel-8180-f10-family-bytes-preparation-l-01")
target=Path("/tmp/heptakernel-8180-f10-callee-family-bytes-l-01")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(path,pin):
 st=path.lstat()
 assert stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_nlink==1
 os.chmod(path,0o600)
 before=path.stat()
 b=path.read_bytes()
 after=path.stat()
 assert all(getattr(before,k)==getattr(after,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
 assert ident(b)==pin
 return b,{"path":str(path),**ident(b),"mode":"0600"}
os.umask(0o077)
assert root.is_dir() and not root.is_symlink()
os.chmod(root,0o700)
for d in [root/"stage",root/"stage/fixed",root/"stage/archive"]:
 assert d.is_dir() and not d.is_symlink()
 os.chmod(d,0o700)
praw,prec=read(root/"preparation-plan.json",{"bytes":31427,"sha256":"790030a553b5f96353126d74d1d062d30858dd5fb8c676f7b3ea802b7cb998a3","git_blob":"6f0f1e87f2fb54cf4c947f8a8c137aa1280fd5ca"})
plan=json.loads(praw)
_,srec=read(root/"prepare-source-data.py",{"bytes":24945,"sha256":"a2d3ae75e81fb71cfc84e64393f08cf04150ecda3673fe6dd064348639855cb2","git_blob":"220c5fd6cc3f78b1083ae68a100a64d10fd9f8b3"})
records=[prec,srec]
for item in plan["staged_files"]:
 _,r=read(root/item["relative_path"],item["identity"]);records.append(r)
assert len(records)==43
hosts=[]
for host in plan["hosts"]:
 p=Path(host["path"]).resolve(strict=True);st=p.stat();b=p.read_bytes();aft=p.stat()
 assert stat.S_ISREG(st.st_mode)
 assert all(getattr(st,k)==getattr(aft,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
 assert ident(b)==host["identity"],host["role"]
 hosts.append({"role":host["role"],"path":host["path"],"resolved_path":str(p),**ident(b)})
fresh=[target]+[root/x for x in ("preparation-begin.json","preparation-result.json","preparation-first-failure.json","preparation-01.stdout","preparation-01.stderr")]
assert all(not os.path.lexists(p) for p in fresh)
out={"schema":"heptakernel.f10-family-static-transport-materialization.v1","status":"ALL_FIXED_BYTES_PRIVATE_AND_FRESH","private_source_files":records,"fixed_hosts":hosts,"fresh_paths":[str(p) for p in fresh],"checker_AST_calls":0,"checker_calls":0,"archive_member_calls":0}
raw=(json.dumps(out,indent=2,sort_keys=True)+"\n").encode()
dest=root/"materialization-result.json"
fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
assert dest.read_bytes()==raw
print(json.dumps({"report":ident(raw),"private_source_files":43,"hosts":4,"fresh":True,"AST_calls":0,"checker_calls":0},sort_keys=True))
