import sys,os,json,hashlib,stat,resource,tty
from pathlib import Path,PurePosixPath
resource.setrlimit(resource.RLIMIT_CPU,(30,30))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
if sys.stdin.isatty(): tty.setraw(sys.stdin.fileno())
print("READY_FIXED_DATA_STAGE",flush=True)
raw=sys.stdin.buffer.read(194322)
assert len(raw)==194322 and hashlib.sha256(raw).hexdigest()=="95eef0e3a197603dbfbc9c0c9867a4a47ed12ab0b15dfa4a5f86cfeca0878b04"
p=json.loads(raw);root=Path(p["root"])
assert str(root)=="/tmp/heptakernel-bit-scan-8180-01"
assert not root.exists() and not root.is_symlink()
assert p["schema"]=="heptakernel.fixed-source-materialization.v1" and len(p["files"])==28
def identity(x):
 return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(x)).encode()+bytes([0])+x).hexdigest()}
prepared=[]
for e in p["files"]:
 rel=PurePosixPath(e["path"]);data=e["text"].encode()
 assert not rel.is_absolute() and rel.as_posix()==e["path"] and all(x not in (".","..") for x in rel.parts)
 assert identity(data)==e["id"] and e["mode"]==384
 prepared.append((rel,data,e))
assert len({str(x[0]) for x in prepared})==28 and sum(len(x[1]) for x in prepared)==175677
assert all(str(x[0]).startswith("source/") for x in prepared[:16])
assert str(prepared[16][0])=="source-materialization.json"
os.umask(0o077);root.mkdir(mode=0o700)
for rel,data,e in prepared:
 target=root/rel;target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with target.open("xb") as f:f.write(data)
 target.chmod(0o600)
 before=target.stat()
 assert target.read_bytes()==data and stat.S_IMODE(before.st_mode)==384
assert {x.relative_to(root).as_posix() for x in root.rglob("*") if x.is_file()}=={str(x[0]) for x in prepared}
for rel,data,e in prepared:
 target=root/rel;s=target.lstat()
 assert stat.S_ISREG(s.st_mode) and not target.is_symlink() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==384
 assert target.read_bytes()==data
receipt=root/"source-materialization.json"
assert not (root/"compile-01").exists()
print(json.dumps({"status":"NEW_FIXED_DATA_COPIES_FULL_BYTES_VERIFIED","root":str(root),"files":28,"bytes":175677,"source_materialization_receipt":identity(receipt.read_bytes()),"payload":identity(raw),"compiler_calls":0,"GCC_calls":0,"native_entries":0,"guest_entries":0},sort_keys=True),flush=True)
