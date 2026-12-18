import sys,os,json,hashlib,stat,resource,tty
from pathlib import Path,PurePosixPath
resource.setrlimit(resource.RLIMIT_CPU,(30,30))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
if sys.stdin.isatty(): tty.setraw(sys.stdin.fileno())
print("READY_FIXED_DATA_RESTORE",flush=True)
raw=sys.stdin.buffer.read(4979786)
assert len(raw)==4979786 and hashlib.sha256(raw).hexdigest()=="d102ab3b307cea7edebb87a5875fcef171aafb1cba4413d6bf7f3be2c0b26240"
p=json.loads(raw);root=Path(p["root"])
assert str(root)=="/tmp/heptakernel-mul-add-div-generic-8180-01"
assert not root.exists() and not root.is_symlink()
assert p["schema"]=="heptakernel.fixed-source-restoration.v1" and len(p["files"])==33
def identity(x):
 return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(x)).encode()+bytes([0])+x).hexdigest()}
prepared=[]
for e in p["files"]:
 rel=PurePosixPath(e["path"]);data=e["text"].encode()
 assert not rel.is_absolute() and rel.as_posix()==e["path"] and all(x not in (".","..") for x in rel.parts)
 assert identity(data)==e["id"] and e["mode"]==384
 prepared.append((rel,data,e))
assert len({str(x[0]) for x in prepared})==33 and sum(len(x[1]) for x in prepared)==4908764
os.umask(0o077);root.mkdir(mode=0o700)
rows=[]
for rel,data,e in prepared:
 target=root/rel;target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with target.open("xb") as f:f.write(data)
 target.chmod(0o600)
 before=target.stat()
 assert target.read_bytes()==data and stat.S_IMODE(before.st_mode)==384
 rows.append({"path":str(rel),**e["id"],"mode":384,"device":before.st_dev,"inode":before.st_ino})
receipt={"schema":"heptakernel.fixed-source-restoration-receipt.v1","status":"RESTORED_COPIES_FULL_BYTES_VERIFIED","root":str(root),"previous_scene":p["previous_scene"],"files":rows,"file_count":33,"file_bytes":4908764,"input_payload_sha256":"d102ab3b307cea7edebb87a5875fcef171aafb1cba4413d6bf7f3be2c0b26240","compiler_calls":0,"GCC_calls":0,"native_entries":0,"guest_entries":0}
receipt_path=Path("/tmp/heptakernel-generic-mul-add-div-restoration-8180-01.json")
with receipt_path.open("xb") as f:f.write((json.dumps(receipt,indent=2,sort_keys=True)+"\n").encode())
receipt_path.chmod(0o600)
print(json.dumps({"status":receipt["status"],"root":str(root),"files":33,"bytes":4908764,"receipt":identity(receipt_path.read_bytes()),"receipt_path":str(receipt_path),"candidate_calls":0}),flush=True)
