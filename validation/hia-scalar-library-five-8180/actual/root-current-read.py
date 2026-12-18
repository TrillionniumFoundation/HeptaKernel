from pathlib import Path
import hashlib,json,os,stat
ROOT=Path("/tmp/heptakernel-hia-scalar-five-8180-01")
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path):
 s=path.lstat();assert stat.S_ISREG(s.st_mode) and not path.is_symlink()
 raw=path.read_bytes();a=path.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mode,a.st_mtime_ns,a.st_ctime_ns)
 return raw,ident(raw),stat.S_IMODE(s.st_mode),(s.st_dev,s.st_ino),s.st_blocks*512
raw,pin,mode,inode,allocated=read(ROOT/"preflight.json")
assert pin=={"bytes":35948,"sha256":"ebb730d88cb9c2bde241ef51e6807eafd6efa1dd43c04d8841acfa14ebabfd35","git_blob":"423dd1a6eebd58553ae1520fa1cf61259fe3e266"}
p=json.loads(raw);assert p["status"]=="PASS"
physical={inode:allocated}
for row in p["task_files"]+p["qualification_files"]+p["external_tools"]+[p["qualification_recovery_receipt"]]:
 path=Path(row["path"]);_,x,m,i,a=read(path)
 assert all(x[k]==row[k] for k in x) and m==row["mode"],str(path)
 assert i==(row["device"],row["inode"]),str(path)
 physical[i]=a
 if "requested_path" in row:assert str(Path(row["requested_path"]).resolve(strict=True))==str(path)
wanted={x["path"] for x in p["task_files"]}|{str(ROOT/"preflight.json")}
current=set()
for path in ROOT.rglob("*"):
 assert not path.is_symlink()
 if path.is_dir():continue
 assert path.is_file();current.add(str(path))
assert current==wanted and len(p["task_files"])==25 and len(p["qualification_files"])==49 and len(p["external_tools"])==5
for path in p["fresh_outputs"]:assert not Path(path).exists() and not Path(path).is_symlink()
rqraw,rqpin,_,_,_=read(ROOT/"exact-request.json")
assert rqpin["git_blob"]=="54366a0342770a03502a17841dc364a29fa9b36c"
assert read(ROOT/"fixture_once.py")[1]["git_blob"]=="22587a4a1854376bac69c229fe5ddba6195ddbd6"
assert read(ROOT/"repo/tools/build_hia_libraries.py")[1]["git_blob"]=="9409ff448da41343935c761ab458cefb1dce706a"
budget=sum(physical.values())+90*1024*1024
assert budget<=128*1024*1024
fs=os.statvfs(ROOT);available=fs.f_bavail*fs.f_frsize;assert available>=138*1024*1024
print(json.dumps({"schema":"heptakernel.root-scalar-five-current-read.v1","status":"PASS","preflight":pin,"request":rqpin,"task_original_files":25,"preflight_receipt_checked":True,"qualification_files":49,"tools":5,"all_complete_bytes_modes_and_inode_identities_checked":True,"task_inventory_exact":True,"both_outputs_fresh":True,"current_allocated_bytes":sum(physical.values()),"total_with_reserve":budget,"maximum":128*1024*1024,"available":available,"subject_invocations":0},sort_keys=True))
