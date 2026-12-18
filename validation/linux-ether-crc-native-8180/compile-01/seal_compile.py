from pathlib import Path
import base64,gzip,hashlib,io,json,os,stat,tarfile
R=Path(__file__).resolve().parent
E=R/"compile-evidence"
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p):
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and not p.is_symlink()
 b=p.read_bytes();z=p.lstat()
 assert all(getattr(a,k)==getattr(z,k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns"))
 return b,z
def write(p,b):
 with p.open("xb") as f:f.write(b)
 p.chmod(0o600);assert p.read_bytes()==b
assert not E.exists() and not E.is_symlink() and not(R/"native-01").exists()
pre=json.loads(read(R/"preflight.json")[0]);preserved=[]
for old in pre["files"]+pre["tools"]:
 b,s=read(Path(old["path"]));now={"path":old["path"],**ident(b),"mode":format(stat.S_IMODE(s.st_mode),"04o"),"device":str(s.st_dev),"inode":str(s.st_ino),"allocated_bytes":s.st_blocks*512}
 assert all(now[k]==old[k] for k in ("bytes","sha256","git_blob","mode"))
 preserved.append(now)
report=json.loads(read(R/"compile-01/report.json")[0]);obj=read(R/"compile-01/ether-crc.o")[0]
assert report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2 and ident(obj)==report["object"]
for i,c in enumerate(report["commands"],1):
 a=read(R/("compile-01/compile-"+str(i)+".stdout"))[0];b=read(R/("compile-01/compile-"+str(i)+".stderr"))[0]
 assert a==obj and b==b"" and c["exit_code"]==0 and ident(a)==c["stdout"] and ident(b)==c["stderr"]
assert ident(read(R/"compile-01/compiler")[0])==report["compiler"]
assert read(R/"compile-01/ether-crc.o.base64")[0]==base64.b64encode(obj)+b"\n"
terminal=json.loads(read(R/"compile-exec-terminal.json")[0])
assert terminal==json.loads(read(R/"compile-exec-initial.json")[0]) and terminal["exit_code"]==0 and "session_id" not in terminal
assert read(R/"compile-exec-output.txt")[0].decode()==terminal["output"] and json.loads(terminal["output"])==report
originals=[]
for p in sorted(R.rglob("*")):
 assert not p.is_symlink()
 if p.is_file():
  b,s=read(p);originals.append((p.relative_to(R).as_posix(),b,s))
physical={(s.st_dev,s.st_ino):(len(b),s.st_blocks*512) for _,b,s in originals}
for old in pre["tools"]:
 b,s=read(Path(old["path"]));physical[(s.st_dev,s.st_ino)]=(len(b),s.st_blocks*512)
logical=sum(x[0] for x in physical.values());allocated=sum(x[1] for x in physical.values())
reserve=48*1024**2;allowance=65536;cap=128*1024**2
assert max(logical,allocated)+reserve+allowance<cap
fs=os.statvfs(R);available=fs.f_bavail*fs.f_frsize;assert available>reserve+allowance
def entries(rows):
 return [{"path":n,"mode":format(stat.S_IMODE(s.st_mode),"04o"),**ident(b)} for n,b,s in rows]
budget={"unique_physical_files_before_custody_and_evidence":len(physical),"logical_bytes":logical,"allocated_bytes":allocated,"reserve_bytes":reserve,"receipt_allowance_bytes":allowance,"logical_plus_reserve":logical+reserve+allowance,"allocated_plus_reserve":allocated+reserve+allowance,"cap_bytes":cap,"task_filesystem_available_bytes":available}
custody={"schema":"heptakernel.ether-crc-post-compile-custody.v1","status":"ALL_INPUTS_TOOLS_AND_STREAMS_VERIFIED","preserved_preflight_files":31,"preserved_preflight_tools":3,"preserved":preserved,"all_current_task_files":entries(originals),"physical_budget":budget,"actual_terminal":terminal["chunk_id"],"terminal_exit_code":0,"actual_compiler_calls":2,"actual_GCC_builds":0,"actual_native_runs":0,"actual_guest_entries":0,"full_linux_acceptance":"HOLD"}
custodyraw=(json.dumps(custody,indent=2)+"\n").encode();write(R/"post-compile-custody.json",custodyraw)
originals.append(("post-compile-custody.json",custodyraw,(R/"post-compile-custody.json").lstat()));originals.sort(key=lambda x:x[0])
E.mkdir(mode=0o700);mem=io.BytesIO()
with tarfile.open(fileobj=mem,mode="w",format=tarfile.USTAR_FORMAT) as a:
 for n,b,s in originals:
  t=tarfile.TarInfo(n);t.size=len(b);t.mode=stat.S_IMODE(s.st_mode);t.mtime=0;a.addfile(t,io.BytesIO(b))
gz=gzip.compress(mem.getvalue(),compresslevel=9,mtime=0);encoded=base64.b64encode(gz)+b"\n"
write(E/"originals.tar.gz",gz);write(E/"originals.tar.gz.base64",encoded)
with tarfile.open(fileobj=io.BytesIO(gzip.decompress(gz)),mode="r:") as a:
 members=a.getmembers();assert [m.name for m in members]==[n for n,b,s in originals]
 for m,(n,b,s) in zip(members,originals):
  assert m.isfile() and m.mode==stat.S_IMODE(s.st_mode) and a.extractfile(m).read()==b
  now,st=read(R/n);assert now==b and stat.S_IMODE(st.st_mode)==m.mode
manifest={"schema":"heptakernel.ether-crc-double-compile-originals.v1","status":"FULL_ORIGINALS_SAVED_AND_BYTE_VERIFIED","member_count":len(originals),"member_bytes":sum(len(b) for n,b,s in originals),"members":entries(originals),"archive":ident(gz),"archive_base64":ident(encoded),"all_member_bytes_and_modes_verified":True,"actual_compiler_calls":2,"actual_GCC_builds":0,"actual_native_runs":0,"actual_guest_entries":0,"scope":"All original task files through pure-data custody, including untouched copies of both provider objects. No provider or fixture execution."}
mraw=(json.dumps(manifest,indent=2)+"\n").encode();write(E/"manifest.json",mraw)
print(json.dumps({"status":manifest["status"],"members":len(originals),"member_bytes":manifest["member_bytes"],"manifest":ident(mraw),"archive":ident(gz),"archive_base64":ident(encoded),"custody":ident(custodyraw),"physical_budget":budget},sort_keys=True))
