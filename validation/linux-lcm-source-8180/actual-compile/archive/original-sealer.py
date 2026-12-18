from pathlib import Path
import base64,gzip,hashlib,io,json,os,stat,tarfile
TASK=Path("/tmp/heptakernel-bitmap-and-andnot-words-8180-01")
QUAL=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored")
SEAL=Path("/tmp/heptakernel-bitmap-and-andnot-words-8180-seal-01")
PYTHON=Path("/usr/bin/python3.13")
CAP=128*1024*1024
MAX=64*1024*1024
def need(ok,message):
 if not ok: raise ValueError(message)
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p):
 s=p.lstat();need(stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_nlink==1 and s.st_size<=MAX,"ordinary bounded input")
 b=p.read_bytes();t=p.lstat()
 need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),"changed input")
 return b,{"path":str(p),"mode":stat.S_IMODE(s.st_mode),**identity(b)}
def inventory(root):
 need(root.resolve(strict=True)==root and not root.is_symlink(),"canonical root")
 out={}
 for p in sorted(root.rglob("*")):
  s=p.lstat();need(not p.is_symlink(),"no symbolic entry")
  if stat.S_ISREG(s.st_mode):out[p.relative_to(root).as_posix()]=read(p)[1]
  else:need(stat.S_ISDIR(s.st_mode),"no special file")
 return out
def write(p,b):
 need(len(b)<=MAX,"file cap")
 with p.open("xb") as f:f.write(b)
 p.chmod(0o600);need(read(p)[0]==b,"saved whole bytes")
 return read(p)[1]
def main():
 os.umask(0o077)
 need(set(inventory(SEAL))=={"seal_saved_compile.py"},"new seal directory")
 original_task=inventory(TASK);original_qual=inventory(QUAL)
 need(len(original_task)==43 and len(original_qual)==49,"complete original inventory counts")
 original_python,pyrow=read(PYTHON)
 pre=json.loads(read(TASK/"preflight-report.json")[0])
 for name,row in pre["task_inventory_before_receipt"].items():
  need({k:original_task[name][k] for k in ("mode","bytes","sha256","git_blob")}=={k:row[k] for k in ("mode","bytes","sha256","git_blob")},"preflight original unchanged")
 need(original_qual=={name:{k:row[k] for k in ("path","mode","bytes","sha256","git_blob")} for name,row in pre["qualification_inventory"].items()},"whole49 original qualification unchanged")
 report_raw=read(TASK/"compile-01/report.json")[0];report=json.loads(report_raw)
 need(report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2,"original compile status")
 result=read(TASK/"compile-01/bitmap-and-inplace-words.o")[0]
 need(identity(result)==report["object"],"original complete object")
 for number,command in enumerate(report["commands"],1):
  out=read(TASK/("compile-01/compile-"+str(number)+".stdout"))[0];err=read(TASK/("compile-01/compile-"+str(number)+".stderr"))[0]
  need(command["exit_code"]==0 and out==result and err==b"" and identity(out)==command["stdout"] and identity(err)==command["stderr"],"both original compiler streams")
 members=[]
 for prefix,root,rows in (("task",TASK,original_task),("qualification",QUAL,original_qual)):
  for relative,row in rows.items():members.append({"name":prefix+"/"+relative,"source_path":str(root/relative),"mode":row["mode"],**{k:row[k] for k in ("bytes","sha256","git_blob")}})
 members.append({"name":"tools/python3.13","source_path":str(PYTHON),"mode":pyrow["mode"],**identity(original_python)})
 need(len(members)==93 and len({x["name"] for x in members})==93,"93 complete members")
 physical_before=sum(x["bytes"] for x in original_task.values())+sum(x["bytes"] for x in original_qual.values())+pyrow["bytes"]+sum(x["bytes"] for x in inventory(SEAL).values())
 need(physical_before+60*1024*1024<CAP,"conservative packaging allowance")
 stream=io.BytesIO()
 with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as tar:
  for member in members:
   raw,row=read(Path(member["source_path"]))
   need(identity(raw)=={k:member[k] for k in ("bytes","sha256","git_blob")} and row["mode"]==member["mode"],"member reread")
   entry=tarfile.TarInfo(member["name"]);entry.size=len(raw);entry.mode=member["mode"];entry.uid=entry.gid=0;entry.uname=entry.gname="";entry.mtime=0
   tar.addfile(entry,io.BytesIO(raw))
 tar_raw=stream.getvalue();need(len(tar_raw)<=MAX,"TAR cap")
 packed=io.BytesIO()
 with gzip.GzipFile(fileobj=packed,mode="wb",mtime=0,filename="") as f:f.write(tar_raw)
 archive=packed.getvalue()
 decoded=gzip.decompress(archive);need(decoded==tar_raw,"whole gzip CRC and original TAR bytes")
 with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as tar:
  entries=tar.getmembers();need(len(entries)==93,"complete TAR member count")
  for entry,expected in zip(entries,members):
   need(entry.isfile() and entry.name==expected["name"] and entry.mode==expected["mode"] and entry.uid==entry.gid==entry.mtime==0 and entry.uname==entry.gname=="","complete member header")
   raw=tar.extractfile(entry).read();need(identity(raw)=={k:expected[k] for k in ("bytes","sha256","git_blob")},"complete recovered member bytes")
 b64=base64.b64encode(archive)+b"\n"
 need(base64.b64decode(b64,validate=False)==archive,"base64 whole inverse")
 need(physical_before+len(archive)+len(b64)+len(tar_raw)+1024*1024<CAP,"entire physical plus inflated TAR and receipt reserve")
 archive_row=write(SEAL/"originals.tar.gz",archive);b64_row=write(SEAL/"originals.tar.gz.b64",b64)
 need(read(SEAL/"originals.tar.gz")[0]==base64.b64decode(read(SEAL/"originals.tar.gz.b64")[0]),"durable transport complete readback")
 need(inventory(TASK)==original_task and inventory(QUAL)==original_qual and read(PYTHON)[0]==original_python,"all raw inputs unchanged")
 seal_before=inventory(SEAL)
 custody={"schema":"heptakernel.bitmap-and-double-compile-complete-custody.v1","status":"COMPLETE_ORIGINAL_BYTES_PRESERVED",
  "archive":archive_row,"base64_transport":b64_row,"inflated_tar":identity(tar_raw),"member_count":93,"member_payload_bytes":sum(x["bytes"] for x in members),"members":members,
  "task_root":str(TASK),"qualification_root":str(QUAL),"seal_root":str(SEAL),"task_inventory":original_task,"qualification_inventory":original_qual,
  "original_python":pyrow,"report":identity(report_raw),"object":identity(result),"original_execution":identity(read(TASK/"original-compile-execution.json")[0]),
  "two_whole_stdout_equal":True,"two_stderr_empty":True,"original_input_bytes_and_modes_unchanged":True,"all_gzip_crc_tar_headers_and_member_bytes_checked":True,
  "budget":{"maximum_total_bytes":CAP,"maximum_member_bytes":MAX,"charged_roots":[str(TASK),str(QUAL),str(SEAL)],"external_charged_files":[str(PYTHON)],
   "physical_before_custody":sum(x["bytes"] for x in original_task.values())+sum(x["bytes"] for x in original_qual.values())+pyrow["bytes"]+sum(x["bytes"] for x in seal_before.values()),
   "inflated_TAR_also_charged":len(tar_raw),"custody_reserve_bytes":1024*1024},
  "actual_original_compiler_calls":2,"new_compiler_calls_in_this_data_sealer":0,"GCC_calls":0,"native_calls":0,"guest_calls":0,
  "scope":"Only the original direct-child timeout/kill/wait behavior is evidenced. No nested-process, total-wall, kernel or dynamic-host proof is added."}
 custody_raw=(json.dumps(custody,indent=2,sort_keys=True)+"\n").encode();need(len(custody_raw)<=1024*1024,"custody reserve")
 custody_row=write(SEAL/"custody.json",custody_raw)
 final_physical=custody["budget"]["physical_before_custody"]+len(custody_raw)
 need(final_physical+len(tar_raw)<=CAP,"final full physical and TAR charge")
 print(json.dumps({"status":custody["status"],"archive":archive_row,"base64":b64_row,"custody":custody_row,"members":93,"physical_bytes":final_physical,"including_inflated_tar_bytes":final_physical+len(tar_raw),"new_compiler_calls":0},sort_keys=True))
if __name__=="__main__":main()
