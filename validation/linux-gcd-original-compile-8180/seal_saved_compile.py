from pathlib import Path
import base64,gzip,hashlib,io,json,os,stat,tarfile
TASK=Path("/tmp/heptakernel-gcd-8180-01")
QUAL=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored")
SEAL=Path("/tmp/heptakernel-gcd-seal-8180-01")
PYTHON=Path("/usr/bin/python3.13")
FRAME=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01/checkout/validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-frame.py")
CAP=128*1024*1024
MAX=64*1024*1024
PINS=json.loads(r'''{"report":{"bytes":2275,"sha256":"cb0db70f7702c643290b56a6775f568fca70bf9ef5ac6519390c857da07e0f88","git_blob":"e929292384e22c01d9e41eca0fa34d48dd236661"},"execution":{"bytes":3113,"sha256":"11cc52b6df6eb86264c8e149b2b04150f55f7741417e5c04e2cd3958c3bcfa40","git_blob":"9cc7111e30bdcfd20c700aa46c27eb17c2b0d942"},"preflight":{"bytes":74598,"sha256":"93623d9093ba85a05daf73acaa9416b51f6b889dcfe0612967c189b64af96876","git_blob":"f86d7c5658b1d78e61aea846984a23b4cd9c1f40"},"prior_custody":{"bytes":77694,"sha256":"62add0ad12dad0d7c484b7577fdea2bd0fbdf77f62c8bf8765e7214efe651661","git_blob":"5d26df615007ac91436de7c1208fc93e8a2b71a6"},"prior_transport":{"bytes":6181,"sha256":"dac183428632ded52242532a64be3906b6de34f67ce686ffab08ba7836f61f1d","git_blob":"441b834fbd2160fb67739564d2ed1bb9de8c97d9"},"object_review":{"bytes":10526,"sha256":"fae9d1147ed7e45b7e99424173414c096d4a31a42f74c385b8f2c9e3bb9afc22","git_blob":"e84978d5a05ab3043572517131310b57e82c8f31"},"frame":{"bytes":24027,"git_blob":"9db079c9cea596c818119c425f3d9ce5ee15a585","sha256":"fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5"}}''')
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

def row_id(row):
 return {k:row[k] for k in ("bytes","sha256","git_blob")}
def same_mode_id(a,b):
 return all(a[k]==b[k] for k in ("mode","bytes","sha256","git_blob"))
def main():
 os.umask(0o077)
 need(set(inventory(SEAL))=={"seal_saved_compile.py"},"fresh data sealing root")
 task=inventory(TASK);qual=inventory(QUAL);pyraw,pyrow=read(PYTHON)
 need(len(task)==35 and len(qual)==49,"complete observed original task/qualification")
 pre_raw=read(TASK/"gcd-compile-preflight.json")[0];need(identity(pre_raw)==PINS["preflight"],"original preflight bytes")
 pre=json.loads(pre_raw);need(pre["status"]=="READONLY_PREFLIGHT_PASS_SUBJECT_NOT_STARTED","original preflight")
 for name,row in pre["task_inventory_before_receipt"].items():need(name in task and same_mode_id(task[name],row),"all original staged inputs unchanged")
 need(set(qual)==set(pre["qualification_inventory"]),"complete49 qualification names")
 for name,row in qual.items():need(same_mode_id(row,pre["qualification_inventory"][name]),"full49 original qualification bytes/modes")
 need(row_id(pyrow)==row_id(pre["python"]),"original interpreter")
 report_raw=read(TASK/"compile-01/report.json")[0];need(identity(report_raw)==PINS["report"],"original full report")
 report=json.loads(report_raw)
 need(report["schema"]=="heptakernel.gcd-double-compile.v1" and report["status"]=="DOUBLE_COMPILE_IDENTICAL" and len(report["commands"])==2,"original two compiler success")
 terminal_raw=read(TASK/"original-compile-execution.json")[0];need(identity(terminal_raw)==PINS["execution"],"complete original execution")
 terminal=json.loads(terminal_raw)
 need(terminal["original_tool_result"]["exit_code"]==0 and json.loads(terminal["original_tool_result"]["output"])==report,"actual terminal and complete report")
 need(terminal["new_HIA_compiler_calls"]==2 and terminal["new_GCC_calls"]==terminal["new_native_calls"]==terminal["new_guest_entries"]==0 and terminal["replayed_calls"]==0,"exact unique two calls")
 result=read(TASK/"compile-01/gcd.o")[0];need(identity(result)==report["object"],"complete original object")
 need(row_id(task["source/src/linux_gcd.hepta.in"])==report["source"],"original compiled source")
 need(row_id(task["compile-01/compiler"])==report["compiler"]==row_id(qual["ordinary/compiler"]),"whole original and copied compiler")
 for number,command in enumerate(report["commands"],1):
  stdout=read(TASK/("compile-01/compile-"+str(number)+".stdout"))[0]
  stderr=read(TASK/("compile-01/compile-"+str(number)+".stderr"))[0]
  need(command["exit_code"]==0 and stdout==result and not stderr,"two exact original streams")
  need(identity(stdout)==command["stdout"] and identity(stderr)==command["stderr"],"complete stream identities")
 need(report["full_source_and_compiler_unchanged"] is True,"original final input check")
 object_review_raw=read(TASK/"object-data-review.json")[0];need(identity(object_review_raw)==PINS["object_review"],"complete original canonical data review")
 object_review=json.loads(object_review_raw)
 need(object_review["status"]=="CANONICAL_ORIGINAL_OBJECT_AND_COMPLETE_INPUT_READBACK_PASS" and object_review["object"]==report["object"],"original canonical result")
 need(object_review["canonical_object"]["complete_canonical_layout_checked"] is True and object_review["canonical_object"]["complete_metadata_checked"] is True,"canonical whole text/metadata gate")
 frame_raw,frame_row=read(FRAME);need(identity(frame_raw)==PINS["frame"]==object_review["frame_helper"],"full original byte helper")
 members=[{"name":"task/"+name,"source_path":row["path"],"mode":row["mode"],**row_id(row)} for name,row in task.items()]
 methodraw,methodrow=read(SEAL/"seal_saved_compile.py")
 members.append({"name":"sealing/seal_saved_compile.py","source_path":methodrow["path"],"mode":methodrow["mode"],**row_id(methodrow)})
 members.append({"name":"helpers/original-frame.py","source_path":frame_row["path"],"mode":frame_row["mode"],**row_id(frame_row)})
 need(len(members)==37 and len({m["name"] for m in members})==37,"37 original new-component members")
 physical=sum(x["bytes"] for x in task.values())+sum(x["bytes"] for x in qual.values())+pyrow["bytes"]+frame_row["bytes"]+sum(x["bytes"] for x in inventory(SEAL).values())
 need(physical+16*1024*1024<=CAP,"bounded packaging allowance")
 stream=io.BytesIO()
 with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as tar:
  for member in members:
   data,row=read(Path(member["source_path"]));need(same_mode_id(row,member),"complete stable member")
   entry=tarfile.TarInfo(member["name"]);entry.size=len(data);entry.mode=member["mode"];entry.uid=entry.gid=0;entry.uname=entry.gname="";entry.mtime=0
   tar.addfile(entry,io.BytesIO(data))
 tar_raw=stream.getvalue();need(len(tar_raw)<=MAX,"TAR cap")
 compressed=io.BytesIO()
 with gzip.GzipFile(fileobj=compressed,mode="wb",mtime=0,filename="") as f:f.write(tar_raw)
 archive=compressed.getvalue();decoded=gzip.decompress(archive);need(decoded==tar_raw,"full gzip CRC/TAR inverse")
 with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as tar:
  entries=tar.getmembers();need(len(entries)==37,"exact37 entries")
  for entry,member in zip(entries,members):
   need(entry.isfile() and entry.name==member["name"] and entry.mode==member["mode"] and entry.uid==entry.gid==entry.mtime==0 and entry.uname==entry.gname=="","full original header")
   need(identity(tar.extractfile(entry).read())==row_id(member),"whole original recovered member")
 b64=base64.b64encode(archive)+b"\n"
 need(base64.b64decode(b64)==archive,"canonical B64 whole inverse")
 need(physical+len(archive)+len(b64)+len(tar_raw)+1024*1024<=CAP,"whole physical plus both transports/TAR/receipt")
 arow=write(SEAL/"originals.tar.gz",archive);brow=write(SEAL/"originals.tar.gz.b64",b64)
 need(read(SEAL/"originals.tar.gz")[0]==base64.b64decode(read(SEAL/"originals.tar.gz.b64")[0]),"complete durable transport readback")
 need(inventory(TASK)==task and inventory(QUAL)==qual and read(PYTHON)[0]==pyraw and read(FRAME)[0]==frame_raw,"all original input/output bytes and modes unchanged")
 seal=inventory(SEAL)
 custody={"schema":"heptakernel.gcd-original-double-compile-complete-custody.v1","status":"COMPLETE_ORIGINAL_DOUBLE_COMPILE_BYTES_PRESERVED",
  "archive":arow,"base64_transport":brow,"inflated_tar":identity(tar_raw),"members":members,"member_count":37,"member_payload_bytes":sum(m["bytes"] for m in members),
  "task_root":str(TASK),"qualification_root":str(QUAL),"seal_root":str(SEAL),"task_inventory":task,"qualification_inventory":qual,"python":pyrow,"frame_helper":frame_row,"canonical_object_review":identity(object_review_raw),
  "prior_full_qualification_custody":PINS["prior_custody"],"prior_full_qualification_transport":PINS["prior_transport"],"prior49_qualification_and_python_not_duplicated":True,
  "original_report":identity(report_raw),"original_terminal":identity(terminal_raw),"original_preflight":identity(pre_raw),"object":identity(result),
  "complete_gzip_crc_tar_headers_all_member_bytes_modes_and_B64_inverse_checked":True,"all_original_inputs_and_outputs_preserved":True,
  "budget":{"maximum_bytes":CAP,"maximum_file_bytes":MAX,"maximum_members":96,"charged_roots":[str(TASK),str(QUAL),str(SEAL)],"external_charged_files":[str(PYTHON),str(FRAME)],
   "physical_before_custody":sum(x["bytes"] for x in task.values())+sum(x["bytes"] for x in qual.values())+pyrow["bytes"]+frame_row["bytes"]+sum(x["bytes"] for x in seal.values()),
   "inflated_TAR_also_charged":len(tar_raw),"receipt_reserve_bytes":1024*1024,"scope":"Complete recorded inventory plus admission allowance; not a realtime filesystem quota or dynamic host closure."},
  "actual_original_HIA_compiler_calls":2,"new_subject_calls_in_this_data_sealer":0,"GCC_calls":0,"native_calls":0,"guest_calls":0,
  "scope":"Original direct-child compiler timeout/kill/wait only. No enclosing total-wall, nested child, linked native or guest proof is added."}
 craw=(json.dumps(custody,indent=2,sort_keys=True)+"\n").encode();need(len(craw)<=1024*1024,"receipt allowance")
 crow=write(SEAL/"custody.json",craw)
 total=custody["budget"]["physical_before_custody"]+len(craw)
 need(total+len(tar_raw)<=CAP,"final full physical and TAR budget")
 print(json.dumps({"status":custody["status"],"archive":arow,"base64":brow,"custody":crow,"members":37,"physical_files":len(task)+len(qual)+len(inventory(SEAL))+2,
  "physical_bytes":total,"with_inflated_tar_bytes":total+len(tar_raw),"new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
