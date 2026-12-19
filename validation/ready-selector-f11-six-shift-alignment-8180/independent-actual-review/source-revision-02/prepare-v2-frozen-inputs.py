#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""One new data-copy and AST-only preparation; no reviewer import or invocation."""
import ast,hashlib,json,os,stat,sys,traceback
from pathlib import Path

BASE=Path("/tmp/heptakernel-8180-f11-six-shift-peer-l-01")
STAGE=Path("/tmp/heptakernel-8180-f11-six-shift-peer-l-01-v2-stage")
PAYLOAD=STAGE/"preparation-payload.json"
PAYLOAD_PIN={"bytes":105742,"sha256":"500a90d89b14c2b009ab04da2b1cb77db361e08c42621af919ac2ba3ad4c441a","git_blob":"4954862c68c4038767b29fea5dfcb9296402d9e8"}
REPORT=STAGE/"preparation-report.json"
FAILURE=STAGE/"preparation-failure.json"
MAX_FILE=4*1024*1024
def need(ok,why):
 if not ok:raise ValueError(why)
def trio(d):return {k:d[k] for k in ("bytes","sha256","git_blob")}
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def stable(s):
 return {"dev":str(s.st_dev),"ino":str(s.st_ino),"mode":str(s.st_mode),"nlink":str(s.st_nlink),"size":str(s.st_size),"mtime_ns":str(s.st_mtime_ns),"ctime_ns":str(s.st_ctime_ns)}
def parents(p):
 p=Path(p)
 for parent in [p.parent,*p.parent.parents]:
  s=parent.lstat();need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode),"no symlink ancestor")
def read(p,pin):
 p=Path(p);parents(p);a=p.lstat()
 need(stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o600 and a.st_nlink==1,"regular single-link0600")
 need(a.st_size==pin["bytes"] and 0<=a.st_size<=MAX_FILE,"exact bounded length")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  need(stable(os.fstat(fd))==stable(a),"open stable")
  chunks=[];n=0
  while n<=pin["bytes"]:
   c=os.read(fd,min(65536,pin["bytes"]+1-n))
   if not c:break
   chunks.append(c);n+=len(c)
  need(stable(os.fstat(fd))==stable(a),"fd stable")
 finally:os.close(fd)
 need(stable(p.lstat())==stable(a),"pathname stable")
 b=b"".join(chunks);need(identity(b)==trio(pin),"complete identity")
 return b,{"path":str(p),**identity(b),"stat":stable(a)}
def pairs(items):
 out={}
 for k,v in items:
  need(k not in out,"duplicate JSON key");out[k]=v
 return out
def write_new(p,b):
 parents(p);need(not os.path.lexists(p),"fresh file")
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  os.fchmod(fd,0o600);at=0
  while at<len(b):
   n=os.write(fd,b[at:]);need(n>0,"positive complete write");at+=n
  os.fsync(fd)
 finally:os.close(fd)
 result,receipt=read(p,identity(b));need(result==b,"whole copy readback")
 return receipt
def encode(o):return (json.dumps(o,sort_keys=True,indent=2)+"\n").encode("ascii")
def main():
 before={};after={};written=[]
 try:
  need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,"isolated data-only Python")
  for root in (BASE,STAGE):
   s=root.lstat();need(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode)==0o700,"private directory")
  need(not os.path.lexists(REPORT) and not os.path.lexists(FAILURE),"fresh preparation artifacts")
  raw,preceipt=read(PAYLOAD,PAYLOAD_PIN)
  p=json.loads(raw,object_pairs_hook=pairs)
  need(p["schema"]=="heptakernel.f11-six-shift-v2-preparation-payload.v1" and p["base"]==str(BASE),"fixed payload")
  need(len(p["entries"])==2 and len(p["existing_inputs"])==29 and len(p["unchanged_historical_files"])==5,"exact preparation sets")
  need(sum(x["bytes"] for x in p["existing_inputs"].values())==6382909,"unchanged input bytes")
  new_bytes={}
  for e in p["entries"]:
   name=e["relative_path"];need(name in ("review-six-shift-saved-data-v2.py","frozen-recipe-v2.json") and name not in new_bytes,"exact new filenames")
   b=e["content"].encode("ascii");need(identity(b)==trio(e),"whole new source/recipe in payload")
   need(not os.path.lexists(BASE/name),"new source/recipe absent");new_bytes[name]=b
  for path in p["fresh_paths"]:need(not os.path.lexists(path),"future output and stdio absent")
  for role,pin in p["existing_inputs"].items():
   _,r=read(pin["path"],pin);before["input:"+role]=r
  for n,pin in enumerate(p["unchanged_historical_files"]):
   _,r=read(pin["path"],pin);before["history:"+str(n)]=r
  source=new_bytes["review-six-shift-saved-data-v2.py"]
  tree=ast.parse(source.decode("ascii"),filename=str(BASE/"review-six-shift-saved-data-v2.py"),mode="exec")
  need(len([n for n in tree.body if isinstance(n,ast.FunctionDef)])==33,"fixed source AST definition count only")
  recipe=json.loads(new_bytes["frozen-recipe-v2.json"],object_pairs_hook=pairs)
  need(recipe["input_pins"]==p["existing_inputs"] and trio(recipe["method"])==identity(source),"full recipe bindings")
  need(recipe["fresh_paths"]==p["fresh_paths"] and recipe["source_and_input_files"]==30,"exact future paths and file count")
  for name,b in new_bytes.items():written.append(write_new(BASE/name,b))
  for role,pin in p["existing_inputs"].items():
   _,r=read(pin["path"],pin);after["input:"+role]=r
  for n,pin in enumerate(p["unchanged_historical_files"]):
   _,r=read(pin["path"],pin);after["history:"+str(n)]=r
  need(after==before and len(after)==34,"all existing inputs and historical files unchanged")
  final=[]
  for name,b in new_bytes.items():
   got,r=read(BASE/name,identity(b));need(got==b,"full final copy");final.append(r)
  raw2,postpayload=read(PAYLOAD,PAYLOAD_PIN);need(raw2==raw and postpayload==preceipt,"payload unchanged")
  for path in p["fresh_paths"]:need(not os.path.lexists(path),"all future output and stdio paths still absent")
  result={"schema":"heptakernel.f11-six-shift-independent-review-v2-preparation.v1","status":"PREPARED_DATA_AND_AST_ONLY_NOT_INVOKED","payload":PAYLOAD_PIN,"payload_receipt":preceipt,"new_copy_receipts":final,"before_receipts":before,"after_receipts":after,"existing_inputs_after_equal":True,"historical_files_after_equal":True,"existing_input_files":29,"new_files":2,"current_source_recipe_input_files":31,"current_source_recipe_input_bytes":6382909+sum(len(b) for b in new_bytes.values()),"extra_history_files":5,"complete_after_receipts_including_new":len(after)+len(final),"source_AST_only":{"functions":33,"body_nodes":len(tree.body),"source":identity(source),"import_or_execution":False},"recipe":identity(new_bytes["frozen-recipe-v2.json"]),"fresh_paths":p["fresh_paths"],"all_fresh_absent":True,"new_reviewer_calls":0,"old_reviewer_or_author_or_decoder_or_target_calls":0}
  receipt=write_new(REPORT,encode(result))
  print(json.dumps({"status":result["status"],"report":trio(receipt),"current_files":31,"historical_files":5,"all_after_equal":True,"source_AST_only":True,"fresh_paths_absent":True,"reviewer_or_target_calls":0},sort_keys=True),flush=True)
  return 0
 except BaseException as exc:
  trace=traceback.format_exc()
  try:sys.stderr.write(trace);sys.stderr.flush()
  except BaseException:pass
  try:
   write_new(FAILURE,encode({"schema":"heptakernel.f11-six-shift-independent-review-v2-preparation-failure.v1","status":"FAIL","first_type":type(exc).__name__,"first_message":str(exc),"first_trace":trace,"written":written,"before":before,"after":after,"reviewer_or_target_calls":0}))
  except BaseException:pass
  return 1
if __name__=="__main__":
 raise SystemExit(main())
