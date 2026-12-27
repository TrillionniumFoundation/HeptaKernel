#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute complete typed-FD calls and replay full saved ordinary allocations."""
from __future__ import annotations
import argparse,hashlib,json,lzma,os,struct,sys,traceback
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_typed_fd_flags_v1_model as model
SCHEMA="heptakernel.ext2-typed-fd-flags-v1-host.v1"
def digest(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=digest(raw))
def write_json(path,value):
 Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
class Blobs:
 def __init__(self,root,create=False):
  self.root=Path(root)
  if create:self.root.mkdir()
 def put(self,raw):
  key=digest(raw);path=self.root/(key+".xz")
  if not path.exists():path.write_bytes(lzma.compress(raw,preset=0))
  return dict(sha256=key,bytes=len(raw))
 def get(self,row):
  raw=lzma.decompress((self.root/(row["sha256"]+".xz")).read_bytes())
  assert len(raw)==row["bytes"] and digest(raw)==row["sha256"]
  return raw
def roots(store,row,which):
 result=[]
 for allocation in row["allocations"]:
  raw=store.get(allocation[which]);start,length=allocation["offset"],allocation["length"]
  assert 64<=start and 0<=length<=32*1024*1024 and start+max(1,length)+64==len(raw)
  result.append(raw[start:start+length])
 return tuple(result)
def validate_record(store,row,override=None):
 before=roots(store,row,"before");after=roots(store,row,"after") if override is None else override
 code,context,output=model.oracle(row["entry"],*before)
 assert row["return"]==code,(row["name"],row["return"],code)
 assert after==(before[0],context,output),row["name"]
 for allocation in row["allocations"]:
  first=store.get(allocation["before"]);last=store.get(allocation["after"])
  start,length=allocation["offset"],allocation["length"]
  assert first[:start]==last[:start]
  assert first[start+length:]==last[start+length:]
 return before,after
def caller_delta(previous,current):
 assert previous[0]==current[0] and previous[2]==current[2]
 before,after=previous[1],current[1]
 assert len(before)==len(after)==model.CONTEXT
 assert before[8:24]==after[8:24] and before[56:]==after[56:]
def verify_journal(store,rows):
 prior={};addresses={};counts=Counter()
 for row in rows:
  before,after=validate_record(store,row)
  flow=row["flow"]
  if row["retained"]:
   pointers=tuple((a["pointer"],a["offset"],a["length"]) for a in row["allocations"])
   if flow in prior:
    caller_delta(prior[flow],before)
    assert addresses[flow]==pointers
   addresses[flow]=pointers;prior[flow]=after
  counts[row["entry"]]+=1
 return dict(calls=len(rows),entry_counts=dict(counts),retained_flows=len(prior),
  retained_calls=sum(row["retained"] for row in rows))
def saved_controls(store,rows):
 selected=next(row for row in rows if row["category"]=="flags" and
  model.word(roots(store,row,"before")[1],32)==2 and
  model.word(roots(store,row,"before")[1],40)==1)
 original=roots(store,selected,"after");detected=[]
 bad=dict(selected);bad["return"]=1
 try:validate_record(store,bad)
 except AssertionError:detected.append("wrong-return")
 else:raise AssertionError("wrong return was accepted")
 for name,offset in (("unrelated-fd-flag",model.STATE+256+16+8),
  ("mirror-mismatch",model.MIRROR+256+8),("fd-generation",model.STATE),
  ("reply-tail",model.REPLY+95)):
  body=bytearray(original[1]);body[offset]^=1
  try:validate_record(store,selected,override=(original[0],bytes(body),original[2]))
  except AssertionError:detected.append(name)
  else:raise AssertionError(name)
 assert len(detected)==5
 return dict(status="PASS",synthetic_saved_observation_controls=detected,
  new_native_calls=0,compiled_semantic_controls=0)
def linux_reference():
 import ctypes
 libc=ctypes.CDLL(None,use_errno=True);syscall=libc.syscall;syscall.restype=ctypes.c_long
 rows=[];owned=[];fd=os.memfd_create("heptakernel-fd-flags",flags=0);owned.append(fd)
 def call(number,*arguments,expected=None,label):
  ctypes.set_errno(0)
  value=int(syscall(ctypes.c_long(number),*[ctypes.c_ulong(x&model.MASK) for x in arguments]))
  result=-ctypes.get_errno() if value==-1 else value
  row=dict(label=label,number=number,arguments=list(arguments),result=result,expected=expected)
  rows.append(row)
  if expected is not None:assert result==expected,row
  return result
 try:
  for index,arg in enumerate((0,1,2,3,1<<32,(1<<32)|1,1<<63,model.MASK)):
   call(72,fd,2,arg,expected=0,label=f"set-{index}")
   call(72,fd,1,0,expected=arg&1,label=f"get-{index}")
  alias=call(32,fd,label="raw-dup");assert alias>=0;owned.append(alias)
  call(72,alias,1,0,expected=0,label="dup-clears")
  call(72,alias,2,0,expected=0,label="clear-alias")
  call(72,fd,1,0,expected=1,label="source-independent")
  call(72,fd+(1<<32),2,0,expected=0,label="fd-low32")
  call(72,fd,0xffffffff00000002,1,expected=0,label="command-low32")
  call(72,fd,1,0,expected=1,label="normalized-get")
  call(72,0xffffffff,2,1,expected=-9,label="closed-set")
  call(72,0xffffffff,1,0,expected=-9,label="closed-get")
 finally:
  for number in owned:os.close(number)
 return dict(status="PASS",kernel=os.uname().release,rows=rows,raw_syscall_calls=len(rows),
  pinned_linux_executed=False,setup_and_cleanup_calls_excluded=True)
def execute(graph_report,output):
 import ctypes
 import ext2_typed_fd_flags_v1_build_support as builder
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="RUNNING",output=str(output),calls=0,
  new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,
  default_runtime_integrated=False,full_linux_acceptance="HOLD")
 rows=[];store=Blobs(output/"blobs",create=True);library=None
 class Allocation:
  def __init__(self,body,alignment):
   self.length=len(body);self.offset=64+alignment
   self.capacity=self.offset+max(1,self.length)+64
   self.memory=ctypes.create_string_buffer(self.capacity)
   self.pointer=ctypes.addressof(self.memory)+self.offset
   pattern=bytes((i*19+137)&255 for i in range(self.capacity))
   ctypes.memmove(ctypes.addressof(self.memory),pattern,self.capacity);self.write(body)
  def write(self,body):
   assert len(body)==self.length
   if body:ctypes.memmove(self.pointer,body,self.length)
  def body(self):return ctypes.string_at(self.pointer,self.length)
  def complete(self):return ctypes.string_at(ctypes.addressof(self.memory),self.capacity)
 def invoke(name,entry,allocations,*,flow,retained,category):
  inputs=tuple(a.body() for a in allocations)
  predicted=model.oracle(entry,*inputs)
  record=dict(index=len(rows),name=name,entry=entry,flow=flow,retained=retained,
   category=category,allocations=[dict(pointer=a.pointer,offset=a.offset,
    length=a.length,before=store.put(a.complete())) for a in allocations])
  write_json(output/"pending-call.json",record)
  args=[]
  for a in allocations:args.extend((a.pointer,a.length))
  code=int(functions[entry](*args));record["return"]=code
  for a,allocation in zip(allocations,record["allocations"]):allocation["after"]=store.put(a.complete())
  rows.append(record)
  with (output/"journal.jsonl").open("a") as stream:stream.write(json.dumps(record,sort_keys=True)+"\n")
  report["calls"]=len(rows);write_json(output/"report.json",report)
  actual=tuple(a.body() for a in allocations)
  assert (code,actual[1],actual[2])==predicted,(name,code,predicted[0])
  validate_record(store,record)
  return actual
 try:
  graph_path=Path(graph_report).resolve()
  graph=json.loads(graph_path.read_bytes());builder.verify(graph)
  report["graph_report"]=identity(graph_path)
  report["graph_library"]=identity(graph["graph"]["linked"]["path"])
  report["fresh_stack"]=graph["stack"]
  library=ctypes.CDLL(report["graph_library"]["path"])
  functions={}
  for name in model.EXPORTS:
   function=getattr(library,name);function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
   function.restype=ctypes.c_uint64;functions[name]=function
  source_paths=set(builder.source_paths())|builder.local_imports({
   Path(__file__).resolve(),Path(model.__file__).resolve()})
  report["source_inputs"]={str(p.relative_to(ROOT)):identity(p) for p in sorted(source_paths)}
  for index,row in enumerate(model.isolated_cases()):
   allocations=[Allocation(raw,(index+j)%8) for j,raw in enumerate(row["inputs"])]
   invoke(row["name"],row["entry"],allocations,flow=row["name"],retained=False,category=row["category"])
  for block in (1024,2048,4096):
   image,context,out,steps=model.lifecycle(block);flow=f"native-lifecycle-{block}"
   allocations=[Allocation(raw,0) for raw in (image,context,out)]
   for name,entry,patch in steps:
    allocations[1].write(model.apply_request(allocations[1].body(),patch))
    invoke(flow+"/"+name,entry,allocations,flow=flow,retained=True,category="retained-native-lifecycle")
   final=allocations[1].body()
   assert all(model.word(final,model.STATE+i*32+8)==0 for i in range(8))
   assert final[model.ROWS:model.STATE]==bytes(model.STATE-model.ROWS)
  report["journal_verification"]=verify_journal(store,rows)
  report["saved_observation_controls"]=saved_controls(store,rows)
  report["linux_reference"]=linux_reference()
  report["actual_subject_library_loads"]=1;report["subject_export_calls"]=len(rows)
  report["raw_linux_reference_calls"]=report["linux_reference"]["raw_syscall_calls"]
  assert identity(report["graph_library"]["path"])==report["graph_library"]
  assert identity(graph_path)==report["graph_report"]
  for name,row in report["source_inputs"].items():assert identity(ROOT/name)==row
  report["journal"]=identity(output/"journal.jsonl")
  report["status"]="PASS";return report
 except BaseException as error:
  report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
 finally:
  report["calls"]=len(rows);write_json(output/"report.json",report)
def replay(report_path,output):
 report_path=Path(report_path).resolve();saved=json.loads(report_path.read_bytes())
 assert saved["schema"]==SCHEMA and saved["status"]=="PASS"
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 for name,row in saved["source_inputs"].items():assert identity(ROOT/name)==row
 assert identity(saved["graph_report"]["path"])==saved["graph_report"]
 assert identity(saved["graph_library"]["path"])==saved["graph_library"]
 assert identity(saved["journal"]["path"])==saved["journal"]
 rows=[json.loads(line) for line in Path(saved["journal"]["path"]).read_text().splitlines()]
 assert len(rows)==saved["calls"]==saved["subject_export_calls"]
 assert [r["index"] for r in rows]==list(range(len(rows)))
 store=Blobs(Path(saved["output"])/"blobs")
 result=verify_journal(store,rows)
 assert result==saved["journal_verification"]
 assert saved_controls(store,rows)==saved["saved_observation_controls"]
 for row in saved["linux_reference"]["rows"]:
  if row["expected"] is not None:assert row["result"]==row["expected"]
 report=dict(schema=SCHEMA+".saved",status="PASS",original_report=identity(report_path),
  replayed_calls=len(rows),journal_verification=result,
  new_hia_compilers=0,new_native_gate_calls=0,new_subject_library_loads=0,new_subject_calls=0,
  new_linux_reference_calls=0,new_guests=0,full_linux_acceptance="HOLD")
 write_json(output/"report.json",report);return report
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--graph-report");p.add_argument("--verify-only");p.add_argument("--output",required=True)
 a=p.parse_args()
 assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
 assert bool(a.graph_report)!=bool(a.verify_only)
 r=replay(a.verify_only,a.output) if a.verify_only else execute(a.graph_report,a.output)
 print(json.dumps({k:r[k] for k in ("schema","status","calls","subject_export_calls",
  "replayed_calls","raw_linux_reference_calls","new_subject_calls","full_linux_acceptance") if k in r},sort_keys=True))
if __name__=="__main__":main()
