#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute independent typed status-flag cases and replay complete allocations."""
from __future__ import annotations
import argparse,contextlib,fcntl,hashlib,json,lzma,os,struct,subprocess,sys,traceback
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_typed_status_flags_v1_model as model
SCHEMA="heptakernel.ext2-typed-status-flags-v1-host.v1"
def digest(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=digest(raw))

LOADER_REL="tests/test_ext2_regular_fd_read_dispatch_v1_enumeration.py"
LOADER_SHA256="f9eb3d4874b9be6093a9ee84bf7473dc02cf5527fb3d2ba9691638a2fff07bfd"
LOADER_GIT_BLOB="9c0549581410f46fd8ff365ddc02de3eed13281f"
def original_loader():
 path=ROOT/LOADER_REL;raw=path.read_bytes()
 assert len(raw)==85494 and digest(raw)==LOADER_SHA256
 assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==LOADER_GIT_BLOB
 # Use the subprocess backend admitted by the original audit gate. The
 # gate still rejects direct os.posix_spawn and every unapproved executable.
 subprocess._USE_POSIX_SPAWN=False
 import test_ext2_regular_fd_read_dispatch_v1_enumeration as loader
 assert Path(loader.__file__).resolve()==path.resolve()
 # The contextmanager wrapper belongs to contextlib, while its generator
 # belongs to the unchanged, source-pinned loader module.
 frozen=loader.frozen_library
 assert frozen.__code__ is contextlib.contextmanager(lambda: None).__code__
 assert frozen.__globals__ is vars(contextlib)
 assert frozen.__wrapped__.__globals__ is vars(loader)
 assert frozen.__closure__ is not None and len(frozen.__closure__)==1
 assert frozen.__closure__[0].cell_contents is frozen.__wrapped__
 assert loader.loaded_file_binding.__globals__ is vars(loader)
 return loader
def graph_exports(graph,builder):
 composition=graph["binding"]["composition"]
 assert (composition["objects"],composition["records"],composition["relocations"],
  composition["export_count"],composition["metadata_bytes"])== (9,22,9,13,7328)
 names=[name for role in builder.LINK_ORDER for name in builder.ROLE_EXPORTS[role]]
 assert names==composition["exports"] and len(names)==len(set(names))==13
 assert set(model.EXPORTS)<=set(names)
 return names
def executable_identity(file_bytes,text):
 return dict(file_bytes=len(file_bytes),file_sha256=digest(file_bytes),
  sealed_file_sha256=digest(file_bytes),loaded_text_bytes=len(text),loaded_text_sha256=digest(text))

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
def validate_record(store,row,override=None,executable_binding=None):
 assert row["executable_before"]==row["executable_after"]
 if executable_binding is not None:assert row["executable_before"]==executable_binding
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
def verify_journal(store,rows,executable_binding):
 counts=Counter();position=0;retained_count=0;flows=0
 def checked(expected,inputs,*,retained,flow,category):
  nonlocal position
  assert position<len(rows)
  row=rows[position]
  assert row["index"]==position and row["name"]==expected[0] and row["entry"]==expected[1]
  assert row["native_call_attempt"]==position+1
  assert row["retained"] is retained and row["flow"]==flow and row["category"]==category
  before,after=validate_record(store,row,executable_binding=executable_binding)
  assert before==inputs,(row["name"],"saved inputs differ from the bound case or retained request")
  counts[row["entry"]]+=1;position+=1
  return row,after
 for expected in model.isolated_cases():
  checked((expected["name"],expected["entry"]),expected["inputs"],retained=False,
   flow=expected["name"],category=expected["category"])
 for block in (1024,2048,4096):
  image,context,output,steps=model.lifecycle(block);flow=f"native-lifecycle-{block}"
  pointers=None;prior=None;flows+=1
  for name,entry,patch in steps:
   inputs=(image,model.apply_request(context,patch),output)
   row,after=checked((flow+"/"+name,entry),inputs,retained=True,flow=flow,
    category="retained-native-lifecycle")
   current=tuple((v["pointer"],v["offset"],v["length"]) for v in row["allocations"])
   if pointers is not None:
    assert current==pointers;caller_delta(prior,inputs)
   pointers=current;prior=after;image,context,output=after;retained_count+=1
  assert all(model.word(context,model.STATE+i*32+8)==0 for i in range(8))
  assert context[model.ROWS:model.STATE]==bytes(model.STATE-model.ROWS)
 assert position==len(rows)
 return dict(calls=len(rows),entry_counts=dict(counts),retained_flows=flows,
  retained_calls=retained_count,complete_source_case_inventory_bound=True,
  complete_loaded_text_and_files_checked_per_call=True)
def saved_controls(store,rows):
 selected=next(row for row in rows if row["name"]=="kind1-mode3-fd7-append0-set1024")
 original=roots(store,selected,"after");detected=[]
 bad=dict(selected);bad["return"]=1
 try:validate_record(store,bad)
 except AssertionError:detected.append("wrong-return")
 else:raise AssertionError("wrong return was accepted")
 index=(7+3)%8
 for name,offset in (
  ("unselected-fd-flag",model.STATE+256+8),
  ("selected-ofd-epoch",model.STATE+384+48*index),
  ("selected-ofd-append",model.STATE+384+48*index+32),
  ("selected-typed-epoch",model.ROWS+64*index+8),
  ("mirror-mismatch",model.MIRROR+384+48*index+32),
  ("unselected-ofd",model.STATE+384+48*((index+1)%8)),
  ("reply-tail",model.REPLY+95)):
  body=bytearray(original[1]);body[offset]^=1
  try:validate_record(store,selected,override=(original[0],bytes(body),original[2]))
  except AssertionError:detected.append(name)
  else:raise AssertionError(name)
 for name,case,offset in (
  ("immutable-ext2-poisoned","kind2-mode1-fd0-append0-set1024",model.STATE+384+48*3+32),
  ("epoch-overflow-partial-change",f"epoch-kind1-{model.MASK}-4-1024",model.STATE+384+48*3+32)):
  selected=next(row for row in rows if row["name"]==case)
  original=roots(store,selected,"after");body=bytearray(original[1]);body[offset]^=1
  try:validate_record(store,selected,override=(original[0],bytes(body),original[2]))
  except AssertionError:detected.append(name)
  else:raise AssertionError(name)
 assert len(detected)==10
 return dict(status="PASS",synthetic_saved_observation_controls=detected,
  new_native_calls=0,compiled_semantic_controls=0)

def linux_reference():
 import ctypes
 libc=ctypes.CDLL(None,use_errno=True)
 syscall=libc.syscall;syscall.restype=ctypes.c_long
 rows=[];owned=[]
 def call(number,*arguments,expected=None,label):
  ctypes.set_errno(0)
  value=int(syscall(ctypes.c_long(number),*[ctypes.c_ulong(x&model.MASK) for x in arguments]))
  result=-ctypes.get_errno() if value==-1 else value
  row=dict(label=label,number=number,arguments=list(arguments),result=result,expected=expected)
  rows.append(row)
  if expected is not None:assert result==expected,row
  return result
 seed=os.memfd_create("heptakernel-typed-status-flags",flags=0);owned.append(seed)
 try:
  for mode in (0,1,2):
   fd=os.open("/proc/self/fd/"+str(seed),mode);owned.append(fd)
   alias=call(32,fd,label=f"mode{mode}-dup");assert alias>=0;owned.append(alias)
   other=os.open("/proc/self/fd/"+str(seed),mode);owned.append(other)
   base=32768|mode
   call(72,fd,2,1,expected=0,label=f"mode{mode}-set-cloexec-source")
   call(72,alias,2,0,expected=0,label=f"mode{mode}-clear-cloexec-alias")
   call(72,fd,3,model.MASK,expected=base,label=f"mode{mode}-get-initial")
   for index,argument in enumerate((1024,0,1024|524288|512|3,8192,1<<32,
                                     (1<<32)|1024,(1<<63)|1024)):
    call(72,alias|(1<<32),4|(1<<32),argument,expected=0,label=f"mode{mode}-set{index}")
    expected=base|(argument&1024)
    call(72,fd,3,model.MASK,expected=expected,label=f"mode{mode}-shared-get{index}")
    call(72,alias,3,0,expected=expected,label=f"mode{mode}-alias-get{index}")
    call(72,other,3,0,expected=base,label=f"mode{mode}-independent-get{index}")
    call(72,fd,1,0,expected=1,label=f"mode{mode}-source-cloexec{index}")
    call(72,alias,1,0,expected=0,label=f"mode{mode}-alias-cloexec{index}")
  call(72,model.U32,3,0,expected=-9,label="invalid-fd-get")
  call(72,model.U32,4,1024,expected=-9,label="invalid-fd-set")
 finally:
  for number in reversed(owned):os.close(number)
 return dict(status="PASS",kernel=os.uname().release,rows=rows,raw_syscall_calls=len(rows),
  pinned_linux_executed=False,setup_and_cleanup_calls_excluded=True,
  immutable_ext2_append_refusal_is_profile_gap=True,
  unrepresented_flag_refusals_compared_to_linux=False)

def execute(graph_report,output):
 import ctypes
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="RUNNING",output=str(output),calls=0,
  native_call_attempts=0,native_call_returns=0,
  library_load_attempts=0,new_library_loads=0,admitted_library_loads=0,
  new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,
  default_runtime_integrated=False,full_linux_acceptance="HOLD")
 rows=[];store=Blobs(output/"blobs",create=True);loader=None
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
  record["executable_before"]=text_check()
  args=[]
  for a in allocations:args.extend((a.pointer,a.length))
  # Persist an attempted call before crossing the FFI boundary. A signal or
  # exception must not turn an attempted invocation into a claimed zero-call run.
  report["native_call_attempts"]+=1
  record["native_call_attempt"]=report["native_call_attempts"]
  write_json(output/"pending-call.json",record)
  write_json(output/"report.json",report)
  code=int(functions[entry](*args));record["return"]=code
  report["native_call_returns"]+=1
  write_json(output/"pending-call.json",record)
  write_json(output/"report.json",report)
  for a,allocation in zip(allocations,record["allocations"]):allocation["after"]=store.put(a.complete())
  text_error=None
  try:record["executable_after"]=text_check()
  except BaseException as error:
   text_error=error;record["executable_error"]=repr(error)
  rows.append(record)
  with (output/"journal.jsonl").open("a") as stream:stream.write(json.dumps(record,sort_keys=True)+"\n")
  report["calls"]=len(rows);write_json(output/"report.json",report)
  if text_error is not None:raise text_error
  actual=tuple(a.body() for a in allocations)
  assert (code,actual[1],actual[2])==predicted,(name,code,predicted[0])
  validate_record(store,record,executable_binding=executable_binding)
  return actual
 try:
  sealing_names=("F_ADD_SEALS","F_GET_SEALS","F_SEAL_WRITE","F_SEAL_GROW","F_SEAL_SHRINK","F_SEAL_SEAL")
  report["execution_runtime"]=dict(python=identity(Path(sys.executable).resolve()),
   version=sys.version,platform=sys.platform,memfd_create=hasattr(os,"memfd_create"),
   sealing_constants={name:getattr(fcntl,name,None) for name in sealing_names})
  assert report["execution_runtime"]["platform"]=="linux"
  assert report["execution_runtime"]["memfd_create"]
  assert all(type(value) is int for value in report["execution_runtime"]["sealing_constants"].values()), \
   "Use a Linux Python exposing memfd sealing constants (for example /usr/bin/python3); the original loader requires sealing"
  # The original loader forbids unrelated CDLL calls. Finish this separately
  # attributed reference before importing its unchanged audit hook.
  report["linux_reference"]=linux_reference()
  report["raw_linux_reference_calls"]=report["linux_reference"]["raw_syscall_calls"]
  report["linux_reference_before_frozen_loader"]=True
  loader=original_loader();assert not loader.NATIVE_EVENTS
  report["audited_subprocess_backend"]="fork_exec"
  assert subprocess._USE_POSIX_SPAWN is False
  report["original_loader"]=identity(ROOT/LOADER_REL)
  loader.AUDIT_PHASE="graph-verification"
  import ext2_typed_status_flags_v1_build_support as builder
  graph_path=Path(graph_report).resolve();graph_raw=graph_path.read_bytes()
  graph=json.loads(graph_raw);builder.verify(graph);exports=graph_exports(graph,builder)
  report["graph_report"]=identity(graph_path)
  report["graph_library"]=identity(graph["graph"]["linked"]["path"])
  report["fresh_stack"]=graph["stack"]
  report["declared_export_names"]=exports
  original_file=Path(report["graph_library"]["path"]).read_bytes()
  original_text=loader.elf_text(original_file)[1]
  executable_binding=executable_identity(original_file,original_text)
  report["executable_binding"]=executable_binding
  source_paths=set(builder.source_paths())|builder.local_imports({
   Path(__file__).resolve(),Path(model.__file__).resolve(),ROOT/LOADER_REL})
  report["source_inputs"]={str(p.relative_to(ROOT)):identity(p) for p in sorted(source_paths)}
  loader.AUDIT_PHASE="native"
  with loader.frozen_library(Path(report["graph_library"]["path"]),output,report,
                            export_names=exports) as (functions,receipt):
   assert set(model.EXPORTS)<=set(functions)
   complete_text=loader.checked(receipt["loaded_text"]);assert complete_text==original_text
   loaded_address=int(receipt["loaded_text_base"],16)
   def text_check():
    file_now=Path(report["graph_library"]["path"]).read_bytes()
    sealed_now=os.pread(receipt["fd"],len(original_file)+1,0)
    loaded_now=ctypes.string_at(loaded_address,len(complete_text))
    assert file_now==sealed_now==original_file and loaded_now==complete_text
    return executable_identity(file_now,loaded_now)
   assert text_check()==executable_binding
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
   assert text_check()==executable_binding
  report["loaded_library"]=loader.loaded_file_binding(graph,output)
  report["loaded_artifacts"]={name:identity(output/name) for name in
   ("loaded-library.json","loaded-text.bin","loaded-text-after.bin")}
  report["journal_verification"]=verify_journal(store,rows,executable_binding)
  report["saved_observation_controls"]=saved_controls(store,rows)
  report["native_library_events"]=list(loader.NATIVE_EVENTS)
  assert loader.NATIVE_EVENTS==[dict(path=report["loaded_library"]["sealed_path"],phase="native")]
  assert report["library_load_attempts"]==report["new_library_loads"]==report["admitted_library_loads"]==1
  report["actual_subject_library_loads"]=report["new_library_loads"]
  report["subject_export_calls"]=len(rows)
  assert report["native_call_attempts"]==report["native_call_returns"]==len(rows)
  loader.AUDIT_PHASE="graph-verification";builder.verify(graph)
  assert graph_path.read_bytes()==graph_raw
  assert identity(report["graph_library"]["path"])==report["graph_library"]
  for name,row in report["source_inputs"].items():assert identity(ROOT/name)==row
  report["journal"]=identity(output/"journal.jsonl")
  report["loader_contract"]="original-memfd-sealed-full-text-v1"
  report["status"]="PASS";return report
 except BaseException as error:
  report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
 finally:
  if loader is not None:loader.AUDIT_PHASE="finalize"
  report["calls"]=len(rows);write_json(output/"report.json",report)
def replay(report_path,output):
 report_path=Path(report_path).resolve()
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 result=dict(schema=SCHEMA+".saved",status="RUNNING",
  new_hia_compilers=0,new_native_gate_calls=0,new_subject_library_loads=0,
  new_subject_calls=0,new_linux_reference_calls=0,new_guests=0,full_linux_acceptance="HOLD")
 loader=None
 try:
  saved=json.loads(report_path.read_bytes())
  assert saved["schema"]==SCHEMA and saved["status"]=="PASS"
  assert saved["loader_contract"]=="original-memfd-sealed-full-text-v1"
  assert saved["audited_subprocess_backend"]=="fork_exec"
  assert identity(saved["execution_runtime"]["python"]["path"])==saved["execution_runtime"]["python"]
  assert saved["execution_runtime"]["platform"]=="linux" and saved["execution_runtime"]["memfd_create"] is True
  assert set(saved["execution_runtime"]["sealing_constants"])=={"F_ADD_SEALS","F_GET_SEALS","F_SEAL_WRITE","F_SEAL_GROW","F_SEAL_SHRINK","F_SEAL_SEAL"}
  assert all(type(value) is int for value in saved["execution_runtime"]["sealing_constants"].values())
  for name,row in saved["source_inputs"].items():assert identity(ROOT/name)==row
  assert identity(saved["graph_report"]["path"])==saved["graph_report"]
  assert identity(saved["graph_library"]["path"])==saved["graph_library"]
  assert identity(saved["journal"]["path"])==saved["journal"]
  assert saved["linux_reference_before_frozen_loader"] is True
  loader=original_loader();assert not loader.NATIVE_EVENTS
  assert identity(ROOT/LOADER_REL)==saved["original_loader"]
  loader.AUDIT_PHASE="graph-verification"
  import ext2_typed_status_flags_v1_build_support as builder
  graph=json.loads(Path(saved["graph_report"]["path"]).read_bytes());builder.verify(graph)
  exports=graph_exports(graph,builder);assert exports==saved["declared_export_names"]
  native_output=Path(saved["output"]).resolve()
  for name,row in saved["loaded_artifacts"].items():
   assert name in ("loaded-library.json","loaded-text.bin","loaded-text-after.bin")
   assert identity(native_output/name)==row
  assert set(saved["loaded_artifacts"])=={"loaded-library.json","loaded-text.bin","loaded-text-after.bin"}
  loaded=loader.loaded_file_binding(graph,native_output)
  assert loaded==saved["loaded_library"]
  library_bytes=Path(saved["graph_library"]["path"]).read_bytes()
  executable_binding=executable_identity(library_bytes,loader.elf_text(library_bytes)[1])
  assert executable_binding==saved["executable_binding"]
  assert saved["native_library_events"]==[dict(path=loaded["sealed_path"],phase="native")]
  assert saved["library_load_attempts"]==saved["new_library_loads"]==saved["admitted_library_loads"]==saved["actual_subject_library_loads"]==1
  loader.AUDIT_PHASE="saved-replay"
  rows=[json.loads(line) for line in Path(saved["journal"]["path"]).read_text().splitlines()]
  assert len(rows)==saved["calls"]==saved["subject_export_calls"]==saved["native_call_attempts"]==saved["native_call_returns"]
  store=Blobs(native_output/"blobs")
  checked=verify_journal(store,rows,executable_binding)
  assert checked==saved["journal_verification"]
  assert saved_controls(store,rows)==saved["saved_observation_controls"]
  for row in saved["linux_reference"]["rows"]:
   if row["expected"] is not None:assert row["result"]==row["expected"]
  assert not loader.NATIVE_EVENTS
  result.update(status="PASS",original_report=identity(report_path),replayed_calls=len(rows),
   journal_verification=checked,original_loader=identity(ROOT/LOADER_REL),
   original_loaded_artifacts=saved["loaded_artifacts"],complete_graph_verified=True,
   complete_loaded_text_and_files_bound=True,all_thirteen_exports_bound=True,
   exact_case_inputs_and_retained_requests_bound=True)
  return result
 except BaseException as error:
  result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
 finally:
  if loader is not None:loader.AUDIT_PHASE="finalize"
  write_json(output/"report.json",result)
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

