#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed-source interpretation of four bounded Linux string utilities.

Every load is retained as a four-byte root/index/value record. Every store records
its before/after byte, instruction number and load ordinal. Only Python bytearrays
are executed; no compiler, C library, machine-code target or guest is invoked.
"""
from __future__ import annotations
import argparse,ast,gzip,hashlib,importlib,json,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_linux_string_util_v1 as author
import linux_string_util_v1_cases as catalog
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK64=(1<<64)-1
ROOT_NAMES=("first","second")
class Allocation:
 def __init__(self,name,data):
  author.require(name in ROOT_NAMES and type(data) is bytes,"Complete named source allocation required")
  self.name=name;self.data=bytearray(data);self.token=id(self.data)
 def snapshot(self):return dict(name=self.name,python_object_identity=self.token,bytes=len(self.data),bytes_hex=bytes(self.data).hex())
class View:
 def __init__(self,allocation,offset,length,mutable):
  author.require(isinstance(allocation,Allocation),"Source allocation required")
  author.require(type(offset) is int and 0<=offset<=len(allocation.data),"Source view base")
  author.require(type(length) is int and 0<=length<=MASK64,"Complete raw u64 length required")
  author.require(type(mutable) is bool,"Explicit source view mutability")
  self.allocation=allocation;self.offset=offset;self.length=length;self.mutable=mutable
 def description(self):
  return dict(root=self.allocation.name,python_object_identity=self.allocation.token,
              view_offset=self.offset,declared_length=self.length,mutable=self.mutable)
class Engine:
 def __init__(self,raw):
  self.raw=raw;self.validation=author.validate(raw);self.functions=author.parse_structure(raw);self.last=None
 def evaluate(self,export,first,second=None,raw_old=0,raw_new=0):
  author.require(export in author.EXPORTS and isinstance(first,View),"Known entry and first source view required")
  dual=export==catalog.STREQ
  author.require(first.allocation.name=="first" and first.mutable==(export in (catalog.TRIM,catalog.REPLACE)),"First source view type differs")
  for value in (raw_old,raw_new):author.require(type(value) is int and 0<=value<=MASK64,"Complete raw u64 selectors required")
  if dual:
   author.require(isinstance(second,View) and second.allocation.name=="second" and not second.mutable,"Second readonly view required")
   author.require(first.allocation is not second.allocation and first.allocation.data is not second.allocation.data,"Disjoint source roots required")
  else:author.require(second is None,"One-view entry does not receive a second allocation")
  if export!=catalog.REPLACE:author.require(raw_old==raw_new==0,"Unused selectors must be zero")
  views=(first,second) if dual else (first,)
  arguments=list(views) if export!=catalog.REPLACE else [first,raw_old,raw_new]
  before={view.allocation.name:view.allocation.snapshot() for view in views};wire=bytearray()
  stats=dict(instructions=0,block_visits=0,loads=0,loads_by_root={"first":0,"second":0},
             ordered_stores=[],maximum_depth=0,checked_shifts=[],function_invocations={})
  self.last=dict(before=before,views=[v.description() for v in views],stats=stats,load_wire=wire,allocations=[v.allocation for v in views])
  budget=author.SOURCE_BUDGETS[export]
  def step():
   stats["instructions"]+=1
   author.require(stats["instructions"]<=budget["instructions"],"New component source instruction budget exceeded")
  def load(view,index):
   author.require(isinstance(view,View) and type(index) is int and 0<=index<view.length,"Source load outside declared view")
   absolute=view.offset+index
   author.require(absolute<len(view.allocation.data) and index<65536,"Source load outside retained resident root")
   value=view.allocation.data[absolute];tag=0 if view.allocation.name=="first" else 1
   wire.extend((tag,index&255,index>>8,value));stats["loads"]+=1;stats["loads_by_root"][view.allocation.name]+=1
   author.require(stats["loads"]<=budget["loads"],"New component source load budget exceeded")
   return value
  def store(view,index,value):
   author.require(isinstance(view,View) and view.mutable and type(index) is int and 0<=index<view.length,"Source store outside mutable declared view")
   absolute=view.offset+index
   author.require(absolute<len(view.allocation.data) and type(value) is int and 0<=value<=255,"Source byte store outside retained root/type")
   stats["ordered_stores"].append(dict(root=view.allocation.name,offset=index,allocation_offset=absolute,
      before=view.allocation.data[absolute],after=value,instruction=stats["instructions"],loads_before=stats["loads"]))
   author.require(len(stats["ordered_stores"])<=budget["stores"],"New component source store budget exceeded")
   view.allocation.data[absolute]=value
  def call(name,arguments,depth):
   author.require(depth<=3,"Source call depth exceeded")
   stats["maximum_depth"]=max(depth,stats["maximum_depth"])
   stats["function_invocations"][name]=stats["function_invocations"].get(name,0)+1
   function=self.functions[name];block_name="start";values=list(arguments)
   while True:
    block=function["blocks"][block_name]
    author.require(len(values)==len(block["parameters"]),"Interpreter edge arity")
    env={param:value for (param,_),value in zip(block["parameters"],values,strict=True)}
    stats["block_visits"]+=1
    for statement in block["statements"]:
     step();op=statement["op"];args=[env[key] for key in statement["args"]];attrs=statement["attrs"];kind=statement["kind"]
     if op=="const":value=attrs["value"]
     elif op=="buffer.len":value=args[0].length
     elif op=="buffer.load":value=load(*args)
     elif op=="buffer.store":store(*args);continue
     elif op=="call":value=call(attrs["function"],args,depth+1)
     elif op=="int.cast":value=args[0]&({"u8":255,"u64":MASK64,"usize":MASK64}[kind])
     elif op=="bool.or":value=args[0] or args[1]
     elif op=="bool.and":value=args[0] and args[1]
     elif op=="select":
      author.require(type(args[0]) is bool,"Select condition not bool");value=args[1] if args[0] else args[2]
     elif op.startswith("compare."):
      left,right=args
      if op=="compare.eq":value=left==right
      elif op=="compare.ne":value=left!=right
      elif op=="compare.lt":value=left<right
      elif op=="compare.le":value=left<=right
      elif op=="compare.gt":value=left>right
      elif op=="compare.ge":value=left>=right
      else:raise ValueError("Unsupported comparison")
     else:
      width=8 if kind=="u8" else 64;mask=(1<<width)-1;left,right=args
      if op=="int.add.wrap":value=(left+right)&mask
      elif op=="int.sub.wrap":value=(left-right)&mask
      elif op=="int.mul.wrap":value=(left*right)&mask
      elif op=="bit.and":value=left&right
      elif op=="bit.or":value=left|right
      elif op in ("int.shl.checked","int.shr.checked"):
       author.require(type(right) is int and 0<=right<width,"Source checked shift would trap")
       stats["checked_shifts"].append(dict(operation=op,width=width,amount=right,instruction=stats["instructions"]))
       value=((left<<right)&mask) if op=="int.shl.checked" else left>>right
      else:raise ValueError("Unsupported source instruction "+op)
     if kind=="bool":author.require(type(value) is bool,"Source bool result type")
     else:author.require(type(value) is int and 0<=value<=({"u8":255,"u64":MASK64,"usize":MASK64}[kind]),"Source integer result type")
     env[statement["name"]]=value
    step();term=block["terminator"]
    if term[0]=="ret":return env[term[1]]
    if term[0]=="jump":block_name=term[1];values=[env[key] for key in term[2]]
    else:
     author.require(type(env[term[1]]) is bool,"Source branch condition is not bool")
     at=2 if env[term[1]] else 4;block_name=term[at];values=[env[key] for key in term[at+1]]
  status=call(export,arguments,1)
  after={view.allocation.name:view.allocation.snapshot() for view in views}
  for name in before:author.require(after[name]["python_object_identity"]==before[name]["python_object_identity"] and after[name]["bytes"]==before[name]["bytes"],"Source resized/replaced an allocation")
  self.verify_access_contract(export,views,before,after,status,wire,stats)
  verify_trace(views,before,after,wire,stats["ordered_stores"])
  self.last["after"]=after;self.last["return_code"]=status;self.last["complete"]=True
  return dict(return_code=status,first_after_hex=after["first"]["bytes_hex"],
   second_after_hex=after["second"]["bytes_hex"] if "second" in after else "",
   allocations=dict(before=before,after=after),views=[v.description() for v in views],trace=stats,load_wire=bytes(wire))
 def verify_access_contract(self,export,views,before,after,status,wire,stats):
  shape=all(1<=view.length<=4096 for view in views);stores=stats["ordered_stores"]
  def unchanged():author.require(before==after,"Refusal/readonly call changed a complete allocation")
  if not shape:
   author.require(status==author.HIA_BAD_SHAPE and stats["loads"]==0 and not stores,"Shape refusal performed data access")
   unchanged();return
  initial=[bytes.fromhex(before[v.allocation.name]["bytes_hex"])[v.offset:v.offset+v.length] for v in views]
  author.require(all(len(data)==view.length for data,view in zip(initial,views,strict=True)),"Admitted view not fully resident")
  nuls=[data.find(b"\0") for data in initial];ordinal=0
  for tag,(view,data,nul) in enumerate(zip(views,initial,nuls,strict=True)):
   count=nul+1 if nul>=0 else view.length
   for index in range(count):
    at=4*(ordinal+index)
    author.require(wire[at:at+4]==bytes((tag,index&255,index>>8,data[index])),"First-NUL scan order differs")
   ordinal+=count
   if nul<0:
    author.require(status==author.HIA_BAD_SHAPE and stats["loads"]==ordinal and not stores,"Missing-NUL scan/refusal contract differs")
    unchanged();return
  if export in (catalog.SKIP,catalog.STREQ):
   author.require(not stores,"Readonly entry wrote memory");unchanged()
   author.require((status in (0,1)) if export==catalog.STREQ else (0<=status<=nuls[0]),"Readonly return range differs")
  elif export==catalog.TRIM:
   author.require(0<=status<=nuls[0],"Trim returned offset beyond original NUL")
   author.require(len(stores)==int(nuls[0]>0) and all(row["root"]=="first" and row["after"]==0 and row["offset"]<=nuls[0] for row in stores),"Trim ordered store count/range differs")
  else:
   author.require(status==0 and all(row["root"]=="first" and row["offset"]<nuls[0] for row in stores),"Replacement return/store range differs")
   author.require([row["offset"] for row in stores]==sorted({row["offset"] for row in stores}),"Replacement stores are not unique original positions in order")
  for at in range(0,len(wire),4):
   tag=wire[at];index=wire[at+1]|wire[at+2]<<8
   author.require(tag<len(views) and 0<=index<=nuls[tag],"Source loaded ignored suffix or absent root")
  for view,nul in zip(views,nuls,strict=True):
   name=view.allocation.name;a=bytes.fromhex(before[name]["bytes_hex"]);b=bytes.fromhex(after[name]["bytes_hex"])
   author.require(a[:view.offset]==b[:view.offset] and a[view.offset+nul+1:]==b[view.offset+nul+1:],"Enclosing guards or original NUL suffix changed")
def verify_trace(views,before,after,wire,stores):
 author.require(len(wire)%4==0,"Incomplete fixed-width source load record")
 names=tuple(v.allocation.name for v in views)
 roots={name:bytearray.fromhex(before[name]["bytes_hex"]) for name in names};pending=0
 author.require(all(stores[i]["instruction"]<stores[i+1]["instruction"] and stores[i]["loads_before"]<=stores[i+1]["loads_before"] for i in range(len(stores)-1)),"Store event ordering differs")
 def apply(row):
  nonlocal pending
  name=row["root"];author.require(name in names,"Store names an absent source root")
  view=views[names.index(name)];offset=row["offset"];absolute=view.offset+offset
  author.require(view.mutable and 0<=offset<view.length and row["allocation_offset"]==absolute and roots[name][absolute]==row["before"],"Store before-byte reconstruction differs")
  roots[name][absolute]=row["after"];pending+=1
 for ordinal in range(len(wire)//4+1):
  while pending<len(stores) and stores[pending]["loads_before"]==ordinal:apply(stores[pending])
  if ordinal==len(wire)//4:break
  at=ordinal*4;tag=wire[at];offset=wire[at+1]|wire[at+2]<<8
  author.require(tag<len(views),"Unknown source root in load wire")
  view=views[tag];name=names[tag]
  author.require(offset<view.length and view.offset+offset<len(roots[name]) and roots[name][view.offset+offset]==wire[at+3],"Source load differs from ordered memory history")
 author.require(pending==len(stores),"Unapplied store record")
 for name in names:author.require(bytes(roots[name]).hex()==after[name]["bytes_hex"],"Lossless trace does not reconstruct full post-root")
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
             git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
def saved(path,value):
 with Path(path).open("xb") as f:f.write((json.dumps(value,sort_keys=True,indent=2)+"\n").encode())
def execution_guard(event,args):
 if event in ("subprocess.Popen","os.posix_spawn","os.system","os.fork","os.forkpty","socket.connect",
              "ctypes.dlopen","ctypes.dlsym","ctypes.call_function","ctypes.call_method") or event.startswith(("os.exec","os.spawn")):
  raise PermissionError("Pure source interpretation blocks compiler/native/library/child/network execution")
def case_inputs(case,*,control=False):
 fields={"id","family","export","first_hex","second_hex","first_length","second_length","first_offset","second_offset","raw_old","raw_new"}
 if control:fields|={"variant","wrong_return_code","wrong_first_after_hex","wrong_second_after_hex"}
 author.require(type(case) is dict and set(case)==fields,"Unexpected source case fields")
 author.require(type(case["id"]) is str and case["id"] and type(case["family"]) is str and case["family"],"Stable source case labels")
 author.require(case["export"] in author.EXPORTS,"Unknown source entry")
 roots=[]
 for name in ROOT_NAMES:
  value=case[name+"_hex"];author.require(type(value) is str and bytes.fromhex(value).hex()==value,"Canonical full root bytes required")
  raw=bytes.fromhex(value);roots.append(raw)
  author.require(type(case[name+"_length"]) is int and 0<=case[name+"_length"]<=MASK64,"Complete raw u64 length")
  author.require(type(case[name+"_offset"]) is int and 0<=case[name+"_offset"]<=len(raw),"View base outside full root")
 for key in ("raw_old","raw_new"):author.require(type(case[key]) is int and 0<=case[key]<=MASK64,"Complete raw u64 selector")
 if case["export"]!=catalog.STREQ:author.require(roots[1]==b"" and case["second_length"]==case["second_offset"]==0,"One-view entry has extra root")
 if case["export"]!=catalog.REPLACE:author.require(case["raw_old"]==case["raw_new"]==0,"Unused scalar argument")
 if control:
  author.require(case["variant"] in author.VARIANTS[1:],"Unknown wrong-source variant")
  author.require(type(case["wrong_return_code"]) is int and 0<=case["wrong_return_code"]<=MASK64,"Wrong return is not u64")
  for name in ROOT_NAMES:
   value=case["wrong_"+name+"_after_hex"]
   author.require(type(value) is str and bytes.fromhex(value).hex()==value,"Exact wrong post-root required")
 return roots
def all_source_inputs():
 result={};pending=[Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve()]
 while pending:
  path=pending.pop()
  if str(path) in result:continue
  author.require(path.is_relative_to(ROOT),"Local Python source escaped component snapshot")
  result[str(path)]=identity(path)
  for node in ast.walk(ast.parse(path.read_text(),filename=str(path))):
   names=[x.name for x in node.names] if isinstance(node,ast.Import) else ([node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
   for name in names:
    relative=name.replace(".","/")+".py"
    for base in (ROOT,ROOT/"tools",ROOT/"tests"):
     candidate=(base/relative).resolve()
     if candidate.is_file() and candidate.is_relative_to(ROOT):pending.append(candidate)
 for path in [author.SOURCE,author.ABI,author.LOCK,catalog.VECTORS]+[ROOT/r["local_path"] for r in author.PARENTS]:
  result[str(path)]=identity(path)
 for row in author.fixed_inputs():result[row["path"]]=identity(row["path"])
 return result
def preflight():
 author.check();model_report=catalog.preflight();rows=catalog.cases();wrong=catalog.controls()
 for row in rows:case_inputs(row)
 for row in wrong:case_inputs(row,control=True)
 author.require(tuple(catalog.EXPORTS)==tuple(author.EXPORTS),"Independent/public export lists differ")
 author.require(len({r["id"] for r in rows})==len(rows) and len(wrong)==3 and {r["variant"] for r in wrong}==set(author.VARIANTS[1:]),"Case/variant inventory")
 for name in author.VARIANTS:Engine(author.template(name))
 return dict(schema="heptakernel.string-util-source-preflight.v1",status="PASS_SOURCE_PREFLIGHT",
  inputs=all_source_inputs(),model_preflight=model_report,scheduled_ordinary_calls=len(rows),scheduled_wrong_calls=3,
  scheduled_same_allocation_calls=21,scheduled_between_call_updates=6,
  source_budgets=author.SOURCE_BUDGETS,compiler_calls=0,native_calls=0,original_C_calls=0,
  HIA_source_interpretation_calls=0,subject_library_loads=0,guest_calls=0)
def retain_wire(directory,raw):
 digest=hashlib.sha256(raw).hexdigest();path=directory/(digest+".bin.gz")
 if not path.exists():
  with path.open("xb") as stream:
   with gzip.GzipFile(fileobj=stream,mode="wb",mtime=0,filename="") as zipstream:zipstream.write(raw)
 with gzip.open(path,"rb") as stream:check=stream.read()
 author.require(check==raw,"Lossless source-load trace retention differs")
 return dict(file=identity(path),uncompressed_bytes=len(raw),uncompressed_sha256=digest,
             records=len(raw)//4,record_bytes=4,format="root-u8,relative-index-le16,value-u8",
             root_mapping={"0":"first","1":"second"},store_interleave_field="loads_before",
             full_load_bytes_retained=True)
def run(output):
 sys.addaudithook(execution_guard)
 preflight_result=preflight()
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 saved(output/"source-preflight.json",preflight_result)
 source_dir=output/"sources";source_dir.mkdir();wire_dir=output/"load-traces";wire_dir.mkdir()
 sources={}
 for variant in author.VARIANTS:
  path=source_dir/(variant+".hepta")
  with path.open("xb") as stream:stream.write(author.template(variant))
  sources[variant]=identity(path)
 rows=catalog.cases();wrong=catalog.controls();engine=Engine(author.SOURCE.read_bytes())
 journal_path=output/"source-calls.jsonl.gz";event_path=output/"source-events.jsonl.gz"
 report=dict(schema="heptakernel.string-util-typed-source-observations.v1",status="RUNNING_SOURCE_ONLY",
  inputs=preflight_result["inputs"],preflight=identity(output/"source-preflight.json"),interpreted_sources=sources,
  scope=dict(typed_Python_source_interpretation=True,
   ordinary_source_roots="One or two actual Python bytearrays with recorded object identities; no native allocations.",
   independent_model="Immutable first-NUL prefixes, original ctype-table byte stripping, equality/one-LF concatenation and original-position replacement.",
   ctype_fixture_original_vectors_not_new_KUnit_tests=True,original_KUnit_calls=0,
   full_raw_u64_view_lengths_and_selectors=True,whole_enclosing_roots_observed=True,ordered_store_events_complete=True,
   all_load_values_and_order_retained_losslessly=True,load_trace_record_bytes=4,
   source_budget_policy="New component bounds only; no scalar/options/helpers limits changed.",
   native_qualification=False,compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0,
   model_original_entries_are_predictions_not_observed_calls=True,
   machine_stack_measured=False,native_stack_budget_unchanged=65536,default_runtime_adopted=False),
  scheduled_ordinary_source_cases=len(rows),scheduled_wrong_witnesses=3,scheduled_same_allocation_calls=21,
  source_attempt_count=0,source_call_count=0,active_attempt=None,ordinary_source_calls=0,incorrect_source_calls=0,
  same_allocation_source_calls=0,event_count=0,between_call_update_events=0,families={},returns={},exports={},
  bounds={export:dict(maximum_instructions=0,maximum_loads=0,maximum_stores=0,maximum_call_depth=0) for export in author.EXPORTS},
  budgets=author.SOURCE_BUDGETS,wrong_source_observations=[],same_allocation_sequences=[])
 def event(stream,row):
  stream.write(canonical(dict(event_index=report["event_count"],**row)));stream.flush();report["event_count"]+=1
 def observe(case,active,kind,index,journal,events,allocations=None,sequence_context=None):
  complete_roots=case_inputs(case,control=kind=="incorrect_source")
  expected=catalog.expected(case)
  author.require(type(expected) is dict and set(expected)=={"return_code","first_after_hex","second_after_hex","original_entries","ordered_stores"},"Independent model result fields")
  root_count=2 if case["export"]==catalog.STREQ else 1
  names=ROOT_NAMES[:root_count];wanted_roots=tuple(complete_roots[:root_count])
  if allocations is None:allocations=tuple(Allocation(name,data) for name,data in zip(names,wanted_roots,strict=True))
  author.require(len(allocations)==root_count and tuple(a.name for a in allocations)==names and tuple(bytes(a.data) for a in allocations)==wanted_roots,"Actual previous roots differ from requested complete before-roots")
  views=tuple(View(a,case[name+"_offset"],case[name+"_length"],name=="first" and case["export"] in (catalog.TRIM,catalog.REPLACE)) for a,name in zip(allocations,names,strict=True))
  event(events,dict(stage="source_attempt",index=index,kind=kind,source=sources[active.validation["variant"]],case=case,
                   allocations={a.name:a.snapshot() for a in allocations},views=[v.description() for v in views],sequence_context=sequence_context))
  report["source_attempt_count"]+=1;report["active_attempt"]=dict(index=index,kind=kind,case_id=case["id"],complete_return=False)
  try:observed=active.evaluate(case["export"],views[0],views[1] if root_count==2 else None,case["raw_old"],case["raw_new"])
  except BaseException:
   partial=active.last
   if partial is not None:
    event(events,dict(stage="source_incomplete",index=index,kind=kind,case=case,
     error=traceback.format_exc(),before=partial["before"],after={a.name:a.snapshot() for a in allocations},
     views=partial["views"],trace=partial["stats"],load_trace=retain_wire(wire_dir,bytes(partial["load_wire"]))))
   raise
  report["source_call_count"]+=1
  counter={"ordinary_source":"ordinary_source_calls","incorrect_source":"incorrect_source_calls","same_allocation_source":"same_allocation_source_calls"}[kind]
  report[counter]+=1;report["active_attempt"]["complete_return"]=True
  raw=observed.pop("load_wire");observed["load_trace"]=retain_wire(wire_dir,raw)
  event(events,dict(stage="source_return",index=index,kind=kind,case_id=case["id"],observed=observed,sequence_context=sequence_context))
  comparable=tuple(observed[k] for k in ("return_code","first_after_hex","second_after_hex"))
  wanted=tuple(expected[k] for k in ("return_code","first_after_hex","second_after_hex"))
  if kind=="incorrect_source":
   wrong_expected=(case["wrong_return_code"],case["wrong_first_after_hex"],case["wrong_second_after_hex"])
   author.require(comparable==wrong_expected and comparable!=wanted,"Wrong source did not produce the exact distinct witness")
   report["wrong_source_observations"].append(dict(variant=case["variant"],case_id=case["id"],return_code=observed["return_code"],
     first_after_hex=observed["first_after_hex"],second_after_hex=observed["second_after_hex"],discrepancy_detected=True))
  else:
   author.require(comparable==wanted,"Source result/full roots differ from independent model: "+case["id"])
   projected=[{k:v for k,v in row.items() if k not in ("instruction","loads_before")} for row in observed["trace"]["ordered_stores"]]
   author.require(projected==expected["ordered_stores"],"Ordered writes differ from independent model: "+case["id"])
  row=dict(index=index,kind=kind,case=case,model=expected,observed=observed,sequence_context=sequence_context)
  journal.write(canonical(row));journal.flush()
  for key,name in (("families",case["family"]),("exports",case["export"]),("returns",str(observed["return_code"]))):
   report[key][name]=report[key].get(name,0)+1
  bound=report["bounds"][case["export"]];trace=observed["trace"]
  for key,value in (("maximum_instructions",trace["instructions"]),("maximum_loads",trace["loads"]),
                    ("maximum_stores",len(trace["ordered_stores"])),("maximum_call_depth",trace["maximum_depth"])):
   bound[key]=max(bound[key],value)
  report["active_attempt"]=None
  return row
 try:
  with gzip.open(journal_path,"wb") as journal,gzip.open(event_path,"wb") as events:
   for index,case in enumerate(rows):observe(case,engine,"ordinary_source",index,journal,events)
   for index,case in enumerate(wrong):observe(case,Engine(author.template(case["variant"])),"incorrect_source",index,journal,events)
   reuse_index=0
   for spec in catalog.reuse_sequences():
    first=bytes.fromhex(spec["initial_first_hex"]);second=bytes.fromhex(spec["initial_second_hex"])
    dual=spec["steps"][0]["export"]==catalog.STREQ
    names=ROOT_NAMES if dual else ROOT_NAMES[:1]
    allocations=tuple(Allocation(name,data) for name,data in zip(names,(first,second) if dual else (first,),strict=True))
    tokens=[a.token for a in allocations];model_roots={"first":first,"second":second};previous_after=None;sequence=[]
    for step_index,step in enumerate(spec["steps"]):
     author.require((step["export"]==catalog.STREQ)==dual,"Reuse sequence changes public allocation arity")
     transition=None
     if step["update"]:
      before={a.name:a.snapshot() for a in allocations}
      author.require(before==previous_after,"Actual previous post-root lost before caller update")
      requested={name:bytes.fromhex(value) for name,value in step["update"].items()}
      author.require(set(requested)<=set(names),"Caller update names an absent root")
      wanted=dict(before)
      for name,changed in requested.items():
       allocation=allocations[names.index(name)]
       author.require(len(changed)==len(allocation.data),"Caller update changes allocation size")
       allocation.data[:]=changed;model_roots[name]=changed
       wanted[name]=dict(before[name],bytes_hex=changed.hex())
      after={a.name:a.snapshot() for a in allocations}
      author.require(after==wanted and [a.token for a in allocations]==tokens,"Caller update changes other bytes or root identity")
      transition=dict(before=before,after=after,requested_updates_hex=step["update"])
      event(events,dict(stage="caller_input_update",group=spec["name"],step=step_index,transition=transition))
      report["between_call_update_events"]+=1
     case=catalog.reuse_case(spec,step,model_roots["first"],model_roots["second"],step_index)
     context=dict(group=spec["name"],step=step_index,python_object_identities=tokens,previous_actual_after=previous_after,transition=transition)
     row=observe(case,engine,"same_allocation_source",reuse_index,journal,events,allocations,context)
     observed=row["observed"]
     if previous_after is not None:
      author.require(observed["allocations"]["before"]==(transition["after"] if transition else previous_after),"Same-allocation call history broke")
     author.require([a.token for a in allocations]==tokens,"Reuse replaced a root")
     author.require(observed["return_code"]==step["expected_return"],"Actual reuse result differs from explicit literal")
     previous_after=observed["allocations"]["after"]
     model_roots={"first":bytes.fromhex(row["model"]["first_after_hex"]),"second":bytes.fromhex(row["model"]["second_after_hex"])}
     sequence.append(dict(case_id=case["id"],step=step_index,export=case["export"],return_code=observed["return_code"],
                          python_object_identities=tokens,literal_return_verified=True))
     reuse_index+=1
    report["same_allocation_sequences"].append(dict(name=spec["name"],calls=sequence,python_object_identities=tokens,final_actual_roots=previous_after))
  author.require(report["ordinary_source_calls"]==len(rows) and report["incorrect_source_calls"]==3 and report["same_allocation_source_calls"]==21,"Source call inventory differs")
  author.require(report["source_attempt_count"]==report["source_call_count"]==len(rows)+24 and report["active_attempt"] is None,"Source invocation completion differs")
  author.require(report["between_call_update_events"]==6 and report["event_count"]==2*report["source_call_count"]+6,"Event/update counts differ")
  author.require(all_source_inputs()==report["inputs"],"Frozen source inputs changed during interpretation")
  report["status"]="PASS_SOURCE_ONLY"
 except BaseException as error:
  report.update(status="FAIL_SOURCE_ONLY",error=repr(error),traceback=traceback.format_exc())
  raise
 finally:
  for name,path in (("journal",journal_path),("call_events",event_path)):
   if path.is_file():report[name]=identity(path)
  if wire_dir.exists():
   entries=[identity(path) for path in sorted(wire_dir.iterdir())]
   saved(output/"load-trace-files.json",dict(schema="heptakernel.string-util-source-load-trace-inventory.v1",files=entries))
   report["load_trace_inventory"]=identity(output/"load-trace-files.json")
   report["unique_load_trace_files"]=len(entries);report["compressed_load_trace_bytes"]=sum(row["bytes"] for row in entries)
  saved(output/"report.json",report)
 print(json.dumps({k:report[k] for k in ("status","source_attempt_count","source_call_count","ordinary_source_calls",
  "incorrect_source_calls","same_allocation_source_calls","event_count","between_call_update_events",
  "bounds","unique_load_trace_files","compressed_load_trace_bytes")},sort_keys=True))
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--output",type=Path,required=True);parser.add_argument("--preflight",action="store_true");args=parser.parse_args()
 if args.preflight:
  sys.addaudithook(execution_guard);result=preflight()
  args.output.mkdir(parents=True,exist_ok=False);saved(args.output/"report.json",result)
  print(json.dumps(dict(status=result["status"],source_inputs=len(result["inputs"]),ordinary_cases=result["scheduled_ordinary_calls"],
   incorrect_witnesses=3,same_allocation_calls=21,caller_updates=6,HIA_interpretation_calls=0,compiler_calls=0,native_calls=0),sort_keys=True))
 else:run(args.output)
if __name__=="__main__":main()
