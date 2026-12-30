#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure typed-source observations for the five Linux UCS-2 operations.

Only Python bytearrays represent memory. Every source byte load is retained as
(root-u8, relative-index-le64, value-u8), including order. Stores include their
load ordinal so the complete mutable root can be reconstructed. No compiler,
C library, native subject, guest, network or new child process is permitted.
"""
from __future__ import annotations
import argparse,ast,gzip,hashlib,json,struct,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_linux_ucs2_v1 as author
import linux_ucs2_v1_cases as catalog
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK64=(1<<64)-1
ROOT_NAMES=("first","second")
RECORD_BYTES=10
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
 def evaluate(self,export,first,second=None,raw_maxlength=0):
  author.require(export in author.EXPORTS and isinstance(first,View),"Known entry/source view required")
  author.require(first.allocation.name=="first" and not first.mutable,"First view must be readonly")
  author.require(type(raw_maxlength) is int and 0<=raw_maxlength<=MASK64,"Full u64 maximum required")
  dual=export==catalog.AS_UTF8
  if dual:
   author.require(isinstance(second,View) and second.allocation.name=="second" and second.mutable,"Mutable destination required")
   author.require(first.allocation is not second.allocation and first.allocation.data is not second.allocation.data,"Disjoint caller roots required")
  else:author.require(second is None,"Readonly entry has no destination")
  if export in (catalog.STRLEN,catalog.UTF8SIZE):author.require(raw_maxlength==0,"Unused represented scalar must be zero")
  views=(first,second) if dual else (first,)
  arguments=[first,raw_maxlength,second] if dual else ([first,raw_maxlength] if export in (catalog.STRNLEN,catalog.STRSIZE) else [first])
  before={view.allocation.name:view.allocation.snapshot() for view in views};wire=bytearray()
  stats=dict(instructions=0,block_visits=0,loads=0,loads_by_root={"first":0,"second":0},
   ordered_stores=[],maximum_depth=0,checked_shifts=[],function_invocations={},
   maximum_load_offset_by_root={"first":None,"second":None},maximum_store_offset_by_root={"first":None,"second":None})
  self.last=dict(before=before,views=[v.description() for v in views],stats=stats,load_wire=wire,allocations=[v.allocation for v in views])
  budget=author.source_budget(export,first.length,raw_maxlength,second.length if dual else 0)
  stats["applied_symbolic_budget"]=budget
  def step():
   stats["instructions"]+=1
   author.require(stats["instructions"]<=budget["instructions"],"UCS-2 source instruction bound exceeded")
  def load(view,index):
   author.require(isinstance(view,View) and type(index) is int and 0<=index<view.length,"Source load outside declared view")
   absolute=view.offset+index
   author.require(absolute<len(view.allocation.data),"Source load outside retained resident allocation")
   value=view.allocation.data[absolute];name=view.allocation.name;tag=ROOT_NAMES.index(name)
   wire.extend(bytes((tag,))+index.to_bytes(8,"little")+bytes((value,)))
   stats["loads"]+=1;stats["loads_by_root"][name]+=1
   previous=stats["maximum_load_offset_by_root"][name]
   stats["maximum_load_offset_by_root"][name]=index if previous is None else max(previous,index)
   author.require(stats["loads"]<=budget["loads"],"UCS-2 source load bound exceeded")
   return value
  def store(view,index,value):
   author.require(isinstance(view,View) and view.mutable and type(index) is int and 0<=index<view.length,"Source store outside mutable declared view")
   absolute=view.offset+index
   author.require(absolute<len(view.allocation.data) and type(value) is int and 0<=value<=255,"Source byte store outside resident root/type")
   stats["ordered_stores"].append(dict(root=view.allocation.name,offset=index,allocation_offset=absolute,
    before=view.allocation.data[absolute],after=value,instruction=stats["instructions"],loads_before=stats["loads"]))
   previous=stats["maximum_store_offset_by_root"][view.allocation.name]
   stats["maximum_store_offset_by_root"][view.allocation.name]=index if previous is None else max(previous,index)
   author.require(len(stats["ordered_stores"])<=budget["stores"],"UCS-2 source store bound exceeded")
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
  for name in before:
   author.require(after[name]["python_object_identity"]==before[name]["python_object_identity"] and after[name]["bytes"]==before[name]["bytes"],"Source resized/replaced a caller allocation")
  self.verify_access_contract(export,views,raw_maxlength,before,after,status,wire,stats)
  verify_trace(views,before,after,wire,stats["ordered_stores"])
  self.last.update(after=after,return_code=status,complete=True)
  return dict(return_code=status,first_after_hex=after["first"]["bytes_hex"],
   second_after_hex=after["second"]["bytes_hex"] if "second" in after else "",
   allocations=dict(before=before,after=after),views=[v.description() for v in views],trace=stats,load_wire=bytes(wire))
 def verify_access_contract(self,export,views,maximum,before,after,status,wire,stats):
  n=views[0].length;dual=export==catalog.AS_UTF8;d=views[1].length if dual else 0
  bad=n>author.MAX_VIEW or n&1 or (dual and (d>author.MAX_VIEW or maximum>d))
  stores=stats["ordered_stores"]
  if bad:
   author.require(status==author.BAD_SHAPE and stats["loads"]==0 and not stores and before==after,"Metadata refusal accessed caller bytes")
   return
  initial=[]
  for view in views:
   root=bytes.fromhex(before[view.allocation.name]["bytes_hex"])
   raw=root[view.offset:view.offset+view.length]
   author.require(len(raw)==view.length,"An admitted view is not fully resident")
   initial.append(raw)
  units=list(struct.unpack("<"+"H"*(n//2),initial[0]))
  cap=MASK64 if export in (catalog.STRLEN,catalog.UTF8SIZE) else (maximum//2 if export==catalog.STRSIZE else maximum)
  inspected=min(cap,len(units))
  zero=next((index for index in range(inspected) if units[index]==0),None)
  scanned=zero+1 if zero is not None else inspected
  shortage=zero is None and cap>len(units)
  limit=zero if zero is not None else cap
  author.require(len(wire)%RECORD_BYTES==0 and stats["loads"]==len(wire)//RECORD_BYTES,"Incomplete full-u64 load trace")
  # The bounded scanner and utf8size read each required LE16 unit low byte first.
  for index in range(2*scanned):
   wanted=b"\0"+index.to_bytes(8,"little")+initial[0][index:index+1]
   author.require(wire[index*RECORD_BYTES:(index+1)*RECORD_BYTES]==wanted,"Required initial code-unit scan changed")
  author.require(before["first"]==after["first"],"Readonly UCS-2 root changed")
  if shortage:
   author.require(status==author.BAD_SHAPE and stats["loads"]==2*scanned and not stores and before==after,"Required-read refusal changed output or scan trace")
   return
  if not dual:
   author.require(stats["loads"]==2*scanned and not stores and before==after,"Readonly helper accessed an ignored suffix")
   return
  extra=stats["loads"]-2*scanned
  author.require(extra>=0 and extra%2==0 and stats["loads_by_root"]["second"]==0,"Conversion read a destination byte or partial unit")
  for ordinal in range(extra//2):
   index=ordinal&((1<<32)-1)
   author.require(index<limit,"Conversion read beyond its original pre-scan limit")
   for lane in (0,1):
    offset=2*index+lane;at=(2*scanned+2*ordinal+lane)*RECORD_BYTES
    wanted=b"\0"+offset.to_bytes(8,"little")+initial[0][offset:offset+1]
    author.require(wire[at:at+RECORD_BYTES]==wanted,"Original unsigned-int conversion cursor order changed")
  author.require([row["offset"] for row in stores]==list(range(len(stores))) and
                 all(row["root"]=="second" for row in stores) and len(stores)<=maximum,"Conversion wrote outside an ordered capacity-bounded prefix")
  author.require(0<=status<=maximum,"Admitted conversion return exceeds byte capacity")
  destination=views[1];a=bytes.fromhex(before["second"]["bytes_hex"]);b=bytes.fromhex(after["second"]["bytes_hex"])
  author.require(a[:destination.offset]==b[:destination.offset] and
                 a[destination.offset+maximum:]==b[destination.offset+maximum:],"Conversion changed enclosing prefix or unused suffix")
def verify_trace(views,before,after,wire,stores):
 author.require(len(wire)%RECORD_BYTES==0,"Partial source load record")
 names=tuple(view.allocation.name for view in views)
 roots={name:bytearray.fromhex(before[name]["bytes_hex"]) for name in names};pending=0
 author.require(all(stores[i]["instruction"]<stores[i+1]["instruction"] and
                    stores[i]["loads_before"]<=stores[i+1]["loads_before"] for i in range(len(stores)-1)),"Store order changed")
 def apply(row):
  nonlocal pending
  name=row["root"];author.require(name in names,"Store names an absent root")
  view=views[names.index(name)];offset=row["offset"];absolute=view.offset+offset
  author.require(view.mutable and 0<=offset<view.length and row["allocation_offset"]==absolute and
                 roots[name][absolute]==row["before"],"Store prior-byte reconstruction differs")
  roots[name][absolute]=row["after"];pending+=1
 for ordinal in range(len(wire)//RECORD_BYTES+1):
  while pending<len(stores) and stores[pending]["loads_before"]==ordinal:apply(stores[pending])
  if ordinal==len(wire)//RECORD_BYTES:break
  at=ordinal*RECORD_BYTES;tag=wire[at];offset=int.from_bytes(wire[at+1:at+9],"little")
  author.require(tag<len(views),"Unknown load root")
  view=views[tag];name=names[tag];absolute=view.offset+offset
  author.require(0<=offset<view.length and absolute<len(roots[name]) and roots[name][absolute]==wire[at+9],"Load value differs from its ordered memory history")
 author.require(pending==len(stores),"Unapplied source store")
 for name in names:author.require(bytes(roots[name]).hex()==after[name]["bytes_hex"],"Trace does not reconstruct the complete post-root")
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
             git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
def saved(path,value):
 with Path(path).open("xb") as stream:stream.write((json.dumps(value,indent=2,sort_keys=True)+"\n").encode())
def execution_guard(event,args):
 if event in ("subprocess.Popen","os.posix_spawn","os.system","os.fork","os.forkpty","socket.connect",
              "ctypes.dlopen","ctypes.dlsym","ctypes.call_function","ctypes.call_method") or event.startswith(("os.exec","os.spawn")):
  raise PermissionError("Pure source interpretation blocks compiler/native/library/child/network execution")
def all_source_inputs():
 result={};pending=[Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve()]
 while pending:
  path=pending.pop()
  if str(path) in result:continue
  author.require(path.is_relative_to(ROOT),"Python input escaped source-only snapshot")
  result[str(path)]=identity(path)
  for node in ast.walk(ast.parse(path.read_text(),filename=str(path))):
   names=[item.name for item in node.names] if isinstance(node,ast.Import) else ([node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
   for name in names:
    relative=name.replace(".","/")+".py"
    for base in (ROOT,ROOT/"tools",ROOT/"tests"):
     candidate=(base/relative).resolve()
     if candidate.is_file() and candidate.is_relative_to(ROOT):pending.append(candidate)
 for path in [author.SOURCE,author.ABI,author.LOCK,catalog.VECTORS]+[ROOT/row["local_path"] for row in author.PARENTS]:
  result[str(path)]=identity(path)
 for row in author.fixed_inputs():result[row["path"]]=identity(row["path"])
 return result
def preflight():
 author_report=author.check();model_report=catalog.preflight();rows=catalog.cases();wrong=catalog.controls()
 for row in rows:catalog.case_inputs(row)
 for row in wrong:catalog.case_inputs(row,True)
 author.require(tuple(catalog.EXPORTS)==tuple(author.EXPORTS),"Independent model/ABI exports differ")
 author.require(len({row["id"] for row in rows})==len(rows) and len(wrong)==3 and
                {row["variant"] for row in wrong}==set(author.VARIANTS[1:]),"Case/variant inventory differs")
 for variant in author.VARIANTS:Engine(author.template(variant))
 return dict(schema="heptakernel.ucs2-source-preflight.v1",status="PASS_SOURCE_PREFLIGHT",
  inputs=all_source_inputs(),author_check=author_report,model_preflight=model_report,
  scheduled_ordinary_calls=len(rows),scheduled_wrong_calls=3,scheduled_same_allocation_calls=8,
  scheduled_between_call_updates=2,HIA_interpretation_calls=0,compiler_calls=0,native_calls=0,
  original_C_calls=0,subject_library_loads=0,guest_calls=0)
def retain_wire(directory,raw):
 digest=hashlib.sha256(raw).hexdigest();path=directory/(digest+".bin.gz")
 if not path.exists():
  with path.open("xb") as stream:
   with gzip.GzipFile(fileobj=stream,mode="wb",mtime=0,filename="") as zipped:zipped.write(raw)
 with gzip.open(path,"rb") as stream:author.require(stream.read()==raw,"Lossless load trace retention differs")
 return dict(file=identity(path),uncompressed_bytes=len(raw),uncompressed_sha256=digest,
  records=len(raw)//RECORD_BYTES,record_bytes=RECORD_BYTES,format="root-u8,relative-index-le64,value-u8",
  root_mapping={"0":"first","1":"second"},store_interleave_field="loads_before",full_load_bytes_retained=True)
def run(output):
 sys.addaudithook(execution_guard)
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema="heptakernel.ucs2-typed-source-observations.v1",status="RUNNING_SOURCE_ONLY",
  source_attempt_count=0,source_call_count=0,active_attempt=None,ordinary_source_calls=0,
  incorrect_source_calls=0,same_allocation_source_calls=0,event_count=0,between_call_update_events=0,
  families={},returns={},exports={},wrong_source_observations=[],same_allocation_sequences=[],
  bounds={export:dict(maximum_instructions=0,maximum_loads=0,maximum_stores=0,maximum_call_depth=0,
                     maximum_load_offset=None,maximum_store_offset=None) for export in author.EXPORTS},
  scope=dict(typed_Python_source_interpretation=True,complete_bytearray_roots=True,
   independent_model="LE16 unpacking, per-unit Python UTF-8 surrogatepass, cumulative byte prefixes and original-u32-index periodicity.",
   full_raw_u64_view_lengths_and_maxlength=True,load_trace_record_bytes=RECORD_BYTES,
   ordered_stores_and_load_values_lossless=True,maximum_access_offsets_separate_from_total_access_counts=True,
   large_domain_symbolic_witness_is_not_an_allocated_or_executed_case=True,
   original_entry_values_are_model_predictions=True,original_KUnit_calls=0,
   native_qualification=False,compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0,
   machine_stack_measured=False,unchanged_native_stack_budget=65536,default_runtime_adopted=False,
   other_components_unchanged=True))
 wire_dir=output/"load-traces";source_dir=output/"sources"
 wire_dir.mkdir();source_dir.mkdir()
 journal_path=output/"source-calls.jsonl.gz";event_path=output/"source-events.jsonl.gz"
 sources={}
 def event(stream,row):
  stream.write(canonical(dict(event_index=report["event_count"],**row)));stream.flush();report["event_count"]+=1
 def observe(case,active,kind,index,journal,events,allocations=None,sequence_context=None):
  roots=catalog.case_inputs(case,kind=="incorrect_source");expected=catalog.expected(case)
  count=2 if case["export"]==catalog.AS_UTF8 else 1;names=ROOT_NAMES[:count]
  if allocations is None:allocations=tuple(Allocation(name,data) for name,data in zip(names,roots[:count],strict=True))
  author.require(len(allocations)==count and tuple(a.name for a in allocations)==names and
                 tuple(bytes(a.data) for a in allocations)==tuple(roots[:count]),"Actual complete before-roots differ from case")
  views=tuple(View(a,case[name+"_offset"],case[name+"_length"],name=="second") for a,name in zip(allocations,names,strict=True))
  event(events,dict(stage="source_attempt",index=index,kind=kind,source=sources[active.validation["variant"]],
       case=case,allocations={a.name:a.snapshot() for a in allocations},views=[v.description() for v in views],sequence_context=sequence_context))
  report["source_attempt_count"]+=1;report["active_attempt"]=dict(index=index,kind=kind,case_id=case["id"],complete_return=False)
  try:observed=active.evaluate(case["export"],views[0],views[1] if count==2 else None,case["raw_maxlength"])
  except BaseException:
   partial=active.last
   if partial is not None:
    event(events,dict(stage="source_incomplete",index=index,kind=kind,case=case,error=traceback.format_exc(),
      before=partial["before"],after={a.name:a.snapshot() for a in allocations},views=partial["views"],
      trace=partial["stats"],load_trace=retain_wire(wire_dir,bytes(partial["load_wire"]))))
   raise
  report["source_call_count"]+=1
  counter={"ordinary_source":"ordinary_source_calls","incorrect_source":"incorrect_source_calls","same_allocation_source":"same_allocation_source_calls"}[kind]
  report[counter]+=1;report["active_attempt"]["complete_return"]=True
  raw=observed.pop("load_wire");observed["load_trace"]=retain_wire(wire_dir,raw)
  event(events,dict(stage="source_return",index=index,kind=kind,case_id=case["id"],observed=observed,sequence_context=sequence_context))
  comparable=tuple(observed[key] for key in ("return_code","first_after_hex","second_after_hex"))
  wanted=tuple(expected[key] for key in ("return_code","first_after_hex","second_after_hex"))
  if kind=="incorrect_source":
   wrong=tuple(case[key] for key in ("wrong_return_code","wrong_first_after_hex","wrong_second_after_hex"))
   author.require(comparable==wrong and comparable!=wanted,"Incorrect source did not produce its distinct exact witness")
   report["wrong_source_observations"].append(dict(variant=case["variant"],case_id=case["id"],
    return_code=observed["return_code"],first_after_hex=observed["first_after_hex"],second_after_hex=observed["second_after_hex"],discrepancy_detected=True))
  else:
   author.require(comparable==wanted,"Source return or complete roots differ from independent model: "+case["id"])
   projected=[{key:value for key,value in row.items() if key not in ("instruction","loads_before")} for row in observed["trace"]["ordered_stores"]]
   author.require(projected==expected["ordered_stores"],"Ordered source stores differ from independent model")
  row=dict(index=index,kind=kind,case=case,model=expected,observed=observed,sequence_context=sequence_context)
  journal.write(canonical(row));journal.flush()
  for key,name in (("families",case["family"]),("exports",case["export"]),("returns",str(observed["return_code"]))):
   report[key][name]=report[key].get(name,0)+1
  bound=report["bounds"][case["export"]];trace=observed["trace"]
  for key,value in (("maximum_instructions",trace["instructions"]),("maximum_loads",trace["loads"]),
                    ("maximum_stores",len(trace["ordered_stores"])),("maximum_call_depth",trace["maximum_depth"])):
   bound[key]=max(bound[key],value)
  for key,field in (("maximum_load_offset","maximum_load_offset_by_root"),("maximum_store_offset","maximum_store_offset_by_root")):
   values=[value for value in trace[field].values() if value is not None]
   if values:bound[key]=max(values+[bound[key]] if bound[key] is not None else values)
  report["active_attempt"]=None
  return row
 try:
  prepared=preflight();saved(output/"source-preflight.json",prepared)
  report.update(inputs=prepared["inputs"],preflight=identity(output/"source-preflight.json"))
  for variant in author.VARIANTS:
   path=source_dir/(variant+".hepta")
   with path.open("xb") as stream:stream.write(author.template(variant))
   sources[variant]=identity(path)
  report["interpreted_sources"]=sources
  rows=catalog.cases();wrong=catalog.controls();engine=Engine(author.SOURCE.read_bytes())
  with gzip.open(journal_path,"wb") as journal,gzip.open(event_path,"wb") as events:
   for index,case in enumerate(rows):observe(case,engine,"ordinary_source",index,journal,events)
   for index,case in enumerate(wrong):observe(case,Engine(author.template(case["variant"])),"incorrect_source",index,journal,events)
   reuse_index=0
   for spec in catalog.reuse_sequences():
    first=bytes.fromhex(spec["initial_first_hex"]);second=bytes.fromhex(spec["initial_second_hex"])
    allocations=(Allocation("first",first),Allocation("second",second));tokens=[a.token for a in allocations]
    model_roots={"first":first,"second":second};previous_after=None;sequence=[]
    for step_index,step in enumerate(spec["steps"]):
     transition=None
     if step["update"]:
      before={a.name:a.snapshot() for a in allocations}
      author.require(before==previous_after,"Previous actual roots lost before caller update")
      wanted=dict(before)
      for name,hex_value in step["update"].items():
       author.require(name in ROOT_NAMES,"Unknown caller update root")
       data=bytes.fromhex(hex_value);allocation=allocations[ROOT_NAMES.index(name)]
       author.require(len(data)==len(allocation.data),"Caller update resized allocation")
       allocation.data[:]=data;model_roots[name]=data;wanted[name]=dict(before[name],bytes_hex=data.hex())
      after={a.name:a.snapshot() for a in allocations}
      author.require(after==wanted and [a.token for a in allocations]==tokens,"Caller update changed another root or object")
      transition=dict(before=before,after=after,requested_updates_hex=step["update"])
      event(events,dict(stage="caller_input_update",group=spec["name"],step=step_index,transition=transition))
      report["between_call_update_events"]+=1
     case=catalog.reuse_case(spec,step,model_roots["first"],model_roots["second"],step_index)
     context=dict(group=spec["name"],step=step_index,python_object_identities=tokens,previous_actual_after=previous_after,transition=transition)
     row=observe(case,engine,"same_allocation_source",reuse_index,journal,events,allocations,context)
     observed=row["observed"]
     if previous_after is not None:
      author.require(observed["allocations"]["before"]==(transition["after"] if transition else previous_after),"Same-allocation history reset")
     author.require([a.token for a in allocations]==tokens and observed["return_code"]==step["expected_return"],"Reuse object or literal return differs")
     previous_after=observed["allocations"]["after"]
     model_roots={"first":bytes.fromhex(row["model"]["first_after_hex"]),"second":bytes.fromhex(row["model"]["second_after_hex"])}
     sequence.append(dict(case_id=case["id"],step=step_index,export=case["export"],
                          return_code=observed["return_code"],python_object_identities=tokens,literal_return_verified=True))
     reuse_index+=1
    report["same_allocation_sequences"].append(dict(name=spec["name"],calls=sequence,python_object_identities=tokens,final_actual_roots=previous_after))
  author.require(report["ordinary_source_calls"]==len(rows) and report["incorrect_source_calls"]==3 and
                 report["same_allocation_source_calls"]==8,"Source call schedule differs")
  author.require(report["source_attempt_count"]==report["source_call_count"]==len(rows)+11 and
                 report["active_attempt"] is None,"Source invocation completion differs")
  author.require(report["between_call_update_events"]==2 and report["event_count"]==2*report["source_call_count"]+2,"Event/update count differs")
  author.require(all_source_inputs()==report["inputs"],"Frozen inputs changed during interpretation")
  report["status"]="PASS_SOURCE_ONLY"
 except BaseException as error:
  report.update(status="FAIL_SOURCE_ONLY",error=repr(error),traceback=traceback.format_exc());raise
 finally:
  for name,path in (("journal",journal_path),("call_events",event_path)):
   if path.is_file():report[name]=identity(path)
  files=[identity(path) for path in sorted(wire_dir.iterdir())]
  saved(output/"load-trace-files.json",dict(schema="heptakernel.ucs2-source-load-traces.v1",files=files))
  report["load_trace_inventory"]=identity(output/"load-trace-files.json")
  report["unique_load_trace_files"]=len(files);report["compressed_load_trace_bytes"]=sum(row["bytes"] for row in files)
  saved(output/"report.json",report)
 print(json.dumps({key:report[key] for key in ("status","source_attempt_count","source_call_count",
  "ordinary_source_calls","incorrect_source_calls","same_allocation_source_calls","event_count",
  "between_call_update_events","bounds","unique_load_trace_files","compressed_load_trace_bytes")},sort_keys=True))
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",type=Path,required=True)
 parser.add_argument("--preflight",action="store_true");args=parser.parse_args()
 if args.preflight:
  sys.addaudithook(execution_guard);result=preflight()
  args.output.mkdir(parents=True,exist_ok=False);saved(args.output/"report.json",result)
  print(json.dumps(dict(status=result["status"],source_inputs=len(result["inputs"]),
   ordinary_cases=result["scheduled_ordinary_calls"],incorrect_witnesses=3,same_allocation_calls=8,caller_updates=2,
   HIA_interpretation_calls=0,compiler_calls=0,native_calls=0),sort_keys=True))
 else:run(args.output)
if __name__=="__main__":main()
