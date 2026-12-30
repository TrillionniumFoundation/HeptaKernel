#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure typed-source observations for fixed Linux ucs2_strncmp.

Every byte load is retained as logical-view-u8/index-le64/value-u8. Both views
are readonly during calls and may share one actual bytearray backend. Logical
view tags remain separate from physical allocation identity. Reuse preserves
real Python bytearray identities;
only explicitly recorded caller updates can change those roots between calls.
No author/model/interpreter is run by merely preparing this source artifact.
"""
from __future__ import annotations
import argparse,ast,gzip,hashlib,json,struct,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_linux_ucs2_compare_v1 as author
import linux_ucs2_compare_v1_cases as catalog
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK64=(1<<64)-1
ROOT_NAMES=("first","second")
RECORD_BYTES=10
class Allocation:
 def __init__(self,name,data):
  author.require(name in (*ROOT_NAMES,"shared") and type(data) is bytes,"Complete named source allocation required")
  self.name=name;self.data=bytearray(data);self.token=id(self.data)
 def snapshot(self):
  author.require(id(self.data)==self.token,"A caller backend object was replaced")
  return dict(name=self.name,allocation_object_identity=id(self),python_object_identity=self.token,
              bytes=len(self.data),bytes_hex=bytes(self.data).hex())
def physical_snapshot(allocations):
 """Retain each actual Allocation/bytearray once, even when two views alias."""
 result=[];seen={}
 for allocation in allocations:
  author.require(isinstance(allocation,Allocation),"Physical source allocation required")
  snapshot=allocation.snapshot();token=allocation.token
  if token in seen:
   author.require(allocation is seen[token],"One backend must retain one Allocation identity")
  else:
   seen[token]=allocation;result.append(snapshot)
 return result
class View:
 def __init__(self,allocation,offset,length,mutable,name=None):
  author.require(isinstance(allocation,Allocation),"Source allocation required")
  author.require(type(offset) is int and 0<=offset<=len(allocation.data),"Source view base")
  author.require(type(length) is int and 0<=length<=MASK64,"Complete raw u64 length required")
  author.require(type(mutable) is bool,"Explicit source view mutability")
  name=allocation.name if name is None else name
  author.require(name in ROOT_NAMES,"Explicit logical view name required")
  self.name=name;self.allocation=allocation;self.offset=offset;self.length=length;self.mutable=mutable
 def description(self):
  return dict(root=self.name,physical_root=self.allocation.name,
              allocation_object_identity=id(self.allocation),python_object_identity=self.allocation.token,
              view_offset=self.offset,declared_length=self.length,mutable=self.mutable)
class Engine:
 def __init__(self,raw):
  self.raw=raw;self.validation=author.validate(raw);self.functions=author.parse_structure(raw);self.last=None
 def evaluate(self,export,first,second,raw_count):
  author.require(export==catalog.EXPORT and isinstance(first,View) and isinstance(second,View),"Known comparison and two views required")
  author.require(first.name=="first" and second.name=="second" and
                 not first.mutable and not second.mutable,"Two readonly logical source views required")
  author.require(type(raw_count) is int and 0<=raw_count<=MASK64,"Full u64 count required")
  views=(first,second);arguments=[first,second,raw_count]
  before={view.name:view.allocation.snapshot() for view in views};wire=bytearray()
  physical_before=physical_snapshot([v.allocation for v in views])
  stats=dict(instructions=0,block_visits=0,loads=0,loads_by_root={"first":0,"second":0},
   ordered_stores=[],maximum_depth=0,checked_shifts=[],function_invocations={},
   maximum_load_offset_by_root={"first":None,"second":None},maximum_store_offset_by_root={"first":None,"second":None})
  self.last=dict(before=before,physical_before=physical_before,views=[v.description() for v in views],stats=stats,load_wire=wire,allocations=[v.allocation for v in views])
  budget=author.source_budget(export,first.length,second.length,raw_count)
  stats["applied_symbolic_budget"]=budget
  def step():
   stats["instructions"]+=1
   author.require(stats["instructions"]<=budget["instructions"],"Comparison source instruction bound exceeded")
  def load(view,index):
   author.require(isinstance(view,View) and not view.mutable and type(index) is int and 0<=index<view.length,"Source load outside readonly declared view")
   absolute=view.offset+index
   author.require(absolute<len(view.allocation.data),"Source load outside retained resident allocation")
   value=view.allocation.data[absolute];name=view.name;tag=ROOT_NAMES.index(name)
   wire.extend(bytes((tag,))+index.to_bytes(8,"little")+bytes((value,)))
   stats["loads"]+=1;stats["loads_by_root"][name]+=1
   previous=stats["maximum_load_offset_by_root"][name]
   stats["maximum_load_offset_by_root"][name]=index if previous is None else max(previous,index)
   author.require(stats["loads"]<=budget["loads"],"Comparison source load bound exceeded")
   return value
  def store(view,index,value):
   raise ValueError("The comparison source has no permitted store")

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
  after={view.name:view.allocation.snapshot() for view in views}
  physical_after=physical_snapshot([v.allocation for v in views])
  author.require(after==before and physical_after==physical_before,
                 "A comparison changed, resized or replaced a complete caller backend")
  self.verify_access_contract(views,raw_count,before,after,status,wire,stats)
  verify_trace(views,before,after,wire,stats["ordered_stores"])
  self.last.update(after=after,physical_after=physical_after,return_code=status,complete=True)
  return dict(return_code=status,first_after_hex=after["first"]["bytes_hex"],second_after_hex=after["second"]["bytes_hex"],
   allocations=dict(before=before,after=after),physical_allocations=dict(before=physical_before,after=physical_after),
   readonly_views_share_backend=first.allocation is second.allocation,
   physical_load_counts={str(a.token):sum(stats["loads_by_root"][v.name] for v in views if v.allocation is a)
                         for a in {id(v.allocation):v.allocation for v in views}.values()},
   views=[v.description() for v in views],trace=stats,load_wire=bytes(wire))
 def verify_access_contract(self,views,count,before,after,status,wire,stats):
  n=views[0].length;m=views[1].length
  author.require(status in (0,1,MASK64,author.BAD_SHAPE),"Comparison result is not a declared u64 return")
  author.require(before==after and not stats["ordered_stores"],"Readonly comparison wrote a caller root")
  bad=n>author.MAX_VIEW or m>author.MAX_VIEW or n&1 or m&1
  if bad:
   author.require(status==author.BAD_SHAPE and stats["loads"]==0 and not wire,"Metadata refusal loaded caller data")
   return
  initial=[]
  for view in views:
   root=bytes.fromhex(before[view.name]["bytes_hex"])
   raw=root[view.offset:view.offset+view.length]
   author.require(len(raw)==view.length,"An admitted view is not fully resident")
   initial.append(raw)
  author.require(len(wire)%(4*RECORD_BYTES)==0 and stats["loads"]==len(wire)//RECORD_BYTES,"Incomplete comparison pair trace")
  pairs=len(wire)//(4*RECORD_BYTES)
  bound=min(count,n//2,m//2)
  author.require(pairs<=bound and stats["loads_by_root"]=={"first":2*pairs,"second":2*pairs},"Pair residency or raw-count access bound exceeded")
  for pair in range(pairs):
   for tag,lane in ((0,0),(0,1),(1,0),(1,1)):
    ordinal=4*pair+2*tag+lane;offset=2*pair+lane
    wanted=bytes((tag,))+offset.to_bytes(8,"little")+initial[tag][offset:offset+1]
    author.require(wire[ordinal*RECORD_BYTES:(ordinal+1)*RECORD_BYTES]==wanted,"Left/right LE16 read order or value changed")
  if self.validation["variant"]=="correct":
   a=struct.unpack("<"+"H"*(n//2),initial[0]);b=struct.unpack("<"+"H"*(m//2),initial[1])
   first_event=next((i for i in range(bound) if a[i]!=b[i] or a[i]==0),None)
   required=bound if first_event is None else first_event+1
   author.require(pairs==required,"Correct source loaded an ignored suffix or skipped a required pair")
   missing=first_event is None and count>bound
   author.require((status==author.BAD_SHAPE)==missing,"Required-pair shortage outcome changed")
  # Deliberately incorrect templates retain shape, residency and ordered-load
  # checks. Their changed early-stop behavior is bound by exact wrong witnesses
  # in observe(), rather than incorrectly requiring the correct read schedule.
def verify_trace(views,before,after,wire,stores):
 author.require(not stores and before==after and len(wire)%RECORD_BYTES==0,"Readonly trace changed complete roots")
 for at in range(0,len(wire),RECORD_BYTES):
  tag=wire[at];offset=int.from_bytes(wire[at+1:at+9],"little")
  author.require(tag<len(views),"Unknown load root")
  view=views[tag];name=view.name;root=bytes.fromhex(before[name]["bytes_hex"])
  absolute=view.offset+offset
  author.require(not view.mutable and 0<=offset<view.length and absolute<len(root) and root[absolute]==wire[at+9],"Load does not reconstruct against the complete readonly root")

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
 for path in [author.SOURCE,author.ABI,author.LOCK,catalog.VECTORS,catalog.ALIAS_VECTORS]+[ROOT/row["local_path"] for row in author.PARENTS]:
  result[str(path)]=identity(path)
 for row in author.fixed_inputs():result[row["path"]]=identity(row["path"])
 return result
def preflight():
 author_report=author.check();model_report=catalog.preflight();rows=catalog.cases();wrong=catalog.controls()
 for row in rows:catalog.case_inputs(row)
 for row in wrong:catalog.case_inputs(row,True)
 author.require(tuple(catalog.EXPORTS)==tuple(author.EXPORTS),"Model/ABI exports differ")
 author.require(len({row["id"] for row in rows})==len(rows) and len(wrong)==3 and
                {row["variant"] for row in wrong}==set(author.VARIANTS[1:]),"Case/variant inventory differs")
 for variant in author.VARIANTS:Engine(author.template(variant))
 return dict(schema="heptakernel.ucs2-compare-source-preflight.v1",status="PASS_SOURCE_PREFLIGHT",
  inputs=all_source_inputs(),author_check=author_report,model_preflight=model_report,
  scheduled_ordinary_calls=len(rows),scheduled_wrong_calls=3,scheduled_same_allocation_calls=8,
  scheduled_readonly_alias_calls=len(catalog.alias_specs()),
  scheduled_between_call_updates=3,HIA_interpretation_calls=0,compiler_calls=0,native_calls=0,
  original_C_calls=0,subject_library_loads=0,guest_calls=0)

def retain_wire(directory,raw):
 digest=hashlib.sha256(raw).hexdigest();path=directory/(digest+".bin.gz")
 if not path.exists():
  with path.open("xb") as stream:
   with gzip.GzipFile(fileobj=stream,mode="wb",mtime=0,filename="") as zipped:zipped.write(raw)
 with gzip.open(path,"rb") as stream:author.require(stream.read()==raw,"Lossless load trace retention differs")
 return dict(file=identity(path),uncompressed_bytes=len(raw),uncompressed_sha256=digest,
  records=len(raw)//RECORD_BYTES,record_bytes=RECORD_BYTES,format="root-u8,relative-index-le64,value-u8",
  root_mapping={"0":"first","1":"second"},root_tags_are_logical_views=True,
  physical_backend_mapping="Each observation views[] binds the logical tag to an actual object identity and base offset.",
  store_interleave_field="loads_before",full_load_bytes_retained=True)
def run(output):
 sys.addaudithook(execution_guard)
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema="heptakernel.ucs2-compare-typed-source-observations.v1",status="RUNNING_SOURCE_ONLY",
  source_attempt_count=0,source_call_count=0,active_attempt=None,ordinary_source_calls=0,
  incorrect_source_calls=0,same_allocation_source_calls=0,readonly_alias_source_calls=0,event_count=0,between_call_update_events=0,
  families={},returns={},exports={},wrong_source_observations=[],same_allocation_sequences=[],readonly_alias_observations=[],
  bounds={export:dict(maximum_instructions=0,maximum_loads=0,maximum_stores=0,maximum_call_depth=0,
                     maximum_load_offset=None,maximum_store_offset=None) for export in author.EXPORTS},
  scope=dict(typed_Python_source_interpretation=True,complete_bytearray_roots=True,
   independent_model="Unsigned LE16 tuples and the first unequal or zero pair in a bounded zipped prefix.",
   full_raw_u64_view_lengths_and_count=True,load_trace_record_bytes=RECORD_BYTES,
   trace_root_names_identify_logical_views=True,readonly_aliases_use_one_actual_backend=True,
   physical_backend_snapshots_deduplicated=True,each_logical_view_retains_its_own_bounds=True,
   ordered_stores_and_load_values_lossless=True,maximum_access_offsets_separate_from_total_access_counts=True,
   large_metadata_refusals_are_not_fabricated_resident_allocations=True,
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
  count=2;names=ROOT_NAMES
  if allocations is None:allocations=tuple(Allocation(name,data) for name,data in zip(names,roots[:count],strict=True))
  author.require(len(allocations)==count and
                 tuple(bytes(a.data) for a in allocations)==tuple(roots[:count]),"Actual complete before-roots differ from case")
  views=tuple(View(a,case[name+"_offset"],case[name+"_length"],False,name) for a,name in zip(allocations,names,strict=True))
  event(events,dict(stage="source_attempt",index=index,kind=kind,source=sources[active.validation["variant"]],
       case=case,allocations={name:a.snapshot() for name,a in zip(names,allocations,strict=True)},
       physical_allocations=physical_snapshot(allocations),views=[v.description() for v in views],sequence_context=sequence_context))
  report["source_attempt_count"]+=1;report["active_attempt"]=dict(index=index,kind=kind,case_id=case["id"],complete_return=False)
  try:observed=active.evaluate(case["export"],views[0],views[1],case["raw_count"])
  except BaseException:
   partial=active.last
   if partial is not None:
    event(events,dict(stage="source_incomplete",index=index,kind=kind,case=case,error=traceback.format_exc(),
      before=partial["before"],after={name:a.snapshot() for name,a in zip(names,allocations,strict=True)},
      physical_before=partial["physical_before"],physical_after=physical_snapshot(allocations),views=partial["views"],
      trace=partial["stats"],load_trace=retain_wire(wire_dir,bytes(partial["load_wire"]))))
   raise
  report["source_call_count"]+=1
  counter={"ordinary_source":"ordinary_source_calls","incorrect_source":"incorrect_source_calls","same_allocation_source":"same_allocation_source_calls","readonly_alias_source":"readonly_alias_source_calls"}[kind]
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
   author.require(not observed["trace"]["ordered_stores"],"Readonly comparison produced a store")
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
  rows=catalog.cases();wrong=catalog.controls();aliases=catalog.alias_specs();engine=Engine(author.SOURCE.read_bytes())
  with gzip.open(journal_path,"wb") as journal,gzip.open(event_path,"wb") as events:
   for index,case in enumerate(rows):observe(case,engine,"ordinary_source",index,journal,events)
   for index,case in enumerate(wrong):observe(case,Engine(author.template(case["variant"])),"incorrect_source",index,journal,events)
   for index,spec in enumerate(aliases):
    backend=Allocation("shared",bytes.fromhex(spec["backend_hex"]));allocations=(backend,backend)
    author.require(allocations[0] is allocations[1] and allocations[0].data is allocations[1].data,
                   "Readonly alias schedule must use one actual backend, not copies")
    token=backend.token;object_id=id(backend);case=catalog.alias_case(spec)
    context=dict(alias_literal=spec,allocation_object_identity=object_id,python_object_identity=token,
                 single_actual_shared_backend=True)
    row=observe(case,engine,"readonly_alias_source",index,journal,events,allocations,context)
    observed=row["observed"];physical=observed["physical_allocations"]
    author.require(allocations[0] is allocations[1] is backend and id(backend)==object_id and
                   id(backend.data)==token and observed["readonly_views_share_backend"],"Actual shared backend identity changed")
    author.require(len(physical["before"])==len(physical["after"])==1 and physical["before"]==physical["after"],
                   "Alias call did not retain exactly one unchanged physical backend")
    author.require(observed["allocations"]["before"]["first"]==observed["allocations"]["before"]["second"] and
                   all(view["python_object_identity"]==token and view["allocation_object_identity"]==object_id for view in observed["views"]),
                   "Logical aliases were not bound to the actual shared identity")
    author.require(observed["return_code"]==int(spec["return_decimal"]) and
                   observed["trace"]["loads"]==4*int(spec["pairs_decimal"]),
                   "Alias result or exact required-pair trace differs from the manual literal")
    author.require(observed["physical_load_counts"]=={str(token):observed["trace"]["loads"]},
                   "Shared physical load count did not include both logical views")
    report["readonly_alias_observations"].append(dict(name=spec["name"],return_code=observed["return_code"],
      pairs_inspected=observed["trace"]["loads"]//4,views=observed["views"],
      physical_allocations=physical,logical_and_physical_identity_checked=True,
      single_actual_shared_backend=True,complete_backend_unchanged=True,literal_return_and_pair_count_verified=True))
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
     sequence.append(dict(case_id=case["id"],step=step_index,export=catalog.EXPORT,
                          return_code=observed["return_code"],python_object_identities=tokens,literal_return_verified=True))
     reuse_index+=1
    report["same_allocation_sequences"].append(dict(name=spec["name"],calls=sequence,python_object_identities=tokens,final_actual_roots=previous_after))
  author.require(report["ordinary_source_calls"]==len(rows) and report["incorrect_source_calls"]==3 and
                 report["same_allocation_source_calls"]==8 and report["readonly_alias_source_calls"]==len(aliases)==16,"Source call schedule differs")
  author.require(report["source_attempt_count"]==report["source_call_count"]==len(rows)+11+len(aliases) and
                 report["active_attempt"] is None,"Source invocation completion differs")
  author.require(report["between_call_update_events"]==3 and report["event_count"]==2*report["source_call_count"]+3,"Event/update count differs")
  author.require(all_source_inputs()==report["inputs"],"Frozen inputs changed during interpretation")
  report["status"]="PASS_SOURCE_ONLY"
 except BaseException as error:
  report.update(status="FAIL_SOURCE_ONLY",error=repr(error),traceback=traceback.format_exc());raise
 finally:
  for name,path in (("journal",journal_path),("call_events",event_path)):
   if path.is_file():report[name]=identity(path)
  files=[identity(path) for path in sorted(wire_dir.iterdir())]
  saved(output/"load-trace-files.json",dict(schema="heptakernel.ucs2-compare-source-load-traces.v1",files=files))
  report["load_trace_inventory"]=identity(output/"load-trace-files.json")
  report["unique_load_trace_files"]=len(files);report["compressed_load_trace_bytes"]=sum(row["bytes"] for row in files)
  saved(output/"report.json",report)
 print(json.dumps({key:report[key] for key in ("status","source_attempt_count","source_call_count",
  "ordinary_source_calls","incorrect_source_calls","same_allocation_source_calls","readonly_alias_source_calls","event_count",
  "between_call_update_events","bounds","unique_load_trace_files","compressed_load_trace_bytes")},sort_keys=True))
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",type=Path,required=True)
 parser.add_argument("--preflight",action="store_true");args=parser.parse_args()
 if args.preflight:
  sys.addaudithook(execution_guard);result=preflight()
  args.output.mkdir(parents=True,exist_ok=False);saved(args.output/"report.json",result)
  print(json.dumps(dict(status=result["status"],source_inputs=len(result["inputs"]),
   ordinary_cases=result["scheduled_ordinary_calls"],incorrect_witnesses=3,same_allocation_calls=8,
   readonly_alias_calls=result["scheduled_readonly_alias_calls"],caller_updates=3,
   HIA_interpretation_calls=0,compiler_calls=0,native_calls=0),sort_keys=True))
 else:run(args.output)
if __name__=="__main__":main()
