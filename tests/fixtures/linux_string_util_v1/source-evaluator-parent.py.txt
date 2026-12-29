#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure typed-source interpretation of bounded parse_option_str/next_arg HIA.

The two source roots are independent Python bytearrays. Every load is retained
losslessly as a4-byte(root,index-low,index-high,value) record; every store retains
its byte before/after, instruction counter and preceding-load ordinal. No compiler,
original C, machine-code target, guest or subject-library load runs here.
"""
from __future__ import annotations
import argparse,ast,gzip,hashlib,importlib,json,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_linux_cmdline_helpers_v1 as author
import linux_cmdline_helpers_v1_cases as catalog
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK64=(1<<64)-1
ROOT_NAMES=("first","second")
class Allocation:
 def __init__(self,name,data):
  author.require(name in ROOT_NAMES and type(data) is bytes,"Complete named source allocation required")
  self.name=name;self.data=bytearray(data)
  self.token=id(self.data)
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
 def evaluate(self,export,first,second):
  author.require(export in author.EXPORTS and isinstance(first,View) and isinstance(second,View),"Two source views required")
  author.require(first.allocation.name=="first" and second.allocation.name=="second" and
                 first.allocation is not second.allocation and first.allocation.data is not second.allocation.data,"Disjoint source allocations required")
  author.require(first.mutable==second.mutable==(export==author.EXPORTS[1]),"Public view types differ")
  before={view.allocation.name:view.allocation.snapshot() for view in (first,second)}
  views=(first,second);wire=bytearray()
  stats=dict(instructions=0,block_visits=0,loads=0,loads_by_root={"first":0,"second":0},
             ordered_stores=[],maximum_depth=0,checked_shifts=[],function_invocations={})
  self.last=dict(before=before,views=[v.description() for v in views],stats=stats,load_wire=wire,allocations=[first.allocation,second.allocation])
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
  status=call(export,[first,second],1)
  after={view.allocation.name:view.allocation.snapshot() for view in views}
  author.require([after[n]["python_object_identity"] for n in ROOT_NAMES]==[before[n]["python_object_identity"] for n in ROOT_NAMES],"Source resized/replaced an allocation")
  self.verify_access_contract(export,views,before,after,status,wire,stats)
  verify_trace(views,before,after,wire,stats["ordered_stores"])
  self.last["after"]=after;self.last["return_code"]=status;self.last["complete"]=True
  return dict(return_code=status,first_after_hex=after["first"]["bytes_hex"],second_after_hex=after["second"]["bytes_hex"],
              allocations=dict(before=before,after=after),views=[v.description() for v in views],trace=stats,load_wire=bytes(wire))
 def verify_access_contract(self,export,views,before,after,status,wire,stats):
  first,second=views;shape=(1<=first.length<=4096 and (1 if export==author.EXPORTS[0] else 16)<=second.length<=4096)
  stores=stats["ordered_stores"]
  def unchanged():author.require(before==after,"Refusal/readonly call changed a complete allocation")
  if not shape:
   author.require(status==author.HIA_BAD_SHAPE and stats["loads"]==0 and not stores,"Shape refusal performed data access")
   unchanged();return
  initial=[bytes.fromhex(before[v.allocation.name]["bytes_hex"])[v.offset:v.offset+v.length] for v in views]
  author.require(all(len(b)==v.length for b,v in zip(initial,views,strict=True)),"Admitted source view not resident")
  nuls=[initial[0].find(b"\0"),initial[1].find(b"\0") if export==author.EXPORTS[0] else None]
  prefix_count=nuls[0]+1 if nuls[0]>=0 else first.length
  for index in range(prefix_count):
   at=4*index;author.require(wire[at:at+4]==bytes((0,index&255,index>>8,initial[0][index])),"First-NUL scan order differs")
  if nuls[0]<0:
   author.require(status==author.HIA_BAD_SHAPE and stats["loads"]==first.length and not stores,"Missing first NUL access contract")
   unchanged();return
  if export==author.EXPORTS[0]:
   second_count=nuls[1]+1 if nuls[1]>=0 else second.length
   for index in range(second_count):
    at=4*(prefix_count+index)
    author.require(wire[at:at+4]==bytes((1,index&255,index>>8,initial[1][index])),"Option first-NUL scan order differs")
   if nuls[1]<0:
    author.require(status==author.HIA_BAD_SHAPE and stats["loads"]==prefix_count+second.length and not stores,"Missing option NUL access contract")
    unchanged();return
   author.require(status in (0,1) and not stores,"Readonly parse result/access contract");unchanged()
  else:
   author.require(0<=status<=nuls[0] and stats["loads_by_root"]["second"]==0,"Next cursor or metadata load contract")
   argument_stores=[x for x in stores if x["root"]=="first"];metadata=[x for x in stores if x["root"]=="second"]
   author.require(len(argument_stores)<=3 and all(x["after"]==0 and x["offset"]<=nuls[0] for x in argument_stores),"Argument mutation contract")
   author.require([x["offset"] for x in metadata]==list(range(16)) and stores==argument_stores+metadata,"Ordered argument/metadata publication")
   raw=bytes.fromhex(after["second"]["bytes_hex"]);at=second.offset
   parameter=int.from_bytes(raw[at:at+8],"little");value=int.from_bytes(raw[at+8:at+16],"little")
   author.require(0<=parameter<=nuls[0] and (value==MASK64 or 0<=value<=nuls[0]),"Metadata offset escapes original NUL")
  for at in range(0,len(wire),4):
   tag=wire[at];index=wire[at+1]|wire[at+2]<<8
   author.require(tag in (0,1) and nuls[tag] is not None and 0<=index<=nuls[tag],"Source loaded ignored suffix")
def verify_trace(views,before,after,wire,stores):
 author.require(len(wire)%4==0,"Incomplete fixed-width source load record")
 roots={name:bytearray.fromhex(before[name]["bytes_hex"]) for name in ROOT_NAMES};pending=0
 def apply(row):
  nonlocal pending
  name=row["root"];view=views[ROOT_NAMES.index(name)];offset=row["offset"];absolute=view.offset+offset
  author.require(row["allocation_offset"]==absolute and roots[name][absolute]==row["before"],"Store before-byte reconstruction differs")
  roots[name][absolute]=row["after"];pending+=1
 for ordinal in range(len(wire)//4+1):
  while pending<len(stores) and stores[pending]["loads_before"]==ordinal:apply(stores[pending])
  if ordinal==len(wire)//4:break
  at=ordinal*4;tag=wire[at];offset=wire[at+1]|wire[at+2]<<8
  author.require(tag<2,"Unknown source root in load wire");view=views[tag];name=ROOT_NAMES[tag]
  author.require(offset<view.length and view.offset+offset<len(roots[name]) and roots[name][view.offset+offset]==wire[at+3],"Recorded source load byte differs from ordered memory history")
 author.require(pending==len(stores),"Unapplied or out-of-order store record")
 for name in ROOT_NAMES:author.require(bytes(roots[name]).hex()==after[name]["bytes_hex"],"Lossless trace does not reconstruct full post-root")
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
 fields={"id","family","export","first_hex","second_hex","first_length","second_length","first_offset","second_offset"}
 if control:fields|={"variant","wrong_return_code","wrong_first_after_hex","wrong_second_after_hex"}
 author.require(type(case) is dict and set(case)==fields,"Unexpected source case fields")
 author.require(type(case["id"]) is str and case["id"] and type(case["family"]) is str and case["family"],"Stable source case labels")
 author.require(case["export"] in author.EXPORTS,"Unknown source case entry")
 roots=[]
 for name in ROOT_NAMES:
  value=case[name+"_hex"];author.require(type(value) is str and bytes.fromhex(value).hex()==value,"Complete canonical root bytes required")
  raw=bytes.fromhex(value);roots.append(raw)
  author.require(type(case[name+"_length"]) is int and 0<=case[name+"_length"]<=MASK64,"Complete raw u64 view length")
  author.require(type(case[name+"_offset"]) is int and 0<=case[name+"_offset"]<=len(raw),"View base outside retained root")
 if control:
  author.require(case["variant"] in author.VARIANTS[1:],"Unknown wrong-source variant")
  author.require(type(case["wrong_return_code"]) is int and 0<=case["wrong_return_code"]<=MASK64,"Wrong return is not u64")
  for name in ROOT_NAMES:
   value=case["wrong_"+name+"_after_hex"]
   author.require(type(value) is str and bytes.fromhex(value).hex()==value,"Exact wrong post-root bytes required")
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
 author.check();rows=catalog.cases();wrong=catalog.controls()
 for row in rows:case_inputs(row)
 for row in wrong:case_inputs(row,control=True)
 author.require(len({r["id"] for r in rows})==len(rows) and len(wrong)==3 and {r["variant"] for r in wrong}==set(author.VARIANTS[1:]),"Case/variant inventory")
 for name in author.VARIANTS:Engine(author.template(name))
 return dict(schema="heptakernel.cmdline-helpers-source-preflight.v1",status="PASS_SOURCE_PREFLIGHT",
  inputs=all_source_inputs(),scheduled_ordinary_calls=len(rows),scheduled_wrong_calls=3,
  scheduled_original_sequential_calls=7,scheduled_extra_reuse_calls=6,scheduled_between_call_updates=4,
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
 sources_dir=output/"sources";sources_dir.mkdir()
 wire_dir=output/"load-traces";wire_dir.mkdir()
 sources={}
 for variant in author.VARIANTS:
  path=sources_dir/(variant+".hepta")
  with path.open("xb") as f:f.write(author.template(variant))
  sources[variant]=identity(path)
 rows=catalog.cases();wrong=catalog.controls();engine=Engine(author.SOURCE.read_bytes())
 journal_path=output/"source-calls.jsonl.gz";event_path=output/"source-events.jsonl.gz"
 report=dict(schema="heptakernel.cmdline-helpers-typed-source-observations.v1",status="RUNNING_SOURCE_ONLY",
  inputs=preflight_result["inputs"],preflight=identity(output/"source-preflight.json"),interpreted_sources=sources,
  scope=dict(typed_Python_source_interpretation=True,original_KUnit_literals_used_without_executing_KUnit=True,
   ordinary_source_roots="Independent Python bytearrays with recorded object identities; not machine-code/native allocations.",
   independent_model="bytes.startswith/find plus quote-prefix parity, original ctype table and ordered byte postprocessing",
   full_raw_u64_view_lengths=True,whole_enclosing_roots_observed=True,ordered_store_events_complete=True,
   all_load_values_and_order_retained_losslessly=True,load_trace_record_bytes=4,
   source_budget_policy="New component bounds only; no scalar/options limits changed.",
   native_qualification=False,compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0,
   machine_stack_measured=False,native_stack_budget_unchanged=65536,default_runtime_adopted=False),
  scheduled_ordinary_source_cases=len(rows),scheduled_wrong_witnesses=3,
  scheduled_original_sequential_calls=7,scheduled_extra_reuse_calls=6,
  source_attempt_count=0,source_call_count=0,active_attempt=None,ordinary_source_calls=0,incorrect_source_calls=0,original_sequential_source_calls=0,
  extra_reuse_source_calls=0,event_count=0,between_call_update_events=0,families={},returns={},exports={},
  bounds={export:dict(maximum_instructions=0,maximum_loads=0,maximum_stores=0,maximum_call_depth=0) for export in author.EXPORTS},
  budgets=author.SOURCE_BUDGETS,wrong_source_observations=[],original_sequences=[],extra_reuse_sequences=[])
 def event(stream,row):
  stream.write(canonical(dict(event_index=report["event_count"],**row)));stream.flush();report["event_count"]+=1
 def observe(case,active,kind,index,journal,events,allocations=None,sequence_context=None):
  first_bytes,second_bytes=case_inputs(case,control=kind=="incorrect_source")
  expected=catalog.expected(case)
  author.require(type(expected) is dict and set(expected)=={"return_code","first_after_hex","second_after_hex",
                  "original_entries","ordered_stores","parameter_offset","value_offset"},"Independent model result fields")
  if allocations is None:allocations=(Allocation("first",first_bytes),Allocation("second",second_bytes))
  author.require(tuple(bytes(a.data) for a in allocations)==(first_bytes,second_bytes),"Actual prior allocation differs from requested complete source before-roots")
  mutable=case["export"]==author.EXPORTS[1]
  views=tuple(View(a,case[name+"_offset"],case[name+"_length"],mutable) for a,name in zip(allocations,ROOT_NAMES,strict=True))
  attempt=dict(stage="source_attempt",index=index,kind=kind,source=sources[active.validation["variant"]],case=case,
               allocations={a.name:a.snapshot() for a in allocations},views=[v.description() for v in views],sequence_context=sequence_context)
  event(events,attempt)
  report["source_attempt_count"]+=1;report["active_attempt"]=dict(index=index,kind=kind,case_id=case["id"],complete_return=False)
  try:observed=active.evaluate(case["export"],*views)
  except BaseException:
   partial=active.last
   if partial is not None:
    event(events,dict(stage="source_incomplete",index=index,kind=kind,case=case,
     error=traceback.format_exc(),before=partial["before"],after={a.name:a.snapshot() for a in allocations},
     views=partial["views"],trace=partial["stats"],load_trace=retain_wire(wire_dir,bytes(partial["load_wire"]))))
   raise
  report["source_call_count"]+=1
  counter={"ordinary_source":"ordinary_source_calls","incorrect_source":"incorrect_source_calls",
           "original_sequential_source":"original_sequential_source_calls","extra_reuse_source":"extra_reuse_source_calls"}[kind]
  report[counter]+=1
  report["active_attempt"]["complete_return"]=True
  raw=observed.pop("load_wire");observed["load_trace"]=retain_wire(wire_dir,raw)
  event(events,dict(stage="source_return",index=index,kind=kind,case_id=case["id"],observed=observed,sequence_context=sequence_context))
  comparable=tuple(observed[k] for k in ("return_code","first_after_hex","second_after_hex"))
  wanted=tuple(expected[k] for k in ("return_code","first_after_hex","second_after_hex"))
  if kind=="incorrect_source":
   wrong_expected=(case["wrong_return_code"],case["wrong_first_after_hex"],case["wrong_second_after_hex"])
   author.require(comparable==wrong_expected and comparable!=wanted,"Wrong-source witness did not produce its exact distinct outcome")
   report["wrong_source_observations"].append(dict(variant=case["variant"],case_id=case["id"],return_code=observed["return_code"],
     first_after_hex=observed["first_after_hex"],second_after_hex=observed["second_after_hex"],discrepancy_detected=True))
  else:
   author.require(comparable==wanted,"Source result/full roots differ from independent byte model: "+case["id"])
   projected=[{k:v for k,v in row.items() if k not in ("instruction","loads_before")} for row in observed["trace"]["ordered_stores"]]
   author.require(projected==expected["ordered_stores"],"Source ordered writes differ from independent model: "+case["id"])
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
   for index,case in enumerate(wrong):
    observe(case,Engine(author.template(case["variant"])),"incorrect_source",index,journal,events)
   original_index=0
   for group in catalog.original_sequences():
    initial=bytes.fromhex(group["input_hex"]);metadata=catalog.poison(24,len(report["original_sequences"]))
    allocations=(Allocation("first",initial),Allocation("second",metadata))
    model_first=initial;model_second=metadata;actual_cursor=0;model_cursor=0;sequence=[]
    tokens=[a.token for a in allocations];previous_after=None
    for step,literal in enumerate(group["calls"]):
     author.require(actual_cursor==model_cursor,"Original sequential actual/model cursors differ")
     case=catalog.make_case(group["name"]+"-%d"%step,"original-KUnit-sequential",catalog.NEXT,model_first,model_second,
                            first_offset=model_cursor,first_length=len(model_first)-model_cursor)
     context=dict(group=group["name"],step=step,allocation_cursor_before=actual_cursor,python_object_identities=tokens,
                  previous_actual_after=previous_after,original_literal=literal)
     row=observe(case,engine,"original_sequential_source",original_index,journal,events,allocations,context)
     observed=row["observed"];expected=row["model"]
     if previous_after is not None:author.require(observed["allocations"]["before"]==previous_after,"Original same-allocation history broke")
     author.require([a.token for a in allocations]==tokens,"Original sequence replaced a root")
     raw=bytes(allocations[1].data);parameter=int.from_bytes(raw[:8],"little");value=int.from_bytes(raw[8:16],"little")
     def cstring(position):
      root=bytes(allocations[0].data);return root[position:root.index(0,position)].decode("ascii")
     author.require(cstring(actual_cursor+parameter)==literal["param"],"Actual source original parameter literal differs")
     author.require((None if value==MASK64 else cstring(actual_cursor+value))==literal["value"],"Actual source original value literal differs")
     actual_cursor+=observed["return_code"];model_cursor+=expected["return_code"]
     author.require(cstring(actual_cursor)==literal["next"],"Actual source original next literal differs")
     previous_after=observed["allocations"]["after"]
     sequence.append(dict(case_id=case["id"],step=step,actual_cursor_after=actual_cursor,model_cursor_after=model_cursor,
                          python_object_identities=tokens,original_literal_verified=True))
     model_first=bytes.fromhex(expected["first_after_hex"]);model_second=bytes.fromhex(expected["second_after_hex"])
     original_index+=1
    report["original_sequences"].append(dict(name=group["name"],initial_input_hex=group["input_hex"],
       python_object_identities=tokens,calls=sequence,final_actual_roots=previous_after))
   reuse_index=0
   for spec in catalog.reuse_sequences():
    initial=bytes.fromhex(spec["initial_first_hex"]);metadata=bytes.fromhex(spec["initial_second_hex"])
    allocations=(Allocation("first",initial),Allocation("second",metadata))
    tokens=[a.token for a in allocations];model_first=initial;model_second=metadata;previous_after=None;sequence=[]
    for step,update in enumerate(spec["updates"]):
     transition=None
     if update is not None:
      before={a.name:a.snapshot() for a in allocations}
      author.require(before==previous_after,"Reuse actual previous post-root lost")
      changed=bytes.fromhex(update);author.require(len(changed)==len(allocations[0].data),"Input update changes allocation size")
      allocations[0].data[:]=changed
      after={a.name:a.snapshot() for a in allocations}
      author.require(after["second"]==before["second"] and [a.token for a in allocations]==tokens,"Input update reset metadata/replaced allocation")
      wanted=dict(before);wanted["first"]=dict(before["first"],bytes_hex=changed.hex())
      author.require(after==wanted,"Input update altered other retained bytes")
      transition=dict(before=before,after=after)
      event(events,dict(stage="caller_input_update",group=spec["name"],step=step,transition=transition))
      report["between_call_update_events"]+=1;model_first=changed
     case=catalog.make_case(spec["name"]+"-%d"%step,"same-allocation-extra-reuse",spec["export"],model_first,model_second)
     context=dict(group=spec["name"],step=step,python_object_identities=tokens,previous_actual_after=previous_after,transition=transition)
     row=observe(case,engine,"extra_reuse_source",reuse_index,journal,events,allocations,context)
     if transition is not None:author.require(row["observed"]["allocations"]["before"]==transition["after"],"Reuse update/call binding broke")
     previous_after=row["observed"]["allocations"]["after"]
     model_first=bytes.fromhex(row["model"]["first_after_hex"]);model_second=bytes.fromhex(row["model"]["second_after_hex"])
     sequence.append(dict(case_id=case["id"],step=step,return_code=row["observed"]["return_code"],python_object_identities=tokens))
     reuse_index+=1
    report["extra_reuse_sequences"].append(dict(name=spec["name"],calls=sequence,python_object_identities=tokens,final_actual_roots=previous_after))
  author.require(report["ordinary_source_calls"]==len(rows) and report["incorrect_source_calls"]==3 and
                 report["original_sequential_source_calls"]==7 and report["extra_reuse_source_calls"]==6,"Source call inventory differs")
  author.require(report["source_attempt_count"]==report["source_call_count"]==len(rows)+16 and report["active_attempt"] is None,"Source invocation completion differs")
  author.require(report["between_call_update_events"]==4 and report["event_count"]==2*report["source_call_count"]+4,"Event/caller-update counts differ")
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
   saved(output/"load-trace-files.json",dict(schema="heptakernel.cmdline-helpers-source-load-trace-inventory.v1",files=entries))
   report["load_trace_inventory"]=identity(output/"load-trace-files.json")
   report["unique_load_trace_files"]=len(entries);report["compressed_load_trace_bytes"]=sum(row["bytes"] for row in entries)
  saved(output/"report.json",report)
 print(json.dumps({k:report[k] for k in ("status","source_attempt_count","source_call_count","ordinary_source_calls",
  "incorrect_source_calls","original_sequential_source_calls","extra_reuse_source_calls","event_count","between_call_update_events",
  "bounds","unique_load_trace_files","compressed_load_trace_bytes")},sort_keys=True))
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--output",type=Path,required=True)
 parser.add_argument("--preflight",action="store_true")
 args=parser.parse_args()
 if args.preflight:
  sys.addaudithook(execution_guard)
  result=preflight();args.output.mkdir(parents=True,exist_ok=False);saved(args.output/"report.json",result)
  print(json.dumps(dict(status=result["status"],source_inputs=len(result["inputs"]),ordinary_cases=result["scheduled_ordinary_calls"],
   incorrect_witnesses=3,original_sequential_calls=7,extra_reuse_calls=6,HIA_interpretation_calls=0,compiler_calls=0,native_calls=0),sort_keys=True))
 else:run(args.output)
if __name__=="__main__":main()
