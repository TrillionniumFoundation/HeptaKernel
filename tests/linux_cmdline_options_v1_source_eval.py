#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret fixed get_options HIA as typed Python data against a separate oracle."""
from __future__ import annotations
import argparse,ast,hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_linux_cmdline_options_v1 as author
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK64=(1<<64)-1
STEP_BUDGET=2000000

class View:
 def __init__(self,name,data,mutable):
  self.name=name;self.mutable=mutable
  self.data=bytearray(data) if mutable else bytes(data)

class Engine:
 def __init__(self,raw):
  self.validation=author.validate(raw)
  self.raw=raw;self.functions=author.parse_structure(raw)
 def evaluate(self,export,captured,raw_nints,before_output):
  author.require(export in author.EXPORTS,"Unknown public source entry")
  author.require(type(captured) is bytes and type(before_output) is bytes,"Complete source-test roots required")
  author.require(type(raw_nints) is int and 0<=raw_nints<=MASK64,"Complete raw_nints must be u64")
  input_view=View("input",captured,False);output_view=View("output",before_output,True)
  stats=dict(instructions=0,block_visits=0,input_loads=0,ordered_input_loads=[],
             output_stores=[],maximum_depth=0,checked_shifts=[])
  def load(view,index):
   author.require(isinstance(view,View) and not view.mutable,"Readonly source load required")
   author.require(type(index) is int and 0<=index<len(view.data),"Source read outside complete input")
   stats["input_loads"]+=1
   stats["ordered_input_loads"].append(dict(offset=index,value=view.data[index]))
   return view.data[index]
  def store(view,index,value):
   author.require(isinstance(view,View) and view.mutable,"Exclusive mutable source output required")
   author.require(type(index) is int and 0<=index<len(view.data),"Source write outside complete output")
   author.require(type(value) is int and 0<=value<256,"Source store value is not u8")
   stats["output_stores"].append(dict(offset=index,before=view.data[index],after=value))
   view.data[index]=value
  def call(name,arguments,depth):
   author.require(depth<=5,"Unexpected source call depth")
   stats["maximum_depth"]=max(depth,stats["maximum_depth"])
   function=self.functions[name];block_name="start";values=list(arguments)
   while True:
    block=function["blocks"][block_name]
    author.require(len(values)==len(block["parameters"]),"Interpreter edge arity")
    env={param:value for (param,_),value in zip(block["parameters"],values,strict=True)}
    stats["block_visits"]+=1
    for statement in block["statements"]:
     stats["instructions"]+=1;author.require(stats["instructions"]<=STEP_BUDGET,"Source instruction budget exceeded")
     op=statement["op"];args=[env[key] for key in statement["args"]];attrs=statement["attrs"];kind=statement["kind"]
     if op=="const":value=attrs["value"]
     elif op=="buffer.len":value=len(args[0].data)
     elif op=="buffer.load":value=load(*args)
     elif op=="buffer.store":store(*args);continue
     elif op=="call":value=call(attrs["function"],args,depth+1)
     elif op=="int.cast":value=args[0]&({"u8":255,"u64":MASK64,"usize":MASK64}[kind])
     elif op=="bool.or":value=args[0] or args[1]
     elif op=="bool.and":value=args[0] and args[1]
     elif op=="select":
      author.require(type(args[0]) is bool,"Select condition is not bool")
      value=args[1] if args[0] else args[2]
     elif op.startswith("compare."):
      left,right=args
      value={"compare.eq":lambda:left==right,"compare.ne":lambda:left!=right,
             "compare.lt":lambda:left<right,"compare.le":lambda:left<=right,
             "compare.gt":lambda:left>right,"compare.ge":lambda:left>=right}[op]()
     else:
      width=8 if kind=="u8" else 64;mask=(1<<width)-1;left,right=args
      if op=="int.add.wrap":value=(left+right)&mask
      elif op=="int.sub.wrap":value=(left-right)&mask
      elif op=="int.mul.wrap":value=(left*right)&mask
      elif op=="bit.and":value=left&right
      elif op=="bit.or":value=left|right
      elif op in ("int.shl.checked","int.shr.checked"):
       author.require(type(right) is int and 0<=right<width,"Source checked shift would trap")
       stats["checked_shifts"].append(dict(operation=op,width=width,amount=right))
       value=((left<<right)&mask) if op=="int.shl.checked" else left>>right
      else:raise ValueError("Unsupported source instruction "+op)
     if kind=="bool":author.require(type(value) is bool,"Interpreter result is not bool")
     else:author.require(type(value) is int and 0<=value<=({"u8":255,"u64":MASK64,"usize":MASK64}[kind]),"Interpreter integer result out of type")
     env[statement["name"]]=value
    stats["instructions"]+=1;author.require(stats["instructions"]<=STEP_BUDGET,"Source terminator budget exceeded")
    term=block["terminator"]
    if term[0]=="ret":return env[term[1]]
    if term[0]=="jump":block_name=term[1];values=[env[key] for key in term[2]]
    else:
     author.require(type(env[term[1]]) is bool,"Interpreter branch condition is not bool")
     at=2 if env[term[1]] else 4
     block_name=term[at];values=[env[key] for key in term[at+1]]
  status=call(export,[input_view,raw_nints,output_view],1)
  author.require(bytes(input_view.data)==captured,"Source changed readonly input")
  offsets=[row["offset"] for row in stats["ordered_input_loads"]]
  stores=[row["offset"] for row in stats["output_stores"]]
  bits=raw_nints&0xffffffff;n=bits if bits<1<<31 else bits-(1<<32)
  shape=(len(captured)<=4096 and 4<=len(before_output)<=4096 and
         (n<=0 or n<=len(before_output)//4))
  if not shape:
   author.require(status==author.HIA_BAD_SHAPE and not offsets and not stores,
                  "Source shape refusal accessed data or returned another code")
   author.require(bytes(output_view.data)==before_output,"Source shape refusal changed output")
  elif n<0 or n==1:
   author.require(status==0 and offsets==[] and stores==[0,1,2,3],"Quick path loaded input or changed its exact store sequence")
   author.require(bytes(output_view.data[:4])==b"\0"*4 and bytes(output_view.data[4:])==before_output[4:],
                  "Quick path changed retained output")
  else:
   nul=captured.find(b"\0")
   if nul<0:
    author.require(status==author.HIA_BAD_SHAPE and offsets==list(range(len(captured))) and not stores,
                   "Missing-NUL refusal changed bounded scan/no-output-access contract")
    author.require(bytes(output_view.data)==before_output,"Missing-NUL refusal changed output")
   else:
    author.require(offsets[:nul+1]==list(range(nul+1)),"Initial first-NUL scan order changed")
    author.require(all(0<=at<=nul for at in offsets),"Source loaded ignored suffix after first NUL")
    author.require(0<=status<=nul,"Source stopping offset escaped first-NUL input")
    author.require(all(0<=at<len(before_output) for at in stores),"Source modified outside owned output")
    author.require(len(offsets)<=20*4096+32,"Conservative source input-load bound exceeded")
    author.require(len(stores)<=4*(4096+1024+1),"Conservative total byte-store event bound exceeded")
    author.require(len(stores)%4==0,"Source int store is not four complete bytes")
    for begin in range(0,len(stores),4):
     first=stores[begin]
     author.require(first%4==0 and stores[begin:begin+4]==list(range(first,first+4)),
                    "Source LE32 store order or slot alignment changed")
    limit=4 if n==0 else 4*n
    author.require(all(at<limit for at in stores),"Source wrote outside admitted original int-array capacity")
    author.require(bytes(output_view.data[limit:])==before_output[limit:],"Source changed unused output suffix")
    author.require(stores[-4:]==[0,1,2,3],"Final signed32 count was not published last")
  return dict(status=status,input_after=bytes(input_view.data),output_after=bytes(output_view.data),trace=stats)

def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
             git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
def execution_guard(event,args):
 if event in ("subprocess.Popen","os.posix_spawn","os.system","os.fork","os.forkpty","socket.connect",
              "ctypes.dlopen","ctypes.dlsym","ctypes.call_function","ctypes.call_method") or event.startswith(("os.exec","os.spawn")):
  raise PermissionError("Fixed-source interpretation forbids target/library/compiler/child-process/network execution")

def local_python_inputs(seeds):
 result={};pending=[Path(p).resolve() for p in seeds]
 while pending:
  path=pending.pop()
  if str(path) in result:continue
  author.require(path.is_relative_to(ROOT),"Python source is outside component snapshot")
  result[str(path)]=identity(path)
  for node in ast.walk(ast.parse(path.read_text("utf-8"),filename=str(path))):
   names=[a.name for a in node.names] if isinstance(node,ast.Import) else ([node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
   for name in names:
    rel=name.replace(".","/")+".py"
    for base in (ROOT,ROOT/"tools",ROOT/"tests"):
     candidate=(base/rel).resolve()
     if candidate.is_file() and candidate.is_relative_to(ROOT):pending.append(candidate)
 return result


def case_inputs(case,*,control=False):
 fields={"id","family","export","captured_hex","raw_nints","initial_output_hex"}
 if control:fields|={"variant","wrong_return_code","wrong_output_hex"}
 author.require(type(case) is dict and set(case)==fields,"Unexpected independent case fields")
 author.require(type(case["id"]) is str and case["id"] and type(case["family"]) is str and case["family"],"Case labels required")
 author.require(case["export"] in author.EXPORTS,"Unknown case export")
 author.require(type(case["raw_nints"]) is int and 0<=case["raw_nints"]<=MASK64,"Complete raw_nints must be u64")
 roots=[]
 for key in ("captured_hex","initial_output_hex"):
  value=case[key];author.require(type(value) is str,"Root must be exact hex")
  raw=bytes.fromhex(value);author.require(raw.hex()==value,"Root hex is not canonical complete bytes");roots.append(raw)
 if control:
  author.require(case["variant"] in author.VARIANTS[1:],"Unknown incorrect source variant")
  author.require(type(case["wrong_return_code"]) is int and 0<=case["wrong_return_code"]<=MASK64,"Wrong return is not u64")
  value=case["wrong_output_hex"]
  author.require(type(value) is str and bytes.fromhex(value).hex()==value,"Wrong output is not complete canonical hex")
 return roots

def run(output):
 import gzip,importlib,traceback
 sys.addaudithook(execution_guard)
 sys.path.insert(0,str(ROOT/"tests"))
 catalog=importlib.import_module("linux_cmdline_options_v1_cases")
 author.fixed_inputs()
 source=author.SOURCE.read_bytes()
 author.require(source==author.template(),"Public source differs from declared correct template")
 author.require(author.ABI.read_bytes()==author.canonical(author.contract(source)),"Public ABI differs")
 author.require(author.LOCK.read_bytes()==author.canonical(author.source_lock()),"Public source lock differs")
 rows=catalog.cases();controls=catalog.controls()
 author.require(type(rows) is list and rows,"Independent case catalog missing")
 author.require(type(controls) is list and len(controls)==3,"Three independent wrong-source witnesses required")
 author.require(len({row["id"] for row in rows})==len(rows),"Duplicate catalog ids")
 author.require(len({row["id"] for row in controls})==len(controls),"Duplicate wrong-witness ids")
 author.require({row["variant"] for row in controls}==set(author.VARIANTS[1:]),"Wrong source witnesses incomplete")
 inputs=local_python_inputs([__file__,author.__file__,catalog.__file__])
 for path in (author.SOURCE,author.ABI,author.LOCK,author.PARENT,
              ROOT/"tests/fixtures/linux_cmdline_options_v1/original-options-test-vectors.json"):
  inputs[str(path)]=identity(path)
 for row in author.fixed_inputs():inputs[row["path"]]=identity(row["path"])
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 source_dir=output/"sources";source_dir.mkdir()
 sources={}
 for variant in author.VARIANTS:
  path=source_dir/(variant+".hepta")
  with path.open("xb") as f:f.write(author.template(variant))
  sources[variant]=identity(path)
 journal_path=output/"source-calls.jsonl.gz";events_path=output/"source-events.jsonl.gz"
 report=dict(schema="heptakernel.cmdline-options-typed-source-observations.v1",status="RUNNING_SOURCE_ONLY",
  source=identity(author.SOURCE),inputs=inputs,interpreted_sources=sources,
  scope=dict(typed_Python_interpretation_of_fixed_HIA=True,native_qualification=False,
   independent_model="Separate regex-selected number segments, exact Python integer saturation, interval materialization and explicit signed32 counter projections.",
   actual_original_C_entries_observed=False,compiler_calls=0,native_calls=0,subject_library_loads=0,
   original_C_calls=0,guest_calls=0,machine_stack_not_measured=True,host_guards_not_exercised=True,
   maximum_step_budget_per_source_call=STEP_BUDGET,
   per_store_equivalence_to_original_C_claimed=False,
   observable_contract="Final complete owned roots and original cursor/count semantics; byte stores are interpreted HIA events only.",
   numeric_and_memory_trace="Complete scalar arguments, roots, source load/store order, checked shifts and ordinary return are recorded."),
  scheduled_ordinary_source_cases=len(rows),scheduled_incorrect_source_witnesses=len(controls),
  source_call_count=0,ordinary_source_calls=0,incorrect_source_calls=0,event_count=0,
  families={},returns={},exports={},
  bounds=dict(maximum_instructions=0,maximum_call_depth=0,maximum_input_loads=0,maximum_output_stores=0,maximum_output_store_index=None),
  wrong_source_observations=[])
 engine=Engine(source)
 def observe(case,active,kind,index,events):
  captured,before=case_inputs(case,control=kind=="incorrect_source")
  expected=catalog.model(case["export"],captured,case["raw_nints"],before)
  author.require(expected==catalog.expected(case),"Independent expected API disagrees with model")
  author.require(type(expected) is dict and set(expected)=={"return_code","output_hex","original_entries"},"Unexpected model result")
  author.require(type(expected["return_code"]) is int and 0<=expected["return_code"]<=MASK64,"Model return is not u64")
  author.require(type(expected["original_entries"]) is int and expected["original_entries"] in (0,1),"Model entry count is not boolean integer")
  bits=case["raw_nints"]&0xffffffff;n=bits if bits<1<<31 else bits-(1<<32)
  admitted=(len(captured)<=4096 and 4<=len(before)<=4096 and
            (n<=0 or n<=len(before)//4) and
            (n<0 or n==1 or (len(captured)>=1 and b"\0" in captured)))
  author.require(expected["original_entries"]==int(admitted),"Model admission differs from complete raw input")
  author.require(type(expected["output_hex"]) is str and bytes.fromhex(expected["output_hex"]).hex()==expected["output_hex"],
                 "Model output is not canonical complete bytes")
  events.write(canonical(dict(event=report["event_count"],stage="source_attempt",index=index,kind=kind,
                              source=sources[active.validation["variant"]],case=case)));events.flush()
  report["event_count"]+=1
  observed=active.evaluate(case["export"],captured,case["raw_nints"],before)
  result=dict(return_code=observed["status"],captured_after_hex=observed["input_after"].hex(),
              output_after_hex=observed["output_after"].hex(),trace=observed["trace"])
  events.write(canonical(dict(event=report["event_count"],stage="source_return",index=index,kind=kind,
                              return_code=result["return_code"],captured_after_hex=result["captured_after_hex"],
                              output_after_hex=result["output_after_hex"])));events.flush()
  report["event_count"]+=1
  return dict(index=index,kind=kind,case=case,independent_expected=expected,observed_source=result)
 try:
  with journal_path.open("xb") as raw_journal,events_path.open("xb") as raw_events, \
       gzip.GzipFile(filename="",mode="wb",fileobj=raw_journal,mtime=0) as journal, \
       gzip.GzipFile(filename="",mode="wb",fileobj=raw_events,mtime=0) as events:
   for row in rows:
    record=observe(row,engine,"ordinary_source",report["source_call_count"],events)
    journal.write(canonical(record));journal.flush()
    got=record["observed_source"];want=record["independent_expected"]
    author.require((got["return_code"],got["output_after_hex"])==(want["return_code"],want["output_hex"]),"Source/model discrepancy at "+row["id"])
    report["source_call_count"]+=1;report["ordinary_source_calls"]+=1
    for mapping,key in (("families",row["family"]),("exports",row["export"]),("returns",str(got["return_code"]))):
     report[mapping][key]=report[mapping].get(key,0)+1
    for dest,field in (("maximum_instructions","instructions"),("maximum_call_depth","maximum_depth"),("maximum_input_loads","input_loads")):
     report["bounds"][dest]=max(report["bounds"][dest],got["trace"][field])
    report["bounds"]["maximum_output_stores"]=max(report["bounds"]["maximum_output_stores"],len(got["trace"]["output_stores"]))
    if got["trace"]["output_stores"]:
     at=max(item["offset"] for item in got["trace"]["output_stores"]);old=report["bounds"]["maximum_output_store_index"]
     report["bounds"]["maximum_output_store_index"]=at if old is None else max(old,at)
   for row in controls:
    active=Engine(author.template(row["variant"]))
    record=observe(row,active,"incorrect_source",report["source_call_count"],events)
    journal.write(canonical(record));journal.flush()
    got=record["observed_source"];want=record["independent_expected"]
    author.require((got["return_code"],got["output_after_hex"])==(row["wrong_return_code"],row["wrong_output_hex"]),"Incorrect source differs from declared witness")
    author.require((got["return_code"],got["output_after_hex"])!=(want["return_code"],want["output_hex"]),"Incorrect source was not detected")
    report["source_call_count"]+=1;report["incorrect_source_calls"]+=1;report["wrong_source_observations"].append(record)
  for path,old in inputs.items():author.require(identity(path)==old,"Frozen source input changed")
  author.require(report["event_count"]==2*report["source_call_count"],"Source event pairing differs")
  report["journal"]=identity(journal_path);report["events"]=identity(events_path)
  report["status"]="PASS_SOURCE_ONLY"
 except BaseException as error:
  report["status"]="FAIL_SOURCE_ONLY"
  report["failure"]=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
  if journal_path.exists():report["journal"]=identity(journal_path)
  if events_path.exists():report["events"]=identity(events_path)
  raise
 finally:
  with (output/"report.json").open("xb") as f:f.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
 print(json.dumps({key:report[key] for key in ("status","source_call_count","ordinary_source_calls","incorrect_source_calls","event_count","bounds")},sort_keys=True))
 return report
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",required=True,type=Path)
 run(parser.parse_args().output)
if __name__=="__main__":main()
