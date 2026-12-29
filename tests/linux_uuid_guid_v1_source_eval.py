#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret the fixed ordinary UUID/GUID HIA source as typed Python data."""
from __future__ import annotations
import argparse,ast,hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_linux_uuid_guid_v1 as author
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK64=(1<<64)-1
KUNIT=ROOT/"tests/fixtures/linux_uuid_guid_v1/original-parser-test-vectors.json"

class View:
 def __init__(self,name,data,mutable):
  self.name=name;self.mutable=mutable
  self.data=bytearray(data) if mutable else bytes(data)

class Engine:
 def __init__(self,raw):
  self.validation=author.validate(raw)
  self.raw=raw;self.functions=author.parse_structure(raw)
 def evaluate(self,export,captured,before_output):
  author.require(export in author.EXPORTS,"Unknown public source entry")
  author.require(type(captured) is bytes and type(before_output) is bytes,"Complete source-test roots required")
  if export==author.EXPORTS[0]:author.require(before_output==b"","Validator has no output argument")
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
   author.require(depth<=4,"Unexpected source call depth")
   stats["maximum_depth"]=max(depth,stats["maximum_depth"])
   function=self.functions[name];block_name="start";values=list(arguments)
   while True:
    block=function["blocks"][block_name]
    author.require(len(values)==len(block["parameters"]),"Interpreter edge arity")
    env={param:value for (param,_),value in zip(block["parameters"],values,strict=True)}
    stats["block_visits"]+=1
    for statement in block["statements"]:
     stats["instructions"]+=1;author.require(stats["instructions"]<=16384,"Source instruction budget exceeded")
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
    stats["instructions"]+=1;author.require(stats["instructions"]<=16384,"Source terminator budget exceeded")
    term=block["terminator"]
    if term[0]=="ret":return env[term[1]]
    if term[0]=="jump":block_name=term[1];values=[env[key] for key in term[2]]
    else:
     author.require(type(env[term[1]]) is bool,"Interpreter branch condition is not bool")
     at=2 if env[term[1]] else 4
     block_name=term[at];values=[env[key] for key in term[at+1]]
  args=[input_view] if export==author.EXPORTS[0] else [input_view,output_view]
  status=call(export,args,1)
  author.require(bytes(input_view.data)==captured,"Source changed readonly input")
  author.require(all(0<=row["offset"]<=35 for row in stats["ordered_input_loads"]),"Source loaded ignored suffix")
  author.require(all(0<=row["offset"]<=15 for row in stats["output_stores"]),"Source modified output suffix")
  author.require(bytes(output_view.data[16:])==before_output[16:],"Output suffix changed")
  shape=36<=len(captured)<=author.INT64_MAX and (export==author.EXPORTS[0] or 16<=len(before_output)<=author.INT64_MAX)
  if not shape:
   author.require(not stats["ordered_input_loads"] and not stats["output_stores"],"Source shape refusal accessed data")
  if self.validation["variant"]=="correct":
   offsets=[row["offset"] for row in stats["ordered_input_loads"]]
   if export==author.EXPORTS[0]:
    author.require(status in (0,1) and not stats["output_stores"],"Validator result or memory changed")
    author.require(offsets==list(range(len(offsets))),"Validator read order changed")
    if status:author.require(offsets==list(range(36)),"Successful validation did not read all36 bytes")
   elif status:
    author.require(bytes(output_view.data)==before_output and not stats["output_stores"],"Parsing failure changed output")
    author.require(offsets==list(range(len(offsets))),"Rejected parse read order changed")
   else:
    expected_reads=list(range(36))+[value for start in author.SOURCE_INDEX for value in (start,start+1)]
    expected_stores=list(range(16)) if export==author.EXPORTS[1] else list(author.GUID_INDEX)
    author.require(offsets==expected_reads,"Successful parse input order or count changed")
    author.require([row["offset"] for row in stats["output_stores"]]==expected_stores,"Successful parse store order changed")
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
def case_inputs(case,*,control=False):
 fields={"id","family","export","captured_hex","initial_output_hex"}
 if control:fields|={"variant","wrong_return_code","wrong_output_hex"}
 author.require(type(case) is dict and set(case)==fields,"Unexpected independent case fields")
 author.require(type(case["id"]) is str and case["id"] and type(case["family"]) is str and case["family"],"Case labels required")
 author.require(case["export"] in author.EXPORTS,"Unknown case export")
 roots=[]
 for key in ("captured_hex","initial_output_hex"):
  text=case[key];author.require(type(text) is str,"Root must be exact hex")
  raw=bytes.fromhex(text);author.require(raw.hex()==text,"Root hex is not canonical complete bytes");roots.append(raw)
 if case["export"]==author.EXPORTS[0]:author.require(roots[1]==b"","Validator output must be absent")
 if control:
  author.require(case["variant"] in author.VARIANTS[1:],"Unknown incorrect source variant")
  author.require(type(case["wrong_return_code"]) is int and 0<=case["wrong_return_code"]<=MASK64,"Wrong source status is not u64")
  text=case["wrong_output_hex"];author.require(type(text) is str and bytes.fromhex(text).hex()==text,"Wrong source output is not canonical hex")
 return roots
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
def run(output):
 import gzip,importlib,traceback
 sys.addaudithook(execution_guard)
 sys.path.insert(0,str(ROOT/"tests"))
 catalog=importlib.import_module("linux_uuid_guid_v1_cases")
 author.fixed_inputs()
 source=author.SOURCE.read_bytes()
 author.require(source==author.template(),"Public source differs from declared correct template")
 author.require(author.ABI.read_bytes()==author.canonical(author.contract(source)),"Public ABI differs")
 author.require(author.LOCK.read_bytes()==author.canonical(author.source_lock()),"Public source lock differs")
 rows=catalog.cases();controls=catalog.controls()
 author.require(type(rows) is list and rows,"Independent case catalog missing")
 author.require(type(controls) is list and len(controls)==3,"Three independent wrong-source witnesses required")
 author.require(len({row["id"] for row in rows})==len(rows),"Duplicate catalog ids")
 author.require({row["variant"] for row in controls}==set(author.VARIANTS[1:]),"Wrong source witnesses incomplete")
 inputs=local_python_inputs([__file__,author.__file__,catalog.__file__])
 for path in (author.SOURCE,author.ABI,author.LOCK,author.PARENT,KUNIT):
  inputs[str(path)]=identity(path)
 for row in author.fixed_inputs():inputs[row["path"]]=identity(row["path"])
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 source_dir=output/"sources";source_dir.mkdir()
 sources={}
 for variant in author.VARIANTS:
  path=source_dir/(variant+".hepta")
  with path.open("xb") as f:f.write(author.template(variant))
  sources[variant]=identity(path)
 journal_path=output/"source-calls.jsonl.gz"
 report=dict(schema="heptakernel.uuid-guid-typed-source-observations.v1",status="RUNNING_SOURCE_ONLY",
  source=identity(author.SOURCE),inputs=inputs,interpreted_sources=sources,
  scope=dict(typed_Python_interpretation_of_fixed_HIA=True,native_qualification=False,
   independent_model="separate complete-prefix syntax and Python byte conversion/permutation model",
   actual_original_C_entries_observed=False,compiler_calls=0,native_calls=0,subject_library_loads=0,
   original_C_calls=0,guest_calls=0,machine_stack_not_measured=True,host_guards_not_exercised=True),
  scheduled_ordinary_source_cases=len(rows),scheduled_incorrect_source_witnesses=len(controls),
  source_call_count=0,ordinary_source_calls=0,incorrect_source_calls=0,families={},returns={},exports={},
  bounds=dict(maximum_instructions=0,maximum_call_depth=0,maximum_input_loads=0,maximum_output_stores=0),
  wrong_source_observations=[])
 engine=Engine(source)
 def observe(case,active,kind,index):
  captured,before=case_inputs(case,control=kind=="incorrect_source")
  expected=catalog.model(case["export"],captured,before)
  author.require(expected==catalog.expected(case),"Independent expected API disagrees with model")
  author.require(type(expected) is dict and set(expected)=={"return_code","output_hex","original_entries"},"Unexpected model result")
  author.require(type(expected["return_code"]) is int and 0<=expected["return_code"]<=MASK64,"Model return is not u64")
  author.require(type(expected["original_entries"]) is int and expected["original_entries"] in(0,1),"Model entry count is not boolean integer")
  author.require(expected["original_entries"]==catalog.original_entries(case),"Model admission differs")
  observed=active.evaluate(case["export"],captured,before)
  return dict(index=index,kind=kind,case=case,independent_expected=expected,
   observed_source=dict(return_code=observed["status"],captured_after_hex=observed["input_after"].hex(),
                        output_after_hex=observed["output_after"].hex(),trace=observed["trace"]))
 raw_stream=journal_path.open("xb")
 try:
  with raw_stream,gzip.GzipFile(filename="",mode="wb",fileobj=raw_stream,mtime=0) as journal:
   for row in rows:
    record=observe(row,engine,"ordinary_source",report["source_call_count"])
    journal.write(canonical(record))
    got=record["observed_source"];want=record["independent_expected"]
    author.require((got["return_code"],got["output_after_hex"])==(want["return_code"],want["output_hex"]),"Source/model discrepancy at "+row["id"])
    report["source_call_count"]+=1;report["ordinary_source_calls"]+=1
    for mapping,key in (("families",row["family"]),("exports",row["export"]),("returns",str(got["return_code"]))):
     report[mapping][key]=report[mapping].get(key,0)+1
    for dest,field in (("maximum_instructions","instructions"),("maximum_call_depth","maximum_depth"),("maximum_input_loads","input_loads")):
     report["bounds"][dest]=max(report["bounds"][dest],got["trace"][field])
    report["bounds"]["maximum_output_stores"]=max(report["bounds"]["maximum_output_stores"],len(got["trace"]["output_stores"]))
   for row in controls:
    active=Engine(author.template(row["variant"]))
    record=observe(row,active,"incorrect_source",report["source_call_count"])
    journal.write(canonical(record));journal.flush()
    got=record["observed_source"];want=record["independent_expected"]
    author.require((got["return_code"],got["output_after_hex"])==(row["wrong_return_code"],row["wrong_output_hex"]),"Incorrect source differs from declared witness")
    author.require((got["return_code"],got["output_after_hex"])!=(want["return_code"],want["output_hex"]),"Incorrect source was not detected")
    report["source_call_count"]+=1;report["incorrect_source_calls"]+=1;report["wrong_source_observations"].append(record)
  for path,old in inputs.items():author.require(identity(path)==old,"Frozen source input changed")
  report["journal"]=identity(journal_path);report["status"]="PASS_SOURCE_ONLY"
 except BaseException as error:
  report["status"]="FAIL_SOURCE_ONLY"
  report["failure"]=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
  if journal_path.exists():report["journal"]=identity(journal_path)
  raise
 finally:
  with (output/"report.json").open("xb") as f:f.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
 print(json.dumps({key:report[key] for key in ("status","source_call_count","ordinary_source_calls","incorrect_source_calls","bounds")},sort_keys=True))
 return report
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",required=True,type=Path)
 run(parser.parse_args().output)
if __name__=="__main__":main()
