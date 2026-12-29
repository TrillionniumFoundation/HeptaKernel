#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Evaluate the five fixed HIA source functions as typed Python data, never native code."""
from __future__ import annotations
import argparse,hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_linux_kstrtodec64_v1 as author
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK64=(1<<64)-1

class View:
 def __init__(self,name,data,mutable):
  self.name=name;self.mutable=mutable
  self.data=bytearray(data) if mutable else bytes(data)

class Engine:
 def __init__(self,raw):
  self.validation=author.validate(raw)
  self.raw=raw;self.functions=author.parse_structure(raw)
 def evaluate(self,export,captured,raw_scale,before_output):
  author.require(export in author.EXPORTS,"Unknown public source entry")
  author.require(type(captured) is bytes and type(before_output) is bytes,"Complete immutable source-test roots required")
  author.require(type(raw_scale) is int and 0<=raw_scale<=MASK64,"Exact raw u64 scale required")
  input_view=View("input",captured,False);output_view=View("output",before_output,True)
  stats=dict(instructions=0,block_visits=0,input_loads=0,maximum_input_read=None,
             minimum_input_read=None,output_stores=[],padding_multiplications=0,maximum_depth=0)
  def load(view,index):
   author.require(isinstance(view,View) and not view.mutable,"Readonly source load required")
   author.require(type(index) is int and 0<=index<len(view.data),"Source read outside complete input")
   stats["input_loads"]+=1
   stats["maximum_input_read"]=index if stats["maximum_input_read"] is None else max(index,stats["maximum_input_read"])
   stats["minimum_input_read"]=index if stats["minimum_input_read"] is None else min(index,stats["minimum_input_read"])
   return view.data[index]
  def store(view,index,value):
   author.require(isinstance(view,View) and view.mutable,"Exclusive mutable source output required")
   author.require(type(index) is int and 0<=index<len(view.data),"Source write outside complete output")
   author.require(type(value) is int and 0<=value<256,"Source store value is not u8")
   stats["output_stores"].append(dict(offset=index,before=view.data[index],after=value))
   view.data[index]=value
  def call(name,arguments,depth):
   author.require(depth<=3,"Unexpected source call depth")
   stats["maximum_depth"]=max(depth,stats["maximum_depth"])
   function=self.functions[name];block_name="start";values=list(arguments)
   while True:
    block=function["blocks"][block_name]
    author.require(len(values)==len(block["parameters"]),"Interpreter edge arity")
    env={param:value for (param,_),value in zip(block["parameters"],values,strict=True)}
    stats["block_visits"]+=1
    if name==author.CONVERTER and block_name=="padding_multiply":stats["padding_multiplications"]+=1
    for statement in block["statements"]:
     stats["instructions"]+=1;author.require(stats["instructions"]<=1000000,"Source instruction budget exceeded")
     op=statement["op"];args=[env[key] for key in statement["args"]];attrs=statement["attrs"];kind=statement["kind"]
     if op=="const":value=attrs["value"]
     elif op=="buffer.len":value=len(args[0].data)
     elif op=="buffer.load":value=load(*args)
     elif op=="buffer.store":store(*args);continue
     elif op=="call":value=call(attrs["function"],args,depth+1)
     elif op=="int.cast":value=args[0]&({"u8":255,"u64":MASK64,"usize":MASK64}[kind])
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
       author.require(0<=right<width,"Source checked shift would trap")
       value=((left<<right)&mask) if op=="int.shl.checked" else left>>right
      else:raise ValueError("Unsupported source instruction "+op)
     if kind=="bool":author.require(type(value) is bool,"Interpreter result is not bool")
     else:author.require(type(value) is int and 0<=value<=({"u8":255,"u64":MASK64,"usize":MASK64}[kind]),"Interpreter integer result out of type")
     env[statement["name"]]=value
    stats["instructions"]+=1;author.require(stats["instructions"]<=1000000,"Source terminator budget exceeded")
    term=block["terminator"]
    if term[0]=="ret":return env[term[1]]
    if term[0]=="jump":block_name=term[1];values=[env[key] for key in term[2]]
    else:
     author.require(type(env[term[1]]) is bool,"Interpreter branch condition is not bool")
     at=2 if env[term[1]] else 4
     block_name=term[at];values=[env[key] for key in term[at+1]]
  status=call(export,[input_view,raw_scale,output_view],1)
  author.require(bytes(input_view.data)==captured,"Source changed readonly input")
  author.require(stats["padding_multiplications"]<=19,"Source padding exceeds constant bound")
  if status:
   author.require(bytes(output_view.data)==before_output and not stats["output_stores"],"Source failure modified output")
  else:
   author.require(len(before_output)==8,"Source published outside output shape")
   author.require([row["offset"] for row in stats["output_stores"]]==list(range(8)),"Source stores differ from ordered complete publication")
  if stats["input_loads"] and b"\0" in captured:
   author.require(stats["maximum_input_read"]<=captured.index(b"\0"),"Source loaded ignored suffix")
  if len(before_output)!=8 or not 1<=len(captured)<=4096:
   author.require(stats["input_loads"]==0,"Source shape refusal loaded input")
  return dict(status=status,input_after=bytes(input_view.data),output_after=bytes(output_view.data),trace=stats)

def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
             git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())

def canonical(value):
 return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")

def execution_guard(event,args):
 if event in ("subprocess.Popen","os.posix_spawn","os.system","os.fork","os.forkpty",
              "ctypes.dlopen","ctypes.dlsym","ctypes.call_function","ctypes.call_method") or event.startswith(("os.exec","os.spawn")):
  raise PermissionError("This fixed-source evaluator forbids compiler, native, library and child-process execution")

def case_inputs(case,*,control=False):
 fields={"id","family","export","captured_hex","raw_scale","initial_output_hex"}
 if control:fields|={"variant","wrong_return_code","wrong_output_hex"}
 author.require(type(case) is dict and set(case)==fields,"Unexpected independent case fields")
 author.require(type(case["id"]) is str and case["id"] and type(case["family"]) is str and case["family"],"Case labels required")
 author.require(case["export"] in author.EXPORTS,"Unknown case export")
 author.require(type(case["raw_scale"]) is int and 0<=case["raw_scale"]<=MASK64,"Raw scale is not u64")
 roots=[]
 for key in ("captured_hex","initial_output_hex"):
  text=case[key];author.require(type(text) is str,"Root must be exact hex")
  raw=bytes.fromhex(text);author.require(raw.hex()==text,"Root hex is not canonical complete bytes")
  roots.append(raw)
 if control:
  author.require(case["variant"] in author.VARIANTS[1:],"Unknown incorrect source variant")
  author.require(type(case["wrong_return_code"]) is int and 0<=case["wrong_return_code"]<=MASK64,"Wrong source status is not u64")
  text=case["wrong_output_hex"];author.require(type(text) is str and bytes.fromhex(text).hex()==text,"Wrong source output is not canonical hex")
 return roots

def run(output):
 import gzip,importlib,traceback
 sys.addaudithook(execution_guard)
 sys.path.insert(0,str(ROOT/"tests"))
 catalog=importlib.import_module("linux_kstrtodec64_v1_cases")
 author.fixed_inputs()
 source=author.SOURCE.read_bytes()
 author.require(source==author.template(),"Public source differs from declared correct template")
 author.require(author.ABI.read_bytes()==author.canonical(author.contract(source)),"Public ABI differs")
 author.require(author.LOCK.read_bytes()==author.canonical(author.source_lock()),"Public source lock differs")
 rows=catalog.cases();controls=catalog.controls()
 author.require(type(rows) is list and rows,"Independent case catalog missing")
 author.require(type(controls) is list and len(controls)==3,"Three independent wrong-source witnesses required")
 author.require(len({row["id"] for row in rows})==len(rows),"Duplicate catalog ids")
 author.require(len({row["variant"] for row in controls})==3,"Repeated wrong-source variant")
 inputs={str(Path(__file__).resolve()):identity(__file__),
         str(author.SOURCE):identity(author.SOURCE),str(author.ABI):identity(author.ABI),
         str(author.LOCK):identity(author.LOCK),str(author.PARENT):identity(author.PARENT),
         str(Path(author.__file__).resolve()):identity(author.__file__),
         str(Path(catalog.__file__).resolve()):identity(catalog.__file__)}
 for row in author.fixed_inputs().values():
  inputs[row["path"]]=identity(row["path"])
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 journal_path=output/"source-calls.jsonl.gz"
 report=dict(schema="heptakernel.kstrtodec64-typed-source-observations.v1",status="RUNNING_SOURCE_ONLY",
             source=identity(author.SOURCE),inputs=inputs,
             scope=dict(typed_Python_interpretation_of_fixed_HIA=True,native_qualification=False,
                        independent_model="separate string segmentation and Python exact integer model",
                        actual_original_C_entries_observed=False,compiler_calls=0,native_calls=0,
                        subject_library_loads=0,original_C_calls=0,guest_calls=0,
                        machine_stack_not_measured=True,host_guards_not_exercised=True),
             scheduled_ordinary_source_cases=len(rows),scheduled_incorrect_source_witnesses=len(controls),
             source_call_count=0,ordinary_source_calls=0,incorrect_source_calls=0,
             families={},returns={},exports={},bounds=dict(maximum_instructions=0,
             maximum_padding_multiplications=0,maximum_call_depth=0,maximum_input_loads=0),
             wrong_source_observations=[])
 engine=Engine(source)
 def observe(case,active,kind,index):
  captured,before=case_inputs(case,control=kind=="incorrect_source")
  expected=catalog.model(case["export"],captured,case["raw_scale"],before)
  author.require(expected==catalog.expected(case),"Independent expected API disagrees with model")
  author.require(type(expected) is dict and set(expected)=={"return_code","output_hex","original_entries"},"Unexpected model result fields")
  author.require(type(expected["return_code"]) is int and 0<=expected["return_code"]<=MASK64,"Model return is not u64")
  author.require(type(expected["original_entries"]) is int and expected["original_entries"] in (0,1),"Model entry count is not boolean integer")
  author.require(expected["original_entries"]==catalog.original_entries(case),"Model entry admission disagrees")
  observed=active.evaluate(case["export"],captured,case["raw_scale"],before)
  return dict(index=index,kind=kind,case=case,
              independent_expected=expected,observed_source=dict(return_code=observed["status"],
              captured_after_hex=observed["input_after"].hex(),output_after_hex=observed["output_after"].hex(),
              trace=observed["trace"]))
 raw_stream=journal_path.open("xb")
 try:
  with raw_stream,gzip.GzipFile(filename="",mode="wb",fileobj=raw_stream,mtime=0) as journal:
   for row in rows:
    record=observe(row,engine,"ordinary_source",report["source_call_count"])
    journal.write(canonical(record));journal.flush()
    got=record["observed_source"];want=record["independent_expected"]
    author.require(got["return_code"]==want["return_code"] and got["output_after_hex"]==want["output_hex"],"Typed source/model discrepancy at "+row["id"])
    report["source_call_count"]+=1;report["ordinary_source_calls"]+=1
    for mapping,key in (("families",row["family"]),("exports",row["export"]),("returns",str(got["return_code"]))):
     report[mapping][key]=report[mapping].get(key,0)+1
    for dest,field in (("maximum_instructions","instructions"),("maximum_padding_multiplications","padding_multiplications"),
                       ("maximum_call_depth","maximum_depth"),("maximum_input_loads","input_loads")):
     report["bounds"][dest]=max(report["bounds"][dest],got["trace"][field])
   for row in controls:
    active=Engine(author.template(row["variant"]))
    record=observe(row,active,"incorrect_source",report["source_call_count"])
    journal.write(canonical(record));journal.flush()
    got=record["observed_source"];want=record["independent_expected"]
    author.require((got["return_code"],got["output_after_hex"])==(row["wrong_return_code"],row["wrong_output_hex"]),"Incorrect source differs from its declared witness")
    author.require((got["return_code"],got["output_after_hex"])!=(want["return_code"],want["output_hex"]),"Incorrect source was not detected")
    report["source_call_count"]+=1;report["incorrect_source_calls"]+=1
    report["wrong_source_observations"].append(record)
  for path,old in inputs.items():author.require(identity(path)==old,"Frozen input changed during pure source evaluation")
  report["journal"]=identity(journal_path)
  report["status"]="PASS_SOURCE_ONLY"
 except BaseException as error:
  report["status"]="FAIL_SOURCE_ONLY"
  report["failure"]=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
  if journal_path.exists():report["journal"]=identity(journal_path)
  raise
 finally:
  path=output/"report.json"
  with path.open("xb") as stream:stream.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
 print(json.dumps({key:report[key] for key in ("status","source_call_count","ordinary_source_calls","incorrect_source_calls","bounds")},sort_keys=True))
 return report

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--output",type=Path,required=True)
 args=parser.parse_args();run(args.output)
if __name__=="__main__":main()
