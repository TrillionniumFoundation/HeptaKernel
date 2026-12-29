#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret frozen HIA text in Python; no compiler, C library or machine code."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
 sys.modules[name]=value;spec.loader.exec_module(value);return value
author=module("string_token_author",ROOT/"tools/author_linux_string_token_v1.py")
cases=module("string_token_cases",ROOT/"tests/linux_string_token_v1_cases.py")
def require(condition,message):
 if not condition:raise ValueError(message)
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def canonical(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
class View:
 def __init__(self,name,kind,storage,length):
  self.name=name;self.kind=kind;self.storage=storage;self.length=length
class Interpreter:
 def __init__(self,raw):
  self.tree=author.parse_structure(raw);self.trace=[];self.steps=0;self.peak_depth=0
 def tick(self):
  self.steps+=1;require(self.steps<=1000000,"Source-interpreter finite fixture budget exceeded")
 def call(self,name,arguments,depth=1):
  require(depth<=2,"Source call depth differs");self.peak_depth=max(self.peak_depth,depth)
  fn=self.tree[name];block_name="start";actual=arguments
  while True:
   block=fn["blocks"][block_name]
   require(len(actual)==len(block["parameters"]),"Interpreter edge arity differs")
   local={formal:value for (formal,_),value in zip(block["parameters"],actual,strict=True)}
   for row in block["statements"]:
    self.tick();op=row["op"];xs=[local[arg] for arg in row["args"]];attrs=row["attrs"];kind=row["kind"]
    if op=="buffer.store":
     view,index,value=xs
     require(view.kind=="mutbuf" and 0<=index<view.length and index<len(view.storage),"Invalid interpreted byte store")
     old=view.storage[index];view.storage[index]=value
     self.trace.append(["store",view.name,index,old,value]);continue
    width=8 if kind=="u8" else 64;mask=(1<<width)-1
    if op=="const":value=attrs["value"]
    elif op=="buffer.len":value=xs[0].length
    elif op=="buffer.load":
     view,index=xs
     require(0<=index<view.length and index<len(view.storage),"Invalid interpreted byte read")
     value=view.storage[index];self.trace.append(["load",view.name,index,value])
    elif op=="int.cast":value=xs[0]&mask
    elif op=="int.add.wrap":value=(xs[0]+xs[1])&mask
    elif op=="int.sub.wrap":value=(xs[0]-xs[1])&mask
    elif op=="int.mul.wrap":value=(xs[0]*xs[1])&mask
    elif op=="bit.or":value=xs[0]|xs[1]
    elif op=="bit.and":value=xs[0]&xs[1]
    elif op in ("int.shl.checked","int.shr.checked"):
     require(0<=xs[1]<width,"Interpreted shift outside exact type width")
     value=((xs[0]<<xs[1])&mask) if op=="int.shl.checked" else xs[0]>>xs[1]
    elif op=="bool.and":value=xs[0] and xs[1]
    elif op=="bool.or":value=xs[0] or xs[1]
    elif op.startswith("compare."):
     value={"compare.eq":lambda:xs[0]==xs[1],"compare.ne":lambda:xs[0]!=xs[1],
            "compare.lt":lambda:xs[0]<xs[1],"compare.le":lambda:xs[0]<=xs[1],
            "compare.gt":lambda:xs[0]>xs[1],"compare.ge":lambda:xs[0]>=xs[1]}[op]()
    elif op=="select":value=xs[1] if xs[0] else xs[2]
    elif op=="call":value=self.call(attrs["function"],xs,depth+1)
    else:raise ValueError("Unknown interpreted instruction: "+op)
    local[row["name"]]=value
   self.tick();term=block["terminator"]
   if term[0]=="ret":return local[term[1]]
   if term[0]=="jump":block_name,names=term[1],term[2]
   elif term[0]=="branch":block_name,names=(term[2],term[3]) if local[term[1]] else (term[4],term[5])
   else:raise ValueError("Unknown terminator")
   actual=[local[name] for name in names]
 def run(self,case,storage=None):
  if storage is None:storage={name:bytearray.fromhex(raw) for name,raw in case["roots"].items()}
  require(set(storage)==set(case["roots"]),"Wrong complete interpreted roots")
  require(len({id(value) for value in storage.values()})==len(storage),"Interpreted roots alias")
  require({name:bytes(value).hex() for name,value in storage.items()}==case["roots"],"Before-state differs")
  lengths={name:len(value) for name,value in storage.items()}
  lengths.update(case.get("declared_lengths",{}))
  arguments=[]
  for name,kind in self.tree[case["export"]]["parameters"]:
   if kind in ("readbuf","mutbuf"):arguments.append(View(name,kind,storage[name],lengths[name]))
   else:arguments.append(case["scalars"][name])
  result=self.call(case["export"],arguments)
  return dict(return_code=result,roots_after={name:bytes(value).hex() for name,value in storage.items()})
def observe(raw,case,storage=None,wrong=False):
 vm=Interpreter(raw);actual=vm.run(case,storage);expected=cases.expected(case)
 if not wrong:require(actual==expected,"HIA source/model difference: "+case["id"])
 else:
  require(actual=={"return_code":case["wrong_return_code"],"roots_after":case["wrong_roots_after"]},"Wrong source did not produce declared distinguishing observation")
  require(actual!=expected,"Wrong source agrees with correct model")
 loads=[row for row in vm.trace if row[0]=="load"];stores=[row for row in vm.trace if row[0]=="store"]
 if not wrong:
  if actual["return_code"]==cases.BAD:require(not stores,"Refused call wrote a byte")
  if case["export"]==cases.SEARCH:
   require(not stores and actual["roots_after"]==case["roots"],"Readonly source changed")
   if case["scalars"]["count"]==0:require(not loads,"Count-zero source access")
  else:
   require(actual["roots_after"]["delimiters"]==case["roots"]["delimiters"],"Delimiter bytes changed")
   require(sum(row[1]=="source" for row in stores)<=1,"More than one source store")
   require(sum(row[1]=="cursor" for row in stores) in (0,8),"Partial cursor publication")
   if len(bytes.fromhex(case["roots"]["cursor"]))==8 and int.from_bytes(bytes.fromhex(case["roots"]["cursor"]),"little")==cases.MASK:
    require(not [row for row in loads if row[1]!="cursor"] and not stores,"NULL cursor inspected source/delimiters or wrote")
  if stores:
   first=next(i for i,row in enumerate(vm.trace) if row[0]=="store")
   require(all(row[0]=="store" for row in vm.trace[first:]),"Data reads remain after publication begins")
 if "declared_lengths" in case:require(not vm.trace,"Logical invalid shape accessed data")
 return dict(case=case,model=expected,interpreted=actual,source_steps=vm.steps,source_peak_call_depth=vm.peak_depth,
             complete_data_access_trace=vm.trace,source_loads=len(loads),source_stores=len(stores),
             wrong_variant_discrepancy=actual!=expected)
def reused_sequences(raw):
 groups=[
  dict(name="leading-consecutive-trailing-empty",source=b",a,,b,\0suffix",delimiters=b",\0tail",
       returns=[0,1,3,4,6,cases.MASK],updates={}),
  dict(name="failure-and-recovery",source=b"a,bX",delimiters=b",\0",
       returns=[0,cases.BAD,2,cases.MASK],updates={2:(3,0)}),
  dict(name="one-past-after-last-resident-match",source=b"a,",delimiters=b",\0",
       returns=[0,cases.BAD],updates={}),
 ]
 rows=[];updates=[]
 for group in groups:
  storage={"source":bytearray(group["source"]),"delimiters":bytearray(group["delimiters"]),"cursor":bytearray(8)}
  allocation_ids={name:id(value) for name,value in storage.items()}
  previous=None
  for step,wanted in enumerate(group["returns"]):
   if previous is not None:
    require({name:bytes(value).hex() for name,value in storage.items()}==previous,"Reuse state was reset")
   if step in group["updates"]:
    index,value=group["updates"][step];before={name:bytes(value).hex() for name,value in storage.items()}
    storage["source"][index]=value
    updates.append(dict(group=group["name"],before_step=step,root="source",index=index,value=value,before=before,
                        after={name:bytes(value).hex() for name,value in storage.items()}))
   case=dict(id="reuse-"+group["name"]+"-"+str(step),family="same-storage-reuse",export=cases.SEPARATE,
             roots={name:bytes(value).hex() for name,value in storage.items()},scalars={})
   row=observe(raw,case,storage)
   require(row["interpreted"]["return_code"]==wanted,"Literal reuse result differs")
   require({name:id(value) for name,value in storage.items()}==allocation_ids,"Reuse replaced a Python root object")
   row.update(group=group["name"],step=step,root_object_identities=allocation_ids,literal_return_code=wanted)
   rows.append(row);previous=row["interpreted"]["roots_after"]
 return rows,updates
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",type=Path,required=True)
 args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
 source=author.SOURCE.read_bytes();author.validate(source)
 require(source==author.generate(),"Frozen HIA differs from complete template")
 inputs=[author.SOURCE,author.ABI,author.LOCK,ROOT/"tools/author_linux_string_token_v1.py",
         ROOT/"tests/linux_string_token_v1_cases.py",Path(__file__),*[ROOT/row["local_path"] for row in author.PINS]]
 input_rows={str(path.relative_to(ROOT)):identity(path) for path in inputs}
 report=dict(schema="heptakernel.linux-string-token-source-evaluation.v1",status="FAIL",output=str(output),
             scope="Pure Python interpretation of frozen HIA source and independent bytes.find/set model.",
             inputs=input_rows,compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0)
 try:
  literal_count=cases.literal_checks();ordinary=[observe(source,case) for case in cases.cases()]
  logical=[observe(source,case) for case in cases.logical_shape_cases()]
  reuse,updates=reused_sequences(source)
  wrong=[]
  for case in cases.controls():
   raw=author.generate(case["variant"])
   (output/(case["variant"]+".hepta")).write_bytes(raw)
   wrong.append(observe(raw,case,wrong=True))
  all_rows=ordinary+logical+reuse+wrong
  journal=output/"source-observations.jsonl"
  with journal.open("xb") as stream:
   for index,row in enumerate(all_rows):stream.write((json.dumps(dict(index=index,**row),sort_keys=True)+"\n").encode())
  update_file=output/"caller-updates.json";update_file.write_bytes(canonical(updates))
  require(input_rows=={str(path.relative_to(ROOT)):identity(path) for path in inputs},"Source input changed during interpretation")
  report.update(status="PASS_SOURCE_ONLY",ordinary_source_calls=len(ordinary),logical_invalid_shape_source_calls=len(logical),
    reused_source_calls=len(reuse),reused_groups=3,caller_updates=len(updates),incorrect_source_calls=len(wrong),
    total_interpreted_source_calls=len(all_rows),literal_checks=literal_count,
    complete_root_and_access_records=identity(journal),caller_update_records=identity(update_file),
    source_only_virtual_accesses=sum(row["source_loads"]+row["source_stores"] for row in all_rows),
    maximum_observed_source_steps=max(row["source_steps"] for row in all_rows),
    maximum_observed_source_call_depth=max(row["source_peak_call_depth"] for row in all_rows),
    readonly_roots_preserved=True,all_refused_correct_calls_preserve_complete_mutable_roots=True,
    machine_stack_measured=False,correct_native_stack_budget_unchanged=65536,
    qualification_limits=["Source interpretation is not native or original-C differential execution.",
      "Logical invalid-length probes are not actual allocations of their declared lengths.",
      "Python root-object continuity is recorded; no native address/guard-page result is claimed."])
 except BaseException as error:
  report["error"]=repr(error);raise
 finally:(output/"report.json").write_bytes(canonical(report))
 print(json.dumps({key:report[key] for key in ("status","ordinary_source_calls","logical_invalid_shape_source_calls",
  "reused_source_calls","caller_updates","incorrect_source_calls","total_interpreted_source_calls",
  "maximum_observed_source_steps","compiler_calls","native_calls","original_C_calls")},sort_keys=True))
if __name__=="__main__":main()
