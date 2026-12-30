#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure HIA source interpretation against an independent IPv4 model."""
from __future__ import annotations
import argparse,ast,hashlib,importlib.util,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
 sys.modules[name]=value;spec.loader.exec_module(value);return value


author=module("in4_pton_author",ROOT/"tools/author_linux_in4_pton_v1.py")
cases=module("in4_pton_cases",ROOT/"tests/linux_in4_pton_v1_cases.py")
def require(condition,message):
 if not condition:raise ValueError(message)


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



def identity(path):
 raw=Path(path).read_bytes()
 return {"path":str(Path(path).resolve()),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def canonical(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def observe(raw,row,storage=None,wrong=False):
 vm=Interpreter(raw);got=vm.run(row,storage);want=cases.expected(row)
 if wrong:
  incorrect={"return_code":row["wrong_return_code"],"roots_after":{"source":row["roots"]["source"],"result":row["wrong_result"]}}
  require(got==incorrect and got!=want,"Incorrect source witness differs")
 else:require(got==want,"Source/model difference: "+row["id"])
 replay={key:bytearray.fromhex(value) for key,value in row["roots"].items()}
 for event in vm.trace:
  if event[0]=="load":
   _,name,index,value=event;require(replay[name][index]==value,"Saved load value differs")
  else:
   _,name,index,old,value=event;require(replay[name][index]==old,"Saved prior store value differs");replay[name][index]=value
 require({key:bytes(value).hex() for key,value in replay.items()}==got["roots_after"],"Complete trace reconstruction differs")
 require(got["roots_after"]["source"]==row["roots"]["source"],"Readonly source changed")
 stores=[event for event in vm.trace if event[0]=="store"];loads=[event for event in vm.trace if event[0]=="load"]
 if not wrong:
  if got["return_code"]==cases.BAD:require(not stores and got["roots_after"]==row["roots"],"Bounded refusal changed result")
  elif got["return_code"]==0:
   require(len(stores)==8 and [x[2] for x in stores]==list(range(4,12)),"Linux failure end publication differs")
  else:
   require(len(stores)==12 and [x[2] for x in stores]==list(range(12)),"Linux success publication differs")
  require(all(event[1]=="source" for event in loads),"Result bytes were read")
  if row["scalars"]["srclen"]==0:require(not loads,"Explicit zero length accessed source")
  if stores:
   first=next(i for i,event in enumerate(vm.trace) if event[0]=="store")
   require(all(event[0]=="store" for event in vm.trace[first:]),"Source read after publication started")
  if row.get("expect_no_access"):require(not vm.trace,"Invalid metadata caused data access")
 return {"case":row,"model":want,"interpreted":got,"complete_data_access_trace":vm.trace,
         "source_loads":len(loads),"source_stores":len(stores),"source_steps":vm.steps,
         "source_peak_call_depth":vm.peak_depth,"wrong_variant_discrepancy":got!=want}
def reused(raw):
 source=bytearray(b"1.2.3.4\0"+b"\xa5"*12);result=bytearray(b"\xa5"*12)
 storage={"source":source,"result":result};identities={key:id(value) for key,value in storage.items()}
 outputs=[];updates=[]
 data=[b"1.2.3.4\0",b"999.2.3.4\0",None,b"5.6.7.8\0"]
 for step,value in enumerate(data):
  if step:
   before={key:bytes(raw).hex() for key,raw in storage.items()}
   if value is not None:source[:]=value+b"\xa5"*(len(source)-len(value))
   after={key:bytes(raw).hex() for key,raw in storage.items()}
   if before!=after:updates.append({"before_step":step,"before":before,"after":after,"actor":"caller"})
  row={"id":"reuse-"+str(step),"export":cases.EXPORT,"roots":{key:bytes(raw).hex() for key,raw in storage.items()},"scalars":{"srclen":cases.encode(-1),"delimiter":cases.encode(10)}}
  if step==2:
   row["declared_lengths"]={"source":1<<31,"result":12};row["expect_no_access"]=True
  result_row=observe(raw,row,storage)
  require(result_row["interpreted"]["return_code"]==[1,0,cases.BAD,1][step],"Literal reused result differs")
  require({key:id(value) for key,value in storage.items()}==identities,"Python root identity changed")
  result_row["root_object_identities"]=identities;result_row["reuse_step"]=step
  outputs.append(result_row)
 return outputs,updates
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",type=Path,required=True)
 args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
 source=author.SOURCE.read_bytes();require(source==author.generate(),"Complete source template differs")
 parent_path=ROOT/"tests/fixtures/linux_in4_pton_v1/source-interpreter-parent.py.txt"
 def ast_parts(raw):
  text=raw.decode();lines=text.splitlines(keepends=True)
  return {node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(text).body if isinstance(node,(ast.FunctionDef,ast.ClassDef))}
 parent,current=ast_parts(parent_path.read_bytes()),ast_parts(Path(__file__).read_bytes())
 for name in ("module","require","View","Interpreter"):
  require(parent[name]==current[name],"Declared unchanged interpreter donor differs: "+name)
 paths=[author.SOURCE,author.ABI,author.LOCK,ROOT/"tools/author_linux_in4_pton_v1.py",
        ROOT/"tests/linux_in4_pton_v1_cases.py",Path(__file__),parent_path,*[ROOT/p["local_path"] for p in author.PINS]]
 inputs={str(p.relative_to(ROOT)):identity(p) for p in paths}
 report={"schema":"heptakernel.linux-in4-pton-source-evaluation.v1","status":"FAIL","inputs":inputs,
         "compiler_calls":0,"native_calls":0,"original_C_calls":0,"subject_library_loads":0,"guest_calls":0}
 try:
  literals=cases.literal_checks();ordinary=[observe(source,row) for row in cases.ordinary_cases()]
  logical=[]
  for row in cases.invalid_shape_cases():row["expect_no_access"]=True;logical.append(observe(source,row))
  reuse,updates=reused(source);wrong=[]
  for row in cases.controls():
   variant=author.generate(row["variant"]);(out/(row["variant"]+".hepta")).write_bytes(variant)
   wrong.append(observe(variant,row,wrong=True))
  rows=ordinary+logical+reuse+wrong;journal=out/"source-observations.jsonl"
  with journal.open("xb") as stream:
   for index,row in enumerate(rows):stream.write((json.dumps({"index":index,**row},sort_keys=True)+"\n").encode())
  update_path=out/"caller-updates.json";update_path.write_bytes(canonical(updates))
  require(inputs=={str(p.relative_to(ROOT)):identity(p) for p in paths},"Frozen source input changed")
  report.update(status="PASS_SOURCE_ONLY",ordinary_source_calls=len(ordinary),logical_invalid_shape_source_calls=len(logical),
   reused_source_calls=len(reuse),caller_updates=len(updates),incorrect_source_calls=len(wrong),
   total_interpreted_source_calls=len(rows),literal_checks=literals,
   source_only_virtual_accesses=sum(x["source_loads"]+x["source_stores"] for x in rows),
   maximum_observed_source_steps=max(x["source_steps"] for x in rows),
   maximum_observed_source_call_depth=max(x["source_peak_call_depth"] for x in rows),
   complete_root_and_access_records=identity(journal),caller_update_records=identity(update_path),
   complete_trace_reconstruction=True,readonly_source_preserved=True,bounded_refusal_preserves_result=True,
   Linux_failure_preserves_IPv4_octets_and_publishes_end=True,machine_stack_measured=False,
   unchanged_native_stack_budget=65536)
 except BaseException as error:report["error"]=repr(error);raise
 finally:(out/"report.json").write_bytes(canonical(report))
 print(json.dumps({key:report[key] for key in ("status","ordinary_source_calls","logical_invalid_shape_source_calls","reused_source_calls","caller_updates","incorrect_source_calls","total_interpreted_source_calls","source_only_virtual_accesses","compiler_calls","native_calls")},sort_keys=True))
if __name__=="__main__":main()
