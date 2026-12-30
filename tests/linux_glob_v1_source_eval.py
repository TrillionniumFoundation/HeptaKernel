#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure bounded glob HIA interpretation; no compiler, C or native execution."""
from __future__ import annotations
import argparse,ast,hashlib,importlib.util,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
 sys.modules[name]=value;spec.loader.exec_module(value);return value


author=module("glob_author",ROOT/"tools/author_linux_glob_v1.py")
cases=module("glob_cases",ROOT/"tests/linux_glob_v1_cases.py")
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
  incorrect={"return_code":row["wrong_return_code"],"roots_after":dict(row["roots"])}
  require(got==incorrect and got!=want,"Incorrect source witness differs: "+row["id"])
 else:
  require(got==want,"Source/model difference: "+row["id"])
  if "literal_return" in row:require(got["return_code"]==row["literal_return"],"Independent literal differs")
 replay={key:bytes.fromhex(value) for key,value in row["roots"].items()}
 lengths={name:len(value) for name,value in replay.items()};lengths.update(row.get("declared_lengths",{}))
 for event in vm.trace:
  require(len(event)==4 and event[0]=="load" and event[1] in replay,"Readonly adapter performed another access")
  _,name,index,value=event
  require(type(index) is int and 0<=index<lengths[name] and index<len(replay[name]),"Saved read outside owned view")
  require(replay[name][index]==value,"Saved read does not match its complete root")
 require(got["roots_after"]==row["roots"],"Complete readonly root changed")
 if not wrong and "literal_read_order" in row:
  require([event[1:] for event in vm.trace]==row["literal_read_order"],"Original required-read branch order differs")
 if row.get("expect_no_access"):require(not vm.trace,"Shape refusal touched data")
 return {"case":row,"model":want,"interpreted":got,"complete_data_access_trace":vm.trace,
         "source_loads":len(vm.trace),"source_stores":0,"source_steps":vm.steps,
         "source_peak_call_depth":vm.peak_depth,"wrong_variant_discrepancy":got!=want}
def reused(raw):
 pattern=bytearray(b"[a"+b"\xa5"*14);string=bytearray(b"a\0"+b"\x5a"*14)
 storage={"pattern":pattern,"string":string};objects={name:id(value) for name,value in storage.items()}
 observations=[];updates=[]
 for step in range(4):
  if step in (1,3):
   before={name:bytes(value).hex() for name,value in storage.items()}
   if step==1:pattern[:]=b"[a]\0"+b"\xa5"*12
   else:
    pattern[:]=b"*\0"+b"\xa5"*14
    string[:]=b"x"*16
   updates.append({"before_step":step,"actor":"caller","before":before,
                   "after":{name:bytes(value).hex() for name,value in storage.items()}})
  row={"id":"reuse-"+str(step),"family":"same-owned-roots-with-caller-repair","export":cases.EXPORT,
       "roots":{name:bytes(value).hex() for name,value in storage.items()},"scalars":{},
       "literal_return":[cases.BAD,1,cases.BAD,1][step]}
  if step==0:row["declared_lengths"]={"pattern":2}
  if step==2:row["declared_lengths"]={"pattern":cases.MASK64};row["expect_no_access"]=True
  observed=observe(raw,row,storage)
  require({name:id(value) for name,value in storage.items()}==objects,"Reused root identity changed")
  observed["root_object_identities"]=dict(objects);observed["reuse_step"]=step;observations.append(observed)
 return observations,updates
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",required=True,type=Path)
 args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
 source=author.SOURCE.read_bytes()
 require(source==author.generate(),"Complete correct source template differs")
 parent_path=ROOT/"tests/fixtures/linux_glob_v1/source-interpreter-parent.py.txt"
 def ast_parts(raw):
  text=raw.decode();lines=text.splitlines(keepends=True)
  return {node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(text).body if isinstance(node,(ast.FunctionDef,ast.ClassDef))}
 parent,current=ast_parts(parent_path.read_bytes()),ast_parts(Path(__file__).read_bytes())
 for name in ("module","require","View","Interpreter"):
  require(parent[name]==current[name],"Unchanged interpreter donor differs: "+name)
 paths=[author.SOURCE,author.ABI,author.LOCK,ROOT/"tools/author_linux_glob_v1.py",
        ROOT/"tests/linux_glob_v1_cases.py",Path(__file__),cases.VECTORS]
 paths.extend(ROOT/pin["local_path"] for pin in author.PINS)
 require(len(paths)==len(set(paths)),"Repeated source input path")
 inputs={str(path.relative_to(ROOT)):identity(path) for path in paths}
 report={"schema":"heptakernel.linux-glob-source-evaluation.v1","status":"FAIL","inputs":inputs,
         "compiler_calls":0,"native_calls":0,"original_C_calls":0,"subject_library_loads":0,"guest_calls":0,
         "original_kernel_tests_executed":False}
 try:
  literals=cases.literal_checks()
  ordinary=[observe(source,row) for row in cases.ordinary_cases()]
  boundaries=[observe(source,row) for row in cases.boundary_cases()]
  logical=[observe(source,row) for row in cases.invalid_shape_cases()]
  reuse,updates=reused(source);wrong=[]
  for row in cases.controls():
   variant=author.generate(row["variant"])
   with (out/(row["variant"]+".hepta")).open("xb") as stream:stream.write(variant)
   wrong.append(observe(variant,row,wrong=True))
  rows=ordinary+boundaries+logical+reuse+wrong
  require(len({row["case"]["id"] for row in rows})==len(rows),"Repeated source observation ID")
  journal=out/"source-observations.jsonl"
  with journal.open("xb") as stream:
   for index,row in enumerate(rows):stream.write((json.dumps({"index":index,**row},sort_keys=True)+"\n").encode())
  update_path=out/"caller-updates.json";update_path.write_bytes(canonical(updates))
  require(inputs=={str(path.relative_to(ROOT)):identity(path) for path in paths},"Frozen source input changed")
  report.update(status="PASS_SOURCE_ONLY",ordinary_source_calls=len(ordinary),
   required_read_boundary_source_calls=len(boundaries),logical_invalid_shape_source_calls=len(logical),
   reused_source_calls=len(reuse),caller_updates=len(updates),incorrect_source_calls=len(wrong),
   total_interpreted_source_calls=len(rows),literal_checks=literals,
   source_only_virtual_loads=sum(row["source_loads"] for row in rows),source_only_virtual_stores=0,
   maximum_observed_source_steps=max(row["source_steps"] for row in rows),
   maximum_observed_source_call_depth=max(row["source_peak_call_depth"] for row in rows),
   complete_root_and_access_records=identity(journal),caller_update_records=identity(update_path),
   complete_trace_reconstruction=True,both_readonly_roots_preserved=True,
   exact_boundary_load_order_checked=True,
   interpreter_per_case_fixture_step_budget=1000000,interpreter_budget_is_not_ABI_length_limit=True,
   machine_stack_measured=False,unchanged_native_stack_budget=65536,
   default_runtime_adopted=False,full_linux_acceptance="HOLD")
 except BaseException as error:report["error"]=repr(error);raise
 finally:(out/"report.json").write_bytes(canonical(report))
 print(json.dumps({key:report[key] for key in ("status","ordinary_source_calls","required_read_boundary_source_calls",
  "logical_invalid_shape_source_calls","reused_source_calls","caller_updates","incorrect_source_calls",
  "total_interpreted_source_calls","source_only_virtual_loads","compiler_calls","native_calls")},sort_keys=True))
if __name__=="__main__":main()
