#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Typed Base64 HIA source interpretation; no compiler, C or native calls."""
from __future__ import annotations
import argparse,ast,gzip,hashlib,importlib.util,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def forbid_target_execution(event,args):
 if event.startswith(("ctypes.","subprocess.","os.fork","os.exec","os.posix_spawn","socket.connect","socket.bind")):
  raise RuntimeError("Source-only campaign forbids target execution/network: "+event)
sys.addaudithook(forbid_target_execution)
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
 sys.modules[name]=value;spec.loader.exec_module(value);return value


author=module("base64_author",ROOT/"tools/author_linux_base64_v1.py")
cases=module("base64_cases",ROOT/"tests/linux_base64_v1_cases.py")

def require(condition,message):
 if not condition:raise ValueError(message)


class View:
 def __init__(self,name,kind,storage,length):
  self.name=name;self.kind=kind;self.storage=storage;self.length=length


class Interpreter:
 def __init__(self,raw):
  self.tree=author.parse_structure(raw);self.trace=[];self.steps=0;self.peak_depth=0;self.limit=1000
 def tick(self):
  self.steps+=1;require(self.steps<=self.limit,"Proven linear source-instruction bound exceeded")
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
  self.limit=300*len(storage["source"])+1000
  result=self.call(case["export"],arguments)
  return dict(return_code=result,roots_after={name:bytes(value).hex() for name,value in storage.items()})



def identity(path):
 raw=Path(path).read_bytes()
 return {"path":str(Path(path).resolve()),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
         "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def canonical(value):
 return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()

def observe(raw,row,storage=None,wrong=False):
 want=cases.expected(row)
 vm=Interpreter(raw);got=vm.run(row,storage)
 if wrong:
  incorrect={"return_code":row["wrong_return_code"],"roots_after":row["wrong_roots_after"]}
  require(got==incorrect and got!=want,"Incorrect source witness differs: "+row["id"])
 else:require(got==want,"Source/model difference: "+row["id"])
 reconstructed={key:bytearray.fromhex(value) for key,value in row["roots"].items()}
 for event in vm.trace:
  if event[0]=="load":
   _,name,index,value=event;require(reconstructed[name][index]==value,"Saved load byte differs")
  else:
   _,name,index,old,value=event
   require(reconstructed[name][index]==old,"Saved old store byte differs")
   reconstructed[name][index]=value
 require({key:bytes(value).hex() for key,value in reconstructed.items()}==got["roots_after"],"Complete ordered access reconstruction differs")
 require(got["roots_after"]["source"]==row["roots"]["source"],"Readonly source changed")
 loads=[event for event in vm.trace if event[0]=="load"]
 stores=[event for event in vm.trace if event[0]=="store"]
 require(all(event[1]=="source" for event in loads),"Conversion read the destination")
 require(all(event[1]=="destination" for event in stores),"Conversion stored outside destination")
 require([event[2] for event in stores]==list(range(len(stores))),"Stores are not a single ordered destination prefix")
 n=len(bytes.fromhex(row["roots"]["source"]))
 require(vm.steps<=300*n+1000,"Linear instruction bound differs")
 if not wrong:
  count=cases.written_length(row)
  require(len(stores)==count,"Actual source stores differ from independently modeled prefix")
  if got["return_code"]==cases.BAD:
   require(not vm.trace and got["roots_after"]==row["roots"],"Admission refusal caused data access")
  elif row["export"]==cases.ENCODE:
   require([event[2] for event in loads]==list(range(n)),"Encoder did not read exactly its full source")
   require(got["return_code"]==len(stores),"Encoding return/store count differs")
  else:
   require(len(loads)<=n+3,"Decoder source-load bound differs")
   if got["return_code"]!=cases.ERROR:require(got["return_code"]==len(stores),"Decoding return/store count differs")
   if n==0 or n==1 or (row["scalars"]["padding"]==1 and n<4):
    require(not loads and not stores,"No-data short decode path accessed bytes")
  if row.get("expect_no_access"):require(not vm.trace,"Invalid metadata caused byte access")
 return {"case":row,"model":want,"interpreted":got,"complete_data_access_trace":vm.trace,
         "source_loads":len(loads),"source_stores":len(stores),"source_steps":vm.steps,
         "source_peak_call_depth":vm.peak_depth,"linear_instruction_limit":vm.limit,
         "wrong_variant_discrepancy":got!=want}

def reused(raw):
 storage={"source":bytearray(b"Zm9v===="),"destination":bytearray(range(165,177))}
 identities={key:id(value) for key,value in storage.items()}
 operations=[(cases.DECODE,1,0,None),(cases.DECODE,1,0,b"Zm9vYg=="),
             (cases.DECODE,2,0,None),(cases.ENCODE,0,1,None),
             (cases.DECODE,1,0,b"Zh======"),(cases.DECODE,1,0,b"AAAA!!!!"),
             (cases.DECODE,0,0,None),(cases.ENCODE,1,0,None)]
 rows=[];updates=[]
 for step,(export,padding,variant,new_source) in enumerate(operations):
  if new_source is not None:
   before={key:bytes(value).hex() for key,value in storage.items()}
   require(len(new_source)==len(storage["source"]),"Caller update must retain allocation size")
   storage["source"][:]=new_source
   after={key:bytes(value).hex() for key,value in storage.items()}
   updates.append({"before_step":step,"actor":"caller","before":before,"after":after})
  row={"id":"reuse-"+str(step),"family":"actual-Python-bytearray-reuse","export":export,
       "roots":{key:bytes(value).hex() for key,value in storage.items()},
       "scalars":{"padding":padding,"variant":variant}}
  result=observe(raw,row,storage)
  require({key:id(value) for key,value in storage.items()}==identities,"Same-allocation Python roots changed identity")
  result["root_object_identities"]=identities;result["reuse_step"]=step;rows.append(result)
 require(len(rows)==8 and len(updates)==3,"Reuse schedule differs")
 return rows,updates

def donor_check():
 path=ROOT/"tests/fixtures/linux_base64_v1/source-interpreter-parent.py.txt"
 def parts(raw):
  text=raw.decode("ascii");lines=text.splitlines(keepends=True);tree=ast.parse(text)
  top={node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in tree.body if isinstance(node,(ast.FunctionDef,ast.ClassDef))}
  cls=next(node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=="Interpreter")
  methods={node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in cls.body if isinstance(node,ast.FunctionDef)}
  return top,methods
 old,old_methods=parts(path.read_bytes());new,new_methods=parts(Path(__file__).read_bytes())
 for name in ("module","require","View"):require(old[name]==new[name],"Unchanged source interpreter component differs: "+name)
 require(old_methods["call"]==new_methods["call"],"Complete typed instruction/call/terminator interpreter changed")
 changed=[name for name in old_methods if old_methods[name]!=new_methods[name]]
 require(changed==["__init__","tick","run"],"Unexpected interpreter method changes")
 return {"donor":identity(path),"unchanged_top_level":["module","require","View"],"unchanged_methods":["Interpreter.call"],
         "changed_methods":changed,"change_scope":"Replace the donor finite-fixture fixed budget with the Base64 proven linear 300*n+1000 bound."}

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--output",type=Path,required=True)
 parser.add_argument("--preflight",action="store_true",help="Static author/model checks without HIA interpretation")
 args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
 source=author.SOURCE.read_bytes();require(source==author.generate(),"Complete source template differs")
 paths=[author.SOURCE,author.ABI,author.LOCK,ROOT/"tools/author_linux_base64_v1.py",
        ROOT/"tests/linux_base64_v1_cases.py",Path(__file__),cases.VECTORS,*[ROOT/p["local_path"] for p in author.PINS]]
 require(len(paths)==len(set(paths)),"Source-input paths repeat")
 inputs={str(path.relative_to(ROOT)):identity(path) for path in paths}
 report={"schema":"heptakernel.linux-base64-source-evaluation.v1","status":"FAIL","inputs":inputs,
         "compiler_calls":0,"native_calls":0,"original_C_calls":0,"subject_library_loads":0,"guest_calls":0,
         "original_KUnit_executed":False,"RNG_or_benchmark_executed":False,
         "metadata_admitted_huge_views_executed":False}
 try:
  report["donor_check"]=donor_check();report["author_check"]=author.check()
  report["literal_checks"]=cases.literal_checks();report["independent_properties"]=cases.independent_properties()
  ordinary=cases.ordinary_cases();logical=cases.invalid_shape_cases();controls=cases.controls()
  require(len({row["id"] for row in ordinary+logical+controls})==len(ordinary)+len(logical)+len(controls),"Repeated fixture ID")
  catalog_path=out/"case-catalog.json"
  with catalog_path.open("xb") as stream:stream.write(canonical({"ordinary":ordinary,"metadata":logical,"controls":controls}))
  report["catalog"]=identity(catalog_path)
  if args.preflight:
   report.update(status="PASS_SOURCE_PREFLIGHT",ordinary_catalog_cases=len(ordinary),logical_invalid_metadata_cases=len(logical),
                 incorrect_source_witnesses=len(controls),total_interpreted_source_calls=0)
  else:
   journal=out/"source-observations.jsonl.gz";calls=0;loads=0;stores=0;maximum_steps=0;maximum_depth=0;families={}
   with journal.open("xb") as file:
    with gzip.GzipFile(filename="",mode="wb",fileobj=file,mtime=0) as stream:
     def save(row):
      nonlocal calls,loads,stores,maximum_steps,maximum_depth
      stream.write((json.dumps({"index":calls,**row},sort_keys=True)+"\n").encode())
      calls+=1;loads+=row["source_loads"];stores+=row["source_stores"]
      maximum_steps=max(maximum_steps,row["source_steps"]);maximum_depth=max(maximum_depth,row["source_peak_call_depth"])
      family=row["case"]["family"];families[family]=families.get(family,0)+1
     for row in ordinary:save(observe(source,row))
     for row in logical:save(observe(source,row))
     reused_rows,updates=reused(source)
     for row in reused_rows:save(row)
     for row in controls:
      variant=author.generate(row["variant"])
      with (out/(row["variant"]+".hepta")).open("xb") as variant_file:variant_file.write(variant)
      save(observe(variant,row,wrong=True))
   update_path=out/"caller-updates.json"
   with update_path.open("xb") as stream:stream.write(canonical(updates))
   require(calls==len(ordinary)+len(logical)+8+3,"Actual source call count differs")
   report.update(status="PASS_SOURCE_ONLY",ordinary_source_calls=len(ordinary),logical_invalid_shape_source_calls=len(logical),
    reused_source_calls=len(reused_rows),caller_updates=len(updates),incorrect_source_calls=len(controls),
    total_interpreted_source_calls=calls,source_loads=loads,source_stores=stores,
    source_only_virtual_accesses=loads+stores,maximum_observed_source_steps=maximum_steps,
    maximum_observed_source_call_depth=maximum_depth,case_families=families,
    complete_root_and_access_records=identity(journal),caller_update_records=identity(update_path),
    complete_trace_reconstruction=True,readonly_source_preserved=True,admission_refusal_has_no_data_access=True,
    decoder_error_retains_completed_quartet_prefix=True,
    same_allocation_means_actual_Python_bytearray_identity=True,native_allocation_qualification=False,
    machine_stack_measured=False,unchanged_native_stack_budget=65536)
  require(inputs=={str(path.relative_to(ROOT)):identity(path) for path in paths},"Frozen source inputs changed")
 except BaseException as error:report["error"]=repr(error);raise
 finally:
  with (out/"report.json").open("xb") as stream:stream.write(canonical(report))
 print(json.dumps({key:report[key] for key in ("status","total_interpreted_source_calls","compiler_calls","native_calls","original_C_calls")}|
                  {"report":identity(out/"report.json")},sort_keys=True))

if __name__=="__main__":main()
