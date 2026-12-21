#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit a closed TLS-aware callback graph without changing runtime101."""
from __future__ import annotations
import argparse,json,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("TLS callback verification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_tls_callback_v3 as author
import disk_init_tls_frame_build_support as frame
import disk_init_callback_dispatch_build_support as callback
sha,identity,elf=frame.sha,frame.identity,frame.elf
ROLES=(*frame.ROLES,"callback_admit","callback_dispatch","callback_finish")
EXPORTS=(*frame.EXPORTS,*author.ADMIT_EXPORTS,*author.EXPORTS,callback.EXPORT,callback.PROVIDER)
SCHEMA="heptakernel.disk-init-tls-callback-v3-native.v1"

def source_paths():
 return sorted(set(frame.source_paths())|set(callback.source_paths())|{
  author.ADMIT,author.SOURCE,author.ABI,Path(author.__file__).resolve(),Path(__file__).resolve(),
  Path(author.capture.__file__).resolve(),author.capture.SOURCE,author.capture.ABI,
  Path(author.generation.__file__).resolve(),author.generation.SOURCE,author.generation.ABI})

def source_binding():
 admit,coordinator,spec=author.compose()
 assert author.ADMIT.read_bytes()==admit and author.SOURCE.read_bytes()==coordinator
 assert author.ABI.read_bytes()==(json.dumps(spec,sort_keys=True,indent=2)+"\n").encode()
 return dict(admission=identity(author.ADMIT),coordinator=identity(author.SOURCE),abi=identity(author.ABI),
  author=identity(author.__file__),contract=spec)

def inspect(role,path):
 raw=Path(path).read_bytes();parsed=elf(raw)
 if role=="callback_admit":
  rows=frame.original.owner.abi_records(path);spec=source_binding()["contract"]["admission"]["exports"]
  wanted=[dict(name=r["name"],kind=2,parameters=r["parameters"],result=1,effects=14,
   register_words=sum(2 if p in (6,7) else 1 for p in r["parameters"]),calls=0,contract=1) for r in spec]
  assert [{k:r[k] for k in wanted[0]} for r in rows]==wanted
  assert not parsed["sections"].get(".rela.text",dict(size=0))["size"]
  assert not any(row["name"] and row["section"]==0 for row in parsed["records"])
  return dict(records=rows,text_bytes=parsed["sections"][".text"]["size"],text_sha256=sha(parsed["sections"][".text"]["data"]))
 imports=dict(frame.original.author.IMPORTS)
 imports.update({frame.author.PREPARE:([6,6,7],1,14,1),frame.author.FINISH:([7,6,7],1,14,1)})
 imports.update({r["name"]:(r["parameters"],1,14,1) for r in source_binding()["contract"]["admission"]["exports"]})
 imports[callback.EXPORT]=([6,7,1,1],1,14,1)
 exports=dict(frame.original.EXPORT_RECORDS);exports[frame.author.EXPORT]=([7,6,7],1,62,0)
 exports.update({r["name"]:(r["parameters"],1,r["effects"],0) for r in source_binding()["contract"]["coordinator"]["exports"]})
 return frame.original.contract.inspect_object(raw,imports=imports,exports=exports)

def compile_twice(output,role,source,compiler):
 before,producer=identity(source),identity(compiler);raw=Path(source).read_bytes();runs=[]
 (output/(role+".hepta")).write_bytes(raw)
 for index in range(2):
  result=subprocess.run([str(compiler)],input=raw,env={"PATH":""},capture_output=True,timeout=120)
  stdout,stderr=(output/f"{role}.{index}.{suffix}" for suffix in ("stdout","stderr"))
  stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
  runs.append(dict(command=[str(compiler)],environment={"PATH":""},returncode=result.returncode,
   stdout=identity(stdout),stderr=identity(stderr)))
  assert result.returncode==0 and not result.stderr and result.stdout.startswith(b"\x7fELF"),runs[-1]
 assert runs[0]["stdout"]["sha256"]==runs[1]["stdout"]["sha256"]
 path=output/(role+".o");path.write_bytes((output/(role+".0.stdout")).read_bytes())
 assert identity(source)==before and identity(compiler)==producer
 return dict(source=before,compiler=producer,runs=runs,object=identity(path),contract=inspect(role,path))

def build(output,frame_native_report,callback_native_report):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_subject_calls=0,guest_executions=0,
  default_runtime_selected=False,production_runtime_qualified=False,taskpair_scheduler_connected=False,full_linux_acceptance="HOLD")
 try:
  frame_id,callback_id=identity(frame_native_report),identity(callback_native_report)
  prior=frame.verify(json.loads(Path(frame_native_report).read_bytes()))
  old=callback.verify(json.loads(Path(callback_native_report).read_bytes()))
  assert prior["core_compiler"]==old["compilers"]["core"]
  assert prior["disjoint_compiler"]==old["compilers"]["disjoint"]
  sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
  for name in sources:
   target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes((ROOT/name).read_bytes())
  compiled={
   "callback_admit":compile_twice(output,"callback_admit",author.ADMIT,Path(prior["disjoint_compiler"]["path"])),
   "callback_coordinator":compile_twice(output,"callback_coordinator",author.SOURCE,Path(prior["tlscall_compiler"]["path"]))}
  objects={**prior["objects"],"callback_admit":compiled["callback_admit"]["object"],
   "coordinator":compiled["callback_coordinator"]["object"],
   "callback_dispatch":identity(old["caller"]["path"]),
   "callback_finish":identity(old["providers"][callback.PROVIDER]["path"])}
  linked=frame.original.prelink.link_graph(output/"mixed-link",[Path(objects[r]["path"]) for r in ROLES],
   [objects[r]["sha256"] for r in ROLES],Path(prior["core_compiler"]["path"]),author.EXPORTS[1])
  assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(9,42,18)
  image=output/"mixed-link/graph.elf"
  report.update(status="COMPILED",source_binding=source_binding(),source_inputs=sources,
   frame_native_report=frame_id,callback_native_report=callback_id,compiled=compiled,objects=objects,object_roles=list(ROLES),
   core_compiler=prior["core_compiler"],disjoint_compiler=prior["disjoint_compiler"],tlscall_compiler=prior["tlscall_compiler"],
   original_five_tls_provider_objects_preserved=True,original_coordinator_function_bodies_preserved=True,original_two_callback_objects_preserved=True,
   linked=linked,linked_image=identity(image),stack=frame.original.measure_stack(image,entry_points=EXPORTS),
   gate_capacities=dict(objects=24,abi_records=1024))
  verify(report)
 except BaseException as error:report.update(status="FAIL",error=repr(error));raise
 finally:(output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 return report

def verify(report):
 assert report["schema"]==SCHEMA and report["status"]=="COMPILED";output=Path(report["output"])
 assert report["source_binding"]==source_binding()
 assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
 for name,row in report["source_inputs"].items():
  assert identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
 for key in ("frame_native_report","callback_native_report"):assert identity(report[key]["path"])==report[key]
 prior=frame.verify(json.loads(Path(report["frame_native_report"]["path"]).read_bytes()))
 old=callback.verify(json.loads(Path(report["callback_native_report"]["path"]).read_bytes()))
 assert report["core_compiler"]==prior["core_compiler"]==old["compilers"]["core"]
 assert report["disjoint_compiler"]==prior["disjoint_compiler"]==old["compilers"]["disjoint"]
 assert report["tlscall_compiler"]==prior["tlscall_compiler"]
 for role,source,producer in (("callback_admit",author.ADMIT,report["disjoint_compiler"]),
                              ("callback_coordinator",author.SOURCE,report["tlscall_compiler"])):
  c=report["compiled"][role];assert c["source"]==identity(source) and c["compiler"]==producer==identity(producer["path"])
  assert c["object"]==report["objects"]["coordinator" if role=="callback_coordinator" else role]==identity(c["object"]["path"])
  raw=Path(c["object"]["path"]).read_bytes();assert c["contract"]==inspect(role,c["object"]["path"])
  assert (output/(role+".hepta")).read_bytes()==source.read_bytes() and len(c["runs"])==2
  for run in c["runs"]:
   assert run["command"]==[producer["path"]] and run["environment"]=={"PATH":""} and run["returncode"]==0
   for key in ("stdout","stderr"):assert identity(run[key]["path"])==run[key]
   assert Path(run["stdout"]["path"]).read_bytes()==raw and not Path(run["stderr"]["path"]).read_bytes()
 assert report["object_roles"]==list(ROLES) and set(report["objects"])==set(ROLES);raws=[]
 for role in ROLES:
  row=report["objects"][role];assert row==identity(row["path"]);raws.append(Path(row["path"]).read_bytes())
  if role in frame.ROLES[1:]:assert row==prior["objects"][role]
  if role=="callback_dispatch":assert row==identity(old["caller"]["path"])
  if role=="callback_finish":assert row==identity(old["providers"][callback.PROVIDER]["path"])
 linked=report["linked"];directory=output/"mixed-link"
 assert json.loads((directory/"report.json").read_bytes())==linked
 assert (directory/"admission/objects.bundle").read_bytes()==frame.original.prelink.bundle(raws)
 assert frame.original.prelink.inspect_order(raws,(directory/"admission/gate-output.bin").read_bytes())==linked["graph"]
 assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(9,42,18)
 assert report["linked_image"]==identity(report["linked_image"]["path"])
 assert frame.original.prelink.linked_binding([raws[i] for i in linked["graph"]["order"]],report["linked_image"]["path"])==linked["binding"]
 assert linked["seal_mask"]==15 and linked["host_subject_calls"]==0
 assert frame.original.measure_stack(report["linked_image"]["path"],entry_points=EXPORTS)==report["stack"]
 assert report["gate_capacities"]==dict(objects=24,abi_records=1024)
 assert report["original_five_tls_provider_objects_preserved"] is report["original_two_callback_objects_preserved"] is report["original_coordinator_function_bodies_preserved"] is True
 assert report["host_subject_calls"]==report["guest_executions"]==0
 assert report["default_runtime_selected"] is report["production_runtime_qualified"] is report["taskpair_scheduler_connected"] is False
 assert report["full_linux_acceptance"]=="HOLD"
 return report

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("output","frame-native-report","callback-native-report","verify"):p.add_argument("--"+name,type=Path)
 a=p.parse_args()
 if a.verify:r=verify(json.loads(a.verify.read_bytes()))
 else:
  assert a.output and a.frame_native_report and a.callback_native_report
  r=build(a.output,a.frame_native_report,a.callback_native_report)
 print(json.dumps(dict(status=r["status"],graph=r["linked"]["graph"],required_stack_bytes=r["stack"]["required_stack_bytes"],
  host_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
