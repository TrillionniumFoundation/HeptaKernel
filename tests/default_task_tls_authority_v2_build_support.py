#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind TLS-aware v2 default authority and unchanged task providers to restore."""
from __future__ import annotations
import argparse,json,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("TLS task authority requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_default_task_tls_authority_v2 as author
import default_task_authority_build_support as original
import tls_taskpair_restore_v2_build_support as restore
sha,identity,elf=restore.sha,restore.identity,restore.elf
ROLES=(*restore.ROLES,"task_authority","raw_wait","task_terminal")
EXPORTS=(*restore.EXPORTS,*author.EXPORTS,*original.raw_wait.EXPORTS)
SCHEMA="heptakernel.default-task-tls-authority-v2-native.v1"
def source_paths():
 return sorted(set(restore.source_paths())|set(original.source_paths())|{author.SOURCE,author.ABI,Path(author.__file__).resolve(),Path(__file__).resolve()})
def source_binding():
 raw,spec=author.compose();assert author.SOURCE.read_bytes()==raw
 assert author.ABI.read_bytes()==(json.dumps(spec,indent=2,sort_keys=True)+"\n").encode()
 return dict(source=identity(author.SOURCE),abi=identity(author.ABI),author=identity(author.__file__),contract=spec)
def inspect(path):
 raw=Path(path).read_bytes();parsed=elf(raw);records=original.abi_records(path)
 expected=[]
 for i,old in enumerate(original.RECORDS):
  row=list(old);row[2]=list(row[2])
  if i<7:row[0]=author.EXPORTS[i]
  if i==5:row[2]=[7,6];row[5]=4
  expected.append(row)
 fields=("name","kind","parameters","result","effects","register_words","calls","contract")
 assert [[row[k] for k in fields] for row in records]==expected
 assert {row["name"] for row in parsed["records"] if row["name"] and row["section"]==0}==set(original.IMPORTS)
 assert parsed["sections"][".rela.text"]["size"]==3*24
 return dict(records=records,text_bytes=parsed["sections"][".text"]["size"],text_sha256=sha(parsed["sections"][".text"]["data"]))
def compile_twice(output,compiler):
 raw=author.SOURCE.read_bytes();before=identity(author.SOURCE);producer=identity(compiler);runs=[]
 (output/"authority.hepta").write_bytes(raw)
 for k in range(2):
  r=subprocess.run([str(compiler)],input=raw,env={"PATH":""},capture_output=True,timeout=120)
  stdout,stderr=(output/f"authority.{k}.{name}" for name in ("stdout","stderr"))
  stdout.write_bytes(r.stdout);stderr.write_bytes(r.stderr)
  runs.append(dict(command=[str(compiler)],environment={"PATH":""},returncode=r.returncode,stdout=identity(stdout),stderr=identity(stderr)))
  assert r.returncode==0 and not r.stderr and r.stdout.startswith(b"\x7fELF"),runs[-1]
 assert runs[0]["stdout"]["sha256"]==runs[1]["stdout"]["sha256"]
 p=output/"authority.o";p.write_bytes((output/"authority.0.stdout").read_bytes())
 assert before==identity(author.SOURCE) and producer==identity(compiler)
 return dict(source=before,compiler=producer,runs=runs,object=identity(p),contract=inspect(p))
def build(output,restore_native_report,original_task_report):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_subject_calls=0,guest_executions=0,
  default_runtime_connected=False,runtime_qualified=False,hardware_switch_qualified=False,full_linux_acceptance="HOLD")
 try:
  restore_id=identity(restore_native_report);task_id=identity(original_task_report)
  prior=restore.verify(json.loads(Path(restore_native_report).read_bytes()))
  task=original.verify(json.loads(Path(original_task_report).read_bytes()))
  assert prior["core_compiler"]==task["compilers"]["core"] and prior["disjoint_compiler"]==task["compilers"]["disjoint"]
  sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
  for name in sources:
   p=output/"inputs"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
  binding=source_binding();compiled=compile_twice(output,Path(prior["disjoint_compiler"]["path"]))
  objects={**prior["objects"],"task_authority":compiled["object"],
   "raw_wait":identity(task["raw_wait"]["path"]),"task_terminal":identity(task["terminal"]["path"])}
  linked=restore.frame.original.prelink.link_graph(output/"mixed-link",[Path(objects[role]["path"]) for role in ROLES],
   [objects[role]["sha256"] for role in ROLES],Path(prior["core_compiler"]["path"]),author.EXPORTS[0])
  assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(11,53,21)
  image=output/"mixed-link/graph.elf"
  report.update(status="COMPILED",source_inputs=sources,source_binding=binding,compiled=compiled,
   restore_native_report=restore_id,original_task_report=task_id,core_compiler=prior["core_compiler"],
   disjoint_compiler=prior["disjoint_compiler"],objects=objects,object_roles=list(ROLES),
   original_eight_complete_objects_preserved=True,original_two_task_provider_objects_preserved=True,
   linked=linked,linked_image=identity(image),stack=restore.frame.original.measure_stack(image,entry_points=EXPORTS),
   gate_capacities=dict(objects=24,abi_records=1024))
  verify(report)
 except BaseException as error:report.update(status="FAIL",error=repr(error));raise
 finally:(output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 return report
def verify(report):
 assert report["schema"]==SCHEMA and report["status"]=="COMPILED"
 output=Path(report["output"]);assert report["source_binding"]==source_binding()
 assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
 for name,row in report["source_inputs"].items():
  assert identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
 for key in ("restore_native_report","original_task_report"):assert identity(report[key]["path"])==report[key]
 prior=restore.verify(json.loads(Path(report["restore_native_report"]["path"]).read_bytes()))
 task=original.verify(json.loads(Path(report["original_task_report"]["path"]).read_bytes()))
 assert report["core_compiler"]==prior["core_compiler"]==task["compilers"]["core"]
 assert report["disjoint_compiler"]==prior["disjoint_compiler"]==task["compilers"]["disjoint"]
 c=report["compiled"];assert c["source"]==identity(author.SOURCE) and c["compiler"]==report["disjoint_compiler"]==identity(c["compiler"]["path"])
 assert c["object"]==report["objects"]["task_authority"]==identity(c["object"]["path"])
 raw=Path(c["object"]["path"]).read_bytes();assert c["contract"]==inspect(c["object"]["path"])
 assert (output/"authority.hepta").read_bytes()==author.SOURCE.read_bytes() and len(c["runs"])==2
 for run in c["runs"]:
  assert run["command"]==[c["compiler"]["path"]] and run["environment"]=={"PATH":""} and run["returncode"]==0
  for key in ("stdout","stderr"):assert identity(run[key]["path"])==run[key]
  assert Path(run["stdout"]["path"]).read_bytes()==raw and not Path(run["stderr"]["path"]).read_bytes()
 assert report["object_roles"]==list(ROLES) and set(report["objects"])==set(ROLES)
 raws=[]
 for role in ROLES:
  row=report["objects"][role];assert identity(row["path"])==row
  if role in restore.ROLES:assert row==prior["objects"][role]
  if role=="raw_wait":assert row==identity(task["raw_wait"]["path"])
  if role=="task_terminal":assert row==identity(task["terminal"]["path"])
  raws.append(Path(row["path"]).read_bytes())
 linked=report["linked"];directory=output/"mixed-link"
 assert json.loads((directory/"report.json").read_bytes())==linked
 assert (directory/"admission/objects.bundle").read_bytes()==restore.frame.original.prelink.bundle(raws)
 assert restore.frame.original.prelink.inspect_order(raws,(directory/"admission/gate-output.bin").read_bytes())==linked["graph"]
 assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(11,53,21)
 assert identity(report["linked_image"]["path"])==report["linked_image"]
 assert restore.frame.original.prelink.linked_binding([raws[i] for i in linked["graph"]["order"]],report["linked_image"]["path"])==linked["binding"]
 assert linked["seal_mask"]==15 and linked["host_subject_calls"]==0
 assert restore.frame.original.measure_stack(report["linked_image"]["path"],entry_points=EXPORTS)==report["stack"]
 assert report["gate_capacities"]==dict(objects=24,abi_records=1024)
 assert report["original_eight_complete_objects_preserved"] is report["original_two_task_provider_objects_preserved"] is True
 assert report["host_subject_calls"]==report["guest_executions"]==0
 assert report["default_runtime_connected"] is report["runtime_qualified"] is report["hardware_switch_qualified"] is False
 assert report["full_linux_acceptance"]=="HOLD"
 return report
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("restore-native-report","original-task-report","output","verify"):p.add_argument("--"+name,type=Path)
 a=p.parse_args()
 if a.verify:r=verify(json.loads(a.verify.read_bytes()))
 else:
  assert a.output and a.restore_native_report and a.original_task_report;r=build(a.output,a.restore_native_report,a.original_task_report)
 print(json.dumps(dict(status=r["status"],graph=r["linked"]["graph"],required_stack_bytes=r["stack"]["required_stack_bytes"],host_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
