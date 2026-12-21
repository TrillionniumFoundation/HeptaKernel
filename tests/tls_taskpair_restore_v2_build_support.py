#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit unchanged SET/frame providers and v2 restore in one original TLS gate."""
from __future__ import annotations
import argparse,json,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("TLS pair restore checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_tls_taskpair_restore_v2 as author
import tls_taskpair_transfer_v2_build_support as transfer
frame=transfer.frame
sha,identity,elf=transfer.sha,transfer.identity,transfer.elf
ROLES=(*frame.ROLES,"transfer","restore")
EXPORTS=(*frame.EXPORTS,*transfer.EXPORTS,author.EXPORT)
SCHEMA="heptakernel.tls-taskpair-restore-v2-native.v1"
def source_paths():
 return sorted(set(transfer.source_paths())|{author.SOURCE,author.ABI,Path(author.__file__).resolve(),Path(__file__).resolve()})
def source_binding():
 raw,spec=author.compose();assert author.SOURCE.read_bytes()==raw
 assert author.ABI.read_bytes()==(json.dumps(spec,indent=2,sort_keys=True)+"\n").encode()
 assert spec["graph"]==dict(objects=4,abi_records=16,external_calls=7,native_object_capacity=24,native_abi_record_capacity=1024)
 return dict(source=identity(author.SOURCE),abi=identity(author.ABI),author=identity(author.__file__),contract=spec)
def inspect(raw):
 return frame.original.contract.inspect_object(raw,imports=author.IMPORTS,exports={author.EXPORT:([6,6,7],1,62,0)})
def compile_twice(output,compiler):
 source=author.SOURCE.read_bytes();before=identity(author.SOURCE);producer=identity(compiler);runs=[]
 (output/"restore.hepta").write_bytes(source)
 for k in range(2):
  r=subprocess.run([str(compiler)],input=source,env={"PATH":""},capture_output=True,timeout=120)
  stdout,stderr=(output/f"restore.{k}.{name}" for name in ("stdout","stderr"))
  stdout.write_bytes(r.stdout);stderr.write_bytes(r.stderr)
  runs.append(dict(command=[str(compiler)],environment={"PATH":""},returncode=r.returncode,stdout=identity(stdout),stderr=identity(stderr)))
  assert r.returncode==0 and not r.stderr and r.stdout.startswith(b"\x7fELF"),runs[-1]
 assert runs[0]["stdout"]["sha256"]==runs[1]["stdout"]["sha256"]
 p=output/"restore.o";p.write_bytes((output/"restore.0.stdout").read_bytes())
 assert before==identity(author.SOURCE) and producer==identity(compiler)
 return dict(source=before,compiler=producer,runs=runs,object=identity(p),contract=inspect(p.read_bytes()))
def build(output,frame_native_report,transfer_native_report):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_subject_calls=0,guest_executions=0,
  default_runtime_connected=False,runtime_qualified=False,hardware_restore_qualified=False,full_linux_acceptance="HOLD")
 try:
  frame_id=identity(frame_native_report);transfer_id=identity(transfer_native_report)
  original=frame.verify(json.loads(Path(frame_native_report).read_bytes()))
  ordinary=transfer.verify(json.loads(Path(transfer_native_report).read_bytes()))
  assert original["core_compiler"]==ordinary["core_compiler"] and original["disjoint_compiler"]==ordinary["disjoint_compiler"]
  sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
  for name in sources:
   p=output/"inputs"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
  binding=source_binding();compiled=compile_twice(output,Path(original["tlscall_compiler"]["path"]))
  objects={**original["objects"],"transfer":ordinary["object"],"restore":compiled["object"]}
  linked=frame.original.prelink.link_graph(output/"mixed-link",[Path(objects[role]["path"]) for role in ROLES],
   [objects[role]["sha256"] for role in ROLES],Path(original["core_compiler"]["path"]),author.EXPORT)
  assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(8,37,17)
  image=output/"mixed-link/graph.elf"
  report.update(status="COMPILED",source_inputs=sources,source_binding=binding,compiled=compiled,
   frame_native_report=frame_id,transfer_native_report=transfer_id,core_compiler=original["core_compiler"],
   tlscall_compiler=original["tlscall_compiler"],tlscall_qualification=original["tlscall_qualification"],
   disjoint_compiler=ordinary["disjoint_compiler"],objects=objects,object_roles=list(ROLES),
   original_six_complete_objects_preserved=True,transfer_complete_object_preserved=True,
   linked=linked,linked_image=identity(image),stack=frame.original.measure_stack(image,entry_points=EXPORTS),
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
 for key in ("frame_native_report","transfer_native_report"):assert identity(report[key]["path"])==report[key]
 original=frame.verify(json.loads(Path(report["frame_native_report"]["path"]).read_bytes()))
 ordinary=transfer.verify(json.loads(Path(report["transfer_native_report"]["path"]).read_bytes()))
 assert report["core_compiler"]==original["core_compiler"]==ordinary["core_compiler"]
 assert report["tlscall_compiler"]==original["tlscall_compiler"] and report["tlscall_qualification"]==original["tlscall_qualification"]
 assert report["disjoint_compiler"]==ordinary["disjoint_compiler"]==original["disjoint_compiler"]
 c=report["compiled"];assert c["source"]==identity(author.SOURCE) and c["compiler"]==report["tlscall_compiler"]==identity(c["compiler"]["path"])
 assert c["object"]==report["objects"]["restore"]==identity(c["object"]["path"])
 raw=Path(c["object"]["path"]).read_bytes();assert c["contract"]==inspect(raw)
 assert (output/"restore.hepta").read_bytes()==author.SOURCE.read_bytes() and len(c["runs"])==2
 for run in c["runs"]:
  assert run["command"]==[c["compiler"]["path"]] and run["environment"]=={"PATH":""} and run["returncode"]==0
  for key in ("stdout","stderr"):assert identity(run[key]["path"])==run[key]
  assert Path(run["stdout"]["path"]).read_bytes()==raw and not Path(run["stderr"]["path"]).read_bytes()
 assert report["object_roles"]==list(ROLES) and set(report["objects"])==set(ROLES)
 raws=[]
 for role in ROLES:
  row=report["objects"][role];assert identity(row["path"])==row
  if role in frame.ROLES:assert row==original["objects"][role]
  if role=="transfer":assert row==ordinary["object"]
  raws.append(Path(row["path"]).read_bytes())
 linked=report["linked"];directory=output/"mixed-link"
 assert json.loads((directory/"report.json").read_bytes())==linked
 assert (directory/"admission/objects.bundle").read_bytes()==frame.original.prelink.bundle(raws)
 assert frame.original.prelink.inspect_order(raws,(directory/"admission/gate-output.bin").read_bytes())==linked["graph"]
 assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(8,37,17)
 assert identity(report["linked_image"]["path"])==report["linked_image"]
 assert frame.original.prelink.linked_binding([raws[i] for i in linked["graph"]["order"]],report["linked_image"]["path"])==linked["binding"]
 assert linked["seal_mask"]==15 and linked["host_subject_calls"]==0
 assert frame.original.measure_stack(report["linked_image"]["path"],entry_points=EXPORTS)==report["stack"]
 assert report["gate_capacities"]==dict(objects=24,abi_records=1024)
 assert report["original_six_complete_objects_preserved"] is report["transfer_complete_object_preserved"] is True
 assert report["host_subject_calls"]==report["guest_executions"]==0
 assert report["default_runtime_connected"] is report["runtime_qualified"] is report["hardware_restore_qualified"] is False
 assert report["full_linux_acceptance"]=="HOLD"
 return report
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("frame-native-report","transfer-native-report","output","verify"):p.add_argument("--"+name,type=Path)
 a=p.parse_args()
 if a.verify:r=verify(json.loads(a.verify.read_bytes()))
 else:
  assert a.output and a.frame_native_report and a.transfer_native_report
  r=build(a.output,a.frame_native_report,a.transfer_native_report)
 print(json.dumps(dict(status=r["status"],graph=r["linked"]["graph"],required_stack_bytes=r["stack"]["required_stack_bytes"],host_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
