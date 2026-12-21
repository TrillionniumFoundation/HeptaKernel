#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Close the v3 callback capture graph with original observe and a test delegate."""
from __future__ import annotations
import argparse,json,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("capture graph requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_tls_callback_v3_build_support as callback
import disk_init_callback_observe_build_support as observe
sha,identity,elf=callback.sha,callback.identity,callback.elf
prelink=callback.frame.original.prelink
SOURCE=ROOT/"tests/fixtures/disk_init_tls_callback_v3_delegate.hepta"
DELEGATE="native_tls_callback_test_delegate_v3"
ROLES=(*callback.ROLES,"callback_observe","test_delegate")
EXPORTS=(*callback.EXPORTS,observe.EXPORT,DELEGATE)
SCHEMA="heptakernel.disk-init-tls-callback-v3-capture-native.v1"

def source_paths():
 return sorted(set(callback.source_paths())|set(observe.source_paths())|{SOURCE,Path(__file__).resolve()})

def inspect(path):
 raw=Path(path).read_bytes();parsed=elf(raw)
 rows=callback.frame.original.owner.abi_records(path)
 wanted=dict(name=DELEGATE,kind=2,parameters=[7],result=1,effects=14,register_words=2,calls=0,contract=1)
 assert [{key:row[key] for key in wanted} for row in rows]==[wanted]
 assert not parsed["sections"].get(".rela.text",dict(size=0))["size"]
 assert not any(row["name"] and row["section"]==0 for row in parsed["records"])
 text=parsed["sections"][".text"]["data"]
 return dict(records=rows,text_bytes=len(text),text_sha256=sha(text))

def compile_delegate(output,compiler):
 source=identity(SOURCE);producer=identity(compiler);raw=SOURCE.read_bytes();runs=[]
 (output/"test-delegate.hepta").write_bytes(raw)
 for index in range(2):
  command=[str(compiler)];result=subprocess.run(command,input=raw,env={"PATH":""},capture_output=True,timeout=120)
  stdout=output/f"test-delegate.{index}.stdout";stderr=output/f"test-delegate.{index}.stderr"
  stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
  runs.append(dict(command=command,environment={"PATH":""},returncode=result.returncode,stdout=identity(stdout),stderr=identity(stderr)))
  assert result.returncode==0 and not result.stderr and result.stdout.startswith(b"\x7fELF"),runs[-1]
 assert runs[0]["stdout"]["sha256"]==runs[1]["stdout"]["sha256"]
 target=output/"test-delegate.o";target.write_bytes((output/"test-delegate.0.stdout").read_bytes())
 assert identity(SOURCE)==source and identity(compiler)==producer
 return dict(source=source,compiler=producer,runs=runs,object=identity(target),contract=inspect(target))

def build(output,callback_report,observe_report):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_subject_calls=0,guest_executions=0,
  test_delegate_is_generic_syscall_implementation=False,default_runtime_selected=False,full_linux_acceptance="HOLD")
 try:
  native=callback.verify(json.loads(Path(callback_report).read_bytes()))
  seen=observe.verify(json.loads(Path(observe_report).read_bytes()))
  assert native["core_compiler"]==seen["compilers"]["core"] and native["disjoint_compiler"]==seen["compilers"]["disjoint"]
  sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
  for name in sources:
   path=output/"inputs"/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes((ROOT/name).read_bytes())
  compiled=compile_delegate(output,native["disjoint_compiler"]["path"])
  objects={**native["objects"],"callback_observe":identity(seen["caller"]["path"]),"test_delegate":compiled["object"]}
  linked=prelink.link_graph(output/"mixed-link",[Path(objects[r]["path"]) for r in ROLES],
   [objects[r]["sha256"] for r in ROLES],Path(native["core_compiler"]["path"]),callback.author.EXPORTS[1])
  assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(11,44,18)
  image=output/"mixed-link/graph.elf"
  report.update(status="COMPILED",source_inputs=sources,callback_report=identity(callback_report),
   observe_report=identity(observe_report),compiled=compiled,objects=objects,object_roles=list(ROLES),
   linked=linked,linked_image=identity(image),core_compiler=native["core_compiler"],disjoint_compiler=native["disjoint_compiler"],
   stack=callback.frame.original.measure_stack(image,entry_points=EXPORTS),
   original_nine_callback_objects_preserved=True,original_observe_object_preserved=True,
   gate_capacities=dict(objects=24,abi_records=1024))
  verify(report)
 except BaseException as error:report.update(status="FAIL",error=repr(error));raise
 finally:(output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 return report

def verify(report):
 assert report["schema"]==SCHEMA and report["status"]=="COMPILED";output=Path(report["output"])
 assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
 for name,row in report["source_inputs"].items():
  assert identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
 for key in ("callback_report","observe_report"):
  row=report[key];assert identity(row["path"])==row
 native=callback.verify(json.loads(Path(report["callback_report"]["path"]).read_bytes()))
 seen=observe.verify(json.loads(Path(report["observe_report"]["path"]).read_bytes()))
 assert native["core_compiler"]==seen["compilers"]["core"]==report["core_compiler"]
 assert native["disjoint_compiler"]==seen["compilers"]["disjoint"]==report["disjoint_compiler"]
 compiled=report["compiled"];assert compiled["source"]==identity(SOURCE)
 assert compiled["compiler"]==identity(report["disjoint_compiler"]["path"])
 assert (output/"test-delegate.hepta").read_bytes()==SOURCE.read_bytes()
 row=compiled["object"];assert identity(row["path"])==row;raw=Path(row["path"]).read_bytes()
 assert inspect(row["path"])==compiled["contract"] and len(compiled["runs"])==2
 for index,run in enumerate(compiled["runs"]):
  assert run["command"]==[report["disjoint_compiler"]["path"]] and run["environment"]=={"PATH":""} and run["returncode"]==0
  for kind in ("stdout","stderr"):assert identity(run[kind]["path"])==run[kind]
  assert Path(run["stdout"]["path"]).read_bytes()==raw and Path(run["stderr"]["path"]).read_bytes()==b""
 objects={**native["objects"],"callback_observe":identity(seen["caller"]["path"]),"test_delegate":row}
 assert objects==report["objects"] and report["object_roles"]==list(ROLES)
 raws=[]
 for role in ROLES:
  row=objects[role];assert identity(row["path"])==row;raws.append(Path(row["path"]).read_bytes())
 linked=report["linked"];directory=output/"mixed-link"
 assert json.loads((directory/"report.json").read_bytes())==linked
 assert report["linked_image"]==identity(report["linked_image"]["path"])
 graph=linked["graph"];assert (graph["objects"],graph["records"],graph["calls"])==(11,44,18)
 assert prelink.linked_binding([raws[i] for i in graph["order"]],report["linked_image"]["path"])==linked["binding"]
 assert linked["seal_mask"]==15 and linked["host_subject_calls"]==0
 # The native gate's retained bytes and order are independently reread.
 bundle=directory/"admission/objects.bundle"
 assert bundle.is_file() and bundle.read_bytes()==prelink.bundle(raws)
 gateout=directory/"admission/gate-output.bin";assert gateout.is_file()
 assert prelink.inspect_order(raws,gateout.read_bytes())==graph
 assert callback.frame.original.measure_stack(report["linked_image"]["path"],entry_points=EXPORTS)==report["stack"]
 assert report["stack"]["required_stack_bytes"]<=65536
 assert report["gate_capacities"]==dict(objects=24,abi_records=1024)
 assert report["original_nine_callback_objects_preserved"] is report["original_observe_object_preserved"] is True
 assert report["host_subject_calls"]==report["guest_executions"]==0
 assert report["test_delegate_is_generic_syscall_implementation"] is report["default_runtime_selected"] is False
 assert report["full_linux_acceptance"]=="HOLD"
 return report

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("output","callback-report","observe-report","verify"):p.add_argument("--"+name,type=Path)
 a=p.parse_args()
 if a.verify:report=verify(json.loads(a.verify.read_bytes()))
 else:
  assert a.output and a.callback_report and a.observe_report
  report=build(a.output,a.callback_report,a.observe_report)
 print(json.dumps(dict(status=report["status"],objects=11,abi_records=44,calls=18,required_stack_bytes=report["stack"]["required_stack_bytes"]),sort_keys=True))
if __name__=="__main__":main()
