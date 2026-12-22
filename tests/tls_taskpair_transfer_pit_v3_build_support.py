#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build additive IRQ observation/activation with all original TLS transfer entries."""
from __future__ import annotations
import argparse,json,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("TLS pair checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_tls_taskpair_transfer_pit_v3 as author
import disk_init_tls_frame_build_support as frame
sha,identity,elf=frame.sha,frame.identity,frame.elf
EXPORTS=author.EXPORTS
SCHEMA="heptakernel.tls-taskpair-transfer-pit-v3-native.v1"

def source_paths():
 return sorted(set(frame.source_paths())|{author.SOURCE,author.ABI,author.original.SOURCE,author.original.ABI,Path(author.original.__file__).resolve(),Path(author.__file__).resolve(),Path(__file__).resolve(),ROOT/"tests/tls_taskpair_transfer_v2_build_support.py"})
def source_binding():
 raw,spec=author.compose()
 assert author.SOURCE.read_bytes()==raw
 assert author.ABI.read_bytes()==(json.dumps(spec,indent=2,sort_keys=True)+"\n").encode()
 return dict(source=identity(author.SOURCE),abi=identity(author.ABI),author=identity(author.__file__),contract=spec)
def inspect(path):
 path=Path(path);raw=path.read_bytes();parsed=elf(raw);records=frame.original.owner.abi_records(path)
 fields=("name","kind","parameters","result","effects","register_words","calls","contract")
 expected=[[name,2,[6,7] if i in (0,1,7) else [6,6,7],1,14,4 if i in (0,1,7) else 6,0,1] for i,name in enumerate(EXPORTS)]
 assert [[row[k] for k in fields] for row in records]==expected
 assert parsed["sections"].get(".rela.text",dict(size=0))["size"]==0
 assert not any(row["name"] and row["section"]==0 for row in parsed["records"])
 return dict(records=records,text_sha256=sha(parsed["sections"][".text"]["data"]),text_bytes=parsed["sections"][".text"]["size"])
def compile_twice(output,compiler):
 source=author.SOURCE.read_bytes();before=identity(author.SOURCE);producer=identity(compiler)
 (output/"transfer.hepta").write_bytes(source);runs=[]
 for k in range(2):
  command=[str(compiler)];r=subprocess.run(command,input=source,env={"PATH":""},capture_output=True,timeout=120)
  stdout,stderr=(output/f"transfer.{k}.{name}" for name in ("stdout","stderr"))
  stdout.write_bytes(r.stdout);stderr.write_bytes(r.stderr)
  runs.append(dict(command=command,environment={"PATH":""},returncode=r.returncode,stdout=identity(stdout),stderr=identity(stderr)))
  assert r.returncode==0 and not r.stderr and r.stdout.startswith(b"\x7fELF"),runs[-1]
 assert runs[0]["stdout"]["sha256"]==runs[1]["stdout"]["sha256"]
 path=output/"transfer.o";path.write_bytes((output/"transfer.0.stdout").read_bytes())
 assert before==identity(author.SOURCE) and producer==identity(compiler)
 return dict(source=before,compiler=producer,runs=runs,object=identity(path),contract=inspect(path))
def build(output,core_compiler,disjoint_compiler_dir):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_subject_calls=0,guest_executions=0,
  ordinary_success_authenticates_origin=False,runtime_qualified=False,default_runtime_connected=False,full_linux_acceptance="HOLD")
 try:
  core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
  assert sha(core.read_bytes())==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
  qualification=frame.original.owner.disjoint.validate_compiler(directory)
  sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
  for name in sources:
   target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes((ROOT/name).read_bytes())
  binding=source_binding();compiled=compile_twice(output,directory/"compiler-rebuilt-2")
  obj=compiled["object"];linked=frame.original.prelink.link_graph(output/"mixed-link",[Path(obj["path"])],[obj["sha256"]],core,EXPORTS[0])
  assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(1,9,0)
  image=output/"mixed-link/graph.elf"
  report.update(status="COMPILED",source_inputs=sources,source_binding=binding,compiled=compiled,
   object=obj,core_compiler=identity(core),disjoint_compiler=compiled["compiler"],disjoint_qualification=qualification,
   linked=linked,linked_image=identity(image),stack=frame.original.measure_stack(image,entry_points=EXPORTS))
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
 core=report["core_compiler"];ordinary=report["disjoint_compiler"]
 for row in (core,ordinary):assert identity(row["path"])==row
 assert core["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
 assert frame.original.owner.disjoint.validate_compiler(Path(ordinary["path"]).parent)==report["disjoint_qualification"]
 c=report["compiled"];assert c["source"]==identity(author.SOURCE) and c["compiler"]==ordinary
 assert c["object"]==report["object"]==identity(c["object"]["path"])
 raw=Path(c["object"]["path"]).read_bytes()
 assert (output/"transfer.hepta").read_bytes()==author.SOURCE.read_bytes()
 assert len(c["runs"])==2
 for run in c["runs"]:
  assert run["command"]==[ordinary["path"]] and run["environment"]=={"PATH":""} and run["returncode"]==0
  for key in ("stdout","stderr"):assert identity(run[key]["path"])==run[key]
  assert Path(run["stdout"]["path"]).read_bytes()==raw and not Path(run["stderr"]["path"]).read_bytes()
 assert c["contract"]==inspect(c["object"]["path"])
 linked=report["linked"];directory=output/"mixed-link"
 assert json.loads((directory/"report.json").read_bytes())==linked
 assert (directory/"admission/objects.bundle").read_bytes()==frame.original.prelink.bundle([raw])
 assert frame.original.prelink.inspect_order([raw],(directory/"admission/gate-output.bin").read_bytes())==linked["graph"]
 assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(1,9,0)
 assert identity(report["linked_image"]["path"])==report["linked_image"]
 assert frame.original.prelink.linked_binding([raw],report["linked_image"]["path"])==linked["binding"]
 assert linked["seal_mask"]==15 and linked["host_subject_calls"]==0
 assert frame.original.measure_stack(report["linked_image"]["path"],entry_points=EXPORTS)==report["stack"]
 assert report["host_subject_calls"]==report["guest_executions"]==0
 assert report["ordinary_success_authenticates_origin"] is report["runtime_qualified"] is report["default_runtime_connected"] is False
 assert report["full_linux_acceptance"]=="HOLD"
 return report
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("core-compiler","disjoint-compiler-dir","output","verify"):p.add_argument("--"+name,type=Path)
 a=p.parse_args()
 if a.verify:r=verify(json.loads(a.verify.read_bytes()))
 else:
  assert a.output and a.core_compiler and a.disjoint_compiler_dir;r=build(a.output,a.core_compiler,a.disjoint_compiler_dir)
 print(json.dumps(dict(status=r["status"],graph=r["linked"]["graph"],required_stack_bytes=r["stack"]["required_stack_bytes"],host_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
