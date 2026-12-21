#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a seventh ordinary capture-binding object to the unchanged TLS graph."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys
if sys.flags.optimize or not __debug__:raise SystemExit("capture binding requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_tls_capture_binding as author
import disk_init_tls_frame_build_support as frame

sha,identity,elf=frame.sha,frame.identity,frame.elf
SCHEMA="heptakernel.disk-init-tls-capture-binding-native.v1"
ROLES=(*frame.ROLES,"binding")
EXPORTS=(*frame.EXPORTS,author.EXPORT)


def source_paths():
    return sorted(set(frame.source_paths())|{author.SOURCE,author.ABI,
        Path(author.__file__).resolve(),Path(__file__).resolve()})


def source_binding():
    raw,spec=author.compose()
    assert author.SOURCE.read_bytes()==raw
    assert author.ABI.read_bytes()==(json.dumps(spec,sort_keys=True,indent=2)+"\n").encode()
    assert spec["graph"]==dict(objects=7,abi_records=24,external_calls=10,original_native_gate_capacity=24)
    return dict(source=identity(author.SOURCE),abi=identity(author.ABI),author=identity(author.__file__),contract=spec)


def inspect(path):
    path=Path(path);raw=path.read_bytes();parsed=elf(raw)
    rows=frame.original.owner.abi_records(path)
    fields=("name","kind","parameters","result","effects","register_words","calls","contract")
    assert [[row[k] for k in fields] for row in rows]==[[author.EXPORT,2,[6,6,7],1,14,6,0,1]]
    assert parsed["sections"].get(".rela.text",dict(size=0))["size"]==0
    assert not any(row["name"] and row["section"]==0 for row in parsed["records"])
    return dict(records=rows,object_bytes=len(raw),object_sha256=sha(raw),
        text_bytes=parsed["sections"][".text"]["size"],text_sha256=sha(parsed["sections"][".text"]["data"]))


def compile_twice(output,compiler):
    source=author.SOURCE;before,producer=identity(source),identity(compiler)
    raw=source.read_bytes();(output/"binding.hepta").write_bytes(raw);runs=[]
    for generation in range(2):
        result=subprocess.run([str(compiler)],input=raw,env={"PATH":""},capture_output=True,timeout=120)
        stdout,stderr=(output/f"binding.{generation}.{name}" for name in ("stdout","stderr"))
        stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
        row=dict(command=[str(compiler)],environment={"PATH":""},returncode=result.returncode,
                 stdout=identity(stdout),stderr=identity(stderr));runs.append(row)
        assert result.returncode==0 and result.stdout.startswith(b"\x7fELF") and not result.stderr,row
    assert runs[0]["stdout"]["sha256"]==runs[1]["stdout"]["sha256"]
    path=output/"binding.o";path.write_bytes((output/"binding.0.stdout").read_bytes())
    assert identity(source)==before and identity(compiler)==producer
    return dict(source=before,compiler=producer,object=identity(path),runs=runs,contract=inspect(path))


def build(output,frame_native_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_subject_calls=0,guest_executions=0,
        standalone_success_authenticates_origin=False,default_runtime_connected=False,
        runtime_qualified=False,full_linux_acceptance="HOLD")
    try:
        prior_id=identity(frame_native_report)
        prior=frame.verify(json.loads(Path(frame_native_report).read_bytes()))
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in sources.items():
            saved=output/"inputs"/name;saved.parent.mkdir(parents=True,exist_ok=True)
            saved.write_bytes((ROOT/name).read_bytes());assert sha(saved.read_bytes())==row["sha256"]
        binding=source_binding()
        compiled=compile_twice(output,Path(prior["disjoint_compiler"]["path"]))
        objects={**prior["objects"],"binding":compiled["object"]}
        paths=[Path(objects[role]["path"]) for role in ROLES]
        linked=frame.original.prelink.link_graph(output/"mixed-link",paths,
            [objects[role]["sha256"] for role in ROLES],Path(prior["core_compiler"]["path"]),frame.author.EXPORT)
        assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(7,24,10)
        image=output/"mixed-link/graph.elf"
        report.update(status="COMPILED",source_inputs=sources,source_binding=binding,
            frame_native_report=prior_id,core_compiler=prior["core_compiler"],
            disjoint_compiler=prior["disjoint_compiler"],compiled=compiled,objects=objects,
            object_roles=list(ROLES),original_six_complete_objects_preserved=True,
            linked=linked,linked_image=identity(image),
            stack=frame.original.measure_stack(image,entry_points=EXPORTS))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:
        (output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    return report


def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="COMPILED"
    output=Path(report["output"]);assert report["source_binding"]==source_binding()
    assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report["source_inputs"].items():
        assert identity(ROOT/name)==row and sha((output/"inputs"/name).read_bytes())==row["sha256"]
    prior_id=report["frame_native_report"];assert identity(prior_id["path"])==prior_id
    prior=frame.verify(json.loads(Path(prior_id["path"]).read_bytes()))
    assert report["core_compiler"]==prior["core_compiler"]
    assert report["disjoint_compiler"]==prior["disjoint_compiler"]
    compiled=report["compiled"]
    assert compiled["source"]==identity(author.SOURCE)
    assert compiled["compiler"]==prior["disjoint_compiler"]==identity(compiled["compiler"]["path"])
    assert (output/"binding.hepta").read_bytes()==author.SOURCE.read_bytes()
    assert compiled["object"]==identity(compiled["object"]["path"])==report["objects"]["binding"]
    raw=Path(compiled["object"]["path"]).read_bytes()
    assert len(compiled["runs"])==2
    for run in compiled["runs"]:
        assert run["command"]==[compiled["compiler"]["path"]] and run["environment"]=={"PATH":""}
        assert run["returncode"]==0
        for key in ("stdout","stderr"):assert identity(run[key]["path"])==run[key]
        assert Path(run["stdout"]["path"]).read_bytes()==raw and not Path(run["stderr"]["path"]).read_bytes()
    assert compiled["contract"]==inspect(compiled["object"]["path"])
    assert report["object_roles"]==list(ROLES) and set(report["objects"])==set(ROLES)
    raws=[]
    for role in ROLES:
        row=report["objects"][role];assert identity(row["path"])==row
        if role!="binding":assert row==prior["objects"][role]
        raws.append(Path(row["path"]).read_bytes())
    linked=report["linked"];directory=output/"mixed-link"
    assert json.loads((directory/"report.json").read_bytes())==linked
    assert (directory/"admission/objects.bundle").read_bytes()==frame.original.prelink.bundle(raws)
    assert frame.original.prelink.inspect_order(raws,(directory/"admission/gate-output.bin").read_bytes())==linked["graph"]
    assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(7,24,10)
    assert identity(report["linked_image"]["path"])==report["linked_image"]
    assert frame.original.prelink.linked_binding([raws[i] for i in linked["graph"]["order"]],
        report["linked_image"]["path"])==linked["binding"]
    assert linked["seal_mask"]==15 and linked["host_subject_calls"]==0
    assert frame.original.measure_stack(report["linked_image"]["path"],entry_points=EXPORTS)==report["stack"]
    assert report["original_six_complete_objects_preserved"] is True
    assert report["host_subject_calls"]==report["guest_executions"]==0
    assert report["standalone_success_authenticates_origin"] is report["default_runtime_connected"] is False
    assert report["runtime_qualified"] is False and report["full_linux_acceptance"]=="HOLD"
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frame-native-report",type=Path);parser.add_argument("--output",type=Path)
    parser.add_argument("--verify",type=Path)
    args=parser.parse_args()
    if args.verify:report=verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.frame_native_report and args.output
        report=build(args.output,args.frame_native_report)
    print(json.dumps(dict(status=report["status"],graph=report["linked"]["graph"],
        required_stack_bytes=report["stack"]["required_stack_bytes"],
        host_subject_calls=0,guest_executions=0),sort_keys=True))


if __name__=="__main__":main()
