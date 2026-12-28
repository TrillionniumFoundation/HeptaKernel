#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the six-object cold memory-success publication component."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory-publication qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_memory_commit_v1 as author
import disk_init_memory_admit_build_support as original

SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
SCHEMA = "heptakernel.disk-init-memory-commit-native.v1"
sha, identity, elf = original.sha, original.identity, original.elf
write_json, unified = original.write_json, original.unified
abi_records = original.abi_records
ORIGINAL_EXPORTS = (original.EXPORT,*original.PROVIDERS)

def source_paths():
    own={SOURCE,ABI,Path(__file__).resolve(),Path(author.__file__).resolve(),
         ROOT/"tests/test_disk_init_memory_commit_v1.py",
         ROOT/"docs/native-disk-init-memory-commit-v1.md"}
    return sorted(own|set(original.source_paths()))

def source_binding():
    bound=author.check()
    raw=SOURCE.read_bytes()
    assert re.findall(rb"^exports\(([^)]+)\)$",raw,re.M)==[EXPORT.encode()]
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(",raw,re.M)==[EXPORT.encode(),b"memory_commit_write_word"]
    assert raw.count(b'"function":"native_disk_init_memory_admit"')==1
    assert raw.count(b"buffer.store(")==1
    return dict(**bound,contract=author.contract(raw),original=original.source_binding())

def retained_five(path):
    report_path=Path(path).resolve()
    value=json.loads(report_path.read_bytes())
    assert value["schema"]=="heptakernel.disk-init-memory-admit-runtime-caller.v1"
    assert value["status"]=="COMPILED" and value["runtime_qualified"] is False
    assert value["guest_executions"]==0 and value["full_linux_acceptance"]=="HOLD"
    assert value["binding"]==original.source_binding()
    for receipt in value["source_inputs"].values():
        assert identity(receipt["path"])==receipt
    for field in ("compiler","core_compiler","shared_library"):
        assert identity(value[field]["path"])==value[field]
    assert original.disjoint.validate_compiler(Path(value["compiler"]["path"]).parent)==value["compiler_qualification"]
    graph=value["graph"];gate=graph["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"])==(5,9,4,24,0)
    assert len(graph["object_paths"])==len(graph["object_sha256"])==5
    assert gate["admitted_object_sha256"]==graph["object_sha256"]
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row=value["gate_files"][name]
        assert identity(row["path"])==row and row["sha256"]==gate[field]
    for row in value["compile_files"].values():
        assert identity(row["path"])==row
    assert value["native"]["source_sha256"]==sha(original.SOURCE.read_bytes())
    assert value["native"]["compiler_sha256"]==value["compiler"]["sha256"]
    assert value["native"]["empty_PATH_identical_compiles"]==2
    assert value["shared_library"]["path"]==graph["linked"]["path"]
    assert value["shared_library"]["sha256"]==graph["linked"]["shared_sha256"]
    wanted={original.EXPORT:original.SOURCE.read_bytes(),**original.expected_sources()}
    entries=[]
    for name,path,digest in zip(ORIGINAL_EXPORTS,graph["object_paths"],graph["object_sha256"],strict=True):
        obj=Path(path);raw=obj.read_bytes();src=obj.with_suffix(".hepta")
        assert sha(raw)==digest and src.read_bytes()==wanted[name]
        records=abi_records(obj)
        assert [r["name"] for r in records if r["kind"]==2]==[name]
        parsed=elf(raw);text=parsed["sections"][".text"]["data"]
        entries.append(dict(export=name,object=identity(obj),source=identity(src),
                            text_sha256=sha(text),abi=records))
    assert entries[0]["abi"]==value["native"]["abi"]
    return dict(report=identity(report_path),
                records=entries,original_component_schema=value["schema"],
                original_graph_objects=5,validated_outer_runtime_objects=0)

def _retained(report):
    result=retained_five(report)
    result["report"]=identity(report)
    return result

def build(output, *, original_report, core_compiler, disjoint_compiler_dir,
          raw=None, variant="production"):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status="FAIL",output=str(output),variant=variant,
                runtime_qualified=False,guest_executions=0,full_linux_acceptance="HOLD",
                new_native_subject_calls=0)
    try:
        binding=source_binding();previous=_retained(original_report)
        directory=Path(disjoint_compiler_dir).resolve()
        qualification=original.disjoint.validate_compiler(directory)
        compiler=directory/"compiler-rebuilt-2";core=Path(core_compiler).resolve()
        lock=json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core.read_bytes())==lock["compiler_sha256"]
        source=SOURCE.read_bytes() if raw is None else bytes(raw)
        if variant=="production":assert source==SOURCE.read_bytes()
        (output/"variant.hepta").write_bytes(source)
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/name).read_bytes());assert identity(target)["sha256"]==row["sha256"]
        (output/"original-report.json").write_bytes(Path(original_report).read_bytes())
        keep=output/"retained";keep.mkdir()
        retained=[]
        for i,row in enumerate(previous["records"]):
            obj=keep/(str(i)+"-"+row["export"]+".o")
            src=obj.with_suffix(".hepta")
            obj.write_bytes(Path(row["object"]["path"]).read_bytes())
            src.write_bytes(Path(row["source"]["path"]).read_bytes())
            retained.append(dict(export=row["export"],object=identity(obj),source=identity(src),abi=row["abi"]))
        objects=output/"objects";objects.mkdir()
        caller=unified.strict.compile_twice(compiler,objects,"memory-commit",source)
        paths=[caller["path"]]+[row["object"]["path"] for row in retained]
        hashes=[caller["object_sha256"]]+[row["object"]["sha256"] for row in retained]
        admission=output/"admission";admission.mkdir()
        graph=unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,
                                    expected_object_sha256=hashes)
        result.update(status="COMPILED",binding=binding,original=previous,retained=retained,
            source_inputs=inputs,variant_source=identity(output/"variant.hepta"),
            compiler=identity(compiler),compiler_qualification=qualification,
            core_compiler=identity(core),native=caller,
            graph=dict(object_paths=paths,object_sha256=hashes,**graph),
            shared_library=identity(graph["linked"]["path"]),
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()},
            gate_files={name:identity(admission/name) for name in ("bundle.bin","gate-output.bin","gate-workspace.bin")},
            new_hia_compiler_invocations=2,new_native_prelink_invocations=1,
            original_provider_objects_byte_identical=True)
        verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error));raise
    finally:
        write_json(output/"report.json",result)
    return result

def verify(value):
    assert value["schema"]==SCHEMA and value["status"]=="COMPILED"
    assert value["binding"]==source_binding()
    assert value["original"]==_retained(value["original"]["report"]["path"])
    out=Path(value["output"])
    assert (out/"original-report.json").read_bytes()==Path(value["original"]["report"]["path"]).read_bytes()
    for name,row in value["source_inputs"].items():
        assert identity(ROOT/name)==row
        assert sha((out/"inputs"/name).read_bytes())==row["sha256"]
    assert {str(p.relative_to(ROOT)) for p in source_paths()}<=set(value["source_inputs"])
    for field in ("compiler","core_compiler","shared_library","variant_source"):
        assert identity(value[field]["path"])==value[field]
    assert original.disjoint.validate_compiler(Path(value["compiler"]["path"]).parent)==value["compiler_qualification"]
    source=Path(value["variant_source"]["path"]).read_bytes()
    if value["variant"]=="production":assert source==SOURCE.read_bytes()
    caller=value["native"];obj=Path(caller["path"]);raw=obj.read_bytes()
    assert sha(raw)==caller["object_sha256"] and caller["source_sha256"]==sha(source)
    assert caller["compiler_sha256"]==value["compiler"]["sha256"]
    assert caller["empty_PATH_identical_compiles"]==2
    text=elf(raw)["sections"][".text"]["data"]
    assert (len(text),sha(text))==(caller["text_bytes"],caller["text_sha256"])
    assert abi_records(obj)==caller["abi"]
    assert [(r["kind"],r["name"],r["parameters"],r["result"],r["effects"],r["contract"],r["calls"]) for r in caller["abi"]]==[
        (2,EXPORT,[6,6,7],1,14,1,0),(1,original.EXPORT,[6,6,7],1,14,1,1)]
    assert len(value["retained"])==5
    for row,old in zip(value["retained"],value["original"]["records"],strict=True):
        assert row["export"]==old["export"] and row["abi"]==old["abi"]
        for field in ("object","source"):
            assert identity(row[field]["path"])==row[field]
            assert Path(row[field]["path"]).read_bytes()==Path(old[field]["path"]).read_bytes()
    graph=value["graph"]
    assert graph["object_paths"]==[caller["path"]]+[r["object"]["path"] for r in value["retained"]]
    assert graph["object_sha256"]==[caller["object_sha256"]]+[r["object"]["sha256"] for r in value["retained"]]
    gate=graph["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"])==(6,11,5,24,0)
    assert gate["admitted_object_sha256"]==graph["object_sha256"]
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row=value["gate_files"][name]
        assert identity(row["path"])==row and row["sha256"]==gate[field]
    assert value["shared_library"]["path"]==graph["linked"]["path"]
    assert value["shared_library"]["sha256"]==graph["linked"]["shared_sha256"]
    for row in value["compile_files"].values():assert identity(row["path"])==row
    for i in range(2):
        assert Path(value["compile_files"][f"memory-commit.compile-{i}.stdout"]["path"]).read_bytes()==raw
        assert value["compile_files"][f"memory-commit.compile-{i}.stderr"]["bytes"]==0
    assert value["original_provider_objects_byte_identical"] is True
    assert value["new_hia_compiler_invocations"]==2 and value["new_native_prelink_invocations"]==1
    assert value["new_native_subject_calls"]==0 and value["guest_executions"]==0
    assert value["runtime_qualified"] is False and value["full_linux_acceptance"]=="HOLD"
    return value

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("original-report","core-compiler","disjoint-compiler-dir","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    result=build(args.output,original_report=args.original_report,
                 core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result["status"],objects=6,old_objects_preserved=5),sort_keys=True))

if __name__=="__main__":
    main()
