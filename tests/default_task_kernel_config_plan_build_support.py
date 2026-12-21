#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the closed ordinary HIA kernel-configuration table planner."""
from __future__ import annotations
import argparse, json, shutil, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Configuration planner qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import default_task_pool_pair_build_support as existing
import author_default_task_kernel_config_plan as author
from hia_link_views_support import abi_records
sha,identity,elf=existing.sha,existing.identity,existing.elf
unified,stack,disjoint=existing.unified,existing.stack,existing.disjoint
SCHEMA="heptakernel.default-task-kernel-config-plan-native.v1"
DOC=ROOT/"docs/native-default-task-kernel-config-plan.md"
def save(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def exact(a,b):
    if type(a) is not type(b):return False
    if isinstance(a,dict):return a.keys()==b.keys() and all(exact(a[k],b[k]) for k in a)
    if isinstance(a,(list,tuple)):return len(a)==len(b) and all(exact(x,y) for x,y in zip(a,b,strict=True))
    return a==b
def source_paths():
    return sorted(set(existing.source_paths())|{
        Path(__file__).resolve(),Path(author.__file__).resolve(),author.SOURCE,author.ABI,author.ORIGINAL,DOC})
def source_binding():
    for path,raw in author.render().items():assert path.read_bytes()==raw
    contract=json.loads(author.ABI.read_bytes())
    assert contract["profile"]=="hepta.hia.program.disjoint.v1"
    assert contract["graph"]==dict(objects=1,abi_records=2,external_calls=0,native_gate_capacity=24)
    assert contract["boundaries"]["ordinary_buffers_only"] is True
    return dict(source=identity(author.SOURCE),abi=identity(author.ABI),author=identity(author.__file__),
        original_helpers=identity(author.ORIGINAL),contract=contract,documentation=identity(DOC))
def object_binding(row):
    raw=Path(row["path"]).read_bytes()
    assert sha(raw)==row["object_sha256"]
    assert raw[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<HHI",raw,16)==(1,62,1)
    obj=elf(raw);text=obj["sections"][".text"]
    assert len(text["data"])==row["text_bytes"] and sha(text["data"])==row["text_sha256"]
    records=abi_records(Path(row["path"]))
    assert exact(records,row["abi"])
    wanted=[
      [author.EXPORTS[0],2,[6,7,7],1,14,6,0,1],
      [author.EXPORTS[1],2,[6,6,6],1,10,6,0,1]]
    actual=[[r[k] for k in ("name","kind","parameters","result","effects","register_words","calls","contract")] for r in records]
    assert exact(actual,wanted)
    assert not any(r["size"] for r in obj["sections"].values() if r["type"] in (4,9))
    assert not any(n and r["section"]==0 for n,r in obj["symbols"].items())
    exports={n:r for n,r in obj["symbols"].items() if r["info"]==18 and r["section"]==text["index"]}
    assert set(exports)==set(author.EXPORTS)
    assert all(0<=r["value"]<r["value"]+r["size"]<=text["size"] for r in exports.values())
    metadata=obj["sections"][".hia.abi"]
    assert (metadata["type"],metadata["flags"],metadata["alignment"],metadata["size"])==(1,0,8,672)
    return obj,exports
def whole_binding(row,library):
    obj,exports=object_binding(row)
    raw=Path(library).read_bytes();linked=elf(raw)
    assert raw[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<HHI",raw,16)==(3,62,1)
    assert not any(r["size"] for r in linked["sections"].values() if r["type"] in (4,9))
    assert not any(n and r["section"]==0 for n,r in linked["symbols"].items())
    text=linked["sections"][".text"];original=obj["sections"][".text"]
    assert text["data"]==original["data"]
    active={n:r for n,r in linked["symbols"].items() if r["info"]==18 and r["section"]==text["index"]}
    assert set(active)==set(exports)
    for n,before in exports.items():
        after=active[n]
        assert after["value"]-before["value"]==text["address"]
        assert all(after[k]==before[k] for k in ("info","other","size"))
    assert linked["sections"][".hia.abi"]["data"]==obj["sections"][".hia.abi"]["data"]
    return dict(library=identity(library),object_sha256=row["object_sha256"],
        complete_text_bytes=text["size"],complete_text_sha256=sha(text["data"]),
        text_base=text["address"],exports={n:r["value"] for n,r in active.items()},
        metadata_bytes=672,metadata_sha256=sha(linked["sections"][".hia.abi"]["data"]),
        external_calls=0,unresolved_imports=0,whole_object_and_metadata_preserved=True)
def stack_binding(library,decoder):
    obj=elf(Path(library).read_bytes());text=obj["sections"][".text"]
    instructions=stack.decode(text["data"],text["address"],Path(decoder))
    symbols={n:r["value"] for n,r in obj["symbols"].items()}
    policy=stack.load_policy()
    assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    rows={}
    for name in author.EXPORTS:
        analyzer=stack.Analyzer(instructions,[(text["address"],text["address"]+text["size"])],symbols,-1,65536)
        bound=analyzer.function(symbols[name])
        assert bound["return_sites"] and not analyzer.handoff_sites
        required=(bound["bytes"]+8)*3+4096
        assert required<=65536
        rows[name]=dict(maximum_bytes=bound["bytes"],required_bytes=required,
                       critical_chain=bound["chain"],reachable_functions=len(analyzer.functions))
    return dict(capacity=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        exports=rows,maximum_required=max(r["required_bytes"] for r in rows.values()),whole_image_qualified=False)

def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="COMPILED"
    assert report["runtime_qualified"] is False and report["hardware_permissions_qualified"] is False
    assert report["guest_executions"]==0 and report["subject_entries_called"]==0
    assert exact(report["source_binding"],source_binding())
    output=Path(report["output"]);inputs=report["source_inputs"]
    assert set(inputs)=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in inputs.items():
        assert exact(identity(ROOT/name),row)
        assert (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
    for row in report["compilers"].values():assert exact(identity(row["path"]),row)
    lock=json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())
    assert report["compilers"]["core"]["sha256"]==lock["compiler_sha256"]
    qualified=disjoint.validate_compiler(Path(report["compilers"]["disjoint"]["path"]).parent)
    assert exact(report["compiler_qualification"],qualified)
    for row in report["tools"].values():assert exact(identity(row["path"]),row)
    row=report["object"];path=Path(row["path"]);raw=path.read_bytes()
    assert row["compiler_sha256"]==report["compilers"]["disjoint"]["sha256"]
    assert row["source_sha256"]==sha(author.SOURCE.read_bytes())
    assert path.with_suffix(".hepta").read_bytes()==author.SOURCE.read_bytes()
    assert exact(row["empty_PATH_identical_compiles"],2)
    for index in range(2):
        assert path.with_name(path.stem+f".compile-{index}.stdout").read_bytes()==raw
        assert path.with_name(path.stem+f".compile-{index}.stderr").read_bytes()==b""
    object_binding(row)
    graph=report["graph"];gate=graph["prelink"]
    assert exact([gate[k] for k in ("code","objects","records","relocations","object_capacity")],[0,1,2,0,24])
    assert gate["admitted_object_sha256"]==[sha(raw)]
    bundle=unified.bundle([raw]);assert (output/"admission"/"bundle.bin").read_bytes()==bundle
    assert sha(bundle)==gate["input_sha256"]
    answer=(output/"admission"/"gate-output.bin").read_bytes()
    workspace=(output/"admission"/"gate-workspace.bin").read_bytes()
    assert len(answer)==256 and answer[:8]==b"HIALVO01"
    assert struct.unpack_from("<4Q",answer,8)==(1,2,0,0) and answer[40:]==bytes(216)
    assert sha(answer)==gate["output_sha256"] and sha(workspace)==gate["workspace_sha256"]
    assert sha(Path(graph["linked"]["path"]).read_bytes())==graph["linked"]["shared_sha256"]
    assert exact(report["whole_binding"],whole_binding(row,graph["linked"]["path"]))
    assert exact(report["stack"],stack_binding(graph["linked"]["path"],report["tools"]["objdump"]["path"]))
    actual={str(p.relative_to(output)) for p in output.rglob("*") if p.is_file() and p!=output/"report.json"}
    assert actual==set(report["output_files"])
    for name,row in report["output_files"].items():assert exact(identity(output/name),row)
    return report
def build(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),source_root=str(ROOT),
        runtime_qualified=False,hardware_permissions_qualified=False,default_runtime_changed=False,
        guest_executions=0,subject_entries_called=0,full_linux_acceptance="HOLD")
    try:
        report["source_binding"]=source_binding()
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        report["source_inputs"]=inputs
        for name,row in inputs.items():
            target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row["sha256"];target.write_bytes(raw)
        compilers=dict(core=args.core_compiler.resolve(),
                       disjoint=args.disjoint_compiler_dir.resolve()/"compiler-rebuilt-2")
        report["compilers"]={name:identity(path) for name,path in compilers.items()}
        report["compiler_qualification"]=disjoint.validate_compiler(args.disjoint_compiler_dir.resolve())
        report["tools"]={name:identity(Path(shutil.which(name)).resolve()) for name in ("ld","nm","objdump")}
        report["tools"]["python"]=identity(Path(sys.executable).resolve())
        row=existing.compile_source(output/"objects",compilers["disjoint"],author.SOURCE.read_bytes(),name="kernel-config-plan")
        report["object"]=row;object_binding(row)
        admission=output/"admission";admission.mkdir()
        graph=unified.admit_and_link(compilers["core"],admission,[Path(row["path"])],
            exported=author.EXPORTS[0],expected_object_sha256=[row["object_sha256"]])
        report["graph"]=graph
        report["whole_binding"]=whole_binding(row,graph["linked"]["path"])
        report["stack"]=stack_binding(graph["linked"]["path"],report["tools"]["objdump"]["path"])
        report.update(status="COMPILED",native_objects=1,abi_records=2,external_calls=0,
            native_gate_calls=1,new_subject_compiler_invocations=2,native_gate_compiler_invocations=2)
        report["output_files"]={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*")) if p.is_file() and p!=output/"report.json"}
        verify(report)
    except BaseException as error:report.update(status="FAIL",error=repr(error));raise
    finally:save(output/"report.json",report)
    return report
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify",type=Path)
    parser.add_argument("--core-compiler",type=Path)
    parser.add_argument("--disjoint-compiler-dir",type=Path)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.verify:
        if args.core_compiler or args.disjoint_compiler_dir or args.output:parser.error("--verify is exclusive")
        result=verify(json.loads(args.verify.read_bytes()))
    else:
        if not args.core_compiler or not args.disjoint_compiler_dir or not args.output:parser.error("all build arguments are required")
        result=build(args)
    print(json.dumps(dict(status=result["status"],objects=result["native_objects"],
        records=result["abi_records"],required_stack_bytes=result["stack"]["maximum_required"],
        subject_entries_called=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
