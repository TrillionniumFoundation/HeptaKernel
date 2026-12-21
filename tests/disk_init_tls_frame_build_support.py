#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the six-object syscall-frame admission and original TLS SET graph."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("TLS frame qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_tls_frame as author
import disk_init_tls_set_build_support as original

sha, identity, elf = original.sha, original.identity, original.elf
SCHEMA = "heptakernel.disk-init-tls-frame-native.v1"
ROLES = ("coordinator", "admission", "owner", "planner", "snapshot", "set")
EXPORTS = (*original.EXPORTS, author.EXPORT, author.PREPARE, author.FINISH)


def source_paths():
    return sorted(set(original.source_paths()) | {author.SOURCE, author.ADMIT, author.ABI,
        Path(author.__file__).resolve(), Path(__file__).resolve()})


def source_binding():
    admit, coordinator, contract = author.compose()
    assert author.ADMIT.read_bytes() == admit
    assert author.SOURCE.read_bytes() == coordinator
    assert author.ABI.read_bytes() == (json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()
    assert not any(token in admit for token in (b"x86.", b"buffer.address", b"borrow.address", b"mmio."))
    assert contract["graph"] == dict(objects=6,abi_records=23,external_calls=10,native_gate_capacity=24)
    return dict(admission=identity(author.ADMIT),coordinator=identity(author.SOURCE),
        abi=identity(author.ABI),author=identity(Path(author.__file__)),contract=contract)


def inspect_admission(raw, path):
    parsed = elf(raw)
    records = original.owner.abi_records(path)
    fields = ("name","kind","parameters","result","effects","register_words","calls","contract")
    actual = [[r[k] for k in fields] for r in records]
    expected = [[author.PREPARE,2,[6,6,7],1,14,6,0,1],
                [author.FINISH,2,[7,6,7],1,14,6,0,1]]
    assert actual == expected
    assert parsed["sections"].get(".rela.text",dict(size=0))["size"] == 0
    assert {name for name,r in parsed["symbols"].items() if name and r["section"]==0} == set()
    return dict(records=records,object_bytes=len(raw),object_sha256=sha(raw),
                text_bytes=parsed["sections"][".text"]["size"],
                text_sha256=sha(parsed["sections"][".text"]["data"]))


def inspect_coordinator(raw):
    imports = dict(original.author.IMPORTS)
    imports[author.PREPARE] = ([6,6,7],1,14,1)
    imports[author.FINISH] = ([7,6,7],1,14,1)
    exports = dict(original.EXPORT_RECORDS)
    exports[author.EXPORT] = ([7,6,7],1,62,0)
    return original.contract.inspect_object(raw,imports=imports,exports=exports)


def compile_twice(output, role, source, compiler):
    before, compiler_id = identity(source), identity(compiler)
    raw = Path(source).read_bytes()
    (output/(role+".hepta")).write_bytes(raw)
    runs = []
    for number in range(2):
        result = subprocess.run([str(compiler)],input=raw,env={"PATH":""},
                                capture_output=True,timeout=120)
        stdout, stderr = (output/f"{role}.{number}.{name}" for name in ("stdout","stderr"))
        stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
        runs.append(dict(command=[str(compiler)],environment={"PATH":""},
            returncode=result.returncode,stdout=identity(stdout),stderr=identity(stderr)))
        assert result.returncode==0 and not result.stderr and result.stdout.startswith(b"\x7fELF")
    assert runs[0]["stdout"]["sha256"]==runs[1]["stdout"]["sha256"]
    path=output/(role+".o"); path.write_bytes((output/(role+".0.stdout")).read_bytes())
    assert identity(source)==before and identity(compiler)==compiler_id
    inspected = inspect_admission(path.read_bytes(),path) if role=="admission" else inspect_coordinator(path.read_bytes())
    return dict(source=before,compiler=compiler_id,object=identity(path),runs=runs,contract=inspected)


def build(output, *, original_native_report, disjoint_compiler_dir):
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",runtime_qualified=False,
        default_syscall_158_integrated=False,full_linux_acceptance="HOLD",
        privileged_host_calls=0,guest_executions=0)
    try:
        base_path=Path(original_native_report).resolve()
        base=original.verify(json.loads(base_path.read_bytes()))
        disjoint_dir=Path(disjoint_compiler_dir).resolve()
        qualification=original.owner.disjoint.validate_compiler(disjoint_dir)
        ordinary=disjoint_dir/"compiler-rebuilt-2"
        assert identity(ordinary)["sha256"]==qualification["compiler_sha256"]
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/name).read_bytes())
            assert sha(target.read_bytes())==row["sha256"]
        source=source_binding()
        admission=compile_twice(output,"admission",author.ADMIT,ordinary)
        coordinator=compile_twice(output,"coordinator",author.SOURCE,Path(base["compiler"]["path"]))
        objects=dict(coordinator=coordinator["object"],admission=admission["object"],
            **{role:base["objects"][role] for role in ROLES[2:]})
        paths=[Path(objects[role]["path"]) for role in ROLES]
        linked=original.prelink.link_graph(output/"mixed-link",paths,
            [objects[role]["sha256"] for role in ROLES],Path(base["core_compiler"]["path"]),author.EXPORT)
        assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(6,23,10)
        image=output/"mixed-link/graph.elf"
        report.update(status="COMPILED",output=str(output),source_binding=source,
            source_inputs=inputs,original_native_report=identity(base_path),
            original_provider_objects_preserved=True,
            original_coordinator_function_bodies_preserved=True,
            original_coordinator_object_replaced_by_extended_object=True,
            disjoint_compiler=identity(ordinary),disjoint_qualification=qualification,
            tlscall_compiler=base["compiler"],tlscall_qualification=base["compiler_qualification"],
            core_compiler=base["core_compiler"],compiled=dict(admission=admission,coordinator=coordinator),
            objects=objects,object_roles=list(ROLES),linked=linked,linked_image=identity(image),
            stack=original.measure_stack(image,entry_points=EXPORTS))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:
        (output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    return report


def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="COMPILED"
    assert report["source_binding"]==source_binding()
    assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
    output=Path(report["output"])
    for name,row in report["source_inputs"].items():
        assert identity(ROOT/name)==row
        assert sha((output/"inputs"/name).read_bytes())==row["sha256"]
    base_row=report["original_native_report"];assert identity(base_row["path"])==base_row
    base=original.verify(json.loads(Path(base_row["path"]).read_bytes()))
    assert report["tlscall_compiler"]==base["compiler"]
    assert report["tlscall_qualification"]==base["compiler_qualification"]
    assert report["core_compiler"]==base["core_compiler"]
    ordinary=report["disjoint_compiler"];assert identity(ordinary["path"])==ordinary
    assert original.owner.disjoint.validate_compiler(Path(ordinary["path"]).parent)==report["disjoint_qualification"]
    for role,source in (("admission",author.ADMIT),("coordinator",author.SOURCE)):
        compiled=report["compiled"][role]
        assert compiled["source"]==identity(source)
        assert identity(compiled["compiler"]["path"])==compiled["compiler"]
        assert compiled["compiler"]==(ordinary if role=="admission" else base["compiler"])
        raw=Path(compiled["object"]["path"]).read_bytes()
        assert identity(compiled["object"]["path"])==compiled["object"]==report["objects"][role]
        assert (output/(role+".hepta")).read_bytes()==source.read_bytes()
        assert len(compiled["runs"])==2
        for run in compiled["runs"]:
            assert run["command"]==[compiled["compiler"]["path"]]
            assert run["environment"]=={"PATH":""} and run["returncode"]==0
            for key in ("stdout","stderr"):assert identity(run[key]["path"])==run[key]
            assert Path(run["stdout"]["path"]).read_bytes()==raw
            assert Path(run["stderr"]["path"]).read_bytes()==b""
        actual=inspect_admission(raw,Path(compiled["object"]["path"])) if role=="admission" else inspect_coordinator(raw)
        assert actual==compiled["contract"]
    assert report["object_roles"]==list(ROLES) and set(report["objects"])==set(ROLES)
    raws=[]
    for role in ROLES:
        row=report["objects"][role];assert identity(row["path"])==row
        if role in ROLES[2:]:assert row==base["objects"][role]
        raws.append(Path(row["path"]).read_bytes())
    linked=report["linked"];directory=output/"mixed-link"
    assert json.loads((directory/"report.json").read_bytes())==linked
    assert (directory/"admission/objects.bundle").read_bytes()==original.prelink.bundle(raws)
    assert original.prelink.inspect_order(raws,(directory/"admission/gate-output.bin").read_bytes())==linked["graph"]
    assert (linked["graph"]["objects"],linked["graph"]["records"],linked["graph"]["calls"])==(6,23,10)
    assert identity(report["linked_image"]["path"])==report["linked_image"]
    assert original.prelink.linked_binding([raws[i] for i in linked["graph"]["order"]],
        report["linked_image"]["path"])==linked["binding"]
    assert linked["seal_mask"]==15 and linked["host_subject_calls"]==0
    assert original.measure_stack(report["linked_image"]["path"],entry_points=EXPORTS)==report["stack"]
    for key in ("original_provider_objects_preserved","original_coordinator_function_bodies_preserved",
                "original_coordinator_object_replaced_by_extended_object"):
        assert report[key] is True
    assert report["privileged_host_calls"]==report["guest_executions"]==0
    assert report["runtime_qualified"] is report["default_syscall_158_integrated"] is False
    assert report["full_linux_acceptance"]=="HOLD"
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-native-report",type=Path)
    parser.add_argument("--disjoint-compiler-dir",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify",type=Path)
    args=parser.parse_args()
    if args.verify:
        report=verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.original_native_report and args.disjoint_compiler_dir and args.output
        report=build(args.output,original_native_report=args.original_native_report,
                     disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=report["status"],graph=report["linked"]["graph"],
        required_stack_bytes=report["stack"]["required_stack_bytes"],
        privileged_host_calls=0,guest_executions=0),sort_keys=True))


if __name__=="__main__":
    main()
