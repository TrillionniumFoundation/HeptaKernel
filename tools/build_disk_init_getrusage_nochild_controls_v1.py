#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build complete, explicitly non-production full-width callback controls."""
from __future__ import annotations
import argparse,copy,hashlib,json,math,stat,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Control verification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_getrusage_nochild_runtime_v1 as c
import disk_init_getrusage_nochild_runtime_provider_v1 as provider
SCHEMA="heptakernel.disk-init-getrusage-nochild-runtime-control.v1"
PROVIDER="getrusage-nochild-runtime108-control"
CAMPAIGN=SCHEMA+".campaign"
CASES=(("selector-high-one","selector",2**32+1),
       ("handler-high-zero","handler",2**32),
       ("handler-high-exit","handler",2**32+16))
identity,sha,checked=c.identity,c.sha,c.checked

def variant(role,status):
    assert (role,status) in {(r,s) for _,r,s in CASES}
    original=c.component.SOURCE.read_bytes()
    assert original==c.component.author.source()
    if role=="selector":
        before=b'  owned_action:u64 = const() {"value":1}\n'
        after=('  owned_action:u64 = const() {"value":'+str(status)+'}\n').encode()
    else:
        before=b'  status:u64 = call(children_raw,children_owners,children_context) {"function":"native_task_getrusage_owned_frame"}\n  ret(status)\n'
        after=before.split(b'  ret(status)')[0]+(
            '  controlled_status:u64 = const() {"value":'+str(status)+'}\n  ret(controlled_status)\n').encode()
    assert original.count(before)==1 and original.count(after)==0
    result=original.replace(before,after)
    assert result.count(after)==1 and result.replace(after,before)==original
    return result

def inputs():
    paths=c.local_import_closure(ROOT,[Path(__file__).resolve()])
    paths|=set(c.component.source_paths())
    result={}
    for path in sorted(paths):
        assert not path.is_symlink() and path.resolve()==path and path.is_relative_to(ROOT)
        result[str(path.relative_to(ROOT))]=identity(path)
    return result

def snapshot(output):
    rows=inputs()
    root=output/"inputs";root.mkdir()
    for name,row in rows.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(checked(row))
    file=output/"source-inputs.json";c.save(file,rows)
    return dict(manifest=identity(file),root=str(root),files=len(rows))

def verify_snapshot(value):
    rows=json.loads(checked(value["manifest"]))
    assert rows==inputs() and len(rows)==value["files"]
    root=Path(value["root"]);actual=set()
    for path in root.rglob("*"):
        assert not path.is_symlink()
        if path.is_file():
            name=str(path.relative_to(root));actual.add(name)
            assert path.read_bytes()==checked(rows[name])
    assert actual==set(rows)
    return rows

def artifacts(output):
    root=Path(output);rows={}
    for path in sorted(root.rglob("*")):
        assert not path.is_symlink()
        if path.is_file() and path.name!="report.json":
            rows[str(path.relative_to(root))]=dict(identity(path),mode=stat.S_IMODE(path.stat().st_mode))
    return rows

def candidate(production,row):
    result=copy.deepcopy(c.read(production["inputs"]["candidate"]["path"]))
    result["route"]=row
    result["objects"]["route"]=row
    result["route_contract"]=c.component.base.user_contract.inspect_object(
        Path(row["path"]).read_bytes(),imports=c.component.IMPORTS,exports=c.component.EXPORTS)
    assert len(result["route_contract"]["records"])==5 and len(result["route_contract"]["relocations"])==3
    return result

def journals(report,production):
    output=Path(report["output"]);executable=report["executable"];tools=report["tools"]
    assert tools==production["tools"]
    for row in tools.values():checked(row)
    assembly,sealing=executable["assembly_sealing"],executable["sealed_inputs"]
    af=assembly["descriptors"]
    assert len(af)==1 and type(af[0]) is int and af[0]>=0 and assembly["seals"]==15
    assert assembly["source"]==identity(c.author.BOOT)
    fd=lambda n:"/proc/self/fd/"+str(n)
    nf,hf=sealing["native_descriptors"],sealing["host_descriptors"]
    linked,image=(executable[k]["path"] for k in ("linked","image"))
    specs=[
      ("assemble",[tools["as"]["path"],"--64","-o",executable["observer"]["path"],fd(af[0])],af),
      ("link",[tools["ld"]["path"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000",
               "-T",fd(hf[1]),"-o",linked,fd(hf[0]),*map(fd,nf)],nf+hf),
      ("undefined",[tools["nm"]["path"],"-u",linked],[]),
      ("convert",[tools["objcopy"]["path"],"-O","elf32-i386",linked,image],[])]
    assert len(report["commands"])==len(specs)
    for row,(label,command,fds) in zip(report["commands"],specs,strict=True):
        assert (row["label"],row["command"],row["inherited_descriptors"])==(label,command,list(fds))
        assert (row["cwd"],row["environment"],row["timeout_seconds"])==(str(output),{"PATH":""},120)
        assert type(row["exit_code"]) is int and row["exit_code"]==0 and row["timed_out"] is False
        assert isinstance(row["elapsed_seconds"],(int,float)) and math.isfinite(row["elapsed_seconds"]) and 0<=row["elapsed_seconds"]<120
        for stream in ("stdout","stderr"):
            assert row[stream]["path"]==str(output/(label+"."+stream));checked(row[stream])
    assert not checked(report["commands"][2]["stdout"]).strip()
    assert c.read(output/"commands.json")==report["commands"]

def view(report,path,parent):
    p=report["proofs"];cold=p["cold_memory_binding"]
    result=copy.deepcopy(parent)
    result.update(schema=SCHEMA,provider=PROVIDER,status="CONTROL_BUILT",
        source_report=identity(path),production_source_report=parent["source_report"],
        executable=report["executable"],control=report["control"],source_snapshot=report["source_snapshot"],
        physical_binding=p["physical_binding"],separate_workspace_binding=p["separate_workspace_binding"],
        configuration_binding=cold["configuration_binding"],paging_configuration_binding=cold["paging_configuration_binding"],
        memory_commit_binding=cold,user_entry_binding=p["user_entry_binding"],
        stack_proofs={n:p[n] for n in ("boot_stack_proof","fault_stack_proof","syscall_stack_proof","callback_stack_proof")},
        image_frozen_monotonic_ns=report["executable"]["image_frozen_monotonic_ns"],
        artifact_manifest=report["artifact_manifest"],source_inputs=verify_snapshot(report["source_snapshot"]),
        runtime_qualified=False,guest_executions=0,production_eligible=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    extension=report["inventory_extension"]
    result["native"]=dict(schema=SCHEMA+".inventory",linked_object_count=108,
        object_paths=extension["object_paths"],object_sha256=extension["object_sha256"],
        original_native_objects=105,added_native_objects=3,
        complete_loaded_native_bindings=report["executable"]["executable_binding"]["images"][0]["native"])
    result["production_nochild_capability"]=result.pop("nochild_capability")
    result["production_nochild_capability_checker"]=result.pop("nochild_capability_checker")
    result.pop("execution_clock",None)
    return result

def production_rejections(report,changed):
    results={}
    for name,operation in (
        ("native_source_binding",lambda:c.component.verify(changed)),
        ("runtime_schema",lambda:c.verify(report))):
        try:operation()
        except Exception as error:
            results[name]=dict(type=type(error).__name__,message=str(error))
        else:raise AssertionError("Production verifier accepted a controlled image: "+name)
    return results

def _verify_control(path,parent,production):
    path=Path(path).resolve();before=identity(path);report=c.read(path)
    assert report["schema"]==SCHEMA and report["status"]=="CONTROL_BUILT"
    assert report["production_report"]==parent["source_report"]==identity(production["output"]+"/report.json")
    assert report["native_linked_object_count"]==108 and report["hia_compiler_invocations"]==2
    assert report["guest_executions"]==report["native_subject_calls"]==0
    assert report["production_eligible"] is False and report["full_linux_acceptance"]=="HOLD"
    assert report["original_105_objects_recompiled"] is False
    name,role,status=next(row for row in CASES if row[0]==report["name"])
    assert report["control"]==dict(role=role,status=status,selected_syscall_ordinal=5,
                                  retained_completed_user_returns=4)
    source=variant(role,status)
    assert checked(report["variant_source"])==source
    original_candidate=c.read(production["inputs"]["candidate"]["path"])
    row=report["route_pair"]
    assert row["compiler"]==original_candidate["user_compiler"]
    c.component.base.verify_pair(row,source)
    changed=candidate(production,row)
    assert report["route_contract"]==changed["route_contract"]
    baseline=c.read(production["inputs"]["baseline"]["path"])
    selected=c.inventory(baseline,changed)
    assert report["inventory_extension"]==selected
    for key in ("object_paths","object_sha256"):
        expected=production["inventory_extension"][key]
        assert selected[key][:105]==expected[:105] and selected[key][106:]==expected[106:]
        assert selected[key][105]!=expected[105]
    assert report["provider_binding"]==c.providers(changed,selected)
    executable=report["executable"]
    for key in ("linked","image","observer","linker"):checked(executable[key])
    assert executable["descriptor_binding"]==c.descriptor_binding(executable["sealed_inputs"],selected,checked(executable["linker"]))
    assert executable["observer_provider_binding"]==c.binding.observer_provider_bindings(selected,checked(executable["observer"]))
    assert executable["executable_binding"]==c.composition_binding(
        baseline,changed,executable["linked"]["path"],executable["image"]["path"])
    assert report["proofs"]==c.proofs(baseline,executable)
    assert report["production_rejections"]==production_rejections(report,changed)
    assert report["source_derivation"]==c.author.check()
    journals(report,production)
    assert report["artifact_manifest"]==artifacts(report["output"])
    verify_snapshot(report["source_snapshot"])
    assert identity(path)==before
    return view(report,path,parent)

def verify_control(path):
    report=c.read(path)
    assert report["schema"]==SCHEMA and report["status"]=="CONTROL_BUILT"
    parent=provider.verify(report["production_report"]["path"])
    assert parent["source_report"]==report["production_report"]
    production=c.read(parent["source_report"]["path"])
    return _verify_control(path,parent,production)

def verify_controls(path):
    before=identity(path);manifest=c.read(path)
    assert manifest["schema"]==CAMPAIGN and manifest["status"]=="CONTROL_BUILT"
    assert manifest["source_snapshot"]["files"]>0
    verify_snapshot(manifest["source_snapshot"])
    parent=provider.verify(manifest["production_report"]["path"])
    assert parent["source_report"]==manifest["production_report"]
    production=c.read(parent["source_report"]["path"])
    assert set(manifest["controls"])=={row[0] for row in CASES}
    result={}
    for name,row in manifest["controls"].items():
        checked(row)
        item=c.read(row["path"])
        assert item["name"]==name and item["source_snapshot"]==manifest["source_snapshot"]
        result[name]=_verify_control(row["path"],parent,production)
    assert manifest["hia_compiler_invocations"]==6 and manifest["complete_runtime_images"]==3
    assert manifest["guest_executions"]==0 and manifest["production_eligible"] is False
    assert identity(path)==before
    return result

def build(args):
    parent=provider.verify(args.production_report)
    production=c.read(parent["source_report"]["path"])
    baseline=c.read(production["inputs"]["baseline"]["path"])
    original_candidate=c.read(production["inputs"]["candidate"]["path"])
    output=c.safe_output(args.output,(args.production_report,))
    output.mkdir(parents=True,exist_ok=False)
    frozen=snapshot(output)
    manifest=dict(schema=CAMPAIGN,status="BUILDING",output=str(output),
        production_report=parent["source_report"],source_snapshot=frozen,controls={},
        hia_compiler_invocations=0,complete_runtime_images=0,guest_executions=0,
        production_eligible=False,full_linux_acceptance="HOLD")
    try:
        for name,role,status in CASES:
            directory=output/name;directory.mkdir()
            report=dict(schema=SCHEMA,status="BUILDING",name=name,output=str(directory),
                production_report=parent["source_report"],source_snapshot=frozen,
                native_linked_object_count=108,hia_compiler_invocations=2,guest_executions=0,
                native_subject_calls=0,original_105_objects_recompiled=False,
                production_eligible=False,full_linux_acceptance="HOLD",commands=[],
                control=dict(role=role,status=status,selected_syscall_ordinal=5,retained_completed_user_returns=4))
            try:
                source=variant(role,status)
                file=directory/"controlled-route.hepta";file.write_bytes(source)
                report["variant_source"]=identity(file)
                report["route_pair"]=c.component.base.compile_pair(directory/"objects",
                    Path(original_candidate["user_compiler"]["path"]),name,source)
                changed=candidate(production,report["route_pair"])
                selected=c.inventory(baseline,changed)
                report.update(route_contract=changed["route_contract"],inventory_extension=selected,
                    provider_binding=c.providers(changed,selected),tools=production["tools"],
                    source_derivation=c.author.check())
                report["executable"]=c.link(directory,baseline,changed,selected,report["tools"],report["commands"])
                report["proofs"]=c.proofs(baseline,report["executable"])
                c.save(directory/"proofs.json",report["proofs"])
                report["production_rejections"]=production_rejections(report,changed)
                report["artifact_manifest"]=artifacts(directory)
                report["status"]="CONTROL_BUILT"
                c.save(directory/"report.json",report)
                _verify_control(directory/"report.json",parent,production)
            except BaseException as error:
                report.update(status="FAIL",error=repr(error))
                raise
            finally:
                c.save(directory/"report.json",report)
            manifest["controls"][name]=identity(directory/"report.json")
            manifest["hia_compiler_invocations"]+=2
            manifest["complete_runtime_images"]+=1
            c.save(output/"manifest.json",manifest)
        verify_snapshot(frozen)
        manifest["status"]="CONTROL_BUILT"
    except BaseException as error:
        manifest.update(status="FAIL",error=repr(error))
        raise
    finally:
        c.save(output/"manifest.json",manifest)
    return manifest

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--production-report",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.production_report is args.output is None
        results=verify_controls(args.verify_only)
        result=dict(schema=CAMPAIGN,status="CONTROL_BUILT",complete_runtime_images=len(results),
                    guest_executions=0,production_eligible=False)
    else:
        assert args.production_report and args.output
        built=build(args)
        result={key:built[key] for key in ("schema","status","output","complete_runtime_images",
                    "hia_compiler_invocations","guest_executions","production_eligible")}
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
