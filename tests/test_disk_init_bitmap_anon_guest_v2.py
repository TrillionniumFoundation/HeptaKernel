#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind HIA anonymous configuration into the retained eighteen-object guest.

The prior machine graph and its qualifications remain frozen. A nineteenth HIA
object derives the configuration; a separate raw event records all its roots.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Native configuration guest checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import test_disk_init_bitmap_anon_guest_v1 as base
import test_disk_init_bitmap_anon_config_v1 as config
from hia_object_snapshot import sealed_objects,verify_originals
SCHEMA="heptakernel.disk-init-bitmap-anon-guest.v2"
SELF="tests/test_disk_init_bitmap_anon_guest_v2.py"
FIXTURE="tests/fixtures/disk_init_bitmap_anon_guest_v2.S"
FORMAT="tests/disk_init_bitmap_anon_guest_v2_format.json"
CATALOG="tests/disk_init_bitmap_anon_guest_v2_sources.json"
EXECUTION_INPUTS=("tools/run_disk_init_bitmap_anon_guest_v2.py",
    "tests/test_disk_init_bitmap_anon_lifecycle_replay_v2.py",
    "tools/disk_init_bitmap_anon_guest_v2.mk",
    ".github/workflows/hia-disk-init-bitmap-anon-guest-v2.yml")
ENTRIES=(*base.ENTRIES,config.EXPORT)
OBSERVER_ENTRIES=(base.ENTRIES[0],base.ENTRIES[1],config.EXPORT,
                  base.ENTRIES[2],base.ENTRIES[1],base.ENTRIES[3])
sha,identity,save,read,require=base.sha,base.identity,base.save,base.read,base.require

def fixture_binding():
    """Invert only the declared observer extension, then compare whole files."""
    retained=(ROOT/base.FIXTURE).read_bytes().decode("ascii")
    current=(ROOT/FIXTURE).read_bytes().decode("ascii")
    changes=(
        (" * Cold owner, handoff and anonymous memory decisions execute in native HIA.\n",
         " * Cold owner, handoff, configuration and VM decisions execute in native HIA.\n"),
        (".macro publish_step\n",".macro publish_step marker=step_magic\n"),
        ("    emit step_magic,8\n","    emit \\marker,8\n"),
        ("""    leaq anon_header_template(%rip),%rsi
    leaq anon_context(%rip),%rdi
    movl $32,%ecx
    rep movsq
""","""    next_step 2
    movq $10,step_header+8(%rip)
    snapshot
    leaq config_request(%rip),%rsi
    leaq saved_config_request(%rip),%rdi
    movl $4,%ecx
    rep movsq
    movq config_request_guard_before(%rip),%rax
    movq %rax,saved_config_guards(%rip)
    movq config_request_guard_after(%rip),%rax
    movq %rax,saved_config_guards+8(%rip)
    leaq state(%rip),%rdi
    movl $77920,%esi
    leaq phase(%rip),%rdx
    movl $8,%ecx
    leaq config_request(%rip),%r8
    movl $32,%r9d
config_call:
    call native_disk_init_bitmap_anon_config
    publish_step config_magic
    emit saved_config_request,32
    emit config_request,32
    emit saved_config_guards,16
    emit config_request_guard_before,8
    emit config_request_guard_after,8
    cmpq $0,step_header+16(%rip)
    jne failure
"""),
        ('trace_magic: .ascii "HKANON01"\n','trace_magic: .ascii "HKANON02"\n'),
        ('step_magic: .ascii "HKSTEP01"\n',
         'step_magic: .ascii "HKSTEP01"\nconfig_magic: .ascii "HKCONF01"\n'),
        ("""anon_header_template:
    .ascii "HKVMC001"
    .quad 1,__kernel_start,__kernel_end,pml4,pdpt,kernel_pd,user_pd
    .quad anon_context,40960,anon_pt_a,anon_pt_b,0x40200000,64,0xc01000,0x4000000
    .quad pmm_work,12288,user_memory_work,12288,4096,544,4096
    .fill 9,8,0
""","""config_request_guard_before: .quad 0x9192939495969798
config_request:
    .quad state,pml4,__kernel_end,1
config_request_guard_after: .quad 0x9192939495969798
"""),
        ("saved_tables: .skip 24576\n.balign 16\n",
         "saved_tables: .skip 24576\nsaved_config_request: .skip 32\nsaved_config_guards: .skip 16\n.balign 16\n"),
    )
    inverse=current
    for index,(before,after) in enumerate(changes):
        require(retained.count(before)==1 and current.count(after)==1,("unique observer extension",index))
        inverse=inverse.replace(after,before,1)
    require(inverse==retained,"complete retained observer after explicit inverse")
    return dict(status="PASS",explicit_transformations=len(changes),
                whole_file_inverse_matches=True,retained=identity(ROOT/base.FIXTURE),current=identity(ROOT/FIXTURE))

def source_paths():
    paths=set(base.source_paths())
    paths.update(str(path.relative_to(ROOT)) for path in base.anon.local_python_dependencies(sys.modules[__name__]))
    paths.update(str(path.relative_to(ROOT)) for path in config.disjoint.input_paths())
    paths.update(str(path.relative_to(ROOT)) for path in config.linking.prelink_input_paths())
    paths.update((SELF,FIXTURE,FORMAT,CATALOG,*EXECUTION_INPUTS,
                  str(config.SOURCE.relative_to(ROOT)),str(config.ABI.relative_to(ROOT))))
    return sorted(paths)

def check_sources():
    with base.anon.source_execution_guard(True) as events:
        require(read(ROOT/CATALOG)==source_paths(),"v2 source dependency closure")
        require(all((ROOT/name).is_file() for name in source_paths()),"complete v2 source files")
        config.source_binding();base.check_sources();fixture_binding()
        fmt=read(ROOT/FORMAT)
        require(fmt["schema"]=="heptakernel.disk-init-bitmap-anon-guest-trace.v2","v2 trace schema")
        require(not events,"source validation attempted execution")
    return dict(schema=SCHEMA+".source",status="PASS",source_files=len(source_paths()),
                compiler_invocations=0,subject_calls=0,guest_executions=0,fixture_inverse="PASS")

def image_proof(linked,image,objects,decoder):
    proof=base.image_proof(linked,image,objects,decoder,entries=ENTRIES,observer_entries=OBSERVER_ENTRIES)
    require(len(objects)==19,"nineteen real native objects")
    parsed=base.image_elf(Path(linked).read_bytes());symbols=proof["symbols"]
    request=symbols["config_request"]
    require(symbols["config_request_guard_before"]==request-8 and
            symbols["config_request_guard_after"]==request+32 and request%8==0,"configuration request geometry")
    require("anon_header_template" not in symbols,"assembly header template removed")
    wanted=struct.pack("<6Q",0x9192939495969798,symbols["state"],symbols["pml4"],
                       symbols["__kernel_end"],1,0x9192939495969798)
    sections=[row for row in parsed["sections"].values()
              if row["flags"]&2 and row["type"]!=8 and row["address"]<=request-8 and
              request+40<=row["address"]+row["size"]]
    require(len(sections)==1,"configuration request load extent")
    section=sections[0];at=request-8-section["address"]
    require(not section["flags"]&1 and section["data"][at:at+48]==wanted,"exact read-only ELF configuration request")
    for name,length in (("state",77920),("phase",8),("pml4",24576),("stack",262144)):
        other=symbols[name]
        require(request+32<=other or other+length<=request,"configuration request root disjointness")
    proof.update(configuration_export=config.EXPORT,configuration_request_address=request,
        configuration_request_words=[symbols["state"],symbols["pml4"],symbols["__kernel_end"],1],
        configuration_request_bytes=32,configuration_guards_bound=True,
        assembly_configuration_copy_removed=True,native_configuration_step_recorded=True)
    return proof

def build(output,base_path):
    output=Path(output).resolve();base_path=Path(base_path).resolve()
    require(not output.is_relative_to(ROOT),"fresh external build output")
    original=read(base_path);base.verify_build(original)
    require(original["image"]["proof"]["native_object_count"]==18,"qualified eighteen-object baseline")
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),guest_executions=0,default_runtime_installed=False,
        full_linux_acceptance="HOLD",privileged_host_execution=False,provider_doubles=False,
        unified_mixed_profile_native_gate=False,retained_native_object_count=18,new_native_object_count=1,
        new_subject_compiler_invocations=2,retained_objects_recompiled=False)
    commands=base.Commands(output)
    try:
        check_sources();report["fixture_binding"]=fixture_binding()
        report["source_inputs"]={name:identity(ROOT/name) for name in source_paths()}
        for name in report["source_inputs"]:
            target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/name).read_bytes())
        report["base_build_report"]=identity(base_path)
        (output/"preserved-base-report.json").write_bytes(base_path.read_bytes())
        report["preserved_base_report"]=identity(output/"preserved-base-report.json")
        report["compilers"]=original["compilers"];report["tools"]=original["tools"]
        for row in (*report["compilers"].values(),*report["tools"].values()):require(identity(row["path"])==row,"retained tool identity")
        report["configuration_source_binding"]=config.source_binding()
        report["configuration"]=config.build_graph("configuration",config.SOURCE.read_bytes(),output/"configuration",
            Path(report["compilers"]["disjoint"]["path"]),Path(report["compilers"]["core"]["path"]))
        retained=output/"retained-objects";retained.mkdir();objects=[];origins=[]
        for index,row in enumerate(original["objects"]):
            target=retained/(f"{index:02d}-"+row["role"].replace("/","-")+".o")
            target.write_bytes(Path(row["path"]).read_bytes());current=identity(target)
            require(current["sha256"]==row["sha256"],"retained native bytes")
            objects.append(dict(role=row["role"],**current));origins.append(dict(original=row,current=objects[-1]))
        objects.append(dict(role="configuration",**identity(report["configuration"]["compiled"]["path"])))
        report["objects"]=objects;report["retained_objects"]=origins
        image_dir=output/"image";image_dir.mkdir()
        observer,linked,image=(image_dir/name for name in ("observer.o","guest.elf","guest32.elf"))
        tools={name:Path(row["path"]) for name,row in report["tools"].items()}
        commands.run("observer",[tools["cc"],"-m64","-c","-nostdlib","-fno-pie",ROOT/FIXTURE,"-o",observer])
        paths=[observer,*[Path(row["path"]) for row in objects]]
        with sealed_objects(paths,[identity(path)["sha256"] for path in paths]) as snapshot:
            result=commands.run("guest-link",[tools["ld"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000",
                "-T",ROOT/base.LINKER,"-o",linked,*snapshot["paths"]],pass_fds=snapshot["descriptors"])
            require(not result.stdout and not result.stderr,"guest link diagnostics")
            verify_originals(paths,snapshot["payloads"])
        require(not commands.run("undefined",[tools["nm"],"-u",linked]).stdout,"unresolved guest symbol")
        commands.run("convert",[tools["objcopy"],"-O","elf32-i386",linked,image])
        report["image"]=dict(observer=identity(observer),linked=identity(linked),image=identity(image),
            proof=image_proof(linked,image,objects,tools["objdump"]))
        report["commands"]=commands.rows
        report["artifacts"]={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob("*"))
                               if path.is_file() and path!=output/"report.json"}
        report["status"]="BUILT";verify_build(report)
    except BaseException as error:report["error"]=repr(error);raise
    finally:save(output/"report.json",report)
    return report

def verify_build(report):
    require(report["schema"]==SCHEMA and report["status"]=="BUILT","v2 build status")
    require(type(report["guest_executions"]) is int and report["guest_executions"]==0,"v2 build execution credit")
    for field in ("default_runtime_installed","privileged_host_execution","provider_doubles","unified_mixed_profile_native_gate","retained_objects_recompiled"):
        require(report[field] is False,("v2 build scope",field))
    require(report["full_linux_acceptance"]=="HOLD","v2 Linux acceptance")
    require(report["fixture_binding"]==fixture_binding(),"complete observer extension binding")
    output=Path(report["output"])
    require(sorted(report["source_inputs"])==read(ROOT/CATALOG)==source_paths(),"v2 source inventory")
    for name,row in report["source_inputs"].items():
        require(identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes(),("v2 source",name))
    actual={str(path.relative_to(output)) for path in output.rglob("*") if path.is_file() and path!=output/"report.json"}
    require(actual==set(report["artifacts"]),"complete v2 artifact inventory")
    for name,row in report["artifacts"].items():require(identity(output/name)==row,("v2 artifact",name))
    preserved=report["preserved_base_report"]
    require(identity(preserved["path"])==preserved and preserved["sha256"]==report["base_build_report"]["sha256"],"exact preserved base receipt")
    original=read(preserved["path"])
    require(len(original["objects"])==len(report["retained_objects"])==18 and len(report["objects"])==19,"v2 native object counts")
    require(report["retained_native_object_count"]==18 and report["new_native_object_count"]==1 and
            report["new_subject_compiler_invocations"]==2,"v2 new compilation count")
    for old,link,current in zip(original["objects"],report["retained_objects"],report["objects"][:18],strict=True):
        require(link==dict(original=old,current=current) and old["role"]==current["role"] and
                old["sha256"]==current["sha256"],"original native object retention")
    require(report["configuration_source_binding"]==config.source_binding(),"exact configuration source")
    for row in (*report["compilers"].values(),*report["tools"].values()):require(identity(row["path"])==row,"v2 tool identity")
    for row in report["objects"]:require(identity(row["path"])=={k:row[k] for k in ("path","bytes","sha256")},"v2 native bytes")
    new=report["objects"][-1];compiled=report["configuration"]["compiled"]
    require(new["role"]=="configuration" and new["path"]==compiled["path"] and new["sha256"]==compiled["object_sha256"],"configuration object binding")
    for name,row in report["image"].items():
        if name!="proof":require(identity(row["path"])==row,"v2 image identity")
    proof=image_proof(report["image"]["linked"]["path"],report["image"]["image"]["path"],report["objects"],report["tools"]["objdump"]["path"])
    require(base.cold.callers.canonical(proof)==base.cold.callers.canonical(report["image"]["proof"]),"complete v2 final machine proof")
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--build",type=Path);choice.add_argument("--verify",type=Path)
    choice.add_argument("--freeze-sources",action="store_true");choice.add_argument("--check-sources",action="store_true")
    parser.add_argument("--base-build",type=Path)
    args=parser.parse_args()
    if args.freeze_sources:save(ROOT/CATALOG,source_paths());return
    if args.check_sources:print(json.dumps(check_sources(),sort_keys=True));return
    if args.verify:result=verify_build(read(args.verify))
    else:
        require(args.base_build is not None,"qualified retained eighteen-object build")
        result=build(args.build,args.base_build)
    print(json.dumps(dict(status=result["status"],native_objects=len(result["objects"]),guest_executions=0,
        maximum_required_stack=result["image"]["proof"]["maximum_required"]),sort_keys=True))
if __name__=="__main__":main()
