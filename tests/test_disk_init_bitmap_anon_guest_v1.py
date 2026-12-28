#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link actual cold, bitmap handoff and anonymous VM objects in one CPL0 guest.

This isolated BSP fixture calls native entries on a single actual cold state.
It does not install the default runtime or qualify a CPL3 syscall instruction.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Bitmap anonymous guest checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import test_disk_init_bitmap_memory_guest_v2 as cold
import test_disk_init_anon_coordinator_linux_bitmap_v2_native as anon
import test_disk_init_bitmap_anon_handoff_v1 as handoff
import test_disk_init_bitmap_anon_lifecycle_replay_v1 as lifecycle_replay
from hia_object_snapshot import sealed_objects,verify_originals
from hia_link_scalar_support import elf
from ext2_vfs_disk_exec_build_support import image_elf
SCHEMA="heptakernel.disk-init-bitmap-anon-guest.v1"
SELF="tests/test_disk_init_bitmap_anon_guest_v1.py"
FIXTURE="tests/fixtures/disk_init_bitmap_anon_guest_v1.S"
FORMAT="tests/disk_init_bitmap_anon_guest_v1_format.json"
CATALOG="tests/disk_init_bitmap_anon_guest_v1_sources.json"
LINKER="arch/x86_64/linker.ld"
STACK_BYTES=262144
STATE_BYTES=77920
ENTRIES=("native_disk_boot_bitmap_memory_start",handoff.EXPORT,
         "native_disk_init_anon_init","native_disk_init_anon_syscall")
sha,identity,save,read,require=cold.sha,cold.identity,cold.save,cold.read,cold.require
Commands=cold.Commands

EXECUTION_INPUTS=("tools/run_disk_init_bitmap_anon_guest_v1.py",
    "tests/test_disk_init_bitmap_anon_lifecycle_replay_v1.py",
    "tools/disk_init_bitmap_anon_guest_v1.mk",
    ".github/workflows/hia-disk-init-bitmap-anon-guest-v1.yml")

def source_paths():
    # Declare cold inputs directly: its historical current_sources() scans all
    # imported modules and therefore depends on the embedding interpreter.
    paths=set(cold.callers.REQUIRED_SOURCE_FILES)
    paths.update((cold.SELF,cold.CATALOG,cold.FIXTURE,cold.LINKER,cold.OWNER,
        cold.OWNER_ABI,cold.COMPACT,cold.COMPACT_ABI,"src/disk_boot_memory.hepta",
        "src/multiboot_mmap.hepta","src/e820_region.hepta","src/reservation_gate.hepta",
        "compatibility/disk-boot-memory-abi.json"))
    paths.update(str(path.relative_to(ROOT)) for path in anon.source_paths())
    paths.update(str(path.relative_to(ROOT)) for path in anon.local_python_dependencies(sys.modules[__name__]))
    paths.update((SELF,FIXTURE,FORMAT,CATALOG,LINKER,*EXECUTION_INPUTS,
                  str(handoff.SOURCE.relative_to(ROOT)),str(handoff.ABI.relative_to(ROOT))))
    return sorted(paths)

def complete_text_bindings(final,objects):
    """Bind every native byte, allowing exactly declared call relocations."""
    text=final["sections"][".text"];result=[];ranges=[]
    for row in objects:
        path=Path(row["path"])
        require(identity(path)=={key:row[key] for key in ("path","bytes","sha256")},"object identity")
        parsed=elf(path.read_bytes());section=parsed["sections"][".text"]
        exports={name:s for name,s in parsed["symbols"].items()
                 if s["info"]==18 and s["section"]==section["index"]}
        require(exports,("object exports",row["role"]))
        bases={final["symbols"][name]["value"]-s["value"] for name,s in exports.items()}
        require(len(bases)==1,"complete object placement")
        base=bases.pop();wanted=bytearray(section["data"]);changes=[]
        for offset,info,addend in struct.iter_unpack("<QQq",parsed["sections"].get(".rela.text",{"data":b""})["data"]):
            target=parsed["records"][info>>32]["name"]
            require(info&0xffffffff==4 and addend==-4 and wanted[offset-1]==0xe8
                    and wanted[offset:offset+4]==bytes(4),"call relocation shape")
            displacement=final["symbols"][target]["value"]+addend-base-offset
            require(-(1<<31)<=displacement<(1<<31),"call relocation range")
            struct.pack_into("<i",wanted,offset,displacement)
            changes.append(dict(offset=offset,target=target,displacement=displacement))
        at=base-text["address"]
        require(at>=0 and text["data"][at:at+len(wanted)]==wanted,("complete linked native text",row["role"]))
        ranges.append((base,base+len(wanted)))
        result.append(dict(role=row["role"],object=identity(path),base=base,text_bytes=len(wanted),text_sha256=sha(wanted),
                           exports={name:final["symbols"][name]["value"] for name in exports},relocations=changes))
    ordered=sorted(ranges)
    require(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),"native text overlap")
    return result,ranges

def image_proof(linked,image,objects,decoder,*,entries=ENTRIES,observer_entries=None):
    left,right=image_elf(Path(linked).read_bytes()),image_elf(Path(image).read_bytes())
    require((left["bits"],right["bits"])==(64,32),"guest encodings")
    def allocated(parsed):
        return {name:(s["address"],s["size"],s["type"],s["flags"],s["data"])
                for name,s in parsed["sections"].items() if s["flags"]&2 or name.startswith(".hia.")}
    require(allocated(left)==allocated(right),"loaded-section and HIA metadata equivalence")
    for parsed,path in ((left,linked),(right,image)):
        require(parsed["entry"]==parsed["symbols"]["_start"]["value"],"guest entry")
        raw=Path(path).read_bytes()
        loads=sorted((s for s in parsed["segments"] if s["type"]==1),key=lambda s:s["address"])
        require(loads and all(s["address"]==s["physical"] and
                0x100000<=s["address"]<s["address"]+s["memory_bytes"]<=parsed["symbols"]["__kernel_end"]["value"]
                and s["flags"] in (5,6) for s in loads),"guest segment geometry")
        require(all(a["address"]+a["memory_bytes"]<=b["address"] for a,b in zip(loads,loads[1:])),"guest segment overlap")
        for name,section in parsed["sections"].items():
            if not section["flags"]&2 or not section["size"]:continue
            begin,end=section["address"],section["address"]+section["size"]
            owners=[s for s in loads if s["address"]<=begin and end<=s["address"]+s["memory_bytes"]]
            require(len(owners)==1,("section load owner",name));segment=owners[0]
            require(bool(section["flags"]&1)==bool(segment["flags"]&2) and
                    (not section["flags"]&4 or segment["flags"]&1),"load permissions")
            if section["type"]!=8:
                offset=segment["offset"]+begin-segment["address"]
                require(offset+section["size"]<=segment["offset"]+segment["file_bytes"] and
                        raw[offset:offset+section["size"]]==section["data"],"actual load bytes")
    bindings,ranges=complete_text_bindings(left,objects)
    require(complete_text_bindings(right,objects)[0]==bindings,"both image native bindings")
    symbols={name:s["value"] for name,s in left["symbols"].items()}
    require(symbols["__kernel_start"]==0x100000 and symbols["__kernel_end"]<=0x400000
            and symbols["__kernel_end"]%4096==0,"kernel image extent")
    require(symbols["stack_top"]-symbols["stack"]==STACK_BYTES and symbols["stack_top"]%16==0,"actual machine stack extent")
    require(symbols["state"]%4096==0 and symbols["state_guard_after"]-symbols["state"]==STATE_BYTES,"actual complete state extent")
    for name,offset in dict(anon_context=12288,pmm_metadata=16384,pmm_work=53248,user_memory_work=65600,counters=77888).items():
        require(symbols[name]==symbols["state"]+offset,("retained state alias",name))
    require(symbols["phase_guard_after"]-symbols["phase"]==8 and symbols["phase"]>=symbols["state"]+STATE_BYTES+8,"disjoint phase root")
    require(symbols["anon_pt_a"]==symbols["anon_context"]+32768 and symbols["anon_pt_b"]==symbols["anon_context"]+36864,"anonymous page tables")
    for index,name in enumerate(("pml4","pdpt","kernel_pd","kernel_pt","user_pd","user_pt")):
        require(symbols[name]==symbols["pml4"]+4096*index,("root pages",name))
    text=left["sections"][".text"];instructions={}
    for first,last in ranges:
        instructions.update(cold.decoded_native(text["data"][first-text["address"]:last-text["address"]],first,decoder))
    policy=cold.stack.load_policy()
    require(policy["separate_stack_bytes"]["syscall"]==STACK_BYTES,"unchanged syscall stack policy")
    bounds={}
    for name in entries:
        analyzer=cold.stack.Analyzer(instructions,ranges,symbols,-1,STACK_BYTES)
        bound=analyzer.function(symbols[name])
        require(bound["return_sites"]>0 and not analyzer.handoff_sites,"native return coverage")
        needed=policy["minimum_capacity_multiple"]*(bound["bytes"]+8)+policy["additional_reserve_bytes"]
        require(needed<=STACK_BYTES,("stack capacity",name,needed))
        bounds[name]=dict(body_bytes=bound["bytes"],required_stack_bytes=needed,physical_capacity_bytes=STACK_BYTES,
                         call_return_address_bytes=8,reachable_functions=len(analyzer.functions),longest_chain=bound["chain"])
    start,end=symbols["long64"],min(first for first,last in ranges)
    observer=cold.stack.decode(text["data"][start-text["address"]:end-text["address"]],start,decoder)
    calls=[cold.stack.direct_target(i) for i in observer.values() if i.operation=="call"]
    if observer_entries is None:
        observer_entries=(ENTRIES[0],ENTRIES[1],ENTRIES[2],ENTRIES[1],ENTRIES[3])
    require(calls==[symbols[name] for name in observer_entries],"exact observer call graph")
    require(not any(i.operation in ("push","pop","enter","leave","ret") for i in observer.values()),"observer stack debt")
    sp_writes=[i for i in observer.values() if i.operands.split(",",1)[0] in cold.stack.SP_NAMES]
    require(len(sp_writes)==1 and sp_writes[0].operation=="lea","observer stack pointer")
    return dict(native=bindings,bounds=bounds,symbols=symbols,physical_stack_bytes=STACK_BYTES,observer_stack_debt=0,
        native_object_count=len(objects),observer_call_sites=len(calls),maximum_required=max(b["required_stack_bytes"] for b in bounds.values()),
        all_allocated_sections_identical=True,final_guest_stack_qualified=True,interrupts_masked_fixture=True,cpl3_syscall_instruction_qualified=False)

def build(output,ordinary_tools,kernel_tools):
    output=Path(output).resolve()
    require(not output.is_relative_to(ROOT),"build output outside repository")
    output.mkdir(parents=True,exist_ok=False)
    ordinary_tools,kernel_tools=Path(ordinary_tools).resolve(),Path(kernel_tools).resolve()
    compilers={k:ordinary_tools/k/("native-compiler-rebuilt-2" if k=="core" else "compiler-rebuilt-2") for k in ("core","views","disjoint")}
    compilers.update({k:kernel_tools/k/"compiler-rebuilt-2" for k in ("kernel","vmviews")})
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),guest_executions=0,default_runtime_installed=False,
        full_linux_acceptance="HOLD",privileged_host_execution=False,provider_doubles=False,unified_mixed_profile_native_gate=False)
    commands=Commands(output)
    try:
        catalog=read(ROOT/CATALOG)
        require(catalog==source_paths(),"declared source dependency closure")
        report["source_inputs"]={name:identity(ROOT/name) for name in catalog}
        for name in catalog:
            target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/name).read_bytes())
        report["compilers"]={name:identity(path) for name,path in compilers.items()}
        require(report["compilers"]["core"]["sha256"]==read(ROOT/"compatibility/hia-toolchain-lock.json")["compiler_sha256"],"pinned core compiler")
        report["ordinary_compiler_qualifications"]={name:getattr(cold.callers.original,name).validate_compiler(compilers[name].parent)
                                                    for name in ("views","disjoint")}
        tools={name:Path(shutil.which(name)).resolve() for name in ("cc","ld","nm","objcopy","objdump")}
        report["tools"]={name:identity(path) for name,path in tools.items()}
        report["cold_objects"]=cold.compile_objects(output,compilers,commands)
        report["cold_graph"]=cold.admit_graph(output,"aggregate",report["cold_objects"],compilers["core"],tools["ld"],commands)
        args=argparse.Namespace(output=output/"anonymous",source_only=False,core_compiler=compilers["core"],
            views_compiler_dir=compilers["views"].parent,disjoint_compiler_dir=compilers["disjoint"].parent,
            kernel_compiler_dir=compilers["kernel"].parent,vm_views_compiler_dir=compilers["vmviews"].parent)
        component=anon.run(args)
        report["anonymous_report"]=identity(args.output/"report.json")
        report["handoff_source_binding"]=handoff.source_binding()
        report["handoff"]=handoff.build_graph("handoff",handoff.SOURCE.read_bytes(),output/"handoff",compilers["disjoint"],compilers["core"])
        objects=[{"role":"cold/"+role,**report["cold_objects"][role]["object"]} for role in cold.GRAPHS["aggregate"]]
        for name in ("adapter","leaf"):
            require(component["ordinary_objects"][name]["object"]["sha256"]==report["cold_objects"][name]["object"]["sha256"],"shared object byte identity")
        objects += [{"role":"anonymous/"+role,**component["ordinary_objects"][role]["object"]} for role in ("map","shadow","ownership")]
        objects += [{"role":"anonymous/coordinator",**identity(component["coordinator"]["path"])}]
        objects += [{"role":"anonymous/"+role,**identity(row["path"])} for role,row in component["privileged_objects"].items()]
        objects += [{"role":"handoff",**identity(report["handoff"]["compiled"]["path"])}]
        require(len(objects)==18 and len({row["sha256"] for row in objects})==18,"complete deduplicated native graph")
        report["objects"]=objects
        image_dir=output/"image";image_dir.mkdir()
        observer,linked,image=(image_dir/name for name in ("observer.o","guest.elf","guest32.elf"))
        commands.run("observer",[tools["cc"],"-m64","-c","-nostdlib","-fno-pie",ROOT/FIXTURE,"-o",observer])
        paths=[observer,*[Path(row["path"]) for row in objects]]
        with sealed_objects(paths,[identity(path)["sha256"] for path in paths]) as snapshot:
            result=commands.run("guest-link",[tools["ld"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000",
                "-T",ROOT/LINKER,"-o",linked,*snapshot["paths"]],pass_fds=snapshot["descriptors"])
            require(not result.stdout and not result.stderr,"guest link diagnostics")
            verify_originals(paths,snapshot["payloads"])
        require(not commands.run("undefined",[tools["nm"],"-u",linked]).stdout,"unresolved guest import")
        commands.run("convert",[tools["objcopy"],"-O","elf32-i386",linked,image])
        report["image"]=dict(observer=identity(observer),linked=identity(linked),image=identity(image),
                             proof=image_proof(linked,image,objects,tools["objdump"]))
        report["commands"]=commands.rows
        report["artifacts"]={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob("*"))
                               if path.is_file() and path!=output/"report.json"}
        report["status"]="BUILT"
        verify_build(report)
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:save(output/"report.json",report)
    return report

def verify_build(report):
    require(report["schema"]==SCHEMA and report["status"]=="BUILT","build result")
    require(type(report["guest_executions"]) is int and report["guest_executions"]==0,"build execution credit")
    for field in ("default_runtime_installed","privileged_host_execution","provider_doubles","unified_mixed_profile_native_gate"):
        require(report[field] is False,("build scope",field))
    require(report["full_linux_acceptance"]=="HOLD","Linux acceptance")
    output=Path(report["output"])
    require(sorted(report["source_inputs"])==read(ROOT/CATALOG)==source_paths(),"complete source inventory")
    for name,row in report["source_inputs"].items():
        require(identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes(),("source bytes",name))
    for name,row in report["artifacts"].items():require(identity(output/name)==row,("saved artifact",name))
    actual={str(path.relative_to(output)) for path in output.rglob("*") if path.is_file() and path!=output/"report.json"}
    require(actual==set(report["artifacts"]),"exact artifact inventory")
    for row in (*report["tools"].values(),*report["compilers"].values()):require(identity(row["path"])==row,"tool identity")
    require(identity(report["anonymous_report"]["path"])==report["anonymous_report"],"anonymous build report")
    component=read(report["anonymous_report"]["path"])
    anon.verify_inputs(Path(component["output"]),component)
    require(component["status"]=="PASS" and not component["source_only"] and component["provider_doubles"] is False,"real anonymous graph")
    require(report["handoff_source_binding"]==handoff.source_binding(),"handoff source")
    for row in report["objects"]:require(identity(row["path"])=={k:row[k] for k in ("path","bytes","sha256")},"native object")
    for name,row in report["image"].items():
        if name!="proof":require(identity(row["path"])==row,"guest image")
    proof=image_proof(report["image"]["linked"]["path"],report["image"]["image"]["path"],report["objects"],report["tools"]["objdump"]["path"])
    require(cold.callers.canonical(proof)==cold.callers.canonical(report["image"]["proof"]),"complete final image proof")
    return report

def check_sources():
    with anon.source_execution_guard(True) as blocked_events:
        catalog=read(ROOT/CATALOG)
        require(catalog==source_paths(),"declared source dependency closure")
        require(all((ROOT/name).is_file() for name in catalog),"all declared source files present")
        require(handoff.source_binding()["contract"]["counter_words"]==[1,0,1,0],"handoff receipt")
        anon.source_binding()
        specification=read(ROOT/FORMAT)
        require(specification["schema"]=="heptakernel.disk-init-bitmap-anon-guest-trace.v1","trace format")
        require(len(specification["kinds"])==10 and len(specification["requests"])==6,"trace inventory")
        require(specification["boot_matrix"]==[[b,m] for b in ("pc","q35") for m in (8,16,32,64)],"boot matrix")
        require(not blocked_events,"source check attempted execution")
    return dict(schema=SCHEMA+".source",status="PASS",source_files=len(catalog),
                subject_calls=0,compiler_invocations=0,guest_executions=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    choices=parser.add_mutually_exclusive_group(required=True)
    choices.add_argument("--build",type=Path)
    choices.add_argument("--verify",type=Path)
    choices.add_argument("--freeze-sources",action="store_true")
    choices.add_argument("--check-sources",action="store_true")
    parser.add_argument("--ordinary-tools",type=Path);parser.add_argument("--kernel-tools",type=Path)
    args=parser.parse_args()
    if args.freeze_sources:save(ROOT/CATALOG,source_paths());return
    if args.check_sources:
        print(json.dumps(check_sources(),sort_keys=True));return
    if args.verify:result=verify_build(read(args.verify))
    else:
        require(args.ordinary_tools and args.kernel_tools,"qualified compiler directories")
        result=build(args.build,args.ordinary_tools,args.kernel_tools)
    print(json.dumps(dict(status=result["status"],native_objects=len(result["objects"]),
          maximum_required_stack=result["image"]["proof"]["maximum_required"],guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
