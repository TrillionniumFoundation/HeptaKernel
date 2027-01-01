#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append one complete initial-task identity object to verified runtime108."""
from __future__ import annotations
import argparse, fnmatch, json, os, subprocess, sys, tempfile, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Initial identity composition requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_getrusage_nochild_runtime_v1 as retained
import author_disk_init_initial_task_identity_runtime_v1 as author
import disk_init_initial_task_identity_runtime_binding_v1 as binding
import disk_init_initial_task_identity_reservation_v1 as reservation
import disk_init_initial_task_identity_entry_binding_v1 as entry_binding
import disk_init_initial_task_identity_bootcall_v1 as bootcall_retention
import disk_init_initial_task_identity_observer_v1 as observer_binding
import check_disk_init_initial_task_identity_v1_stack as syscall_stack
import check_disk_init_initial_task_identity_v1_callback_stack as callback_stack
import initial_task_identity_v1_build_support as component
import test_initial_task_identity_v1 as native_campaign
import disk_init_initial_task_identity_capability_v1 as capability
from hia_python_imports import local_import_closure
native,original,previous,uname=retained.native,retained.original,retained.previous,retained.uname
identity,sha,require,same,checked,save=retained.identity,retained.sha,retained.require,retained.same,retained.checked,retained.save
read=retained.read
cold_binding=retained.cold_binding
SCHEMA="heptakernel.disk-init-initial-task-identity-runtime-build.v1"
EXPORT=author.IDENTITY_FRAME
FALSE_CLAIMS=retained.FALSE_CLAIMS

def baseline108(path,*,output=None,journal=None):
    path=Path(path).resolve();before=identity(path);baseline=read(path)
    require(baseline["schema"]==retained.SCHEMA and baseline["status"]=="BUILT" and
            baseline["native_linked_object_count"]==108,"Need complete frozen runtime108")
    script_rows=[row for row in baseline["source_inputs"].values()
                 if row["path"].endswith("/tools/build_disk_init_getrusage_nochild_runtime_v1.py")]
    require(len(script_rows)==1,"Runtime108 reader identity is ambiguous")
    row=script_rows[0];checked(row)
    require(retained.source_identity_equivalent(row,identity(retained.__file__)),"Runtime108 reader source differs")
    require(baseline["tools"]["python"]==identity(sys.executable),"Runtime108 interpreter differs")
    if output is not None:
        result=retained.reader(output,"baseline108-readback",row["path"],path,"--verify-only",journal,timeout=7200)
    else:
        temporary_root=Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        require(temporary_root.is_absolute() and temporary_root.is_dir(),"No valid reader scratch")
        with tempfile.TemporaryDirectory(prefix="hia-initial-identity-baseline108-",dir=temporary_root) as directory:
            process=subprocess.run([str(Path(sys.executable).resolve()),"-I","-S","-B",row["path"],
                "--verify-only",str(path)],cwd=Path(row["path"]).parent.parent,
                env=retained.reader_environment(Path(directory)),capture_output=True,timeout=7200)
        require(process.returncode==0 and not process.stderr.strip(),"Frozen runtime108 reader refused")
        result=json.loads(process.stdout)
    require(result["status"]=="BUILT" and result["native_linked_object_count"]==108 and
            result["hia_compiler_invocations"]==result["guest_executions"]==0,"Runtime108 reader scope differs")
    require(identity(path)==before and read(path)==baseline,"Runtime108 report changed during readback")
    require(baseline["full_linux_acceptance"]=="HOLD" and
            all(baseline[name] is False for name in FALSE_CLAIMS),"Runtime108 scope changed")
    return baseline

def inputs(baseline,identity_report):
    for row in baseline["inputs"].values():checked(row)
    old105=read(baseline["inputs"]["baseline"]["path"])
    nochild=read(baseline["inputs"]["candidate"]["path"])
    require(old105["status"]=="BUILT" and old105["native_linked_object_count"]==105,"Runtime108 lost runtime105")
    require(nochild["status"]=="COMPILED" and nochild["unique_complete_objects"]==3,"Runtime108 lost nochild owners")
    native_result=native_campaign.verify(identity_report)
    require(native_result["status"]=="PASS" and native_result["recorded_actual_native_calls"]==823,
            "Initial identity ordinary qualification incomplete")
    checked(identity_report["build_report"])
    built=read(identity_report["build_report"]["path"]);component.verify(built)
    require((built["object_count"],built["record_count"],built["external_relocations"],built["export_count"])==(1,4,0,4),
            "Initial identity component inventory differs")
    base101=retained.ancestors(old105)[2]
    require(built["compilers"]["disjoint"]["sha256"]==
            base101["native"]["compiler_identities"]["disjoint"]["sha256"],
            "Initial identity uses a different disjoint compiler")
    return old105,nochild,built

def mirror_source(row):
    """Bind original and relocated complete bytes; never rewrite an original receipt."""
    old=Path(row["path"]);raw=checked(row);matches=[]
    for index in range(1,len(old.parts)):
        relative=Path(*old.parts[index:]);path=ROOT/relative
        if path.is_file() and not path.is_symlink() and path.resolve()==path:
            current=identity(path)
            if retained.source_identity_equivalent(row,current):
                require(path.read_bytes()==raw,"Relocated source byte mismatch")
                matches.append(path)
    require(len(matches)==1,"Frozen source has no unique complete local copy: "+str(old))
    return matches[0]

def source_inputs(baseline,identity_build):
    paths=local_import_closure(ROOT,[Path(__file__).resolve()])|{
        author.BOOT,author.LINKER,author.STACK,author.CALLBACK,author.BOOTCALL,author.OBSERVER,
        author.ENTRY,author.RESERVATION,author.ABI,component.SOURCE,component.ABI,
        previous.author.TARGET,original.LINKER}
    rows={}
    for source in (baseline["source_inputs"],identity_build["source_inputs"]):
        for row in source.values():
            checked(row)
            require(row["path"] not in rows or rows[row["path"]]==row,"Conflicting original source receipt")
            rows[row["path"]]=row
            paths.add(mirror_source(row))
    for path in paths:
        require(not path.is_symlink() and path.resolve()==path,"Source path escaped")
        row=identity(path)
        require(row["path"] not in rows or rows[row["path"]]==row,"Current source changed")
        rows[row["path"]]=row
    return dict(sorted(rows.items()))

def composition_binding(baseline,nochild,identity_build,linked,image):
    old105=read(checked_path(baseline["inputs"]["baseline"]))
    base104,base103,base101=retained.ancestors(old105)
    anonymous,paging=previous.previous.retained_components(base103)
    memory=read(previous.checked(base104["component_report"]))
    entry_part=read(previous.checked(old105["component_report"]))
    entry_graph=read(previous.checked(entry_part["build_report"]))
    selected=binding.inventory(baseline,identity_build)
    first101=native.linked_binding(base101["native"],linked,image)
    images,metadata,aggregates,retention=[],[],[],[]
    for key,path,first in zip(("linked","image"),(linked,image),first101["images"],strict=True):
        raw=Path(path).read_bytes();final=native.image_elf(raw)
        old_final=native.image_elf(checked(baseline["executable"][key]))
        rows=first["native"]+[previous.previous.anon_build.configuration_text(anonymous,final),
            previous.previous.retained_build.configuration_text(paging,final),
            previous.previous.memory_commit_text(memory,final)]
        entry_bound=retained.binding.user_entry_text_binding(entry_graph["native"]["path"],final)
        entry_object=native.object_elf(Path(entry_graph["native"]["path"]).read_bytes())
        entry_metadata=final["sections"][previous.SECTION]
        require(entry_metadata["data"]==entry_object["sections"][".hia.abi"]["data"],"User-entry ABI changed")
        rows.append(dict(path=entry_graph["native"]["path"],object_sha256=entry_graph["native"]["object_sha256"],
            text_base=entry_bound["text_base"],text_bytes=entry_bound["text_bytes"],
            original_text_sha256=entry_bound["text_sha256"],loaded_text_sha256=entry_bound["text_sha256"],
            exports={previous.EXPORT:final["symbols"][previous.EXPORT]["value"]},relocations=[],
            metadata_section=previous.SECTION,metadata_offset=0,metadata_bytes=entry_metadata["size"],
            metadata_sha256=sha(entry_metadata["data"]),abi_records=entry_graph["native"]["abi"]))
        require(len(rows)==105 and [r["path"] for r in rows]==selected["object_paths"][:105],
                "Complete original runtime105 binding differs")
        rows+=retained.binding.added_text_binding(selected,final)
        reference=next(row for row in baseline["executable"]["executable_binding"]["images"]
                       if row["bits"]==final["bits"])["native"]
        require(len(rows)==108 and [r["path"] for r in rows]==selected["object_paths"][:108],
                "Complete original runtime108 binding differs")
        require([r["object_sha256"] for r in reference]==[r["object_sha256"] for r in rows],
                "Runtime108 byte inventory differs")
        rows.append(binding.identity_text_binding(identity_build,final))
        require([r["path"] for r in rows]==selected["object_paths"],"Complete runtime109 binding differs")
        ordered=sorted(rows,key=lambda row:row["text_base"])
        require(all(a["text_base"]+a["text_bytes"]<=b["text_base"] for a,b in zip(ordered,ordered[1:])),
                "Native text ranges overlap")
        text=final["sections"][".text"]
        require(all(text["address"]<=row["text_base"]<row["text_base"]+row["text_bytes"]<=
                    text["address"]+text["size"] for row in rows),"Native text outside executable section")
        metadata.append(binding.complete_metadata(selected,final,old_final,identity_build))
        aggregate=native.bootcall.bind_image(selected["bootcall_inputs"],final)
        require(aggregate["object_inventory_count"]==109,"Bootcall graph omitted a native object")
        retention.append(bootcall_retention.retained_bootcall_aggregate(
            baseline["executable"]["executable_binding"]["bootcall_aggregate"],aggregate))
        aggregates.append(aggregate);images.append(dict(first,native=rows))
        require(Path(path).read_bytes()==raw,"Image changed while binding")
    same(images[0]["native"],images[1]["native"],"ELF32 native text differs")
    same(metadata[0],metadata[1],"ELF32 metadata differs")
    same(aggregates[0],aggregates[1],"ELF32 bootcall graph differs")
    same(retention[0],retention[1],"ELF32 retained bootcall differs")
    return dict(first101,images=images,total_native_object_count=109,original_native_objects_unchanged=108,
        appended_native_objects=1,bootcall_aggregate=aggregates[0],complete_metadata=metadata[0],
        retained_bootcall_aggregate=retention[0],complete_added_getrusage_text_and_metadata_bound=True,
        complete_initial_identity_text_and_metadata_bound=True,
        full_native_placement_reverified=True,inventory_order_preserved=True,
        original_physical_order_preserved=False,object_internal_offsets_preserved=True,
        mixed_profile_prelink_claimed=False)

def checked_path(row):
    checked(row)
    return row["path"]

def proofs(baseline,executable):
    linked,image=(executable[key]["path"] for key in ("linked","image"))
    workspace=binding.physical_binding(baseline,executable)
    physical=workspace["physical_binding"];symbols=physical["symbols"]
    cold=cold_binding.binding(linked,image,symbols)
    require(cold["physical_binding"]==physical and cold["assembly_calls_bound"]==27,"Cold path changed")
    require(cold["retained_native_call_binding"]["bridge"]["target_symbol"]=="native_disk_init_usercopy_frame",
            "Original syscall bridge changed")
    workspace=dict(workspace,reservation_binding=reservation.binding(baseline,workspace,cold,
        executable["executable_binding"]["images"][0]["native"]))
    adapted=cold["retained_bindings"]
    transport={name:(binding.callback_observe_binding(linked,image,symbols) if name=="callback_observe"
                     else adapted[name] if name in adapted
                     else getattr(original,name+"_binding")(linked,image,symbols))
               for name in previous.previous.RETAINED_BINDINGS if name!="timer"}
    transport["memory_commit"]=cold["memory_commit_binding"]
    transport["loader_alias_retire"]=cold["configuration_binding"]["loader_alias_retire_binding"]
    transport["pages_start_alias"]=adapted["pages_start_alias"]
    entry=entry_binding.binding(linked,image,symbols)
    boot=original.boot_stack.prove(executable,symbols)
    fault=original.fault_stack.prove(executable,physical,expected_capture_kind="hia-fault-publish-v1")
    syscall=syscall_stack.prove(executable,physical,callback_kind="native-dispatch")
    callback=callback_stack.prove(executable,physical)
    require(all(row["native_regions"]==109 for row in (boot,fault,syscall,callback)),
            "A stack proof omitted part of the complete runtime109")
    for row,capacity in ((boot,65536),(fault,16384),(syscall,262144),(callback,262144)):
        require(row["required_stack_bytes"]<=capacity and row["configured_stack_bytes"]==capacity,
                "Original fixed live stack policy changed")
    parsed=[native.image_elf(checked(executable[key])) for key in ("linked","image")]
    same(uname.image_symbols(parsed),symbols,"ELF32 physical symbols differ")
    return dict(physical_binding=physical,separate_workspace_binding=workspace,cold_memory_binding=cold,
        retained_transport_bindings=transport,user_entry_binding=entry,boot_stack_proof=boot,
        fault_stack_proof=fault,syscall_stack_proof=syscall,callback_stack_proof=callback,
        complete_observer_bytes=observer_binding.observer_bytes_binding(executable),
        normal_return_binding=uname.normal_return_binding(parsed,symbols),
        actual_callback_calls=binding.observer_linked_calls(checked(executable["observer"]),linked,image),
        static_only=True,guest_executions=0,full_linux_acceptance="HOLD")

def descriptor_binding(sealing,selected,script):
    descriptors,host=sealing["native_descriptors"],sealing["host_descriptors"]
    require(len(descriptors)==109 and len(host)==2 and len(set(descriptors+host))==111,
            "Sealed runtime109 descriptor inventory differs")
    require(all(type(value) is int and value>=0 for value in descriptors+host),"Invalid sealed descriptor")
    require(sealing["native_seals"]==sealing["host_seals"]==15,"A native or host input is not sealed")
    same(sealing["object_sha256"],selected["object_sha256"],"Sealed object bytes differ")
    same(script,author.linker_bytes(descriptors[101:109]),"Linker script differs")
    paths=["/proc/self/fd/"+str(value) for value in descriptors+host]
    for fd in descriptors[101:109]:
        require([path for path in paths if fnmatch.fnmatchcase(path,author.descriptor_pattern(fd))]==
                ["/proc/self/fd/"+str(fd)],"Metadata selector has another owner")
    return dict(sealed_native_objects=109,sealed_host_objects=2,metadata_owner_indices=list(range(101,109)),
                singleton_selectors=True,actual_linker_script_bound=True)

def link(output,baseline,nochild,identity_build,selected,tools,commands):
    observer=output/"observer.o"
    with uname.sealed_objects([author.BOOT],[identity(author.BOOT)["sha256"]]) as assembly:
        uname.run(output,"assemble",[tools["as"]["path"],"--64","-o",observer,assembly["paths"][0]],
                  commands,pass_fds=assembly["descriptors"])
        uname.verify_originals([author.BOOT],assembly["payloads"])
        assembly_sealing=dict(descriptors=assembly["descriptors"],seals=assembly["seals"],source=identity(author.BOOT))
    observer_providers=binding.observer_provider_bindings(selected,observer.read_bytes())
    script,linked,image=output/"initial-task-identity-runtime109.ld",output/"guest.elf",output/"guest32.elf"
    with uname.sealed_objects(selected["object_paths"],selected["object_sha256"]) as objects:
        script.write_bytes(author.linker_bytes(list(objects["descriptors"])[101:109]))
        with uname.sealed_objects([observer,script],[identity(observer)["sha256"],identity(script)["sha256"]]) as host:
            sealing=dict(native_descriptors=list(objects["descriptors"]),host_descriptors=list(host["descriptors"]),
                         native_seals=objects["seals"],host_seals=host["seals"],object_sha256=objects["sha256"])
            descriptors=descriptor_binding(sealing,selected,script.read_bytes())
            uname.run(output,"link",[tools["ld"]["path"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000",
                "-T",host["paths"][1],"-o",linked,host["paths"][0],*objects["paths"]],
                commands,pass_fds=objects["descriptors"]+host["descriptors"])
            uname.verify_originals([observer,script],host["payloads"])
        uname.verify_originals(selected["object_paths"],objects["payloads"])
    require(not uname.run(output,"undefined",[tools["nm"]["path"],"-u",linked],commands).strip(),
            "Initial identity runtime has unresolved symbols")
    uname.run(output,"convert",[tools["objcopy"]["path"],"-O","elf32-i386",linked,image],commands)
    return dict(linked=identity(linked),image=identity(image),observer=identity(observer),linker=identity(script),
        assembly_sealing=assembly_sealing,sealed_inputs=sealing,descriptor_binding=descriptors,
        observer_provider_binding=observer_providers,
        executable_binding=composition_binding(baseline,nochild,identity_build,linked,image),
        image_frozen_monotonic_ns=time.monotonic_ns())

def verify_journals(report,baseline,old105):
    output=Path(report["output"]);executable,tools=report["executable"],report["tools"]
    same(tools,uname.tools_for(retained.ancestors(old105)[2]),"Host tool inventory changed")
    assembly,sealing=executable["assembly_sealing"],executable["sealed_inputs"]
    assembly_fds=assembly["descriptors"]
    require(len(assembly_fds)==1 and type(assembly_fds[0]) is int and assembly_fds[0]>=0 and
            assembly["seals"]==15,"Assembly source was not sealed")
    same(assembly["source"],identity(author.BOOT),"Assembly source changed")
    fdpath=lambda value:"/proc/self/fd/"+str(value)
    native_fds,host_fds=sealing["native_descriptors"],sealing["host_descriptors"]
    linked,image=(executable[key]["path"] for key in ("linked","image"))
    specifications=[
        ("assemble",[tools["as"]["path"],"--64","-o",executable["observer"]["path"],fdpath(assembly_fds[0])],assembly_fds),
        ("link",[tools["ld"]["path"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",
                 fdpath(host_fds[1]),"-o",linked,fdpath(host_fds[0]),*map(fdpath,native_fds)],native_fds+host_fds),
        ("undefined",[tools["nm"]["path"],"-u",linked],[]),
        ("convert",[tools["objcopy"]["path"],"-O","elf32-i386",linked,image],[])]
    require(len(report["commands"])==len(specifications),"Host command count differs")
    for row,(label,command,descriptors) in zip(report["commands"],specifications,strict=True):
        same((row["label"],row["command"],row["inherited_descriptors"]),
             (label,command,list(descriptors)),"Host command operands differ")
        same((row["cwd"],row["environment"],row["timeout_seconds"]),
             (str(output),{"PATH":""},120),"Host command environment differs")
    original_script=next(row["path"] for row in baseline["source_inputs"].values()
                         if row["path"].endswith("/tools/build_disk_init_getrusage_nochild_runtime_v1.py"))
    scripts=[("baseline108-readback",original_script,"baseline",7200),
             ("identity-component-readback",native_campaign.__file__,"identity",300)]
    require(len(report["readers"])==len(scripts),"Saved reader count differs")
    for row,(label,script,key,timeout) in zip(report["readers"],scripts,strict=True):
        script=Path(script).resolve();target=report["inputs"][key]
        command=[str(Path(sys.executable).resolve()),"-I","-S","-B",str(script),"--verify-only",target["path"]]
        same((row["label"],row["command"],row["cwd"],row["environment"],row["timeout_seconds"]),
             (label,command,str(script.parent.parent),retained.reader_environment(output/"reader-temporary"/label),timeout),
             "Saved reader invocation differs")
        same(row["inputs"],dict(script=identity(script),report=target,python=identity(sys.executable)),
             "Saved reader input receipts differ")
        require(not checked(row["stderr"]).strip(),"Saved reader emitted an error")
        result=json.loads(checked(row["stdout"]))
        if key=="baseline":
            require(result["status"]=="BUILT" and result["native_linked_object_count"]==108 and
                    result["hia_compiler_invocations"]==result["guest_executions"]==0,"Saved baseline scope differs")
        else:
            require(result["status"]=="PASS" and result["recorded_actual_native_calls"]==823 and
                    result["new_target_calls"]==result["target_library_loads"]==result["compiler_invocations"]==0 and
                    result["strict_execution_guard"] is True,"Saved identity reader scope differs")
    for row in report["commands"]+report["readers"]:
        require(type(row["exit_code"]) is int and row["exit_code"]==0 and row["timed_out"] is False,
                "Unsuccessful subprocess recorded")
        require(type(row["elapsed_seconds"]) in (int,float) and 0<=row["elapsed_seconds"]<86400,
                "Invalid subprocess duration")
        for stream in ("stdout","stderr"):
            require(row[stream]["path"]==str(output/(row["label"]+"."+stream)),"Subprocess stream escaped output")
            checked(row[stream])
    require(checked(report["commands"][2]["stdout"]).strip()==b"","Unresolved native symbols")

def verify(path_or_report):
    report=read(path_or_report) if isinstance(path_or_report,(str,Path)) else path_or_report
    require(report["schema"]==SCHEMA and report["status"]=="BUILT","Incomplete initial identity composition")
    require(report["full_linux_acceptance"]=="HOLD" and report["native_linked_object_count"]==109 and
            all(report[name] is False for name in FALSE_CLAIMS),"Initial identity scope changed")
    require(report["hia_compiler_invocations"]==report["new_native_calls"]==report["guest_executions"]==0,
            "Static composition claimed target execution")
    frozen=report["executable"]["image_frozen_monotonic_ns"]
    require(type(frozen) is int and frozen>0,"Missing completed image freeze time")
    previous.verify_artifact_manifest(report)
    for row in report["inputs"].values():checked(row)
    baseline=baseline108(report["inputs"]["baseline"]["path"])
    identity_report=read(report["inputs"]["identity"]["path"])
    old105,nochild,identity_build=inputs(baseline,identity_report)
    same(report["source_derivation"],author.check(),"Source derivation changed")
    same(report["source_inputs"],source_inputs(baseline,identity_build),"Source closure changed")
    for number,(name,row) in enumerate(report["source_inputs"].items()):
        same((Path(report["output"])/"inputs"/(str(number)+".source")).read_bytes(),checked(row),
             "Saved source snapshot differs")
    selected=binding.inventory(baseline,identity_build)
    same(report["inventory_extension"],selected,"Native inventory changed")
    same(report["provider_binding"],binding.providers(nochild,identity_build,selected),"Provider graph changed")
    executable=report["executable"]
    for key in ("linked","image","observer","linker"):checked(executable[key])
    same(executable["descriptor_binding"],descriptor_binding(executable["sealed_inputs"],selected,
         checked(executable["linker"])),"Sealed descriptor binding changed")
    same(executable["observer_provider_binding"],binding.observer_provider_bindings(selected,checked(executable["observer"])),
         "Observer provider graph changed")
    same(executable["executable_binding"],composition_binding(baseline,nochild,identity_build,
         executable["linked"]["path"],executable["image"]["path"]),"Complete native image changed")
    same(report["proofs"],proofs(baseline,executable),"Complete image proof changed")
    same(report["nochild_capability"],capability.binding(report),"Retained nochild capability changed")
    same(read(Path(report["output"])/"commands.json"),report["commands"],"Host command journal changed")
    same(read(Path(report["output"])/"readers.json"),report["readers"],"Saved reader journal changed")
    for row in report["tools"].values():checked(row)
    verify_journals(report,baseline,old105)
    previous.verify_artifact_manifest(report)
    return report

def build(args):
    output=retained.safe_output(args.output,(args.baseline_report,args.identity_report))
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="BUILDING",output=str(output),native_linked_object_count=109,
        hia_compiler_invocations=0,new_native_calls=0,guest_executions=0,full_linux_acceptance="HOLD",
        commands=[],readers=[],**dict.fromkeys(FALSE_CLAIMS,False))
    try:
        report["inputs"]={name:identity(path) for name,path in
                          (("baseline",args.baseline_report),("identity",args.identity_report))}
        baseline=baseline108(args.baseline_report,output=output,journal=report["readers"])
        result=retained.reader(output,"identity-component-readback",native_campaign.__file__,
            args.identity_report,"--verify-only",report["readers"])
        require(result["status"]=="PASS" and result["recorded_actual_native_calls"]==823 and
                result["new_target_calls"]==result["target_library_loads"]==result["compiler_invocations"]==0,
                "Initial identity saved readback differs")
        identity_report=read(args.identity_report)
        old105,nochild,identity_build=inputs(baseline,identity_report)
        base101=retained.ancestors(old105)[2]
        selected=binding.inventory(baseline,identity_build)
        sources=source_inputs(baseline,identity_build)
        tools=uname.tools_for(base101)
        require(tools["python"]==identity(sys.executable),"Initial identity interpreter differs")
        report.update(source_derivation=author.check(),source_inputs=sources,tools=tools,
            inventory_extension=selected,provider_binding=binding.providers(nochild,identity_build,selected))
        snapshots=output/"inputs";snapshots.mkdir()
        for number,(name,row) in enumerate(sources.items()):
            (snapshots/(str(number)+".source")).write_bytes(checked(row))
        report["executable"]=link(output,baseline,nochild,identity_build,selected,tools,report["commands"])
        report["proofs"]=proofs(baseline,report["executable"])
        save(output/"proofs.json",report["proofs"])
        report.update(status="BUILT",artifact_manifest=previous.artifact_manifest(output))
        report["nochild_capability"]=capability.binding(report)
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error))
        raise
    finally:
        save(output/"report.json",report)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("baseline-report","identity-report","output","verify-only"):
        parser.add_argument("--"+name,type=Path)
    args=parser.parse_args()
    if args.verify_only:
        require(not any((args.baseline_report,args.identity_report,args.output)),"Choose build or readback")
        report=verify(args.verify_only)
    else:
        require(all((args.baseline_report,args.identity_report,args.output)),"Need both frozen inputs and fresh output")
        report=build(args)
    print(json.dumps({name:report[name] for name in ("schema","status","output","native_linked_object_count",
                                                   "hia_compiler_invocations","guest_executions")},sort_keys=True))

if __name__=="__main__":
    main()
