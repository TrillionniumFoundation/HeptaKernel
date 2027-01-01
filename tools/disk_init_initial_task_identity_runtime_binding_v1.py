#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind all 108 retained objects, a complete identity object and its owned page."""
from __future__ import annotations
import inspect, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Initial identity runtime bindings require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_getrusage_nochild_runtime_binding_v1 as retained
import author_disk_init_initial_task_identity_runtime_v1 as author
import initial_task_identity_v1_build_support as component
native,original=retained.native,retained.original
common=retained.common
sha,identity,require,same,checked=retained.sha,retained.identity,retained.require,retained.same,retained.checked

def inventory(baseline,identity_build):
    old=baseline["inventory_extension"]
    require(old["current_native_objects"]==len(old["object_paths"])==len(old["object_sha256"])==108,
            "Incomplete retained runtime108 inventory")
    subject=identity_build["subject"]
    component.inspect_object(subject)
    paths=old["object_paths"]+[subject["path"]]
    digests=old["object_sha256"]+[subject["object_sha256"]]
    require(len(paths)==len(set(paths))==len(digests)==109,"Initial identity inventory collision")
    for path,digest in zip(paths,digests,strict=True):
        require(sha(Path(path).read_bytes())==digest,"Native input changed")
    bootcall=native.bootcall.make_inputs(paths,digests,old["bootcall_inputs"]["callers"])
    require(native.bootcall.require_extension(old["bootcall_inputs"],bootcall)==bootcall,
            "Retained runtime108 bootcall inventory changed")
    return dict(object_paths=paths,object_sha256=digests,original_native_objects=108,
        added_native_objects=1,current_native_objects=109,bootcall_inputs=bootcall,
        timercall_inputs=old["timercall_inputs"],original_objects_recompiled=False,
        original_inventory_unchanged=True,appended_exports=list(component.EXPORTS))

def providers(nochild,identity_build,selected):
    old=retained.providers(nochild,selected)
    exports=old["complete_native_export_map"]
    raw,parsed,symbols,records=component.inspect_object(identity_build["subject"])
    for name in component.EXPORTS:
        row=exports[name]
        require(row["index"]==108 and row["path"]==identity_build["subject"]["path"],
                "Identity export belongs to another native object")
        require(row["object_sha256"]==sha(raw),"Identity provider bytes differ")
    require(set(symbols)==set(component.EXPORTS),"Incomplete initial identity exports")
    require([r["name"] for r in records]==list(component.EXPORTS),"Identity ABI order differs")
    return dict(complete_native_export_map=exports,retained_getrusage_provider_binding=old,
        initial_identity_provider=identity_build["subject"],complete_identity_abi=records,
        identity_object_index=108,identity_external_relocations=0,
        preserved_native_objects=108,appended_native_objects=1,
        added_privileged_imports=0,unified_mixed_profile_gate_claimed=False)

def identity_text_binding(identity_build,final):
    subject=identity_build["subject"]
    raw,parsed,exports,records=component.inspect_object(subject)
    source,loaded=parsed["sections"][".text"],final["sections"][".text"]
    require(loaded["type"]==1 and loaded["flags"]&7==6,"Identity destination is not executable text")
    bases=set()
    for name,symbol in exports.items():
        target=final["symbols"][name]
        require(target["section"]==loaded["index"] and
                all(target[k]==symbol[k] for k in ("info","other","size")),"Identity symbol properties differ")
        bases.add(target["value"]-symbol["value"])
    require(len(bases)==1,"Identity export bases disagree")
    base=bases.pop()
    require(native.disk.block.section_bytes_at(final,base,source["size"])==source["data"],
            "Complete identity object text changed")
    meta=final["sections"][author.ADDED_SECTION]
    expected=parsed["sections"][".hia.abi"]
    require(all(meta[k]==expected[k] for k in ("data","size","type","flags","alignment"))
            and meta["address"]==0,"Identity ABI section changed")
    return dict(path=subject["path"],object_sha256=sha(raw),text_base=base,text_bytes=source["size"],
        original_text_sha256=sha(source["data"]),loaded_text_sha256=sha(source["data"]),
        exports={name:final["symbols"][name]["value"] for name in exports},relocations=[],
        metadata_section=author.ADDED_SECTION,metadata_offset=0,metadata_bytes=meta["size"],
        metadata_sha256=sha(meta["data"]),abi_records=records)

def complete_metadata(selected,final,old_final,identity_build):
    old={name:row for name,row in old_final["sections"].items() if name.startswith(".hia.")}
    require(set(old)|{author.ADDED_SECTION}=={name for name in final["sections"] if name.startswith(".hia.")},
            "Complete runtime109 metadata inventory differs")
    result={}
    for name,row in old.items():
        current=final["sections"][name]
        require(all(current[k]==row[k] for k in ("data","size","type","flags","alignment","address")),
                "Retained runtime108 metadata changed: "+name)
        result[name]=dict(bytes=row["size"],sha256=sha(row["data"]),original_runtime108=True)
    raw,parsed,exports,records=component.inspect_object(identity_build["subject"])
    require(selected["object_paths"][108]==identity_build["subject"]["path"],"Wrong identity metadata owner")
    require({n for n in parsed["sections"] if n.startswith(".hia.")}=={".hia.abi"},
            "Unexpected identity metadata section")
    before,current=parsed["sections"][".hia.abi"],final["sections"][author.ADDED_SECTION]
    require(all(current[k]==before[k] for k in ("data","size","type","flags","alignment"))
            and current["address"]==0 and current["type"]==1 and current["flags"]==0,
            "Complete identity metadata changed")
    result[author.ADDED_SECTION]=dict(bytes=current["size"],sha256=sha(current["data"]),
        native_index=108,source_section=".hia.abi",records=records)
    return result

def physical_binding(baseline,executable):
    physical=original.physical_binding(executable["linked"]["path"])
    s=physical["symbols"]
    before=native.image_elf(checked(baseline["executable"]["linked"]))
    prior={name:row["value"] for name,row in before["symbols"].items()}
    old_observer=native.object_elf(checked(baseline["executable"]["observer"]))
    writable={row["index"] for row in old_observer["sections"].values() if row["flags"]&3==3}
    retained_names={name for name,row in old_observer["symbols"].items() if row["section"] in writable and name}
    require(retained_names,"Runtime108 has no writable resources")
    require(all(s[name]==prior[name] for name in retained_names),"A runtime108 writable symbol moved")
    first=s["initial_task_identity_page"]
    require(first==s["initial_task_identity_owner"]==prior["__kernel_end"] and first%4096==0,
            "Identity page must begin after the complete runtime108")
    require(s["initial_task_identity_owner_end"]==first+256 and
            s["initial_task_identity_page_end"]==first+4096==s["__kernel_end"],"Identity page extent differs")
    nochild=s["getrusage_nochild_pages"]
    require(nochild==prior["getrusage_nochild_pages"]==s["getrusage_nochild_context"] and
            s["getrusage_nochild_context_end"]==nochild+5344 and
            s["getrusage_nochild_pages_end"]==nochild+8192==first,"Retained nochild workspace moved")
    require(nochild==baseline["proofs"]["separate_workspace_binding"]["old_kernel_end"],
            "Runtime105/108 workspace ancestry differs")
    require(s["system_context_end"]-s["system_context"]==122880,"Legacy context length changed")
    require(all(root["end"]<=nochild for root in physical["resident_roots"]),
            "Appended workspaces overlap an original root")
    observations=[]
    for key in ("linked","image"):
        raw=checked(executable[key]);image=native.image_elf(raw)
        for origin,length,label,used in ((nochild,8192,"retained-getrusage",5344),
                                         (first,4096,"initial-task-identity",256)):
            loads=[p for p in image["segments"] if p["type"]==1 and p["physical"]<=origin and
                   origin+length<=p["physical"]+p["memory_bytes"]]
            require(len(loads)==1 and loads[0]["flags"]==6,"Workspace lacks a unique writable PT_LOAD")
            load=loads[0]
            require(load["address"]==load["physical"] and origin>=load["physical"]+load["file_bytes"],
                    "Workspace is not a zero-initialized NOBITS tail")
            payload=raw[load["offset"]:load["offset"]+load["file_bytes"]]+bytes(load["memory_bytes"]-load["file_bytes"])
            require(payload[origin-load["physical"]:origin-load["physical"]+length]==bytes(length),
                    "Workspace initialization differs")
            observations.append(dict(bits=image["bits"],name=label,address=origin,bytes=length,
                working_bytes=used,padding_bytes=length-used,zero_initialized=True,pt_load_flags=6))
    return dict(physical_binding=physical,workspace=observations,
        original_writable_symbols={name:s[name] for name in sorted(retained_names)},
        original_writable_symbol_count=len(retained_names),old_kernel_end=prior["__kernel_end"],
        retained_runtime105_end=nochild,new_kernel_end=s["__kernel_end"],original_context_bytes=122880,
        original_context_and_all_writable_offsets_retained=True,retained_getrusage_workspace=[nochild,first],
        identity_page=[first,first+4096],identity_owner=[first,first+256],
        original_boot_memory_admission_bytes=184240,retained_owned_pages=2,independent_owned_pages=1,
        original_reserved_padding_reused=False,guest_executions=0)

def observer_provider_bindings(selected,raw):
    previous=retained.observer_provider_bindings(selected,raw)
    parsed=native.object_elf(raw)
    imported={name for name,row in parsed["symbols"].items() if row["section"]==0}
    wanted={author.IDENTITY_BOOT,author.IDENTITY_SELECT,author.IDENTITY_FRAME}
    require(wanted<=imported and author.IDENTITY_CURRENT not in imported,
            "Observer identity boot and selected frame ownership differs")
    by_name={row["name"]:row for row in previous["native"]}
    require(all(by_name[name]["path"]==selected["object_paths"][108] for name in wanted),
            "Observer identity transport selected another object")
    declarations={row[0]:dict(parameters=row[2],result=row[3],effects=row[4],register_words=row[5],
                            calls=row[6],contract=row[7]) for row in component.RECORDS if row[0] in wanted}
    require(len(declarations)==3,"Incomplete observer identity ABI declarations")
    return dict(previous,identity_transport_exports=sorted(wanted),identity_abi=declarations,
                retained_getrusage_transport=True,complete_identity_object_index=108)

def observer_linked_calls(raw,linked,image):
    old=retained.observer_linked_calls(raw,linked,image)
    parsed=native.object_elf(raw);relocations=[]
    wanted={author.IDENTITY_BOOT,author.IDENTITY_SELECT,author.IDENTITY_FRAME}
    for section in parsed["sections"].values():
        if section["type"]!=4:continue
        source=next(row for row in parsed["sections"].values() if row["index"]==section["info"])
        for at,info,addend in struct.iter_unpack("<QQq",section["data"]):
            target=parsed["records"][info>>32]["name"]
            if target not in wanted:continue
            require(info&0xffffffff==4 and addend==-4 and source["data"][at-1:at+4]==b"\xe8"+bytes(4),
                    "Identity transport is not a declared direct call")
            relocations.append(dict(section=source["name"],offset=at,target=target))
    require(len(relocations)==3 and {r["target"] for r in relocations}==wanted,
            "Identity needs one boot, selector and frame call")
    observed=[]
    for path in (linked,image):
        final=native.image_elf(Path(path).read_bytes());rows=[]
        for relocation in relocations:
            section=parsed["sections"][relocation["section"]]
            anchors={name:row for name,row in parsed["symbols"].items() if row["section"]==section["index"]}
            bases={final["symbols"][name]["value"]-row["value"] for name,row in anchors.items()}
            require(len(bases)==1,"Identity observer section anchors disagree")
            base=bases.pop();at=base+relocation["offset"];target=final["symbols"][relocation["target"]]["value"]
            code=b"\xe8"+struct.pack("<i",target-at-4)
            require(native.disk.block.section_bytes_at(final,at-1,5)==code,"Final identity caller changed")
            rows.append(dict(relocation,address=at-1,target_address=target,hex=code.hex()))
        observed.append(dict(bits=final["bits"],calls=rows))
    same(observed[0]["calls"],observed[1]["calls"],"ELF32 identity calls differ")
    return dict(retained_getrusage_calls=old,identity_calls=observed,
                direct_call_sites_bound=True,guest_executions=0)

elf=native.image_elf

def _callback_observe_bound(linked,boot,symbols):
    """Bind the actual saved-register prefix, full scalars and success guard."""
    start=symbols['syscall_callback'];site=symbols['callback_observe_arguments_site']
    prefix=bytes.fromhex('53 55 41 54 41 55 41 56 41 57 48 83 ec 08 fc')
    assert start+len(prefix)==site and start==symbols['boot_flow_end']
    arguments=bytearray(bytes.fromhex('49 89 f8 49 89 e1'))
    for opcode,target,immediate in (
        (bytes.fromhex('48 8d 3d'),'exec_fetch_context',b'\xbe'+struct.pack('<I',512)),
        (bytes.fromhex('48 8d 15'),'captured_frame',b'\xb9'+struct.pack('<I',8))):
        arguments.extend(opcode+struct.pack('<i',symbols[target]-(site+len(arguments)+7)))
        arguments.extend(immediate)
    called,returned=symbols['callback_observe_call_site'],symbols['callback_observe_call_return']
    assert len(arguments)==30 and site+len(arguments)==called and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORTS['callback_observe']]-returned)
    guard=bytes.fromhex('48 85 c0 0f 85')+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert returned+len(guard)==symbols['callback_observe_guard_return']==symbols['initial_task_identity_select_arguments_site']
    for path in (linked,boot):
        parsed=elf(Path(path).read_bytes())
        for address,wanted in ((start,prefix),(site,arguments),(called,call),(returned,guard)):
            assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted
    return dict(native_export=native.EXPORTS['callback_observe'],root_bytes=[512,8],
        saved_prefix_bytes_hex=prefix.hex(),argument_bytes_hex=arguments.hex(),
        call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),status_bits=64,
        actual_incoming_frame_and_callback_rsp_preserved=True,machine_argument_words=6,
        runtime_fields=dict(phase=16,callback_count=32,callback_rsp=184,frame=192),
        assembly_callback_observation_publications=False,
        next_native_export=author.IDENTITY_SELECT,syscall_stack_proof_required=True)


def callback_observe_binding(linked,boot,symbols):
    """Reverse both continuation edits to the complete frozen runtime108 proof."""
    source=inspect.getsource(_callback_observe_bound)
    original_source=inspect.getsource(retained._callback_observe_bound)
    changes=[("symbols['initial_task_identity_select_arguments_site']","symbols['getrusage_select_arguments_site']"),
             ("next_native_export=author.IDENTITY_SELECT","next_native_export=author.SELECT_EXPORT")]
    for before,after in changes:
        require(source.count(before)==1,"Identity observation adaptation is ambiguous")
        source=source.replace(before,after)
    require(source==original_source,"Identity observation proof lost predecessor bytes")
    return dict(_callback_observe_bound(linked,boot,symbols),
        complete_predecessor_function_reverse_bound=True,
        actual_continuation_symbol="initial_task_identity_select_arguments_site")
