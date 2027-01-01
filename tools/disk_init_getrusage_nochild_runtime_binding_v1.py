#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete object, provider, observer and physical bindings for no-child getrusage."""
from __future__ import annotations
import struct, sys, inspect
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Bindings require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_uname_owned_v1_runtime as common
import build_disk_init_user_entry_runtime_v1 as previous
import author_disk_init_getrusage_nochild_runtime_v1 as author
import disk_init_getrusage_nochild_v1_build_support as component
native,original=previous.native,previous.original
sha,identity,require,same=common.sha,common.identity,common.require,common.same
checked=common.read_receipt
ROLES=("route","values","rusage")
EXPORTS=(set(component.EXPORTS),{component.values.EXPORT},set(component.values.usage.EXPORTS))
IMPORTS=(set(component.IMPORTS),set(component.values.IMPORTS),set())
CALLS=(3,1,0)

def inventory(baseline,candidate):
    old=baseline["inventory_extension"]
    require(old["current_native_objects"]==len(old["object_paths"])==len(old["object_sha256"])==105,
            "Incomplete original runtime105 inventory")
    paths=old["object_paths"]+[candidate["objects"][role]["path"] for role in ROLES]
    digests=old["object_sha256"]+[candidate["objects"][role]["object_sha256"] for role in ROLES]
    require(len(paths)==len(set(paths))==len(digests)==108,"Native object collision")
    for path,digest in zip(paths,digests,strict=True):
        require(sha(Path(path).read_bytes())==digest,"Native input changed")
    bootcall=native.bootcall.make_inputs(paths,digests,old["bootcall_inputs"]["callers"])
    require(native.bootcall.require_extension(old["bootcall_inputs"],bootcall)==bootcall,
            "Original bootcall inventory changed")
    return dict(object_paths=paths,object_sha256=digests,original_native_objects=105,
                added_native_objects=3,current_native_objects=108,bootcall_inputs=bootcall,
                timercall_inputs=old["timercall_inputs"],original_objects_recompiled=False,
                original_inventory_unchanged=True,appended_exports=sorted(set.union(*EXPORTS)))

def providers(candidate,selected):
    exports,ordinary={},[]
    for index,(path,digest) in enumerate(zip(selected["object_paths"],selected["object_sha256"],strict=True)):
        raw=Path(path).read_bytes()
        require(sha(raw)==digest,"Provider object changed")
        parsed=native.object_elf(raw)
        for name in common.object_exports(raw):
            require(name not in exports,"Native export collision: "+name)
            exports[name]=dict(path=path,object_sha256=digest,index=index)
        if ".hia.abi" in parsed["sections"]:
            ordinary.extend(common.abi_records(Path(path)))
    for index,names in enumerate(EXPORTS,105):
        require(all(exports[name]["index"]==index for name in names),"Added export owner differs")
    for name in ("native_disk_init_usercopy_plan","native_disk_init_usercopy"):
        require(exports[name]["index"]<105,"Retained usercopy owner differs")
    require(exports["native_disk_init_usercopy_frame"]["index"]==75,"Legacy bridge owner differs")
    old_path=selected["object_paths"][75]
    old=common.user_contract.inspect_object(Path(old_path).read_bytes(),
        imports=common.caller_build.retained.IMPORTS,exports=common.caller_build.retained.EXPORTS)
    current=candidate["route_contract"]
    before={r["name"]:r for r in old["records"] if r["kind"]==1}
    after={r["name"]:r for r in current["records"] if r["kind"]==1}
    for name in ("native_disk_init_usercopy_plan","native_disk_init_usercopy"):
        for key in ("parameters","result","effects","register_words","contract"):
            same(before[name][key],after[name][key],"Retained provider ABI differs: "+name+" "+key)
    bound=common.user_contract.bind_ordinary_providers(current,ordinary)
    require({row["name"] for row in bound}=={"native_task_getrusage_values_step","native_disk_init_usercopy_plan"},
            "Ordinary import binding differs")
    return dict(complete_native_export_map=exports,ordinary_import_binding=bound,
                retained_usercopy_provider_contracts=True,retained_legacy_bridge=identity(old_path),
                preserved_native_objects=105,appended_native_objects=3,
                added_privileged_imports=0,unified_mixed_profile_gate_claimed=False)

def user_entry_text_binding(obj, final):
    """Retain the complete no-import entry object in either ELF class."""
    raw=Path(obj).read_bytes()
    parsed=native.object_elf(raw)
    source=parsed["sections"][".text"]
    exports=common.object_exports(raw)
    require(set(exports)=={previous.EXPORT},"User-entry export inventory differs")
    require(all(not row["size"] for row in parsed["sections"].values() if row["type"] in (4,9)),
            "User-entry unexpectedly imports another object")
    destination=final["symbols"][previous.EXPORT]
    original_export=exports[previous.EXPORT]
    require(destination["section"]==final["sections"][".text"]["index"] and
            all(destination[k]==original_export[k] for k in ("info","other","size")),
            "User-entry symbol contract differs")
    base=destination["value"]-original_export["value"]
    require(native.disk.block.section_bytes_at(final,base,len(source["data"]))==source["data"],
            "Complete original user-entry text changed")
    return dict(text_base=base,text_bytes=len(source["data"]),text_sha256=sha(source["data"]),
                external_relocations=0,complete_original_text_preserved=True)

def added_text_binding(selected,final):
    rows=[]
    for slot,index in enumerate(range(105,108)):
        path,digest=selected["object_paths"][index],selected["object_sha256"][index]
        raw=Path(path).read_bytes()
        require(sha(raw)==digest,"Added native input changed")
        parsed=native.object_elf(raw)
        text,loaded=parsed["sections"][".text"],final["sections"][".text"]
        exported=common.object_exports(raw)
        require(set(exported)==EXPORTS[slot],"Complete added export inventory differs")
        bases=set()
        for name,symbol in exported.items():
            destination=final["symbols"][name]
            require(destination["section"]==loaded["index"] and loaded["type"]==1 and loaded["flags"]&7==6,
                    "Added export outside executable text")
            require(all(destination[k]==symbol[k] for k in ("info","other","size")),"Added export properties differ")
            bases.add(destination["value"]-symbol["value"])
        require(len(bases)==1,"Added export placements disagree")
        base=bases.pop()
        wanted,calls,touched=bytearray(text["data"]),[],set()
        relocation=parsed["sections"].get(".rela.text",dict(size=0,data=b""))
        require(relocation["size"]==24*CALLS[slot],"Added relocation count differs")
        require(all(not r["size"] or n==".rela.text" for n,r in parsed["sections"].items()
                    if r["type"] in (4,9)),"Unexpected added relocation section")
        counts={}
        for at,info,addend in struct.iter_unpack("<QQq",relocation["data"]):
            require(info&0xffffffff==4 and addend==-4 and 1<=at and at+4<=len(wanted)
                    and wanted[at-1]==0xe8 and wanted[at:at+4]==bytes(4),"Invalid added rel32")
            operand=set(range(at,at+4))
            require(not touched&operand,"Overlapping relocation operands")
            touched|=operand
            symbol=parsed["records"][info>>32]
            require(symbol["section"]==0 and symbol["name"] in IMPORTS[slot],"Unexpected added import")
            target=final["symbols"][symbol["name"]]
            require(target["info"]==18 and target["other"]==0 and target["section"]==loaded["index"],
                    "Import lacks executable provider")
            displacement=target["value"]+addend-base-at
            require(-(1<<31)<=displacement<(1<<31),"Rel32 overflow")
            struct.pack_into("<i",wanted,at,displacement)
            counts[symbol["name"]]=counts.get(symbol["name"],0)+1
            calls.append(dict(offset=at,target=symbol["name"],address=target["value"],displacement=displacement))
        same(counts,{name:1 for name in IMPORTS[slot]},"Added per-import call counts differ")
        require(native.disk.block.section_bytes_at(final,base,len(wanted))==wanted,
                "Complete added executable text changed")
        rows.append(dict(path=path,object_sha256=digest,text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(text["data"]),loaded_text_sha256=sha(wanted),
            exports={name:final["symbols"][name]["value"] for name in exported},relocations=calls))
    return rows

def complete_metadata(baseline,selected,final,old_final):
    old={name:row for name,row in old_final["sections"].items() if name.startswith(".hia.")}
    require(set(old)|set(author.ADDED_SECTIONS)=={name for name in final["sections"] if name.startswith(".hia.")},
            "Complete metadata inventory differs")
    result={}
    for name,row in old.items():
        current=final["sections"][name]
        require(all(current[k]==row[k] for k in ("data","size","type","flags","alignment","address")),
                "Retained runtime105 metadata changed: "+name)
        result[name]=dict(bytes=row["size"],sha256=sha(row["data"]),original_runtime105=True)
    for index,output_name,source_name in zip(range(105,108),author.ADDED_SECTIONS,(".hia.uabi",".hia.abi",".hia.abi"),strict=True):
        parsed=native.object_elf(Path(selected["object_paths"][index]).read_bytes())
        require({name for name in parsed["sections"] if name.startswith(".hia.")}=={source_name},"Extra added metadata")
        expected,observed=parsed["sections"][source_name],final["sections"][output_name]
        require(all(observed[k]==expected[k] for k in ("data","size","type","flags","alignment"))
                and observed["address"]==0 and observed["type"]==1 and observed["flags"]==0,"Added metadata changed")
        result[output_name]=dict(bytes=observed["size"],sha256=sha(observed["data"]),native_index=index,source_section=source_name)
    return result

def physical_binding(baseline,executable):
    physical=original.physical_binding(executable["linked"]["path"])
    s=physical["symbols"]
    before=native.image_elf(checked(baseline["executable"]["linked"]))
    prior={name:row["value"] for name,row in before["symbols"].items()}
    old_observer=native.object_elf(checked(baseline["executable"]["observer"]))
    writable={row["index"] for row in old_observer["sections"].values() if row["flags"]&3==3}
    retained={name for name,row in old_observer["symbols"].items() if row["section"] in writable and name}
    require(retained,"Original writable resources absent")
    require(all(s[name]==prior[name] for name in retained),"Original writable symbol moved")
    first=s["getrusage_nochild_pages"]
    require(first==s["getrusage_nochild_context"]==prior["__kernel_end"] and first%4096==0,
            "New workspace must begin beyond every original owned byte")
    require(s["getrusage_nochild_context_end"]==first+5344 and
            s["getrusage_nochild_pages_end"]==first+8192==s["__kernel_end"],
            "Separate workspace page extent differs")
    require(s["system_context_end"]-s["system_context"]==122880,"Legacy context length changed")
    require(all(root["end"]<=first for root in physical["resident_roots"]),"New workspace overlaps a retained root")
    observations=[]
    for key in ("linked","image"):
        raw=checked(executable[key]);image=native.image_elf(raw)
        loads=[p for p in image["segments"] if p["type"]==1 and p["physical"]<=first and
               first+8192<=p["physical"]+p["memory_bytes"]]
        require(len(loads)==1 and loads[0]["flags"]==6,"Workspace lacks one writable PT_LOAD")
        load=loads[0]
        require(load["address"]==load["physical"] and first>=load["physical"]+load["file_bytes"],
                "Workspace is not a zero-initialized NOBITS tail")
        payload=raw[load["offset"]:load["offset"]+load["file_bytes"]]+bytes(load["memory_bytes"]-load["file_bytes"])
        require(payload[first-load["physical"]:first-load["physical"]+8192]==bytes(8192),"Workspace initialization differs")
        observations.append(dict(bits=image["bits"],address=first,bytes=8192,working_bytes=5344,padding_bytes=2848,
                                 zero_initialized=True,pt_load_flags=6))
    return dict(physical_binding=physical,workspace=observations,
                original_writable_symbols={name:s[name] for name in sorted(retained)},
                original_writable_symbol_count=len(retained),old_kernel_end=prior["__kernel_end"],
                new_kernel_end=s["__kernel_end"],original_context_bytes=122880,
                original_context_and_all_writable_offsets_retained=True,
                original_boot_memory_admission_bytes=184240,independent_owned_pages=2,
                original_reserved_padding_reused=False,guest_executions=0)

def observer_provider_bindings(selected,raw):
    parsed=native.object_elf(raw);providers={}
    for path,digest in zip(selected["object_paths"],selected["object_sha256"],strict=True):
        content=Path(path).read_bytes()
        require(sha(content)==digest,"Observer provider changed")
        for name in common.object_exports(content):
            require(name not in providers,"Duplicate native export")
            providers[name]=dict(path=path,object_sha256=digest)
    imported={name for name,row in parsed["symbols"].items() if row["section"]==0}
    defined={name for name,row in parsed["symbols"].items() if row["section"]!=0}
    require(not defined&set(providers),"Observer defines native provider")
    require(imported-set(providers)<={"__kernel_start","__kernel_end"},"Observer import is unresolved")
    require({author.EXPORT,author.SELECT_EXPORT,"native_disk_init_usercopy_frame"}<=imported,"Callback lost an owner")
    return dict(native=[dict(name=name,**providers[name]) for name in sorted(imported&set(providers))],
                linker_symbols=sorted(imported-set(providers)),every_native_import_selected=True)

def observer_linked_calls(raw,linked,image):
    parsed=native.object_elf(raw);relocations=[]
    for section in parsed["sections"].values():
        if section["type"]!=4:
            continue
        source=next(row for row in parsed["sections"].values() if row["index"]==section["info"])
        for at,info,addend in struct.iter_unpack("<QQq",section["data"]):
            target=parsed["records"][info>>32]["name"]
            if target not in (author.EXPORT,author.SELECT_EXPORT):
                continue
            require(info&0xffffffff==4 and addend==-4 and source["data"][at-1:at+4]==b"\xe8"+bytes(4),
                    "New callback reference is not a declared direct call")
            relocations.append(dict(section=source["name"],offset=at,target=target))
    require(len(relocations)==2 and {r["target"] for r in relocations}=={author.EXPORT,author.SELECT_EXPORT},
            "Need exactly one call per new HIA export")
    observed=[]
    for path in (linked,image):
        final=native.image_elf(Path(path).read_bytes());rows=[]
        for relocation in relocations:
            section=parsed["sections"][relocation["section"]]
            anchors={name:row for name,row in parsed["symbols"].items() if row["section"]==section["index"]}
            bases={final["symbols"][name]["value"]-row["value"] for name,row in anchors.items()}
            require(len(bases)==1,"Observer anchors disagree")
            base=bases.pop();at=base+relocation["offset"];target=final["symbols"][relocation["target"]]["value"]
            wanted=b"\xe8"+struct.pack("<i",target-at-4)
            require(native.disk.block.section_bytes_at(final,at-1,5)==wanted,"Final callback target changed")
            rows.append(dict(relocation,address=at-1,target_address=target,hex=wanted.hex()))
        observed.append(dict(bits=final["bits"],calls=rows))
    same(observed[0]["calls"],observed[1]["calls"],"ELF32 callback calls changed")
    return dict(images=observed,direct_call_sites_bound=True,guest_executions=0)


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
    assert returned+len(guard)==symbols['callback_observe_guard_return']==symbols['getrusage_select_arguments_site']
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
        next_native_export=author.SELECT_EXPORT,syscall_stack_proof_required=True)


def callback_observe_binding(linked,boot,symbols):
    """Reverse the two declared continuation edits before running the full proof."""
    source=inspect.getsource(_callback_observe_bound)
    original_source=inspect.getsource(original.callback_observe_binding)
    changes=[("def _callback_observe_bound(","def callback_observe_binding("),
             ("symbols['getrusage_select_arguments_site']","symbols['bridge_arguments_site']"),
             ("next_native_export=author.SELECT_EXPORT","next_native_export=native.EXPORTS['bridge']")]
    for before,after in changes:
        require(source.count(before)==1,"Observation proof adaptation is ambiguous")
        source=source.replace(before,after)
    require(source==original_source,"Observation proof lost part of the original function")
    return dict(_callback_observe_bound(linked,boot,symbols),
                complete_predecessor_function_reverse_bound=True,
                actual_continuation_symbol="getrusage_select_arguments_site")
