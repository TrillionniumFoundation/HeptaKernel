#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind private exec caller context views to the original sealed runtime105 images.

This is a read-only layout check. It does not start a compiler, execute an ELF,
establish current boot metadata, allocate the caller workspace, or qualify a
live syscall. The original BUILT / unqualified report remains unchanged.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import traceback

ROOT=Path(__file__).resolve().parents[1]
EXPECTED={
 "selected-originals/entry/runtime105/report.json":"f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47",
 "selected-originals/entry/runtime105/guest.elf":"162c7c645bbb0776ae762b3329ea921bd4f19ef11c7ca70c6b2438c77f9f7474",
 "selected-originals/entry/runtime105/guest32.elf":"338bb6c136fd6f61d0d3f83ec67b7bac0a8267e1cfbf15a6a1f34dfc82a0e6d1",
}
CALLER_SOURCE="38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292"
CALLER_ABI="f56ed4215e8c74e64666cb39f75283019501d7e0bc3102da9f2cca3e3ffb1778"
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def require(value,message):
    if not value:raise ValueError(message)

def duplicate_free(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,"duplicate JSON key "+key)
        result[key]=value
    return result

def decode(raw):
    return json.loads(raw,object_pairs_hook=duplicate_free)

def pointers(value,target,path=""):
    result=[]
    if isinstance(value,dict):
        if value.keys()==target.keys() and value==target:result.append(path or "/")
        for key,child in value.items():
            if isinstance(child,(dict,list)):
                escaped=key.replace("~","~0").replace("/","~1")
                result.extend(pointers(child,target,path+"/"+escaped))
    elif isinstance(value,list):
        for i,child in enumerate(value):
            if isinstance(child,(dict,list)):result.extend(pointers(child,target,path+"/"+str(i)))
    return result

def nm_symbols(raw):
    rows={};kinds={}
    for line in raw.decode("ascii").splitlines():
        found=re.fullmatch(r"([0-9a-fA-F]+)\s+(\S)\s+(.+)",line)
        require(found is not None,"unrecognized complete nm output line")
        address,kind,name=int(found[1],16),found[2],found[3]
        require(kind.upper()!="U","undefined symbol in defined-only output")
        if name in rows:require(rows[name]==address,"conflicting duplicate symbol")
        rows[name]=address;kinds[name]=kind
    return rows,kinds

def load_segments(raw):
    require(raw[:4]==b"\x7fELF" and raw[5:7]==b"\x01\x01","unsupported ELF encoding")
    cls=raw[4]
    require(cls in (1,2),"unsupported ELF class")
    fmt="<HHIQQQIHHHHHH" if cls==2 else "<HHIIIIIHHHHHH"
    fields=struct.unpack_from(fmt,raw,16)
    etype,machine,version,entry,phoff,shoff,flags,ehsize,phsize,phnum,shsize,shnum,shstr=fields
    require(etype==2 and machine==(62 if cls==2 else 3) and version==1,"unexpected executable header")
    require(phsize==(56 if cls==2 else 32) and 0<phnum<64,"unsupported program headers")
    require(phoff+phnum*phsize<=len(raw),"program headers exceed file")
    segments=[]
    for i in range(phnum):
        values=struct.unpack_from("<IIQQQQQQ" if cls==2 else "<IIIIIIII",raw,phoff+i*phsize)
        if cls==2:kind,pflags,offset,vaddr,paddr,filesz,memsz,align=values
        else:kind,offset,vaddr,paddr,filesz,memsz,pflags,align=values
        if kind!=1:continue
        require(filesz<=memsz and offset+filesz<=len(raw),"invalid allocated file interval")
        require(vaddr+memsz<=1<<64,"allocated interval wraps")
        segments.append(dict(address=vaddr,physical=paddr,offset=offset,file_bytes=filesz,
                             bytes=memsz,flags=pflags,align=align))
    require(len(segments)==2,"original runtime105 must have two allocated segments")
    return cls,segments

def memory(raw,segments,address,count):
    matches=[s for s in segments if s["address"]<=address and address+count<=s["address"]+s["bytes"]]
    require(len(matches)==1,"region is not contained in exactly one PT_LOAD")
    segment=matches[0]
    offset=address-segment["address"]
    n=max(0,min(count,segment["file_bytes"]-offset))
    at=segment["offset"]+offset
    result=raw[at:at+n]+bytes(count-n)
    require(len(result)==count,"short loaded region")
    return result,segment

def check(reference,caller_root,output):
    identities=[]
    def read(rel):
        path=reference/rel
        raw=path.read_bytes()
        identities.append(dict(path=rel,bytes=len(raw),mode=path.stat().st_mode&0o777,sha256=sha(raw)))
        if rel in EXPECTED:require(sha(raw)==EXPECTED[rel],"fixed original input differs: "+rel)
        return raw
    original=decode(read("selected-originals/entry/runtime105/report.json"))
    require(original["status"]=="BUILT","original report status changed")
    require(original["runtime_qualified"] is False and original["default_runtime_installed"] is False,
            "original unqualified report was relabeled")
    require(original["guest_executions"]==0,"original report guest count changed")
    derived={}
    origins={}
    for name in ("physical-binding","configuration-binding","paging-configuration-binding","retained-memory-and-configuration-binding"):
        derived[name]=decode(read("derived-json/"+name+".json"))
        origins[name]=pointers(original,derived[name])
        require(bool(origins[name]),"derived JSON has no exact original report occurrence: "+name)
    physical=derived["physical-binding"]
    configuration=derived["configuration-binding"]
    paging=derived["paging-configuration-binding"]
    symbols=physical["symbols"]
    require(len(symbols)==643,"original full symbol inventory changed")
    source=(caller_root/"src/disk_init_exec_path_reserve_v1.hepta").read_bytes()
    abi_raw=(caller_root/"compatibility/disk-init-exec-path-reserve-v1-abi.json").read_bytes()
    require(sha(source)==CALLER_SOURCE and sha(abi_raw)==CALLER_ABI,"fixed caller source or ABI differs")
    abi=decode(abi_raw)
    require(abi["context_regions"]==dict(official_metadata=[4096,4096],original_pool=[40960,12288],
            retained_initial_claim=[53312,12288]),"caller context geometry changed")
    require(abi["exact_root_bytes"]==[[160,122880,522800],[122880,522800]],"caller root extents changed")
    base=symbols["system_context"]
    require(base==symbols["anon_context"]==0x401000,"original context base changed")
    require(symbols["system_context_end"]==base+122880,"context extent changed")
    checks={
      "pmm_metadata":(4096,4096,"anon_book"),
      "pmm_work":(40960,12288,"paging_request"),
      "user_memory_work":(53312,12288,"user_memory_work_end"),
    }
    regions=[]
    for name,(offset,count,end_name) in checks.items():
        require(symbols[name]==base+offset and symbols[end_name]==base+offset+count,
                "actual symbol boundary differs: "+name)
        regions.append(dict(name=name,offset=offset,address=base+offset,bytes=count,end=base+offset+count))
    require(regions[0]["end"]<=regions[1]["address"] and regions[1]["end"]<=regions[2]["address"],
            "caller official/pool/retained-claim views overlap")
    composite=physical["composite_system_context"]
    require(composite["address"]==base and composite["bytes"]==122880,"composite context mismatch")
    records=composite["anonymous_children"]+composite["children"]
    for region in regions:
        wanted={key:region[key] for key in ("name","offset","address","bytes")}
        require(wanted in records,"original composite view is not bound: "+region["name"])
    claim=physical["native_user_memory_claim_views"]
    require(claim==[dict(address=base+40960,bytes=12288,name="pmm_work",readonly=True),
                    dict(address=base+4096,bytes=4096,name="metadata"),
                    dict(address=base+53312,bytes=12288,name="work")],"original provider view geometry differs")
    expected_header=configuration["expected_initialized_header_words"]
    require(len(expected_header)==32 and expected_header[8:10]==[base,40960],"configured context parent differs")
    require(expected_header[16:23]==[base+40960,12288,base+53312,12288,4096,544,4096],
            "original HIA configuration pointer/extent words differ")
    require(configuration["initial_complete_context_bytes"]==paging["initial_complete_context_bytes"]==122880,
            "initial context extent differs")
    require(configuration["initial_complete_context_sha256"]==paging["initial_complete_context_sha256"],
            "original full initial context hashes disagree")
    require(configuration["initial_header_zero"] is True and paging["initial_header_zero"] is True,
            "original initial-header qualification changed")
    conversion=configuration["elf32_absolute_symbol_conversion"]
    require(conversion==dict(all_physical_symbols_identical=True,elf32=0,
            elf64=18446603336221196288,name="HIGH_ALIAS",section="SHN_ABS"),
            "original explicit absolute-symbol conversion changed")
    images=[]
    for name,expected_class in (("guest.elf",2),("guest32.elf",1)):
        raw=read("selected-originals/entry/runtime105/"+name)
        cls,segments=load_segments(raw)
        require(cls==expected_class,"ELF class mismatch")
        actual_symbols,kinds=nm_symbols(read("readonly-nm-all/"+name+".stdout"))
        expected_symbols=dict(symbols)
        require(kinds.get("HIGH_ALIAS","").lower()=="a" and symbols["HIGH_ALIAS"]==conversion["elf64"],
                "HIGH_ALIAS is not the original absolute constant")
        if cls==1:expected_symbols["HIGH_ALIAS"]=conversion["elf32"]
        require(actual_symbols==expected_symbols,"complete actual nm symbols differ from explicit original conversion")
        require(read("readonly-nm-all/"+name+".stderr")==b"","actual nm stderr not empty")
        require(read("readonly-nm-all/"+name+".exitcode")==b"0\n","actual nm was unsuccessful")
        loaded,segment=memory(raw,segments,base,122880)
        require(segment["flags"]==6,"context is not in original RW, non-executable PT_LOAD")
        require(sha(loaded)==configuration["initial_complete_context_sha256"],"complete loaded context differs")
        require(loaded[:256]==bytes(256) and loaded[53248:53312]==bytes(64),"HIA-owned initial headers not zero")
        for region in regions:
            lo,hi=region["offset"],region["offset"]+region["bytes"]
            require(loaded[lo:hi]==bytes(region["bytes"]),"original uninitialized allocation root differs")
        images.append(dict(name=name,elf_class=cls,bytes=len(raw),sha256=sha(raw),
            full_report_symbols_checked=len(symbols),rw_load=segment,
            absolute_symbol_conversion=(conversion if cls==1 else None),
            initial_complete_context_sha256=sha(loaded),initial_headers_and_allocation_roots_zero=True))
    intervals=[abi["workspace_regions"][key] for key in ("binder_bundle","current_report","private_packet")]
    ordered=sorted((start,start+length) for start,length in intervals)
    require(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])) and ordered[-1][1]==522800,
            "private bundle/report/packet intervals overlap or exceed workspace")
    result=dict(schema="heptakernel.disk-init-exec-path-reserve-resource-layout.v1",
        status="RESOURCE_LAYOUT_PASS",original_report_status="BUILT",original_report_runtime_qualified=False,
        reference_run_id=52919358826,reference_report_sha256=EXPECTED["selected-originals/entry/runtime105/report.json"],
        source_sha256=CALLER_SOURCE,abi_sha256=CALLER_ABI,original_json_pointers=origins,
        context=dict(address=base,bytes=122880,end=base+122880),caller_regions=regions,
        official_and_pool_direct_original_root_views=True,private_packet_not_used_as_official_metadata=True,
        original_configuration_header_words=expected_header,images=images,
        private_workspace_intervals=ordered,dedicated_workspace_runtime_binding=False,
        current_live_pmm_provenance_established=False,boot_execution_performed=False,
        initial_zero_pmm_bytes_not_claimed_as_live_allocator_state=True,
        original_claim_retained=True,shadow_table_owner_established=False,
        current_call_exclusion_and_residency_established=False,
        complete_combined_stack_qualified=False,subject_executions=0,guest_executions=0,
        hia_compiler_invocations=0,hardware_publications=0,default_runtime_adopted=False,
        full_linux_acceptance="HOLD",inputs=identities)
    (output/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference",type=Path,required=True)
    p.add_argument("--caller-root",type=Path,default=ROOT)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    try:result=check(a.reference.resolve(),a.caller_root.resolve(),out)
    except BaseException as error:
        (out/"failure.json").write_text(json.dumps(dict(status="FAIL",type=type(error).__name__,error=str(error),
            subject_executions=0,guest_executions=0),indent=2)+"\n")
        (out/"traceback.txt").write_text(traceback.format_exc())
        raise
    print(json.dumps({k:v for k,v in result.items() if k not in ("inputs","original_configuration_header_words","original_json_pointers")},sort_keys=True))

if __name__=="__main__":main()
