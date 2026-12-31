#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author private joint admission with exact retained caller and cleanup source.

The original mixed caller cannot become a new ordinary privileged import.
Keep its complete private source and existing user-view import boundary; add
only the ordinary complete bound-context provider. No hardware publication.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Joint admission authoring requires assertions")

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/disk_init_exec_joint_path_admit_v1.hepta"
ABI=ROOT/"compatibility/disk-init-exec-joint-path-admit-v1-abi.json"
CALLER_SOURCE="src/disk_init_exec_joint_path_reserve_v1.hepta"
CALLER_ABI="compatibility/disk-init-exec-joint-path-reserve-v1-abi.json"
BOUND_SOURCE="src/disk_init_exec_joint_bound_context_v1.hepta"
BOUND_ABI="compatibility/disk-init-exec-joint-bound-context-v1-abi.json"
PINS={
 CALLER_SOURCE:"17ac4ff12b5f777e99bebc96393ddd28e9e3c8ca7f8d399b7ad0985b6733315e",
 CALLER_ABI:"a7f14fcd73f31f3525588c09dc354e21c6d26b7af8cc225164e570f0573d21c0",
 BOUND_SOURCE:"a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f",
 BOUND_ABI:"0987e7d803482090a577062f56bd16d415df1923d34020ac4c892a7f8f9bf768",
}
PROFILE="hepta.hia.program.userviews.v1"
EXPORT="native_disk_init_exec_joint_path_admit_v1"
ABORT_EXPORT="native_disk_init_exec_joint_path_admit_abort_v1"
ORIGINAL_EXPORT="native_disk_init_exec_joint_path_reserve_v1"
ORIGINAL_ABORT="native_disk_init_exec_joint_path_reserve_abort_v1"
PRIVATE_CALLER="eja_current_caller"
BOUND_EXPORT="native_disk_init_exec_joint_bound_context_v1"
EXTRA_IMPORT="import "+BOUND_EXPORT+"(u64,readbuf,readbuf) -> (u64) effects(read,trap)"
RAW_BYTES,CONTEXT_BYTES,WORK_BYTES=160,122880,522800
MAPPING={ORIGINAL_EXPORT:PRIVATE_CALLER,ORIGINAL_ABORT:ABORT_EXPORT}

def require(condition,message):
    if not condition:raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(value):
    return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()

def function(source,name):
    rows=re.findall(rb"^fn "+name.encode()+rb"\([\s\S]*?^end\n",source,re.M)
    require(len(rows)==1,"One complete function required: "+name)
    return rows[0]

def renamed(raw,mapping):
    for old,new in mapping.items():
        raw=raw.replace(("fn "+old+"(").encode(),("fn "+new+"(").encode())
        raw=raw.replace(('"function":"'+old+'"').encode(),('"function":"'+new+'"').encode())
    return raw

def wrapper():
    return ("""fn """+EXPORT+"""(raw:readbuf,context:mutbuf,workspace:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(raw:readbuf,context:mutbuf,workspace:mutbuf)
  eja_v1:u64 = call(raw,context,workspace) {"function":"""+json.dumps(PRIVATE_CALLER)+"""}
  eja_v2:u64 = const() {"value":0}
  eja_v3:bool = compare.eq(eja_v1,eja_v2)
  branch eja_v3 admit(context,workspace,eja_v1) forward(eja_v1)
block admit(c:mutbuf,w:mutbuf,current:u64)
  eja_v4:readbuf = borrow.read(c)
  eja_v5:readbuf = borrow.read(w)
  eja_v6:u64 = call(current,eja_v4,eja_v5) {"function":"""+json.dumps(BOUND_EXPORT)+"""}
  _ = loan.end(eja_v5)
  _ = loan.end(eja_v4)
  eja_v7:u64 = const() {"value":0}
  eja_v8:bool = compare.eq(eja_v6,eja_v7)
  branch eja_v8 success() rollback(c,w,eja_v6)
block rollback(ac:mutbuf,aw:mutbuf,failed:u64)
  eja_v9:u64 = call(ac,aw) {"function":"""+json.dumps(ABORT_EXPORT)+"""}
  eja_v10:u64 = const() {"value":0}
  eja_v11:bool = compare.eq(eja_v9,eja_v10)
  eja_v12:u64 = select(eja_v11,failed,eja_v9)
  ret(eja_v12)
block success()
  eja_v13:u64 = const() {"value":0}
  ret(eja_v13)
block forward(code:u64)
  ret(code)
end
""").encode()

def cfg(source):
    result={}
    for raw_name in re.findall(rb"^fn (\w+)\(",source,re.M):
        name=raw_name.decode();body=function(source,name)
        names=[v.decode() for v in re.findall(rb"^block (\w+)\(",body,re.M)]
        require(names and len(names)==len(set(names)),"Duplicate source block")
        edges={name:[] for name in names};active=None
        for line in body.decode().splitlines():
            if line.startswith("block "):active=line.split()[1].split("(")[0]
            elif line.startswith("  jump "):
                edges[active].append(line.split()[1].split("(")[0])
            elif line.startswith("  branch "):
                edges[active].extend(part.split("(")[0] for part in line.strip().split()[2:])
        entry=re.search(rb" entry\((\w+)\)",body.split(b"\n",1)[0]).group(1).decode()
        seen=set();pending=[entry]
        while pending:
            node=pending.pop()
            require(node in edges,"Missing branch target")
            if node in seen:continue
            seen.add(node);pending.extend(edges[node])
        require(seen==set(names),"Unreachable block in "+name)
        result[name]=len(names)
    return result

def compose():
    for path,digest in PINS.items():
        require(sha((ROOT/path).read_bytes())==digest,"Pinned input changed: "+path)
    caller=(ROOT/CALLER_SOURCE).read_bytes()
    contract=json.loads((ROOT/CALLER_ABI).read_bytes())
    bound=json.loads((ROOT/BOUND_ABI).read_bytes())
    require(contract["exports"]==[ORIGINAL_EXPORT,ORIGINAL_ABORT],"Original caller exports")
    require(contract["machine_argument_words"]==[6,4],"Original caller ABI")
    require(bound["export"]==BOUND_EXPORT and bound["parameters"]==["u64","readbuf","readbuf"]
            and bound["machine_argument_words"]==5 and bound["all_paths_zero_writes"],"Bound gate ABI")
    names=[name.decode() for name in re.findall(rb"^fn (\w+)\(",caller,re.M)]
    require(len(names)==27 and len(set(names))==27,"Complete caller inventory")
    header=caller[:caller.index(b"fn ")]
    exports=("exports("+ORIGINAL_EXPORT+","+ORIGINAL_ABORT+")\n").encode()
    require(header.startswith(("hia-asm.v1 "+PROFILE+" selfhost_elf\n").encode()),"Original profile")
    require(header.count(exports)==1,"Original export header")
    imports=re.findall(rb"^import .+$",header,re.M)
    require(len(imports)==7 and [row for row in imports if b"effects(privilege," in row]==[
        b"import native_disk_init_usercopy(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)"],
        "Original exact privileged import boundary")
    new_header=header.replace(exports,("exports("+EXPORT+","+ABORT_EXPORT+")\n").encode(),1)
    new_header+=(EXTRA_IMPORT+"\n").encode()
    source=new_header+wrapper()+b"".join(renamed(function(caller,name),MAPPING) for name in names)
    inverse={new:old for old,new in MAPPING.items()}
    recovered=header+b"".join(renamed(function(source,MAPPING.get(name,name)),inverse) for name in names)
    require(recovered==caller,"Complete retained caller inverse differs")
    local=set(re.findall(rb"^fn (\w+)\(",source,re.M))
    imported=set(re.findall(rb"^import (\w+)\(",source,re.M))
    calls=set(re.findall(rb'"function":"([^"]+)"',source))
    require(len(local)==28 and len(imported)==8 and calls<=local|imported,"Admission call closure")
    require(set(re.findall(rb"^import .+$",source,re.M))==set(imports)|{EXTRA_IMPORT.encode()},
            "Unexpected admission import")
    body=wrapper()
    require(body.count(b"call(")==3 and body.count(b"borrow.read(")==2 and body.count(b"loan.end(")==2,
            "Admission exact call/loan inventory")
    require(not any(token in source for token in (b"x86.",b"borrow.address",b"atomic")),"Unexpected hardware operation")
    reachability=cfg(source)
    abi=dict(schema="heptakernel.disk-init-exec-joint-path-admit-abi.v1",
        source=str(SOURCE.relative_to(ROOT)),source_bytes=len(source),source_sha256=sha(source),profile=PROFILE,
        exports=[EXPORT,ABORT_EXPORT],parameters=[["readbuf","mutbuf","mutbuf"],["mutbuf","mutbuf"]],
        result="u64",machine_argument_words=[6,4],effects=[["privilege","read","write","trap"],["read","write","trap"]],
        exact_root_bytes=[[RAW_BYTES,CONTEXT_BYTES,WORK_BYTES],[CONTEXT_BYTES,WORK_BYTES]],
        retained_caller=dict(source=CALLER_SOURCE,source_sha256=sha(caller),functions=names,
            complete_source_inverse=True,inverse_sha256=sha(recovered),private_entry=PRIVATE_CALLER,
            exact_function_renames=MAPPING,source_logic_unchanged=True),
        source_pins=PINS,ordinary_import=dict(name=BOUND_EXPORT,parameters=["u64","readbuf","readbuf"],
            result="u64",effects=["read","trap"],machine_argument_words=5,source_sha256=PINS[BOUND_SOURCE]),
        new_privileged_imports=0,original_privileged_import_allowlist_unchanged=True,
        mixed_contract_preserved=True,ordinary_provider_promotion=False,
        ordering=["Actual retained caller first; no preceding payload read, write or borrow.",
            "Any complete nonzero caller return is forwarded without gate or extra cleanup.",
            "After exact current zero, borrow the same full context/workspace read-only and call complete bound gate once.",
            "End both read-only loans before success or original explicit abort.",
            "On nonzero gate result, invoke the exact retained original explicit abort once.",
            "If abort returns zero, return the original full-width gate result; otherwise return the full-width abort result."],
        observation=dict(offset=65536,bytes=64,magic="HKXTC001",format_unchanged=True,
            new_receipt=False,wrapper_writes=False,
            success="Unchanged original caller mask7/status0 remains after read-only complete gate success.",
            cleanup_success="Original explicit abort records mask8/abort0/return0 and revokes packet/binding READY. The wrapper still returns the gate failure.",
            cleanup_failure="Original abort preserves authority and previous observations. A current nonzero wrapper return is never replaced by an older READY or report status.",
            consumption="Only the current complete return of this admission entry can admit this chain; it is not a live exec success or durable authorization."),
        preconditions=["Resident, stable, disjoint raw/context/workspace roots.",
            "Exactly one authoritative workspace lease under continuous exclusive nonreentrant ownership.",
            "No interfering CPU/DMA mutation; copied receipt bytes create no extra authority.",
            "Actual admitted PMM/root provenance remains the installed caller's responsibility."],
        terminal_obligations=["Original joint owner handoff, physical materialization, live topology validation and publication.",
            "TLB sequencing, current-MM consumer updates, old/new resource settlement, allowed context fragments and syscall-frame ownership."],
        shape=dict(functions=28,imports=8,cfg_blocks=reachability,
            expected_complete_graph_objects=24,expected_complete_graph_external_rel32=31,
            expected_complete_graph_public_exports=32),
        source_only=True,compiler_qualified=False,complete_graph_stack="UNQUALIFIED",
        native_subject_executions=0,guest_executions=0,hardware_publications=0,physical_frame_accesses=0,
        runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance="HOLD")
    return source,encoded(abi)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args();source,abi=compose()
    if args.check:
        require(SOURCE.read_bytes()==source and ABI.read_bytes()==abi,"Generated admission bytes differ")
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status="PASS",source_bytes=len(source),source_sha256=sha(source),
        complete_caller_inverse=True,functions=28,imports=8,new_privileged_imports=0,
        native_subject_executions=0,guest_executions=0),sort_keys=True))

if __name__=="__main__":main()
