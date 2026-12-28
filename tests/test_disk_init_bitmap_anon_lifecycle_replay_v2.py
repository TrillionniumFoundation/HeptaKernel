#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-data replay of the native configuration owner and retained lifecycle.

Restored from the original public v2 implementation patches after executor loss.
The complete frozen-build gate remains distinct from trace-only recovery.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Lifecycle replay requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import test_disk_init_bitmap_anon_lifecycle_replay_v1 as retained
SCHEMA="heptakernel.disk-init-bitmap-anon-lifecycle-replay.v2"
CONFIG_MAGIC=b"HKCONF01"
require,same,words,get=retained.require,retained.same,retained.words,retained.get
PAGE,STATE_BYTES,GUARD=retained.PAGE,retained.STATE_BYTES,retained.GUARD
CONTEXT_AT=retained.CONTEXT_AT
STAGE_BODY_BYTES=40+2*(STATE_BYTES+6*PAGE+48)

def decode_trace(raw):
    reader=retained.Reader(raw)
    require(reader.take(8)==b"HKANON02","v2 trace header")
    request=reader.take(32);low_bytes,extra_bytes=reader.words(2)
    require(low_bytes==1048576 and extra_bytes==0x5df000-get(request,24),"v2 physical root extents")
    reader.sparse(low_bytes);reader.sparse(extra_bytes)
    config=None;steps=0
    while True:
        start=reader.at;marker=reader.take(8)
        if marker==b"HKSTEP01":
            reader.take(STAGE_BODY_BYTES);steps+=1
        elif marker==b"HKPAGE01":
            _,_,_,size,_=reader.words(5)
            require(size==PAGE,"v2 complete page record");reader.take(size)
        elif marker==CONFIG_MAGIC:
            require(config is None and steps==2,"single config record between handoff and initialization")
            index,kind,status,phase_before,phase_after=reader.words(5)
            require((index,kind)==(2,10),"configuration native entry descriptor")
            config=dict(index=index,kind=kind,status=status,phase_before=phase_before,phase_after=phase_after)
            offsets=dict(record=start,status=start+24,phase_before=start+32,phase_after=start+40)
            for name,size in (("before_state",STATE_BYTES),("after_state",STATE_BYTES),
                              ("before_tables",6*PAGE),("after_tables",6*PAGE),
                              ("before_guards",48),("after_guards",48),
                              ("before_request",32),("after_request",32),
                              ("before_request_guards",16),("after_request_guards",16)):
                offsets[name]=reader.at;config[name]=reader.take(size)
            config.update(offsets=offsets,end_offset=reader.at)
        elif marker==b"HKDONE01":
            reader.take(8);require(reader.at==len(raw),"v2 trailing bytes");break
        else:raise AssertionError(("unknown v2 record marker",start,marker))
    projected=b"HKANON01"+raw[8:]
    if config is not None:
        start,end=config["offsets"]["record"],config["end_offset"]
        projected=projected[:start]+projected[end:]
    parsed=retained.decode_trace(projected)
    if config is not None:
        delta=config["end_offset"]-config["offsets"]["record"]
        for record in (*parsed["steps"],*parsed["pages"]):
            record["offsets"]={name:at+(delta if at>=config["offsets"]["record"] else 0)
                               for name,at in record["offsets"].items()}
        parsed["footer_offset"]+=delta
    parsed.update(config=config,projected_trace=projected,trace_bytes=len(raw))
    return parsed

def validate_trace(parsed,geometry,low_memory=False):
    with retained.no_execution():
        g=retained.geometry_values(geometry);config=parsed["config"]
        require((config is None)==low_memory,"config executes once only after successful cold handoff")
        if config is not None:
            require((config["index"],config["kind"],config["status"],config["phase_before"],config["phase_after"])==
                    (2,10,0,1,1),"configuration status and readonly phase")
            require(len(parsed["steps"])==10,"complete lifecycle after native configuration")
            handoff,initialization=parsed["steps"][1:3]
            same(config["before_state"],handoff["after_state"],"handoff to configuration full-state continuity")
            same(initialization["before_state"],config["after_state"],"configuration to initialization full-state continuity")
            request=words(g["state"],g["pml4"],g["__kernel_end"],1)
            same(config["before_request"],request,"configuration request bound to final ELF")
            same(config["after_request"],request,"configuration request remains readonly")
            same(config["before_state"][retained.COUNTERS_AT:],words(1,0,1,0),"configuration original cold receipt")
            for begin,end in ((12288,16384),(20480,53248)):
                same(config["before_state"][begin:end],bytes(end-begin),"configuration admitted empty interval")
            expected=bytearray(config["before_state"])
            expected[CONTEXT_AT:CONTEXT_AT+256]=retained.config(g)
            same(config["after_state"],expected,"configuration exact 256-byte write set")
            for name in ("before_guards","after_guards"):
                same(config[name],words(*([GUARD]*6)),("configuration state/phase/stack guards",name))
            for name in ("before_request_guards","after_request_guards"):
                same(config[name],words(GUARD,GUARD),("configuration request guards",name))
            expected_tables=retained.root_tables(g,0)
            for name in ("before_tables","after_tables"):
                retained.table_compare(config[name],expected_tables,("configuration original root tables",name))
            snapshots=(handoff["after_tables"],config["before_tables"],config["after_tables"],initialization["before_tables"])
            for index,(before,after) in enumerate(zip(snapshots,snapshots[1:])):
                retained.table_continuity(before,after,expected_tables,expected_tables,("configuration root-table continuity",index))
        result=retained.validate_trace(parsed,g,low_memory)
        result.update(schema=SCHEMA,legacy_lifecycle_step_records=result["step_records"],
            config_native_entry_records=int(config is not None),config_request_bytes_compared=64 if config else 0,
            configuration_record_semantically_verified=config is not None,
            configuration_full_write_set_verified=config is not None,execution_receipts_qualified=False)
        result["entry_records"]["anonymous_config"]=int(config is not None)
        result["step_records"]+=int(config is not None)
        result["state_transition_bytes"]+=STATE_BYTES*int(config is not None)
        result["complete_root_table_snapshot_bytes"]+=12*PAGE*int(config is not None)
        return result

def _lifecycle_controls(parsed,raw,cases,byte):
    steps=parsed["steps"]
    for name,index,field,delta in (("config-to-init-state",2,"before_state",CONTEXT_AT+32),
        ("repeat-handoff-state",3,"after_state",CONTEXT_AT),("mapped-metadata",4,"after_state",retained.METADATA_AT),
        ("mapped-reply",4,"after_state",CONTEXT_AT+448),("bitmap-private-reply",4,"after_state",CONTEXT_AT+768),
        ("bitmap-private-request",4,"after_state",CONTEXT_AT+800),("next-request",5,"before_state",CONTEXT_AT+400),
        ("active-root-pte",4,"after_tables",4*PAGE+8)):
        byte(name,steps[index]["offsets"][field]+delta)
    active=get(steps[4]["after_state"],CONTEXT_AT+280)
    byte("active-leaf-address",steps[4]["offsets"]["after_state"]+CONTEXT_AT+32768+active*PAGE+1)
    byte("absent-leaf-ad",steps[4]["offsets"]["after_state"]+CONTEXT_AT+32768+active*PAGE+63*8,0x20)
    byte("page-physical-owner",parsed["pages"][0]["offsets"]["physical_address"]+1)
    byte("zero-page-content",parsed["pages"][0]["offsets"]["data"]+PAGE-1)
    kept=next(page for page in parsed["pages"] if page["kind"]==4)
    byte("retained-page-content",kept["offsets"]["data"]+217)
    reused=next(page for page in parsed["pages"] if page["step"]==8 and page["kind"]==0)
    byte("reused-page-not-zero",reused["offsets"]["data"]+131)
    at=parsed["pages"][0]["offsets"]["record"]
    cases.append(("missing-page",raw[:at]+raw[at+48+PAGE:]))

def refusal_controls(raw,geometry,low_memory=False):
    parsed=decode_trace(raw);validate_trace(parsed,geometry,low_memory)
    steps,config=parsed["steps"],parsed["config"]
    cases=[("truncated",raw[:-1]),("trailing",raw+b"x")]
    def byte(label,offset,mask=1):
        changed=bytearray(raw);changed[offset]^=mask;cases.append((label,bytes(changed)))
    byte("header",0)
    byte("cold-status-high-word",steps[0]["offsets"]["status"]+7)
    byte("phase-before",steps[1]["offsets"]["phase_before"])
    byte("phase-after-high-word",steps[1]["offsets"]["phase_after"]+7)
    byte("initial-counters",steps[0]["offsets"]["before_state"]+retained.COUNTERS_AT)
    byte("handoff-allocator",steps[1]["offsets"]["after_state"]+retained.METADATA_AT)
    byte("guard",steps[0]["offsets"]["after_guards"]+40)
    byte("absent-root-pte",steps[0]["offsets"]["after_tables"]+5*PAGE)
    byte("footer-failure",parsed["footer_offset"]+8)
    if config is not None:
        offsets=config["offsets"];start,end=offsets["record"],config["end_offset"]
        cases.extend((("missing-configuration",raw[:start]+raw[end:]),
                      ("duplicate-configuration",raw[:end]+raw[start:end]+raw[end:])))
        handoff_at=steps[1]["offsets"]["record"]
        cases.append(("configuration-before-handoff",raw[:handoff_at]+raw[start:end]+raw[handoff_at:start]+raw[end:]))
        changed=bytearray(raw)
        for field in ("before_request","after_request"):
            at=offsets[field];struct.pack_into("<Q",changed,at,get(changed,at)+PAGE)
        cases.append(("coherent-request-wrong-actual-state",bytes(changed)))
        byte("configuration-kind",start+16)
        for name,field,delta in (("status-high-word","status",7),("phase-before","phase_before",0),
            ("phase-after-high-word","phase_after",7),("before-state","before_state",CONTEXT_AT+255),
            ("header","after_state",CONTEXT_AT+255),("write-before-header","after_state",CONTEXT_AT-1),
            ("write-after-header","after_state",CONTEXT_AT+256),("counters","after_state",retained.COUNTERS_AT),
            ("before-request","before_request",7),("after-request","after_request",31),
            ("before-request-guard","before_request_guards",0),("after-request-guard","after_request_guards",15),
            ("stack-guard","after_guards",47),("root-target","after_tables",1)):
            byte("configuration-"+name,offsets[field]+delta)
        byte("configuration-absent-root-ad",offsets["after_tables"]+5*PAGE,0x20)
        _lifecycle_controls(parsed,raw,cases,byte)
    else:
        g=retained.geometry_values(geometry);last=steps[-1]
        extra=CONFIG_MAGIC+words(2,10,0,1,1)+last["after_state"]*2+last["after_tables"]*2+last["after_guards"]*2
        extra+=words(g["state"],g["pml4"],g["__kernel_end"],1)*2+words(GUARD,GUARD)*2
        at=parsed["footer_offset"]
        cases.append(("unexpected-low-memory-configuration",raw[:at]+extra+raw[at:]))
    refused=[]
    with retained.no_execution():
        for label,changed in cases:
            try:validate_trace(decode_trace(changed),geometry,low_memory)
            except AssertionError as error:refused.append(dict(name=label,reason=str(error)))
            else:raise AssertionError(("changed v2 semantic trace accepted",label))
    return dict(status="PASS",refused=len(refused),controls=refused,compiler_invocations=0,
                subject_calls=0,privileged_calls=0,guest_executions=0)

def _load_segments(parsed,raw,g):
    loads=sorted((s for s in parsed["segments"] if s["type"]==1),key=lambda s:s["address"])
    require(loads and all(s["address"]==s["physical"] and g["__kernel_start"]<=s["address"]<
            s["address"]+s["memory_bytes"]<=g["__kernel_end"] and s["flags"] in (5,6) for s in loads),"v2 actual load geometry")
    require(all(a["address"]+a["memory_bytes"]<=b["address"] for a,b in zip(loads,loads[1:])),"v2 disjoint loads")
    for name,section in parsed["sections"].items():
        if not section["flags"]&2 or not section["size"]:continue
        begin,end=section["address"],section["address"]+section["size"]
        owners=[s for s in loads if s["address"]<=begin and end<=s["address"]+s["memory_bytes"]]
        require(len(owners)==1,("v2 loaded section owner",name));segment=owners[0]
        require(bool(section["flags"]&1)==bool(segment["flags"]&2) and
                (not section["flags"]&4 or segment["flags"]&1),"v2 actual section permissions")
        if section["type"]!=8:
            offset=segment["offset"]+begin-segment["address"]
            require(offset+section["size"]<=segment["offset"]+segment["file_bytes"],"v2 section file extent")
            same(raw[offset:offset+section["size"]],section["data"],("v2 actual load bytes",name))

def _configuration_request_image(parsed,g):
    request=g["config_request"]
    require(g["config_request_guard_before"]==request-8 and g["config_request_guard_after"]==request+32
            and request%8==0,"configuration request ELF geometry")
    require("anon_header_template" not in g,"assembly configuration template removed")
    wanted=words(GUARD,g["state"],g["pml4"],g["__kernel_end"],1,GUARD)
    sections=[s for s in parsed["sections"].values() if s["flags"]&2 and s["type"]!=8 and
              s["address"]<=request-8 and request+40<=s["address"]+s["size"]]
    require(len(sections)==1 and not sections[0]["flags"]&1,"readonly loaded request and guards")
    section=sections[0];at=request-8-section["address"]
    same(section["data"][at:at+48],wanted,"actual ELF request and guard bytes")
    for name,length in (("state",STATE_BYTES),("phase",8),("pml4",6*PAGE),("stack",262144)):
        require(request+40<=g[name] or g[name]+length<=request-8,("request and guards disjoint from root",name))

def _captured_build(path):
    path=Path(path);root=path.parent;raw=path.read_bytes();report=retained.strict_json(raw)
    require(report["schema"]=="heptakernel.disk-init-bitmap-anon-guest.v2" and report["status"]=="BUILT","v2 captured build")
    require(type(report["guest_executions"]) is int and report["guest_executions"]==0,"build execution scope")
    for field in ("default_runtime_installed","privileged_host_execution","provider_doubles","unified_mixed_profile_native_gate","retained_objects_recompiled"):
        require(report[field] is False,("captured v2 build scope",field))
    require(report["full_linux_acceptance"]=="HOLD","v2 Linux scope")
    recorded=retained.PurePosixPath(report["output"])
    require(recorded.is_absolute() and str(recorded)==report["output"],"recorded build directory")
    def artifact(row):
        origin=retained.PurePosixPath(row["path"])
        require(origin.is_relative_to(recorded),"v2 original artifact directory")
        name=origin.relative_to(recorded).as_posix();retained.relative_name(name)
        require(report["artifacts"][name]=={k:row[k] for k in ("path","bytes","sha256")},"v2 recorded artifact identity")
        return retained.identity_bytes(retained.local_file(root,name).read_bytes(),row,name)
    for name,row in report["artifacts"].items():
        require(row["path"]==str(recorded/retained.relative_name(name)),("v2 original artifact path",name));artifact(row)
    actual={p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and p!=path}
    require(actual==set(report["artifacts"]),"exact v2 captured artifact inventory")
    prefixes=set()
    for name,row in report["source_inputs"].items():
        retained.relative_name(name);origin=retained.PurePosixPath(row["path"])
        require(origin.is_absolute() and str(origin).endswith("/"+name),("v2 original source path",name))
        prefixes.add(str(origin)[:-len(name)-1])
        retained.identity_bytes(retained.local_file(root,"inputs/"+name).read_bytes(),row,("v2 frozen source",name))
    require(len(prefixes)==1,"single original source root")
    catalog=retained.strict_json(retained.local_file(root,"inputs/tests/disk_init_bitmap_anon_guest_v2_sources.json").read_bytes())
    require(catalog==sorted(report["source_inputs"]),"v2 frozen source catalog")
    actual_sources={p.relative_to(root/"inputs").as_posix() for p in (root/"inputs").rglob("*") if p.is_file()}
    require(actual_sources==set(report["source_inputs"]),"exact frozen source inventory")
    return report,artifact,dict(build_report=dict(path=str(path.resolve()),**retained.fingerprint(raw)),
        recorded_build_output=report["output"],source_files=len(report["source_inputs"]),artifact_files=len(report["artifacts"]),
        source_snapshot_verified=True,current_checkout_substituted=False)

def _loaded_image_geometry(report,artifact):
    left_raw,right_raw=artifact(report["image"]["linked"]),artifact(report["image"]["image"])
    left,right=retained.image_elf(left_raw),retained.image_elf(right_raw)
    require((left["bits"],right["bits"],left["kind"],right["kind"])==(64,32,2,2),"v2 executable ELF classes")
    allocated=lambda parsed:{name:(s["address"],s["size"],s["type"],s["flags"],s["data"])
        for name,s in parsed["sections"].items() if s["flags"]&2 or name.startswith(".hia.")}
    require(allocated(left)==allocated(right),"v2 converted loaded section equality")
    symbols={name:s["value"] for name,s in left["symbols"].items()}
    require(symbols==report["image"]["proof"]["symbols"],"v2 geometry from actual final ELF")
    g=retained.geometry_values(symbols)
    for parsed,raw in ((left,left_raw),(right,right_raw)):
        require(parsed["entry"]==parsed["symbols"]["_start"]["value"],"v2 actual entry")
        require(all(parsed["symbols"][name]["value"]==value for name,value in symbols.items()),"v2 converted symbols")
        _load_segments(parsed,raw,g)
    return left,right,g

def _retained_lineage(report,artifact):
    raw=artifact(report["preserved_base_report"])
    retained.identity_bytes(raw,report["base_build_report"],"exact retained base report")
    base=retained.strict_json(raw)
    require(base["schema"]=="heptakernel.disk-init-bitmap-anon-guest.v1" and base["status"]=="BUILT","qualified base receipt")
    require(len(base["objects"])==len(report["retained_objects"])==18 and len(report["objects"])==19,"retained and new native object counts")
    require(report["retained_native_object_count"]==18 and report["new_native_object_count"]==1 and
            report["new_subject_compiler_invocations"]==2,"one newly compiled configuration owner")
    for old,link,new in zip(base["objects"],report["retained_objects"],report["objects"][:18],strict=True):
        require(link==dict(original=old,current=new) and old["role"]==new["role"] and
                all(old[key]==new[key] for key in ("bytes","sha256")),"unchanged retained native object")
        artifact(new)
    new=report["objects"][-1];compiled=report["configuration"]["compiled"]
    require(new["role"]=="configuration" and new["path"]==compiled["path"] and
            new["sha256"]==compiled["object_sha256"],"configuration object provenance")
    origins=report["configuration_source_binding"]
    for field,name in (("source","src/disk_init_bitmap_anon_config_v1.hepta"),
                       ("abi","compatibility/disk-init-bitmap-anon-config-v1.json"),
                       ("author","tools/author_disk_init_bitmap_anon_config_v1.py")):
        require(origins[field]==report["source_inputs"][name],("captured configuration source binding",field))
    require(origins["contract"]["source_sha256"]==origins["source"]["sha256"],"configuration contract source digest")
    return dict(original_base_report=report["base_build_report"],preserved_base_report=report["preserved_base_report"],
        retained_native_objects_byte_identical=18,base_source_archive_replayed=False)

def frozen_build(path):
    report,artifact,identity=_captured_build(path)
    left,right,g=_loaded_image_geometry(report,artifact)
    for parsed in (left,right):_configuration_request_image(parsed,g)
    lineage=_retained_lineage(report,artifact)
    roles={"cold/"+n for n in ("compact","new-boot","new-claim","discover","adapter","leaf","boot","mmap","e820","reservation","owner")}
    roles|={"anonymous/"+n for n in ("map","shadow","ownership","coordinator","publish","zero")}
    roles|={"handoff","configuration"}
    require(len(report["objects"])==19 and {row["role"] for row in report["objects"]}==roles,"complete nineteen-object graph")
    bindings=retained.native_text_bindings(left,report["objects"],artifact)
    proof=report["image"]["proof"]
    require(bindings==proof["native"]==retained.native_text_bindings(right,report["objects"],artifact),"complete v2 relocated native bytes")
    require(proof["native_object_count"]==19 and proof["physical_stack_bytes"]==262144 and
            proof["final_guest_stack_qualified"] is True and proof["cpl3_syscall_instruction_qualified"] is False and
            proof["observer_call_sites"]==6 and proof["observer_stack_debt"]==0,"captured v2 machine scope")
    entries={"native_disk_boot_bitmap_memory_start","native_disk_init_bitmap_anon_handoff",
             "native_disk_init_anon_init","native_disk_init_anon_syscall","native_disk_init_bitmap_anon_config"}
    require(set(proof["bounds"])==entries and all(0<b["required_stack_bytes"]<=262144 and
            b["physical_capacity_bytes"]==262144 for b in proof["bounds"].values()),"all five retained stack entries")
    require(proof["configuration_export"]=="native_disk_init_bitmap_anon_config" and
            proof["configuration_request_address"]==g["config_request"] and
            proof["configuration_request_words"]==[g["state"],g["pml4"],g["__kernel_end"],1] and
            proof["configuration_request_bytes"]==32 and proof["configuration_guards_bound"] is True and
            proof["assembly_configuration_copy_removed"] is True and proof["native_configuration_step_recorded"] is True,
            "captured configuration proof bound to final ELF")
    identity.update(final_elf_geometry_verified=True,all_native_text_bytes_rebound=True,native_objects=19,
        configuration_request_and_guards_elf_bound=True,stack_proof_recomputed=False,lineage=lineage,
        image=report["image"]["image"],linked=report["image"]["linked"])
    return report,g,identity

def execution_inputs(path,build,build_identity):
    path=Path(path);root=path.parent;raw=path.read_bytes();report=retained.strict_json(raw)
    require(report["schema"]=="heptakernel.disk-init-bitmap-anon-guest-execution.v2" and report["status"]=="EXECUTED","v2 original execution receipt")
    require(report["build_report_sha256"]==build_identity["build_report"]["sha256"],"exact original v2 build report")
    require({k:report["image"][k] for k in ("bytes","sha256")}==
            {k:build["image"]["image"][k] for k in ("bytes","sha256")},"actual executed v2 image")
    require(report["guest_mode"]=="single BSP CPL0 native entry calls" and
            type(report["actual_cpl3_syscall_instructions"]) is int and report["actual_cpl3_syscall_instructions"]==0,"v2 entry scope")
    require(report["complete_semantic_replay_required"] is True and report["semantic_qualification"] is False and
            report["default_runtime_installed"] is False and report["full_linux_acceptance"]=="HOLD","v2 execution qualification scope")
    recorded=retained.PurePosixPath(report["output"])
    require(recorded.is_absolute() and str(recorded)==report["output"],"original v2 execution directory")
    def locate(row,name):
        require(type(row["path"]) is str and row["path"]==str(recorded/name) and
                retained.PurePosixPath(row["path"]).parent==recorded,("original same-named v2 output",name))
        return retained.identity_bytes(retained.local_file(root,name).read_bytes(),row,name)
    runner=retained.identity_bytes(retained.local_file(root,"runner-source.py").read_bytes(),report["runner"],"captured original runner")
    retained.identity_bytes(runner,build["source_inputs"]["tools/run_disk_init_bitmap_anon_guest_v2.py"],"runner belongs to captured build source")
    for owner in ("runner","image","qemu"):
        require(retained.PurePosixPath(report[owner]["path"]).is_absolute() and
                type(report[owner]["bytes"]) is int and report[owner]["bytes"]>0,"v2 machine input identity")
    version=report["qemu_version"]
    require(version["argv"]==[report["qemu"]["path"],"--version"] and
            type(version["returncode"]) is int and version["returncode"]==0,"v2 QEMU version receipt")
    require(locate(version["stdout"],"qemu-version.stdout").startswith(b"QEMU emulator version ") and
            locate(version["stderr"],"qemu-version.stderr")==b"","v2 QEMU version observation")
    observations=_execution_runs(report,root,locate,recorded)
    identity=dict(path=str(path.resolve()),**retained.fingerprint(raw),recorded_output=report["output"],matrix=report["matrix"],
        runner_source_snapshot=dict(path=str((root/"runner-source.py").resolve()),**retained.fingerprint(runner)),
        original_paths_preserved=True,runner_matches_captured_build_source=True,
        compressed_and_original_trace_identities_verified=True)
    return report,observations,identity

def _execution_runs(report,root,locate,recorded):
    runs=report["runs"]
    require(type(report["guest_boots"]) is int and 1<=len(runs)==report["guest_boots"]<=8,"v2 recorded boot count")
    require(report["matrix"]==[[r["board"],r["memory_mib"]] for r in runs],"v2 recorded matrix order")
    seen=set();observations=[]
    for row in runs:
        board,memory=row["board"],row["memory_mib"]
        require(type(board) is str and type(memory) is int and (board,memory) in retained.MATRIX and
                (board,memory) not in seen,"unique known v2 matrix case")
        seen.add((board,memory));label=f"{board}-{memory}"
        require(row["label"]==label and type(row["returncode"]) is int and row["returncode"]==33,"successful v2 machine exit")
        elapsed=row["elapsed_seconds"]
        require(type(elapsed) in (int,float) and retained.math.isfinite(elapsed) and elapsed>=0,"v2 execution elapsed observation")
        require(retained.strict_json(retained.local_file(root,label+".result.json").read_bytes())==row,"unmodified v2 result receipt")
        command=retained.strict_json(retained.local_file(root,label+".command.json").read_bytes())
        require(command==row["command"] and command["image"]==report["image"] and command["qemu"]==report["qemu"],"v2 per-case machine inputs")
        argv=[report["qemu"]["path"],"-machine",board,"-accel","tcg","-cpu","qemu64","-smp","1","-m",str(memory),
            "-nodefaults","-display","none","-serial","none","-monitor","none","-no-reboot","-kernel",report["image"]["path"],
            "-debugcon","stdio","-global","isa-debugcon.iobase=0xe9","-device","isa-debug-exit,iobase=0xf4,iosize=0x04"]
        require(command["argv"]==argv and type(command["timeout_seconds"]) is int and command["timeout_seconds"]==180,"exact v2 guest invocation")
        require(locate(row["stderr"],label+".stderr")==b"","no v2 guest stderr")
        stdout=row["stdout"]
        require(stdout["path"]==str(recorded/(label+".stdout")) and type(stdout["bytes"]) is int and
                0<stdout["bytes"]<=16*1024*1024,"bounded original v2 trace")
        compressed=locate(row["compressed_stdout"],label+".stdout.gz")
        require(len(compressed)<=16*1024*1024,"bounded compressed v2 observation")
        with retained.gzip.GzipFile(fileobj=retained.io.BytesIO(compressed)) as stream:decoded=stream.read(stdout["bytes"]+1)
        retained.identity_bytes(decoded,stdout,"decompressed original v2 trace")
        if (root/(label+".stdout")).exists():same(locate(stdout,label+".stdout"),decoded,"v2 raw and compressed equality")
        observations.append((row,decoded))
    return observations

def bridge_execution_build(current,current_identity,original_path,executed_image):
    """Bind a new complete build to an unchanged, preserved executed image."""
    original_path=Path(original_path);raw=original_path.read_bytes();original=retained.strict_json(raw)
    require(original["schema"]=="heptakernel.disk-init-bitmap-anon-guest.v2" and original["status"]=="BUILT",
            "original executed-build receipt")
    require(type(original["guest_executions"]) is int and original["guest_executions"]==0,"original build scope")
    for field in ("default_runtime_installed","privileged_host_execution","provider_doubles",
                  "unified_mixed_profile_native_gate","retained_objects_recompiled"):
        require(original[field] is False,("original executed-build scope",field))
    require(original["full_linux_acceptance"]=="HOLD","original Linux scope")
    for key in ("image","linked","observer"):
        require(all(original["image"][key][field]==current["image"][key][field] for field in ("bytes","sha256")),
                ("original/new complete machine artifact identity",key))
    require(original["image"]["proof"]["symbols"]==current["image"]["proof"]["symbols"],"original/new complete ELF geometry")
    require(len(original["objects"])==19 and len(original["image"]["proof"]["native"])==19,"original complete native graph")
    old_objects={row["role"]:row for row in original["objects"]}
    new_objects={row["role"]:row for row in current["objects"]}
    require(len(old_objects)==19 and set(old_objects)==set(new_objects),"exact original/new object roles")
    pairs=[]
    for role,old in old_objects.items():
        new=new_objects[role]
        require(all(old[key]==new[key] for key in ("bytes","sha256")),("original/new full native object",role))
        pairs.append(dict(role=role,original=old,current=new))
    old_bindings={row["role"]:row for row in original["image"]["proof"]["native"]}
    new_bindings={row["role"]:row for row in current["image"]["proof"]["native"]}
    require(set(old_bindings)==set(old_objects)==set(new_bindings),"complete original/new loaded native graph")
    for role,old in old_bindings.items():
        require(old["object"]=={key:old_objects[role][key] for key in ("path","bytes","sha256")},
                ("original object/proof identity",role))
        for key in ("base","text_bytes","text_sha256","exports","relocations"):
            require(old[key]==new_bindings[role][key],("original/new actual loaded native binding",role,key))
    runner_name="tools/run_disk_init_bitmap_anon_guest_v2.py"
    require(all(original["source_inputs"][runner_name][key]==current["source_inputs"][runner_name][key]
                for key in ("bytes","sha256")),"runner source belongs to both complete/new and original builds")
    old_image=retained.identity_bytes(Path(executed_image).read_bytes(),original["image"]["image"],"preserved actual executed ELF")
    current_root=Path(current_identity["build_report"]["path"]).parent
    image_name=retained.PurePosixPath(current["image"]["image"]["path"]).relative_to(retained.PurePosixPath(current["output"])).as_posix()
    new_image=retained.identity_bytes(retained.local_file(current_root,image_name).read_bytes(),current["image"]["image"],"new complete-build ELF")
    same(old_image,new_image,"literal original/new executed ELF bytes")
    original_identity=dict(build_report=dict(path=str(original_path.resolve()),**retained.fingerprint(raw)))
    receipt=dict(mode="explicit new-complete-build to preserved execution-image bridge",
        qualification_build_report=current_identity["build_report"],original_execution_build_report=original_identity["build_report"],
        preserved_executed_image=dict(path=str(Path(executed_image).resolve()),**retained.fingerprint(old_image)),
        executed_image_literal_bytes_equal=True,native_object_identity_pairs=pairs,loaded_native_bindings_identical=19,
        runner_source_identical=True,original_build_artifacts_rechecked=False,old_reports_rewritten=False)
    return original,original_identity,receipt

def replay_executions(build_report,executions,controls=False,executed_build_report=None,executed_image=None):
    with retained.no_execution():
        require(executions,"at least one original v2 execution report")
        build,g,build_identity=frozen_build(build_report)
        require((executed_build_report is None)==(executed_image is None),"explicit executed-build receipt and image pair")
        execution_build,execution_identity,bridge=build,build_identity,None
        if executed_build_report is not None:
            execution_build,execution_identity,bridge=bridge_execution_build(build,build_identity,executed_build_report,executed_image)
        evidence=[execution_inputs(path,execution_build,execution_identity) for path in executions]
        cases=[(row["board"],row["memory_mib"]) for _,rows,_ in evidence for row,_ in rows]
        require(len(cases)==8 and len(set(cases))==8 and set(cases)==retained.MATRIX,"exact v2 pc/q35 x 8/16/32/64 matrix without duplicates")
        require(len({report["output"] for report,_,_ in evidence})==len(evidence),"distinct v2 execution directories")
        machine={k:evidence[0][0][k] for k in ("image","qemu","runner")}
        require(all({k:r[k] for k in machine}==machine for r,_,_ in evidence),"same v2 machine input identity across reports")
        results=[]
        for _,rows,identity in evidence:
            for row,raw in rows:
                low_memory=row["memory_mib"]==8
                result=validate_trace(decode_trace(raw),g,low_memory)
                result.update(label=row["label"],board=row["board"],memory_mib=row["memory_mib"],
                    original_trace=row["stdout"],original_execution_report_sha256=identity["sha256"],
                    machine_returncode=row["returncode"],machine_elapsed_seconds=row["elapsed_seconds"],
                    execution_receipts_qualified=True,configuration_owned_by_native_hia=not low_memory)
                if controls:result["refusal_controls"]=refusal_controls(raw,g,low_memory)
                results.append(result)
        results.sort(key=lambda row:(row["board"],row["memory_mib"]))
        entries={name:sum(result["entry_records"][name] for result in results) for name in results[0]["entry_records"]}
        require(entries["anonymous_config"]==6 and entries["anonymous_syscall"]==36 and sum(entries.values())==70,"complete observed v2 entry accounting")
        replay_sources={str(Path(module.__file__).resolve().relative_to(ROOT)):
            dict(path=str(Path(module.__file__).resolve()),**retained.fingerprint(Path(module.__file__).resolve().read_bytes()))
            for module in tuple(sys.modules.values()) if getattr(module,"__file__",None) and
            Path(module.__file__).suffix==".py" and Path(module.__file__).resolve().is_relative_to(ROOT)}
        return dict(schema=SCHEMA+".matrix",status="PASS",build=build_identity,machine_inputs=machine,execution_build_bridge=bridge,
            replay_source_inputs=replay_sources,replay_source_inventory="loaded repository Python modules in this replay process",
            executions=[identity for _,_,identity in evidence],matrix=[[r["board"],r["memory_mib"]] for r in results],
            qualified_guest_boots=len(results),complete_lifecycle_cases=sum(not r["low_memory"] for r in results),
            low_memory_refusal_cases=sum(r["low_memory"] for r in results),
            qualified_native_entry_records=sum(r["step_records"] for r in results),qualified_entry_records=entries,
            qualified_config_entries=entries["anonymous_config"],qualified_anon_syscall_entries=entries["anonymous_syscall"],
            observed_full_page_records=sum(r["page_records"] for r in results),
            observed_full_page_bytes=sum(r["full_page_bytes"] for r in results),
            predicted_provider_events=sum(r["predicted_provider_events"] for r in results),
            semantic_refusal_controls=sum(r.get("refusal_controls",{}).get("refused",0) for r in results),
            results=results,compiler_invocations=0,subject_calls=0,privileged_calls=0,guest_executions=0,
            retained_execution_credit_only=True,execution_receipts_qualified=True,
            cold_boot_private_scratch_semantically_verified=False,
            cpl3_syscall_instruction_qualified=False,default_runtime_installed=False,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace",type=Path,help="one observation without execution-receipt qualification")
    parser.add_argument("--geometry",type=Path,help="symbol mapping or build report for --trace")
    parser.add_argument("--build-report",type=Path,help="original captured v2 build report and frozen directory")
    parser.add_argument("--execution",type=Path,action="append",help="original execution report; repeat for disjoint campaigns")
    parser.add_argument("--executed-build-report",type=Path,help="explicit preserved execution build receipt for a byte-identical new full build")
    parser.add_argument("--executed-image",type=Path,help="preserved actual executed ELF32; required with --executed-build-report")
    parser.add_argument("--low-memory",action="store_true")
    parser.add_argument("--controls",action="store_true")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.output:require(not args.output.exists(),"fresh v2 replay output")
    if args.build_report or args.execution or args.executed_build_report or args.executed_image:
        if not args.build_report or not args.execution or args.trace or args.geometry or args.low_memory:
            parser.error("--build-report and --execution required together without single-trace options")
        if (args.executed_build_report is None)!=(args.executed_image is None):
            parser.error("--executed-build-report and --executed-image required together")
        result=replay_executions(args.build_report,args.execution,args.controls,args.executed_build_report,args.executed_image)
    else:
        if not args.trace or not args.geometry:parser.error("use --build-report/--execution or --trace/--geometry")
        with retained.no_execution():
            raw=args.trace.read_bytes();geometry=retained.strict_json(args.geometry.read_bytes())
            if "image" in geometry:geometry=geometry["image"]["proof"]["symbols"]
            result=validate_trace(decode_trace(raw),geometry,args.low_memory)
            result["trace_sha256"]=hashlib.sha256(raw).hexdigest()
            if args.controls:result["refusal_controls"]=refusal_controls(raw,geometry,args.low_memory)
    if args.output:args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
