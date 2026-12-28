#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit trace-only recovery; does not replace the original full archive gate.
Reconstructed from the original v2 reader's public write/apply_patch calls.
No compiler, native subject, QEMU or shell is invoked.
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
SCHEMA="heptakernel.disk-init-bitmap-anon-trace-recovery.v2"
CONFIG_MAGIC=b"HKCONF01"
PAGE,STATE_BYTES,GUARD=4096,77920,0x9192939495969798
CONTEXT_AT=12288
STAGE_BODY_BYTES=40+2*(STATE_BYTES+6*PAGE+48)
ORIGINAL_BUILD_SHA256="58babf4c146af2481f1b2811a03f2e502382cd03a8ea87781122cee85c080b9c"
FROZEN_V1_READER_SHA256="4554da1e6586ff027396ae1667981eada5cc8fe380aad950ebc6218e9b9d9bce"
retained=None
ORACLE_ROOT=None
OPENED_ORACLE_INPUTS=set()

def observe_oracle_reads(event,arguments):
    if event=="open" and ORACLE_ROOT is not None and isinstance(arguments[0],str):
        path=Path(arguments[0]).resolve()
        if path.is_relative_to(ORACLE_ROOT):OPENED_ORACLE_INPUTS.add(path)

def load_oracle(root):
    global retained,ORACLE_ROOT,require,same,words,get
    ORACLE_ROOT=Path(root).resolve()
    reader=ORACLE_ROOT/"tests/test_disk_init_bitmap_anon_lifecycle_replay_v1.py"
    assert hashlib.sha256(reader.read_bytes()).hexdigest()==FROZEN_V1_READER_SHA256,"frozen v1 reader"
    sys.path[:0]=[str(ORACLE_ROOT/"tests"),str(ORACLE_ROOT/"tools")]
    sys.addaudithook(observe_oracle_reads)
    import test_disk_init_bitmap_anon_lifecycle_replay_v1 as module
    retained=module
    require,same,words,get=module.require,module.same,module.words,module.get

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

def observed_build_inputs(build_path,image_path):
    raw=Path(build_path).read_bytes()
    require(hashlib.sha256(raw).hexdigest()==ORIGINAL_BUILD_SHA256,"original candidate build receipt identity")
    build=retained.strict_json(raw)
    require(build["schema"]=="heptakernel.disk-init-bitmap-anon-guest.v2" and build["status"]=="BUILT","candidate v2 build receipt")
    require(build["guest_executions"]==0 and build["default_runtime_installed"] is False and build["full_linux_acceptance"]=="HOLD","candidate build scope")
    image_raw=retained.identity_bytes(Path(image_path).read_bytes(),build["image"]["image"],"actual guest ELF")
    image=retained.image_elf(image_raw)
    require(image["bits"]==32 and image["kind"]==2,"actual ELF32 guest")
    symbols={name:s["value"] for name,s in image["symbols"].items()}
    require(symbols==build["image"]["proof"]["symbols"],"actual ELF symbols equal original geometry")
    require(image["entry"]==symbols["_start"],"actual ELF entry")
    g=retained.geometry_values(symbols)
    _load_segments(image,image_raw,g);_configuration_request_image(image,g)
    oracles={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if not filename:continue
        path=Path(filename).resolve()
        if path.suffix!=".py" or not path.is_relative_to(ORACLE_ROOT):continue
        name=path.relative_to(ORACLE_ROOT).as_posix()
        require(name in build["source_inputs"],("loaded oracle declared in candidate source manifest",name))
        data=retained.identity_bytes(path.read_bytes(),build["source_inputs"][name],("exact original oracle bytes",name))
        oracles[name]=dict(path=str(path),**retained.fingerprint(data))
    require("tests/test_disk_init_bitmap_anon_lifecycle_replay_v1.py" in oracles,"retained independent oracle inventory")
    return build,g,dict(build_report=dict(path=str(Path(build_path).resolve()),**retained.fingerprint(raw)),
        image=dict(path=str(Path(image_path).resolve()),**retained.fingerprint(image_raw)),oracle_source_inputs=oracles,
        actual_elf_geometry_and_request_verified=True,declared_build_artifacts=len(build["artifacts"]),
        complete_build_artifacts_rechecked=False,original_complete_aggregate_status="UNCONFIRMED",
        original_executor_unavailable=True,native_object_text_rebound_in_this_recovery=False)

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

def verify_observed_oracle_inputs(build):
    checked={}
    for path in sorted(OPENED_ORACLE_INPUTS):
        if not path.is_file():continue
        name=path.relative_to(ORACLE_ROOT).as_posix()
        require(name in build["source_inputs"],("observed oracle input declared in candidate manifest",name))
        raw=retained.identity_bytes(path.read_bytes(),build["source_inputs"][name],("observed original oracle input",name))
        checked[name]=dict(path=str(path),**retained.fingerprint(raw))
    return checked

def trace_only_matrix(build_path,image_path,executions,controls=False):
    with retained.no_execution():
        require(executions,"original execution reports required")
        build,g,identity=observed_build_inputs(build_path,image_path)
        evidence=[execution_inputs(path,build,identity) for path in executions]
        cases=[(row["board"],row["memory_mib"]) for _,rows,_ in evidence for row,_ in rows]
        require(len(cases)==8 and len(set(cases))==8 and set(cases)==retained.MATRIX,"exact v2 pc/q35 x 8/16/32/64 matrix without duplicates")
        require(len({report["output"] for report,_,_ in evidence})==len(evidence),"distinct v2 execution directories")
        machine={k:evidence[0][0][k] for k in ("image","qemu","runner")}
        require(all({k:r[k] for k in machine}==machine for r,_,_ in evidence),"same v2 machine inputs across reports")
        results=[]
        for _,rows,receipt in evidence:
            for row,raw in rows:
                low_memory=row["memory_mib"]==8
                result=validate_trace(decode_trace(raw),g,low_memory)
                result.update(label=row["label"],board=row["board"],memory_mib=row["memory_mib"],
                    original_trace=row["stdout"],original_execution_report_sha256=receipt["sha256"],
                    machine_returncode=row["returncode"],machine_elapsed_seconds=row["elapsed_seconds"],
                    execution_receipts_qualified=True)
                if controls:result["refusal_controls"]=refusal_controls(raw,g,low_memory)
                results.append(result)
                print(json.dumps(dict(label=row["label"],status="SEMANTIC_PASS",records=result["step_records"],
                    controls=result.get("refusal_controls",{}).get("refused",0))),flush=True)
        results.sort(key=lambda row:(row["board"],row["memory_mib"]))
        entries={name:sum(result["entry_records"][name] for result in results) for name in results[0]["entry_records"]}
        require(entries["anonymous_config"]==6 and entries["anonymous_syscall"]==36 and sum(entries.values())==70,"complete observed v2 entry accounting")
        observed_inputs=verify_observed_oracle_inputs(build)
        own_raw=Path(__file__).read_bytes()
        return dict(schema=SCHEMA+".matrix",status="PASS",scope="trace-only semantic recovery",
            original_complete_aggregate_status="UNCONFIRMED",complete_build_artifacts_rechecked=False,
            complete_build_artifact_count=len(build["artifacts"]),full_aggregate_gate_unchanged=True,
            build=identity,machine_inputs=machine,observed_oracle_inputs=observed_inputs,
            recovery_reader=dict(path=str(Path(__file__).resolve()),**retained.fingerprint(own_raw)),
            executions=[receipt for _,_,receipt in evidence],matrix=[[r["board"],r["memory_mib"]] for r in results],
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
            cold_boot_private_scratch_semantically_verified=False,cpl3_syscall_instruction_qualified=False,
            default_runtime_installed=False,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace-only-matrix",action="store_true")
    parser.add_argument("--oracle-root",required=True,type=Path)
    parser.add_argument("--build-report",required=True,type=Path)
    parser.add_argument("--image",required=True,type=Path)
    parser.add_argument("--execution",required=True,action="append",type=Path)
    parser.add_argument("--controls",action="store_true")
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    if not args.trace_only_matrix:
        parser.error("Explicit --trace-only-matrix required; complete archive gate is not replaced")
    if args.output.exists():parser.error("Fresh recovery output required")
    load_oracle(args.oracle_root)
    result=trace_only_matrix(args.build_report,args.image,args.execution,args.controls)
    raw=(json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    args.output.write_bytes(raw)
    print(json.dumps(dict(status=result["status"],scope=result["scope"],
        report=dict(path=str(args.output.resolve()),**retained.fingerprint(raw)),
        qualified_guest_boots=result["qualified_guest_boots"],
        qualified_native_entry_records=result["qualified_native_entry_records"],
        qualified_entry_records=result["qualified_entry_records"],
        observed_full_page_records=result["observed_full_page_records"],
        semantic_refusal_controls=result["semantic_refusal_controls"],
        original_complete_aggregate_status=result["original_complete_aggregate_status"],
        complete_build_artifacts_rechecked=False),sort_keys=True),flush=True)

if __name__=="__main__":main()
