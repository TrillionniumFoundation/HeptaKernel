#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-data controls for cold memory commit records; no guest or subject execution."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory commit data controls require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import disk_init_memory_commit_runtime_observer_v1 as observer
import test_disk_boot_memory as independent_boot
MASK=(1<<64)-1
SYMBOLS=dict(__kernel_start=0x100000,__kernel_end=0x500000,
    boot_request=0x400050,runtime_state=0x400070,boot_work=0x429000,
    boot_stack=0x42d000,boot_top=0x43d000,system_context=0x401000,
    pmm_metadata=0x402000,pmm_work=0x40b000,paging_request=0x40e000,
    user_memory_work=0x40e040,pmm_init_state=0x4c2000,user_memory_claim_state=0x4c2010)
PHASES={"positive":11,"missing-second":4,"bad-elf":7,"bad-layout":7,"low-ram":1,"module-overlap":1}
SCHEMA="heptakernel.production-memory-commit-runtime-data-controls.v1"

def initial(kind):
    symbols=dict(SYMBOLS)
    low=bytearray(1048576)
    extra=bytes(0x5df000-symbols["__kernel_end"])
    flags=64+(8 if kind=="module-overlap" else 0)
    struct.pack_into("<I",low,0x1000,flags)
    struct.pack_into("<II",low,0x1000+44,24,0x2000)
    struct.pack_into("<IQQI",low,0x2000,20,0,0x800000 if kind=="low-ram" else 0x4000000,1)
    modules=[]
    if kind=="module-overlap":
        struct.pack_into("<II",low,0x1000+20,1,0x3000)
        struct.pack_into("<4I",low,0x3000,0x5df000,0x5e0000,0,0)
        modules=[(0x5df000,0x5e0000)]
    request=struct.pack("<4Q",0x2badb002,0x1000,symbols["__kernel_start"],symbols["__kernel_end"])
    work=bytearray(request+bytes(16384-32))
    status,receipt,canonical=independent_boot.reference(bytes(low),extra,bytes(work))
    wanted=((-12)&MASK if kind=="low-ram" else (-16)&MASK if kind=="module-overlap" else 0)
    assert status==wanted
    admitted=status==0
    if admitted:
        work[32:160]=receipt
        work[3800:3800+len(canonical)]=canonical
        reservations=struct.pack("<2Q",0,1048576)+b"".join(struct.pack("<2Q",a,b-a) for a,b in modules)
        work[10016:10016+len(reservations)]=reservations
        work[11088:11120]=request
    kernel=bytearray(symbols["__kernel_end"]-symbols["__kernel_start"])
    def put(name,data):
        at=symbols[name]-symbols["__kernel_start"]
        assert 0<=at and at+len(data)<=len(kernel)
        kernel[at:at+len(data)]=data
    put("boot_request",request)
    put("boot_work",work)
    diagnostics=[0]*32
    diagnostics[0]=int.from_bytes(b"HDKINIT1","little")
    diagnostics[1]=1;diagnostics[2]=PHASES[kind]
    diagnostics[3]={"missing-second":(-2)&MASK,"bad-elf":2,"bad-layout":(-8)&MASK}.get(kind,status)
    diagnostics[16]=1;diagnostics[17]=status;diagnostics[29]=symbols["boot_top"]
    put("runtime_state",struct.pack("<32Q",*diagnostics))
    put("pmm_init_state",struct.pack("<2Q",int(admitted),0))
    put("user_memory_claim_state",struct.pack("<2Q",int(admitted),0))
    if admitted:
        loader=observer.pmm_observer.parse_handoff(bytes(low),extra,request,bytes(work),True)
        _,claimed=observer.pmm_observer.expected_user_memory(loader,symbols)
        put("user_memory_work",claimed["work"])
    bound=dict(schema=observer.BINDING_SCHEMA,status="BOUND",
        native_export="native_disk_init_memory_commit",root_bytes=[1048576,None,184240],
        startup_phase_offset=48,phase_pointer="runtime_state+16",phase_at_image_load=0,
        published_phase_on_success=2,phase2_publication_owned_by_hia=True,
        assembly_phase2_store_bytes=0,initial_complete_startup_bytes=184240)
    for name in ("complete_u64_zero_success_required","no_additional_writes_on_nonzero",
            "publication_before_wrapper_return","full64_refusal_guard",
            "actual_pt_load_bytes_checked","actual_linked_pointer_identity_bound",
            "all_four_active_stacks_excluded","complete_cold_call_chain_bound"):
        bound[name]=True
    view=dict(schema=observer.PROVIDER_SCHEMA,native_linked_object_count=104,
        physical_binding=dict(symbols=symbols),memory_commit_binding=bound)
    case=dict(kind=kind,name="synthetic-"+kind)
    return dict(kernel=kernel,low=low,extra=bytearray(extra),case=case,view=view)

def run(output):
    output=Path(output).resolve()
    assert not output.exists()
    blocked=[]
    def deny(event,args):
        if event in {"subprocess.Popen","ctypes.dlopen","ctypes.dlsym","ctypes.call_function",
                "os.system","os.posix_spawn","os.posix_spawnp","os.fork","os.forkpty",
                "os.spawn","os.exec","socket.__new__","socket.connect","socket.bind","socket.getaddrinfo"} or event.startswith(("os.spawn","os.exec")):
            blocked.append(event)
            raise RuntimeError("memory data controls refuse process/subject/network execution")
    sys.addaudithook(deny)
    source=observer.source_binding()
    source_files=[Path(__file__).resolve(),Path(observer.__file__).resolve(),
        Path(observer.previous103.__file__).resolve(),Path(observer.pmm_observer.__file__).resolve(),
        Path(independent_boot.__file__).resolve()]
    before=[observer._identity(p) for p in source_files]
    positives=[];refusals=[]
    with tempfile.TemporaryDirectory(prefix="memory-commit-data-") as directory:
        folder=Path(directory)
        def attempt(label,kind,change=None,record_change=None,expected=True):
            data=initial(kind)
            if change:change(data)
            symbols=data["view"]["physical_binding"]["symbols"]
            dumps={}
            for name,key,address in (("kernel-memory","kernel",SYMBOLS["__kernel_start"]),
                    ("low-memory","low",0),("extra-metadata","extra",SYMBOLS["__kernel_end"])):
                path=folder/(key+".bin");path.write_bytes(data[key])
                dumps[name]=dict(address=address,bytes=len(data[key]),file=observer._identity(path))
            result=dict(status="PASS",case=copy.deepcopy(data["case"]),machine=dict(dumps=dumps))
            if record_change:record_change(result)
            try:
                observed=observer.memory_commit_observation(data["case"],result,data["view"])
            except AssertionError as error:
                assert not expected,("valid synthetic data refused",label,repr(error))
                refusals.append(dict(label=label,kind=kind,status="REFUSED",
                    kernel=dumps["kernel-memory"]["file"],fresh_matching_data_identities=True,
                    error=repr(error)))
                return
            assert expected,("corruption accepted",label)
            assert observed["observed_phase"]==PHASES[kind]
            assert observed["memory_commit_success_inferred_from_bound_call_and_actual_state"]==(PHASES[kind]!=1)
            assert observed["precommit_phase1_refusal"]==(PHASES[kind]==1)
            assert observed["memory_commit_calls_directly_traced"] is False
            assert observed["phase2_directly_observed"] is False
            assert observed["full_startup_state_independently_compared"] is False
            positives.append(dict(label=label,kind=kind,status="PASS",observation=observed))
        for kind in PHASES:attempt("valid-"+kind,kind)
        def word(name,offset,value):
            def change(data):
                at=SYMBOLS[name]+offset-SYMBOLS["__kernel_start"]
                struct.pack_into("<Q",data["kernel"],at,value)
            return change
        def flip(name,offset):
            def change(data):
                data["kernel"][SYMBOLS[name]+offset-SYMBOLS["__kernel_start"]]^=1
            return change
        for value in (1,2,7,11+(1<<32)):
            attempt("positive-phase-"+str(value),"positive",word("runtime_state",16,value),expected=False)
        for value in (0,2,1+(1<<32)):
            attempt("memory-count-"+str(value),"positive",word("boot_request",160,value),expected=False)
        for value in (1,1<<32):
            attempt("memory-status-"+str(value),"positive",word("boot_request",168,value),expected=False)
        attempt("cold-status-truncated-u32","low-ram",word("boot_request",168,(-12)&0xffffffff),expected=False)
        attempt("cold-status-forged-success","module-overlap",word("boot_request",168,0),expected=False)
        for value in (0,SYMBOLS["boot_top"]+16,SYMBOLS["boot_top"]+(1<<32)):
            attempt("captured-rsp-"+str(value),"positive",word("boot_request",264,value),expected=False)
        attempt("boot-magic-high-word","positive",word("boot_request",0,0x2badb002+(1<<32)),expected=False)
        attempt("boot-image-end-shifted","positive",word("boot_request",24,SYMBOLS["__kernel_end"]+4096),expected=False)
        for offset in (0,32,3800,10016,11088):
            attempt("boot-work-field-"+str(offset),"positive",flip("boot_work",offset),expected=False)
        for offset in (0,255,256,12287):
            attempt("cold-claim-work-byte-"+str(offset),"positive",flip("user_memory_work",offset),expected=False)
        attempt("cold-refusal-claim-tail","low-ram",flip("user_memory_work",12287),expected=False)
        for label,name,offset,value,kind in (
            ("pmm-count-high-word","pmm_init_state",0,1+(1<<32),"positive"),
            ("pmm-status-high-word","pmm_init_state",8,1<<32,"positive"),
            ("claim-count-zero","user_memory_claim_state",0,0,"positive"),
            ("claim-status-high-word","user_memory_claim_state",8,1<<32,"positive"),
            ("cold-pmm-called","pmm_init_state",0,1,"low-ram"),
            ("cold-claim-called","user_memory_claim_state",0,1,"module-overlap")):
            attempt(label,kind,word(name,offset,value),expected=False)
        attempt("old-provider-schema","positive",
            lambda d:d["view"].__setitem__("schema","heptakernel.disk-init-paging-config-runtime-provider.v1"),expected=False)
        attempt("old-inventory-count","positive",
            lambda d:d["view"].__setitem__("native_linked_object_count",103),expected=False)
        for label,key,value in (
            ("wrong-phase-offset","startup_phase_offset",40),
            ("wrong-startup-root","root_bytes",[1048576,None,184232]),
            ("assembly-phase-retained","assembly_phase2_store_bytes",11),
            ("old-memory-export","native_export","native_disk_init_memory_admit"),
            ("missing-full64-guard","full64_refusal_guard",False),
            ("missing-hia-phase-owner","phase2_publication_owned_by_hia",False)):
            attempt(label,"positive",lambda d,key=key,value=value:
                d["view"]["memory_commit_binding"].__setitem__(key,value),expected=False)
        for name in ("runtime_state","boot_stack","boot_work","user_memory_work"):
            attempt("shifted-symbol-"+name,"positive",lambda d,name=name:
                d["view"]["physical_binding"]["symbols"].__setitem__(name,SYMBOLS[name]+8),expected=False)
        for label,dump,key,value in (
            ("kernel-address-shifted","kernel-memory","address",0x100008),
            ("kernel-size-mismatch","kernel-memory","bytes",0x3fffff),
            ("low-address-shifted","low-memory","address",4096),
            ("extra-address-shifted","extra-metadata","address",0x501000)):
            attempt(label,"positive",record_change=lambda r,dump=dump,key=key,value=value:
                r["machine"]["dumps"][dump].__setitem__(key,value),expected=False)
        attempt("firmware-capacity-changed","positive",
            lambda d:struct.pack_into("<Q",d["low"],0x200c,0x800000),expected=False)
        for key in ("kernel","low","extra"):
            attempt("truncated-"+key,"positive",lambda d,key=key:d.__setitem__(key,d[key][:-1]),expected=False)
        attempt("case-relabelled-cold","positive",
            lambda d:d["case"].__setitem__("kind","low-ram"),expected=False)
        attempt("case-result-failed","positive",record_change=lambda r:r.__setitem__("status","FAIL"),expected=False)
        attempt("case-result-mismatch","positive",record_change=lambda r:r["case"].__setitem__("name","other"),expected=False)
    assert len(positives)==6 and len(refusals)==55
    assert not blocked
    assert [observer._identity(p) for p in source_files]==before
    assert observer.source_binding()==source
    result=dict(schema=SCHEMA,status="PASS",source_binding=source,source_files=before,
        synthetic_positive_cases=len(positives),synthetic_refusal_controls=len(refusals),
        positives=positives,refusals=refusals,matching_file_identities_checked=True,
        raw_firmware_and_claim_reference_used=True,full_u64_phase_count_status_checked=True,
        temporary_data_files_removed=True,live_source_files_never_removed_or_renamed=True,
        complete_startup_read_bytes=184240,full_startup_state_independently_compared=False,
        complete_retained_runtime_oracles_required_in_campaign=True,
        complete_retained_runtime_oracles_executed_on_synthetic_buffers=False,
        source_files_unchanged=True,process_and_network_execution_forbidden=True,
        blocked_execution_events=blocked,compiler_invocations=0,native_subject_calls=0,
        guest_executions=0,synthetic_cases_count_as_guest_evidence=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x") as stream:stream.write(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    report=run(args.output)
    print(json.dumps({key:report[key] for key in ("schema","status","synthetic_positive_cases",
        "synthetic_refusal_controls","compiler_invocations","native_subject_calls","guest_executions")},sort_keys=True))
if __name__=="__main__":
    main()
