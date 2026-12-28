#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-data refusal checks for cold/initialized paging observations.

These synthetic complete kernel buffers are not guest executions. Every changed
buffer gets a fresh matching identity before the semantic reader sees it.
"""
from __future__ import annotations
import argparse,copy,json,struct,sys,tempfile
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Paging observation controls require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import run_disk_init_paging_config_runtime_v1 as reader

SYMBOLS=dict(__kernel_start=0x100000,__kernel_end=0x300000,
    system_context=0x200000,paging_request=0x20d000,user_memory_work=0x20d040,
    runtime_state=0x180000,paging_config_request=0x190000,paging_config_request_end=0x190028,
    pml4=0x260000,user_first=0x280000)
PHASES={"positive":11,"missing-second":4,"bad-elf":7,"bad-layout":7,"low-ram":1,"module-overlap":1}
HEADER=[3,0x100000,0x300000,0x260000,0,0,0,0x280000]
REQUEST=[0x20d000,0x260000,0x280000,0x300000,1]

def initial(kind):
    raw=bytearray(0x200000)
    phase=PHASES[kind]
    struct.pack_into("<Q",raw,0x80010,phase)
    struct.pack_into("<5Q",raw,0x90000,*REQUEST)
    if phase!=1:struct.pack_into("<8Q",raw,0x10d000,*HEADER)
    view=dict(schema=reader.provider.SCHEMA,native_linked_object_count=103,
        physical_binding=dict(symbols=dict(SYMBOLS)),
        paging_configuration_binding=dict(phase_required_at_call=2,initial_header_zero=True,
            root_bytes=[64,8,40],full64_refusal_guard=True,
            readonly_request_words=list(REQUEST),expected_initialized_header_words=list(HEADER)))
    return raw,dict(kind=kind),view

def run(output=None):
    source=reader.source_binding()
    events=[]
    def guard(event,args):
        if event in ("subprocess.Popen","os.system","os.posix_spawn","os.posix_spawnp",
                     "os.spawn","os.exec","os.fork","os.forkpty","ctypes.dlopen","ctypes.call_function"):
            events.append(event);raise RuntimeError("data controls refuse subject execution")
    sys.addaudithook(guard)
    destination=Path(output).resolve() if output else None
    if destination:
        assert not destination.exists()
        destination.parent.mkdir(parents=True,exist_ok=True)
        temporary=destination.parent/"temporary";temporary.mkdir(mode=0o700,exist_ok=True)
    else:temporary=None
    positives=[];refusals=[]
    with tempfile.TemporaryDirectory(prefix="paging-reader-model-",dir=temporary) as directory:
        target=Path(directory)/"synthetic-kernel.bin"
        def attempt(name,kind,change=None,record_change=None,expected=True):
            raw,case,view=initial(kind)
            if change:change(raw,case,view)
            target.write_bytes(raw)
            record=dict(address=0x100000,bytes=len(raw),file=reader.identity(target))
            if record_change:record_change(record)
            captured=dict(machine=dict(dumps={"kernel-memory":record}))
            try:
                observed=reader.paging_configuration_observation(case,captured,view)
            except AssertionError as error:
                assert not expected,("positive refused",name,repr(error))
                refusals.append(dict(name=name,kind=kind,result="REFUSED",
                    actual_buffer=reader.identity(target),matching_file_identity_supplied=True,
                    error_type=type(error).__name__))
                return
            assert expected,("corruption accepted",name)
            assert observed["observed_phase"]==PHASES[kind]
            assert observed["canonical_paging_header_observed_after_bound_hia_call"]==(PHASES[kind]!=1)
            assert observed["prepaging_zero_header_refusal"]==(PHASES[kind]==1)
            assert observed["header_bytes_compared"]==64 and observed["readonly_request_bytes_compared"]==40
            positives.append(dict(name=name,kind=kind,result="PASS",observation=observed))
        for kind in PHASES:attempt("phase-"+kind,kind)
        for index in range(8):
            def change(raw,case,view,index=index):raw[0x10d000+8*index]^=1
            attempt("initialized-header-word-"+str(index),"positive",change,expected=False)
        for index in range(5):
            def change(raw,case,view,index=index):raw[0x90000+8*index]^=1
            attempt("readonly-request-word-"+str(index),"positive",change,expected=False)
        for phase in (1,2,8,11+(1<<32)):
            def change(raw,case,view,phase=phase):struct.pack_into("<Q",raw,0x80010,phase)
            attempt("wrong-positive-phase-"+str(phase),"positive",change,expected=False)
        def high_mode(raw,case,view):struct.pack_into("<Q",raw,0x90020,1+(1<<32))
        attempt("readonly-mode-high-word","positive",high_mode,expected=False)
        def cold_nonzero(raw,case,view):raw[0x10d03f]=1
        attempt("cold-header-last-byte","low-ram",cold_nonzero,expected=False)
        def cold_template(raw,case,view):struct.pack_into("<8Q",raw,0x10d000,*HEADER)
        attempt("cold-header-initialized","module-overlap",cold_template,expected=False)
        def lost_header(raw,case,view):raw[0x10d000:0x10d040]=bytes(64)
        attempt("late-refusal-cold-header","missing-second",lost_header,expected=False)
        def claim(raw,case,view):raw[0x10d13f]=1
        attempt("cold-claim-last-byte","low-ram",claim,expected=False)
        def old_count(raw,case,view):view["native_linked_object_count"]=102
        attempt("old-102-inventory","positive",old_count,expected=False)
        def old_schema(raw,case,view):view["schema"]="heptakernel.disk-init-anon-config-runtime-provider.v1"
        attempt("old-provider-schema","positive",old_schema,expected=False)
        def bad_phase_binding(raw,case,view):view["paging_configuration_binding"]["phase_required_at_call"]=3
        attempt("wrong-bound-phase","positive",bad_phase_binding,expected=False)
        def bad_initial(raw,case,view):view["paging_configuration_binding"]["initial_header_zero"]=False
        attempt("wrong-bound-initial-state","positive",bad_initial,expected=False)
        def bad_request(raw,case,view):view["paging_configuration_binding"]["readonly_request_words"][4]=2
        attempt("wrong-bound-request","positive",bad_request,expected=False)
        def bad_header(raw,case,view):view["paging_configuration_binding"]["expected_initialized_header_words"][0]=2
        attempt("wrong-bound-canonical-header","positive",bad_header,expected=False)
        def shifted_header(raw,case,view):view["physical_binding"]["symbols"]["paging_request"]+=1
        attempt("misbound-header-offset","positive",shifted_header,expected=False)
        def shifted_claim(raw,case,view):view["physical_binding"]["symbols"]["user_memory_work"]+=8
        attempt("misbound-claim-offset","positive",shifted_claim,expected=False)
        def bad_end(raw,case,view):view["physical_binding"]["symbols"]["paging_config_request_end"]+=8
        attempt("wrong-readonly-request-size","positive",bad_end,expected=False)
        def truncated(raw,case,view):del raw[-1:]
        attempt("truncated-buffer-consistent-identity","positive",truncated,expected=False)
        def trailing(raw,case,view):raw.extend(b"\0")
        attempt("trailing-buffer-consistent-identity","positive",trailing,expected=False)
        attempt("wrong-snapshot-size","positive",record_change=lambda record:record.update(bytes=0x1fffff),expected=False)
        attempt("wrong-snapshot-start","positive",record_change=lambda record:record.update(address=0x100001),expected=False)
        def unsupported(raw,case,view):case["kind"]="phase2-refusal"
        attempt("unlisted-refusal-kind","positive",unsupported,expected=False)
    assert len(positives)==6 and len(refusals)==36 and not events
    assert reader.source_binding()==source
    report=dict(schema="heptakernel.production-paging-config-runtime-data-controls.v1",status="PASS",
        model_only=True,synthetic_geometry=SYMBOLS,independent_phase_expectations=PHASES,
        independent_canonical_header=HEADER,independent_readonly_request=REQUEST,
        positive_models=positives,refusal_controls=refusals,positive_count=len(positives),
        refusal_count=len(refusals),raw_synthetic_files_retained=False,
        original_guest_dumps_modified=False,production103_image_verified=False,
        source_binding=source,source=reader.identity(Path(__file__)),
        runner=reader.identity(Path(reader.__file__)),process_or_subject_audit_events=events,
        new_guest_executions=0,new_native_subject_calls=0,new_compiler_invocations=0,
        full_linux_acceptance="HOLD")
    if destination:destination.write_text(json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+"\n")
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args();report=run(args.output)
    print(json.dumps({name:report[name] for name in ("schema","status","model_only","positive_count",
        "refusal_count","new_guest_executions","new_native_subject_calls","new_compiler_invocations")},sort_keys=True))

if __name__=="__main__":main()
