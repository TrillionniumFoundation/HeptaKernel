#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native times values host and independent saved replay.

Repository-relative sources and explicit compiler-report inputs replace session paths.
Prepare executes only source binding and pure-data expectations. Host loads one
exact qualified library; saved never loads it or calls a subject export.
No compiler is permitted in any mode. New reports do not reuse local180/183 status.
"""
from __future__ import annotations
import argparse
import ast
import collections
import ctypes as C  # Standard-library bootstrap, including PyDLL(None), before hook.
import hashlib
import json
import os
from pathlib import Path
import struct
import shutil
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Times host requires assertions")
ROOT=Path(__file__).resolve().parents[1]
NATIVE_REPORT=None
NATIVE_ROOT=None
NATIVE_ORIGINAL=None
EXPORT="native_task_times_snapshot_values"
SHAPES=(48,32)
GUARD=64
SCHEMA="heptakernel.task-times-values-host.v1"
PLAN_SCHEMA="heptakernel.task-times-owned-campaign.v1"
COUNTER_SCHEMA="heptakernel.task-times-fact-prefix.v1"
DISPOSITIONS=("success","refused")
SCRIPT_ORIGINAL=Path(__file__).read_bytes()
SCRIPT_AST=hashlib.sha256(ast.dump(ast.parse(SCRIPT_ORIGINAL),include_attributes=False).encode()).hexdigest()
AUDIT={"mode":None,"subject_library_loads":0,"readonly_decoder_processes":0,"rejected_events":[]}
native=None
oracle=None
freeze=None
freeze_bytes=None

def sha(raw):return hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def write_json(path,value):
    path=Path(path);raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    temporary=path.with_name(path.name+".writing")
    with temporary.open("wb")as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes()==raw

def json_line(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()

def append_line(path,value):
    raw=json_line(value)
    with Path(path).open("ab")as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return sha(raw)

def read_lines(path):
    raw=Path(path).read_bytes()
    assert not raw or raw.endswith(b"\n"),"Incomplete original JSONL record"
    rows=[]
    for line in raw.splitlines(keepends=True):
        value=json.loads(line)
        assert line==json_line(value),"Noncanonical or changed original record"
        rows.append((value,sha(line)))
    return rows

def reject_event(event,args):
    """No compilation; an unbound bootstrap permits no process or library load."""
    if event=="ctypes.dlopen":
        expected=freeze.get("shared_library")
        permitted=(type(expected)is dict and AUDIT["mode"]=="host"
            and AUDIT["subject_library_loads"]==0 and args and args[0]==expected["path"])
        if permitted:
            assert identity(args[0])==expected
            AUDIT["subject_library_loads"]+=1
            return
    elif event=="subprocess.Popen":
        executable,argv,_,_=args
        expected=freeze.get("objdump")
        permitted=(type(expected)is dict and AUDIT["mode"]in ("host","saved")
            and type(argv)in (list,tuple)and len(argv)==13 and str(executable)==expected["path"]
            and list(argv[:12])==[expected["path"],"-D","-z","-w","-b","binary",
                "-m","i386:x86-64","-M","intel","--insn-width=16",
                "--adjust-vma="+str(freeze["native_text_address"])])
        if permitted:
            path=Path(argv[-1])
            assert path.is_absolute()and path.name=="text.bin"
            assert path.parent.name.startswith("hepta-boot-stack-")
            assert sha(path.read_bytes())==freeze["native_text_sha256"]
            assert identity(expected["path"])==expected
            AUDIT["readonly_decoder_processes"]+=1
            return
    elif not(event in ("os.system","os.fork","os.forkpty","os.posix_spawn","os.posix_spawnp")
             or event.startswith("os.exec")or event.startswith("os.spawn")):
        return
    AUDIT["rejected_events"].append(dict(event=event,args=repr(args)))
    raise RuntimeError("Execution outside this fixed validation mode: "+event)

def bootstrap(mode,native_report=None):
    """Bind the current checkout before project imports; no build is implicit."""
    global native,oracle,freeze,freeze_bytes,NATIVE_REPORT,NATIVE_ROOT,NATIVE_ORIGINAL
    assert AUDIT["mode"]is None and mode in ("prepare","host","saved")
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2]==(3,12)
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert (native_report is None)==(mode=="prepare")
    critical_names=("tests/task_times_values_build_support.py",
        "tests/task_times_values_oracle.py","tests/test_task_times_values.py")
    critical=[identity(ROOT/name)for name in critical_names]
    assert critical[1]["sha256"]=="d336d166a16a54823ba054652db94c06eea7fe63ccf9fe392b15373891117521"
    compiled=None
    if native_report is not None:
        NATIVE_REPORT=Path(native_report).resolve();NATIVE_ROOT=NATIVE_REPORT.parent
        assert NATIVE_REPORT.name=="report.json"
        NATIVE_ORIGINAL=NATIVE_REPORT.read_bytes();compiled=json.loads(NATIVE_ORIGINAL)
        assert compiled["schema"]=="heptakernel.task-times-values-native.v1"
        assert compiled["status"]=="COMPILED"and compiled["output"]==str(NATIVE_ROOT)
        rows=compiled["source_inputs"];assert type(rows)is dict and rows
        for name,row in rows.items():
            relative=Path(name)
            assert not relative.is_absolute()and ".."not in relative.parts and relative.as_posix()==name
            path=ROOT/relative
            assert not path.is_symlink()and path.resolve().is_relative_to(ROOT)
            assert identity(path)==row
            assert path.read_bytes()==(NATIVE_ROOT/"inputs"/relative).read_bytes()
        for name,row in zip(critical_names,critical,strict=True):assert rows[name]==row
        assert identity(sys.executable)==compiled["tools"]["python"]
    # The hook is present before any repository module can execute.
    freeze={"shared_library":None,"objdump":None}
    AUDIT["mode"]=mode;sys.addaudithook(reject_event)
    sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
    import task_times_values_build_support as build_module
    import task_times_values_oracle as oracle_module
    native=build_module;oracle=oracle_module
    assert Path(native.__file__).resolve()==ROOT/"tests/task_times_values_build_support.py"
    assert Path(oracle.__file__).resolve()==ROOT/"tests/task_times_values_oracle.py"
    assert native.ROOT==ROOT and native.EXPORTS==(EXPORT,)
    assert oracle.DIVISOR==10000000 and oracle.MASK==(1<<64)-1
    for row in critical:assert identity(row["path"])==row
    binding=native.source_binding()
    rows={str(path.relative_to(ROOT)):identity(path)for path in native.source_paths()}
    freeze=dict(schema="heptakernel.task-times-values-host-inputs.v1",
        host=identity(__file__),host_ast_sha256=SCRIPT_AST,python=identity(sys.executable),
        critical_before_import=critical,source_inputs=rows,source_binding=binding,
        whole_checkout_claimed=False,original_compiler_files=[],
        native_report=None,shared_library=None,objdump=None,
        native_text_address=None,native_text_bytes=None,native_text_sha256=None)
    if compiled is not None:
        assert rows==compiled["source_inputs"]and binding==compiled["binding"]
        assert NATIVE_REPORT.read_bytes()==NATIVE_ORIGINAL
        shared=compiled["shared_library"];assert identity(shared["path"])==shared
        text=native.elf(Path(shared["path"]).read_bytes())["sections"][".text"]
        decoder_path=shutil.which("objdump");assert decoder_path
        decoder=identity(decoder_path)
        assert decoder==compiled["tools"]["objdump"]==compiled["stack"]["decoder"]
        assert decoder==identity(str(Path(decoder_path).resolve()))
        directory=Path(compiled["compilers"]["disjoint"]["path"]).parent
        names=("compiler-seed","compiler","compiler-rebuilt-1","compiler-rebuilt-2",
            "candidate/candidate-seed.hepta","candidate/candidate-self.hepta","report.json")
        compilers=[Path(compiled["compilers"]["core"]["path"])]
        compilers.extend(directory/name for name in names)
        original_files=[dict(identity(path),mode=oct(path.stat().st_mode&0o777))for path in compilers]
        assert len(original_files)==8 and len({row["path"]for row in original_files})==8
        freeze.update(native_report=identity(NATIVE_REPORT),shared_library=shared,objdump=decoder,
            original_compiler_files=original_files,native_text_address=text["address"],
            native_text_bytes=text["size"],native_text_sha256=sha(text["data"]))
    freeze_bytes=(json.dumps(freeze,indent=2,sort_keys=True)+"\n").encode()
    assert not AUDIT["rejected_events"]

def guard(root_id,side):
    return bytes.fromhex(sha(("times183:"+root_id+":"+side).encode()))*2

def envelope(root_id,payload):
    return guard(root_id,"before")+payload+guard(root_id,"after")

def scope():
    return dict(validation_tool_not_production_host=True,real_task_accounting_sampled=False,
        actual_cputime_accounting_calls=0,actual_times_syscall_calls=0,
        times_elapsed_clock_return_implemented=False,compat_32_tms_implemented=False,
        group_and_waited_child_authority_implemented=False,
        user_memory_access=False,protected_pointers_tested=False,fault_behavior_qualified=False,
        syscall_complete=False,full_linux_acceptance="HOLD",additional_object_compiles=0,
        additional_prelink_gate_calls=0,concurrent_access_qualified=False,
        intermediate_store_order_observed=False,provider_control_objects_used=False)

def campaign():
    """Finite native tms64 data inventory from the fixed175 oracle."""
    roots={};state={};calls=[];uses=collections.Counter();M=oracle.MASK;D=oracle.DIVISOR
    def root(label,raw):
        assert type(raw)is bytes and len(raw)in SHAPES
        name=f"r{len(roots):04d}"
        roots[name]=dict(id=name,label=label,bytes=len(raw),initial_hex=raw.hex())
        state[name]=raw;return name
    def call(label,names,*,incoming=None,history=None):
        assert len(names)==len(set(names))==2
        assert tuple(len(state[name])for name in names)==SHAPES
        input_name,output_name=names
        pre_refresh={name:state[name].hex()for name in names}
        if incoming is not None:
            assert type(incoming)is bytes and len(incoming)==48
            state[input_name]=incoming
        before={name:state[name].hex()for name in names}
        code,after=oracle.evaluate(state[input_name],state[output_name])
        state[output_name]=after
        calls.append(dict(index=len(calls),label=label,roots=list(names),history=history,
            refresh_input_hex=None if incoming is None else incoming.hex(),
            pre_refresh=pre_refresh,before=before,after={name:state[name].hex()for name in names},
            expected_return=code,disposition="success"if code==0 else"refused"))
        uses.update(names)
    def poisoned(index):return bytes((0xA7+index*13+j*29)&255 for j in range(32))
    def record(values,**kw):return oracle.record(*values,**kw)
    high_ticks=tuple(((1<<32)+i)*D+i for i in (1,2,3,4))
    maximum_tick_ns=M-M%D
    fixtures=[
        ("zero",record((0,0,0,0))),
        ("field_order_distinct",record((D+3,2*D+4,3*D+5,4*D+6))),
        ("field_order_quotients_above_u32",record(high_ticks)),
        ("tick_boundary_vector",record((D-1,D,D+1,2*D-1))),
        ("exact_ticks",record((0,D,2*D,3*D))),
        ("all_u64_max",record((M,M,M,M))),
        ("unsigned_high_bit_boundary",record(((1<<63)-1,1<<63,(1<<63)+1,M))),
        ("u32_nanosecond_boundary",record(((1<<32)-1,1<<32,(1<<32)+1,0))),
        ("u32_quotient_boundary",record((((1<<32)-1)*D,(1<<32)*D,((1<<32)+1)*D,M))),
        ("maximum_quotient_remainder",record((maximum_tick_ns,M-1,M,maximum_tick_ns-1))),
        ("all_subtick",record((1,D-1,D//2,0))),
        ("supplied_totals_rounded_after_aggregation",record((12000000,18000000,24000000,6000000))),
    ]
    for slot in range(4):
        values=[0]*4;values[slot]=(slot+1)*D+123
        fixtures.append((f"only_field_{slot}",record(values)))
    for slot in range(4):
        values=[0]*4;values[slot]=(1<<63)+slot*D+123
        fixtures.append((f"only_highbit_field_{slot}",record(values)))
    fixtures.append(("little_endian_distinct_bytes",record((0x0102030405060708,0x0807060504030201,
        0x1020304050607080,0x8070605040302010))))
    for rate in (0,99,101,M,(1<<32)+100,(1<<63)+100):
        fixtures.append((f"reject_rate_{rate}",record((D,2*D,3*D,4*D),user_hz=rate)))
    for version in (0,2,M,(1<<32)+1,(1<<63)+1):
        fixtures.append((f"reject_version_{version}",record((D,2*D,3*D,4*D),version=version)))
    for index,(label,incoming)in enumerate(fixtures):
        names=[root(label+":input",incoming),root(label+":output",poisoned(index))]
        call(label,names)
    histories=[
        ("same_output_success_refusal_recovery",[
            ("first_ticks",record((D-1,D,D+1,2*D))),
            ("high_version_refusal",record((M,M,M,M),version=(1<<32)+1)),
            ("maximum_recovery",record((M,M-1,1<<63,0))),
            ("high_rate_refusal",record((0,0,0,0),user_hz=(1<<32)+100)),
            ("zero_replaces_all_fields",record((0,0,0,0))),
            ("zero_rate_refusal",record((M,M,M,M),user_hz=0)),
            ("cross_tick_recovery",record((D,2*D-1,2*D,2*D+1))),
            ("zero_version_refusal",record((0,0,0,0),version=0)),
            ("distinct_large_recovery",record(tuple(reversed(high_ticks)))),
        ]),
        ("supplied_aggregate_and_tick_crossing",[
            ("six_millisecond_totals",record((6000000,)*4)),
            ("twelve_millisecond_totals",record((12000000,)*4)),
            ("rate101_refusal",record((M,)*4,user_hz=101)),
            ("just_below_ticks",record((D-1,2*D-1,3*D-1,4*D-1))),
            ("cross_each_tick",record((D,2*D,3*D,4*D))),
            ("version_max_refusal",record((0,)*4,version=M)),
            ("unsigned_highbit_recovery",record((1<<63,(1<<63)-1,M,0))),
            ("rate_max_refusal",record((0,)*4,user_hz=M)),
            ("small_recovery_replaces_all",record((1,D,0,2*D))),
        ]),
    ]
    for index,(history,steps)in enumerate(histories):
        names=[root(history+":input",steps[0][1]),root(history+":output",poisoned(200+index))]
        for step,(label,incoming)in enumerate(steps):
            call(history+":"+label,names,incoming=incoming if step else None,history=history)
    totals=dict(entries=len(calls),allocations=len(roots),root_uses=sum(uses.values()),
        reused_root_uses=sum(count-1 for count in uses.values()),chained_histories=len(histories),
        history_entries=sum(row["history"]is not None for row in calls),
        continuous_output_reuses=sum(len(steps)-1 for _,steps in histories),
        input_refreshes=sum(row["refresh_input_hex"]is not None for row in calls),
        successes=sum(row["expected_return"]==0 for row in calls),
        refusals=sum(row["expected_return"]==oracle.INVALID for row in calls),
        dispositions={kind:sum(row["disposition"]==kind for row in calls)for kind in DISPOSITIONS},
        journal_records=4*len(calls),entry_source_checks=2*len(calls))
    assert set(uses)==set(roots)and totals["successes"]+totals["refusals"]==len(calls)
    assert all(totals["dispositions"].values())and 40<=len(calls)<=60
    def fields(label):
        row=next(c for c in calls if c["label"]==label)
        return struct.unpack("<4q",bytes.fromhex(row["after"][row["roots"][1]]))
    assert fields("field_order_distinct")==(1,2,3,4)
    assert fields("field_order_quotients_above_u32")==tuple((1<<32)+i for i in (1,2,3,4))
    assert fields("all_u64_max")==(M//D,)*4
    assert fields("supplied_aggregate_and_tick_crossing:six_millisecond_totals")==(0,)*4
    assert fields("supplied_aggregate_and_tick_crossing:twelve_millisecond_totals")==(1,)*4
    return dict(schema=PLAN_SCHEMA,roots=roots,calls=calls,totals=totals,
        final_payloads={name:raw.hex()for name,raw in state.items()},
        expected_values_computed_before_subject_entries=True,oracle=identity(oracle.__file__),
        ordinary_fixed_source_baseline_only=True,input_nanoseconds_are_unsigned=True,
        output_field_encoding="four native little-endian signed64",
        real_group_or_child_aggregation_not_performed=True)

def full_source_basis():
    """Discover the complete current dependency set again; no cached validation."""
    expected=freeze["source_inputs"]
    paths=native.source_paths()
    actual={str(path.relative_to(ROOT)):path for path in paths}
    assert set(actual)==set(expected)
    for name,path in actual.items():
        assert not path.is_symlink()and path.resolve().is_relative_to(ROOT)
        assert identity(path)==expected[name]
    return dict(component_source_count=len(actual),all_original_files_equal=True,
        fresh_complete_dependency_set_checked=True,whole_checkout_claimed=False)

def immutable_phase_inputs():
    assert freeze_bytes==(json.dumps(freeze,indent=2,sort_keys=True)+"\n").encode()
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert identity(sys.executable)==freeze["python"]
    for row in freeze["original_compiler_files"]:
        path=Path(row["path"]);actual=identity(path)
        assert all(actual[k]==row[k]for k in actual)
        assert oct(path.stat().st_mode&0o777)==row["mode"]
    if NATIVE_REPORT is not None:
        assert identity(NATIVE_REPORT)==freeze["native_report"]
        assert NATIVE_REPORT.read_bytes()==NATIVE_ORIGINAL
        assert identity(freeze["shared_library"]["path"])==freeze["shared_library"]
    else:
        assert not freeze["original_compiler_files"]and freeze["native_report"]is None
    return dict(source_root=full_source_basis(),original_compiler_files=len(freeze["original_compiler_files"]),
        original_native_report_bound=NATIVE_REPORT is not None,
        original_native_report_unchanged=True if NATIVE_REPORT is not None else None,
        host_original_unchanged=True)

def source_check(output,inputs):
    """Fresh complete current/saved bytes plus host, builder, and oracle ASTs."""
    output=Path(output)
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert freeze_bytes==(json.dumps(freeze,indent=2,sort_keys=True)+"\n").encode()
    assert(output/"tool/host.py").read_bytes()==SCRIPT_ORIGINAL
    assert(output/"tool/host-freeze.json").read_bytes()==freeze_bytes
    fresh_host_ast=sha(ast.dump(ast.parse(Path(__file__).read_bytes()),include_attributes=False).encode())
    assert fresh_host_ast==SCRIPT_AST==freeze["host_ast_sha256"]
    assert inputs==freeze["source_inputs"]
    current=native.verify_inputs(output,inputs)
    native_copy_equal=None
    if NATIVE_REPORT is not None:
        original=NATIVE_REPORT.read_bytes()
        assert original==NATIVE_ORIGINAL and identity(NATIVE_REPORT)==freeze["native_report"]
        assert original==(output/"native-report.original.json").read_bytes()
        native_result=json.loads(original)
        assert inputs==native_result["source_inputs"]and current==native_result["source_check"]
        for name in inputs:
            assert(NATIVE_ROOT/"inputs"/name).read_bytes()==(output/"inputs"/name).read_bytes()
        assert native.source_binding()==native_result["binding"]
        assert identity(freeze["shared_library"]["path"])==freeze["shared_library"]
        native_copy_equal=True
    return dict(component_sources=current,host_AST=fresh_host_ast,
        host_current_and_saved_equal=True,original_native_saved_inputs_equal=native_copy_equal,
        available_sources=full_source_basis())

def initial_prefix(plan):
    return dict(schema=COUNTER_SCHEMA,planned_entries=plan["totals"]["entries"],
        phase="INITIAL",attempts=0,returns=0,raw_records=0,verified=0,source_checks=0,
        verified_successes=0,verified_refusals=0,
        verified_dispositions=dict.fromkeys(DISPOSITIONS,0),last_entry=None)

def validate_prefix(prefix,plan,*,complete=False):
    assert type(prefix)is dict and set(prefix)==set(initial_prefix(plan))
    assert prefix["schema"]==COUNTER_SCHEMA and prefix["planned_entries"]==plan["totals"]["entries"]
    for name in ("planned_entries","attempts","returns","raw_records","verified","source_checks",
                 "verified_successes","verified_refusals"):
        assert type(prefix[name])is int and prefix[name]>=0
    a,r,w,v=(prefix[name]for name in ("attempts","returns","raw_records","verified"))
    assert 0<=v<=w<=r<=a<=plan["totals"]["entries"] and a-v<=1
    phase=prefix["phase"]
    assert phase in ("INITIAL","ATTEMPT","RETURN","RAW","VERIFIED","DONE")
    if phase=="INITIAL":assert (a,r,w,v,prefix["last_entry"])==(0,0,0,0,None)
    elif phase=="ATTEMPT":assert (a,r,w)==(v+1,v,v)
    elif phase=="RETURN":assert (a,r,w)==(v+1,v+1,v)
    elif phase=="RAW":assert (a,r,w)==(v+1,v+1,v+1)
    else:assert a==r==w==v
    if phase!="INITIAL":assert prefix["last_entry"]==a-1
    assert a+v<=prefix["source_checks"]<=a+v+1
    assert prefix["verified_successes"]==sum(row["expected_return"]==0 for row in plan["calls"][:v])
    assert prefix["verified_refusals"]==v-prefix["verified_successes"]
    assert prefix["verified_dispositions"]=={
        kind:sum(row["disposition"]==kind for row in plan["calls"][:v])for kind in DISPOSITIONS}
    if complete or phase=="DONE":
        assert phase=="DONE" and a==r==w==v==plan["totals"]["entries"]
        assert prefix["source_checks"]==2*v
        assert prefix["verified_successes"]==plan["totals"]["successes"]
        assert prefix["verified_refusals"]==plan["totals"]["refusals"]
        assert prefix["verified_dispositions"]==plan["totals"]["dispositions"]
    return prefix

def next_prefix(prefix,phase,call):
    updated=json.loads(json.dumps(prefix));index=call["index"]
    if phase=="ATTEMPT":
        assert prefix["phase"]in ("INITIAL","VERIFIED")and index==prefix["verified"]
        assert prefix["source_checks"]==prefix["attempts"]+prefix["verified"]+1
        updated["attempts"]+=1
    elif phase=="RETURN":
        assert prefix["phase"]=="ATTEMPT" and prefix["last_entry"]==index
        updated["returns"]+=1
    elif phase=="RAW":
        assert prefix["phase"]=="RETURN" and prefix["last_entry"]==index
        updated["raw_records"]+=1
    elif phase=="VERIFIED":
        assert prefix["phase"]=="RAW" and prefix["last_entry"]==index
        assert prefix["source_checks"]==prefix["attempts"]+prefix["verified"]+1
        updated["verified"]+=1
        updated["verified_successes"if call["expected_return"]==0 else"verified_refusals"]+=1
        updated["verified_dispositions"][call["disposition"]]+=1
    else:raise AssertionError("Unknown fact phase")
    updated.update(phase=phase,last_entry=index)
    return updated

def persisted_prefix(path,plan):
    path=Path(path)
    try:
        if not path.is_file():
            return dict(state="UNKNOWN",counts=None,reason="No original counters")
        raw=path.read_bytes()
        original=dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw))
    except OSError as error:
        return dict(state="UNKNOWN",counts=None,reason=repr(error),
            counter_io_outcome="ORIGINAL_COUNTER_UNREADABLE")
    try:value=validate_prefix(json.loads(raw),plan)
    except (AssertionError,ValueError,TypeError,KeyError)as error:
        return dict(state="INVALID",counts=None,original=original,reason=repr(error))
    return dict(state="LAST_PERSISTED_PREFIX",counts=value,original=original,
        subject_terminal_result="PASS"if value["phase"]=="DONE"else"UNKNOWN")

class Root:
    """Owned ordinary allocation with exact payload and two complete canaries."""
    def __init__(self,row):
        self.id=row["id"];self.length=row["bytes"]
        payload=bytes.fromhex(row["initial_hex"]);assert len(payload)==self.length
        raw=envelope(self.id,payload);self.owner=C.create_string_buffer(raw,len(raw))
        self.base=C.addressof(self.owner);self.address=self.base+GUARD
        self.metadata=dict(id=self.id,bytes=self.length,allocation_address=self.base,
            address=self.address,allocation_bytes=len(raw))
        assert self.address%8==0 and self.full()==raw
    def full(self):return bytes(self.owner)
    def arguments(self):return [self.address,self.length]
    def refresh_input(self,raw):
        assert self.length==48 and type(raw)is bytes and len(raw)==self.length
        C.memmove(self.address,raw,self.length)

def validate_allocations(plan,allocations):
    assert type(allocations)is dict and set(allocations)==set(plan["roots"])
    spans=[]
    for name,row in allocations.items():
        assert set(row)=={"id","bytes","allocation_address","address","allocation_bytes"}
        assert row["id"]==name and row["bytes"]==plan["roots"][name]["bytes"]
        for key in ("bytes","allocation_address","address","allocation_bytes"):
            assert type(row[key])is int and 0<row[key]<(1<<64)
        assert row["address"]==row["allocation_address"]+GUARD and row["address"]%8==0
        assert row["allocation_bytes"]==row["bytes"]+2*GUARD
        end=row["allocation_address"]+row["allocation_bytes"];assert end<(1<<64)
        spans.append((row["allocation_address"],end))
    spans.sort();assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    return dict(allocations=len(spans),all_live_allocations_disjoint=True,
        guard_bytes_each_side=GUARD,exact_logical_lengths=True)

def load_library(native_result):
    path=Path(native_result["shared_library"]["path"]);parsed=native.elf(path.read_bytes())
    section=parsed["sections"][".text"];library=C.CDLL(str(path))
    function=getattr(library,EXPORT)
    function.argtypes=[C.c_void_p,C.c_size_t]*2;function.restype=C.c_uint64
    address=C.cast(function,C.c_void_p).value;assert address
    offset=parsed["symbols"][EXPORT]["value"];base=address-offset
    loaded=dict(library=identity(path),load_base=base,text_address=base+section["address"],
        text_bytes=section["size"],text_sha256=sha(section["data"]),
        function_address=address,export_offset=offset)
    verify_loaded_record(loaded,native_result);check_loaded(loaded,section["data"])
    return library,function,loaded,section["data"]

def check_loaded(loaded,expected):
    assert identity(loaded["library"]["path"])==loaded["library"]
    assert len(expected)==loaded["text_bytes"] and sha(expected)==loaded["text_sha256"]
    assert C.string_at(loaded["text_address"],loaded["text_bytes"])==expected
    return loaded["text_sha256"]

def verify_loaded_record(loaded,native_result):
    parsed=native.elf(Path(native_result["shared_library"]["path"]).read_bytes())
    section=parsed["sections"][".text"];offset=parsed["symbols"][EXPORT]["value"]
    assert loaded["library"]==native_result["shared_library"]==freeze["shared_library"]
    assert type(loaded["load_base"])is int and loaded["load_base"]>0
    assert loaded["text_address"]==loaded["load_base"]+section["address"]
    assert loaded["function_address"]==loaded["load_base"]+offset
    assert loaded["export_offset"]==offset
    assert (loaded["text_bytes"],loaded["text_sha256"])==(section["size"],sha(section["data"]))
    assert native_result["native_text_binding"]["text_sha256"]==loaded["text_sha256"]
    assert native_result["native_text_binding"]["text_bytes"]==loaded["text_bytes"]
    assert (native_result["object_count"],native_result["record_count"],
        native_result["export_count"],native_result["external_relocations"],
        native_result["metadata_bytes"])==(1,1,1,0,352)

def validate_observation(call,observed,allocations,checked,loaded):
    assert set(observed)=={"index","label","roots","history","refresh_input_hex","return_code",
        "source_check_before","loaded_text_sha256_before","function_address","buffers"}
    for field in ("index","label","roots","history","refresh_input_hex"):
        assert observed[field]==call[field]
    assert type(observed["return_code"])is int and observed["return_code"]==call["expected_return"]
    assert observed["source_check_before"]==checked
    assert observed["loaded_text_sha256_before"]==loaded["text_sha256"]
    assert observed["function_address"]==loaded["function_address"]
    assert set(observed["buffers"])==set(call["roots"])
    for name in call["roots"]:
        row=observed["buffers"][name]
        assert set(row)=={"allocation","pre_refresh_hex","before_hex","after_hex"}
        assert row["allocation"]==allocations[name]
        for observed_key,expected_key in (("pre_refresh_hex","pre_refresh"),("before_hex","before"),("after_hex","after")):
            assert row[observed_key]==envelope(name,bytes.fromhex(call[expected_key][name])).hex()
    return True

def verify_records(plan,allocations,observations,journal,prefix,checked,loaded,final_roots):
    """Read-only replay of all two-root observations and continuous output use."""
    validate_allocations(plan,allocations);validate_prefix(prefix,plan,complete=True)
    assert len(observations)==len(plan["calls"])and len(journal)==4*len(observations)
    expected=initial_prefix(plan);histories={};continuous=successes=refusals=refreshes=0
    highbit_input_successes=wide_output_successes=0
    for call,(observed,raw_sha)in zip(plan["calls"],observations,strict=True):
        validate_observation(call,observed,allocations,checked,loaded)
        input_name,output_name=call["roots"]
        incoming=bytes.fromhex(observed["buffers"][input_name]["before_hex"])[GUARD:GUARD+48]
        before=bytes.fromhex(observed["buffers"][output_name]["before_hex"])[GUARD:GUARD+32]
        after=bytes.fromhex(observed["buffers"][output_name]["after_hex"])[GUARD:GUARD+32]
        version,rate,*values=struct.unpack("<6Q",incoming)
        if observed["return_code"]==0:
            successes+=1
            assert (version,rate)==(1,100)
            ticks=struct.unpack("<4q",after)
            assert all(0<=tick<=oracle.MASK//oracle.DIVISOR for tick in ticks)
            assert all(tick*oracle.DIVISOR<=ns<(tick+1)*oracle.DIVISOR
                for ns,tick in zip(values,ticks,strict=True))
            highbit_input_successes+=int(any(ns>=1<<63 for ns in values))
            wide_output_successes+=int(any(tick>=1<<32 for tick in ticks))
        else:
            assert observed["return_code"]==oracle.INVALID
            assert version!=1 or rate!=100
            assert after==before;refusals+=1
        refreshes+=int(call["refresh_input_hex"]is not None)
        if call["history"]is not None:
            old=histories.get(call["history"])
            if old is not None:
                assert old["roots"]==call["roots"]
                assert old["buffers"][output_name]["after_hex"]==observed["buffers"][output_name]["before_hex"]
                assert old["buffers"][output_name]["allocation"]==observed["buffers"][output_name]["allocation"]
                continuous+=1
            histories[call["history"]]=observed
        for offset,phase in enumerate(("ATTEMPT","RETURN","RAW","VERIFIED")):
            if phase in ("ATTEMPT","VERIFIED"):expected["source_checks"]+=1
            expected=next_prefix(expected,phase,call);validate_prefix(expected,plan)
            wanted=dict(entry=call["index"],phase=phase,counters=expected)
            if phase in ("RAW","VERIFIED"):wanted["raw_record_sha256"]=raw_sha
            if phase=="VERIFIED":
                wanted.update(source_check_after=checked,loaded_text_sha256_after=loaded["text_sha256"])
            assert journal[4*call["index"]+offset][0]==wanted
    expected["phase"]="DONE";assert prefix==expected
    assert final_roots=={name:envelope(name,bytes.fromhex(raw)).hex()for name,raw in plan["final_payloads"].items()}
    assert (continuous,successes,refusals,refreshes)==(
        plan["totals"]["continuous_output_reuses"],plan["totals"]["successes"],
        plan["totals"]["refusals"],plan["totals"]["input_refreshes"])
    return dict(status="PASS",observed_entries=len(observations),observed_successes=successes,
        observed_refusals=refusals,continuous_output_reuses=continuous,input_refreshes=refreshes,
        observed_successes_with_highbit_unsigned_input=highbit_input_successes,
        observed_successes_with_output_above_u32=wide_output_successes,
        full_signed64_output_and_quotient_inequalities=True,journal_records=len(journal),
        full_original_buffers_and_canaries=True,full_current_and_saved_inputs=True,
        all_expected_values_recomputed=True)

def output_files(output):
    output=Path(output)
    assert not any(p.is_symlink()for p in output.rglob("*"))
    return {str(p.relative_to(output)):identity(p)for p in sorted(output.rglob("*"))
            if p.is_file()and p!=output/"report.json"}

def prepare(output):
    """Write only source bindings and pure-data expectations into a new directory."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status="PREPARING",output=str(output),subject_entry_calls=0,
        native_library_loaded=False,host_runtime_qualified=False,model_only=True,
        **scope())
    try:
        plan=campaign();basis=immutable_phase_inputs()
        (output/"tool").mkdir()
        (output/"tool/host.py").write_bytes(SCRIPT_ORIGINAL)
        (output/"tool/host-freeze.json").write_bytes(freeze_bytes)
        if NATIVE_REPORT is not None:
            assert NATIVE_REPORT.read_bytes()==NATIVE_ORIGINAL
            (output/"native-report.original.json").write_bytes(NATIVE_ORIGINAL)
        inputs=native.save_inputs(output);assert inputs==freeze["source_inputs"]
        checked=source_check(output,inputs)
        write_json(output/"campaign.json",plan)
        result.update(status="PREPARED",source_inputs=inputs,source_check=checked,
            binding=native.source_binding(),phase_inputs=basis,host=identity(__file__),
            host_freeze=identity(output/"tool/host-freeze.json"),host_ast_sha256=SCRIPT_AST,
            python=identity(sys.executable),campaign=identity(output/"campaign.json"),totals=plan["totals"],
            native_report=identity(NATIVE_REPORT)if NATIVE_REPORT is not None else None,
            native_report_saved=identity(output/"native-report.original.json")if NATIVE_REPORT is not None else None,
            actual_facts=initial_prefix(plan),audit=dict(AUDIT))
        assert not AUDIT["rejected_events"]and AUDIT["subject_library_loads"]==0
        result["all_artifacts"]=output_files(output)
        write_json(output/"report.json",result)
        return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc(),audit=dict(AUDIT))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Source preparation failure report save failed: "+repr(save_error))
        raise

def run(output):
    assert AUDIT["mode"]=="host"and NATIVE_REPORT is not None
    result=prepare(output);output=Path(result["output"])
    plan=json.loads((output/"campaign.json").read_bytes());facts=initial_prefix(plan)
    result.update(status="STARTED",subject_entry_calls=None,model_only=False)
    write_json(output/"report.json",result)
    try:
        native_result=native.verify(json.loads(NATIVE_REPORT.read_bytes()))
        assert identity(NATIVE_REPORT)==freeze["native_report"]
        library,function,loaded,text=load_library(native_result)
        result.update(native_library_loaded=True,loaded=loaded)
        roots={name:Root(row)for name,row in plan["roots"].items()}
        allocations={name:root.metadata for name,root in roots.items()}
        result["ownership"]=validate_allocations(plan,allocations)
        write_json(output/"allocations.json",allocations)
        write_json(output/"counters.json",facts)
        (output/"observations.jsonl").write_bytes(b"");(output/"journal.jsonl").write_bytes(b"")
        def persist(phase,call,**extra):
            nonlocal facts
            updated=next_prefix(facts,phase,call);validate_prefix(updated,plan)
            row=dict(entry=call["index"],phase=phase,counters=updated,**extra)
            # Returned/raw/verified facts advance in memory before journal I/O.
            # ATTEMPT must be durably recorded before crossing the call boundary.
            if phase!="ATTEMPT":facts=updated
            append_line(output/"journal.jsonl",row)
            write_json(output/"counters.json",updated)
            if phase=="ATTEMPT":facts=updated
        for call in plan["calls"]:
            names=call["roots"]
            pre_refresh={name:roots[name].full().hex()for name in names}
            assert pre_refresh=={name:envelope(name,bytes.fromhex(call["pre_refresh"][name])).hex()for name in names}
            if call["refresh_input_hex"]is not None:
                roots[names[0]].refresh_input(bytes.fromhex(call["refresh_input_hex"]))
            before_check=source_check(output,result["source_inputs"])
            assert before_check==result["source_check"]
            before_text=check_loaded(loaded,text);facts["source_checks"]+=1
            before={name:roots[name].full().hex()for name in names}
            assert before=={name:envelope(name,bytes.fromhex(call["before"][name])).hex()for name in names}
            arguments=[value for name in names for value in roots[name].arguments()]
            persist("ATTEMPT",call)
            code=function(*arguments)
            persist("RETURN",call)
            observed={key:call[key]for key in ("index","label","roots","history","refresh_input_hex")}
            observed.update(return_code=code,buffers={
                name:dict(allocation=allocations[name],pre_refresh_hex=pre_refresh[name],
                    before_hex=before[name],after_hex=roots[name].full().hex())for name in names},
                source_check_before=before_check,loaded_text_sha256_before=before_text,
                function_address=loaded["function_address"])
            # No output assertion before the complete original record is fsynced.
            raw_sha=append_line(output/"observations.jsonl",observed)
            persist("RAW",call,raw_record_sha256=raw_sha)
            validate_observation(call,observed,allocations,result["source_check"],loaded)
            after_check=source_check(output,result["source_inputs"])
            assert after_check==result["source_check"]
            after_text=check_loaded(loaded,text);facts["source_checks"]+=1
            persist("VERIFIED",call,raw_record_sha256=raw_sha,
                    source_check_after=after_check,loaded_text_sha256_after=after_text)
        final_roots={name:root.full().hex()for name,root in roots.items()}
        write_json(output/"final-roots.json",final_roots)
        complete=dict(facts,phase="DONE");validate_prefix(complete,plan,complete=True)
        verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
            read_lines(output/"journal.jsonl"),complete,result["source_check"],loaded,final_roots)
        native.verify(native_result)
        assert source_check(output,result["source_inputs"])==result["source_check"]
        check_loaded(loaded,text)
        assert immutable_phase_inputs()==result["phase_inputs"]
        assert len(roots)==len(plan["roots"]) and library is not None
        assert AUDIT["subject_library_loads"]==1 and not AUDIT["rejected_events"]
        facts=complete;write_json(output/"counters.json",complete)
        result.update(status="PASS",subject_entry_calls=facts["returns"],
            host_runtime_qualified=True,verification=verified,actual_facts=facts,
            last_persisted_prefix=persisted_prefix(output/"counters.json",plan),
            all_roots_retained_to_final_readback=True,audit=dict(AUDIT),
            all_artifacts=output_files(output))
        assert result["subject_entry_calls"]==verified["observed_entries"]==facts["verified"]
        write_json(output/"report.json",result)
        return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc(),
            subject_entry_calls=None,host_runtime_qualified=False,actual_facts=facts,
            last_persisted_prefix=persisted_prefix(output/"counters.json",plan),audit=dict(AUDIT))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Failure report save failed: "+repr(save_error))
        raise

def verify_saved(report_path):
    """Read original bytes and recompute; audit mode forbids all library loads."""
    assert AUDIT["mode"]=="saved" and AUDIT["subject_library_loads"]==0
    report_path=Path(report_path).resolve();original_report=report_path.read_bytes()
    report_identity=identity(report_path);result=json.loads(original_report)
    assert result["schema"]==SCHEMA and result["status"]=="PASS"and result["model_only"]is False
    output=Path(result["output"]);assert report_path==output/"report.json"
    assert result["host"]==identity(__file__) and result["host_freeze"]==identity(output/"tool/host-freeze.json")
    assert result["host_ast_sha256"]==SCRIPT_AST and result["python"]==identity(sys.executable)
    assert result["phase_inputs"]==immutable_phase_inputs()
    assert result["source_check"]==source_check(output,result["source_inputs"])
    assert result["campaign"]==identity(output/"campaign.json")
    plan=json.loads((output/"campaign.json").read_bytes())
    assert plan==campaign() and result["totals"]==plan["totals"]
    assert result["all_artifacts"]==output_files(output)
    assert result["native_report"]==identity(NATIVE_REPORT)==freeze["native_report"]
    assert result["native_report_saved"]==identity(output/"native-report.original.json")
    assert NATIVE_REPORT.read_bytes()==(output/"native-report.original.json").read_bytes()
    native_result=native.verify(json.loads(NATIVE_REPORT.read_bytes()))
    assert result["binding"]==native_result["binding"]
    verify_loaded_record(result["loaded"],native_result)
    allocations=json.loads((output/"allocations.json").read_bytes())
    assert result["ownership"]==validate_allocations(plan,allocations)
    facts=json.loads((output/"counters.json").read_bytes())
    verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
        read_lines(output/"journal.jsonl"),facts,result["source_check"],result["loaded"],
        json.loads((output/"final-roots.json").read_bytes()))
    assert result["verification"]==verified and result["actual_facts"]==facts
    assert result["last_persisted_prefix"]==persisted_prefix(output/"counters.json",plan)
    assert result["subject_entry_calls"]==verified["observed_entries"]==facts["returns"]==facts["verified"]
    assert result["native_library_loaded"]is result["host_runtime_qualified"]is result["all_roots_retained_to_final_readback"]is True
    assert result["audit"]["mode"]=="host" and result["audit"]["subject_library_loads"]==1
    assert not result["audit"]["rejected_events"]
    for key,value in scope().items():assert result[key]==value
    native.verify(native_result)
    assert source_check(output,result["source_inputs"])==result["source_check"]
    assert immutable_phase_inputs()==result["phase_inputs"]
    assert result["all_artifacts"]==output_files(output)
    assert report_path.read_bytes()==original_report and identity(report_path)==report_identity
    assert AUDIT["subject_library_loads"]==0 and not AUDIT["rejected_events"]
    return dict(status="SAVED_VERIFIED",saved_phase_subject_entries=0,
        saved_phase_subject_library_loads=0,original_host_report=report_identity,
        original_host_actual_entries=facts["returns"],original_actual_facts=facts,
        verification=verified,audit=dict(AUDIT),additional_object_compiles=0,
        actual_cputime_accounting_calls=0,syscall_complete=False,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-only",action="store_true")
    parser.add_argument("--native-report",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.prepare_only:
        assert args.output is not None and args.native_report is None and args.verify_only is None
        bootstrap("prepare");result=prepare(args.output)
        result=dict(status=result["status"],model_only=True,host_runtime_qualified=False,
            subject_entry_calls=0,actual_facts=result["actual_facts"],source_check=result["source_check"],
            planned_inventory=result["totals"],compiler_executions=0,
            original_prepared_report=identity(Path(args.output)/"report.json"),full_linux_acceptance="HOLD")
    elif args.verify_only:
        assert args.output is None and args.native_report is None
        preliminary=json.loads(args.verify_only.read_bytes())
        assert preliminary["schema"]==SCHEMA and preliminary["status"]=="PASS"
        bootstrap("saved",Path(preliminary["native_report"]["path"]))
        result=verify_saved(args.verify_only)
    else:
        assert args.output is not None and args.native_report is not None
        bootstrap("host",args.native_report);result=run(args.output)
        result=dict(status=result["status"],subject_entry_calls=result["subject_entry_calls"],
            actual_facts=result["actual_facts"],verification=result["verification"],
            original_host_report=identity(Path(args.output)/"report.json"),
            additional_object_compiles=0,actual_cputime_accounting_calls=0,syscall_complete=False)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
