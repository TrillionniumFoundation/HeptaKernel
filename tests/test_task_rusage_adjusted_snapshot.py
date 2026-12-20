#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned ordinary-buffer observations for the isolated adjusted resource snapshot graph.

prepare() is pure Python. run() is an explicit native campaign. verify_saved()
rechecks full original bytes without loading or calling the subject library.
"""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import json
import os
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Adjusted resource snapshot qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import task_rusage_adjusted_snapshot_build_support as native
import task_rusage_adjusted_snapshot_oracle as oracle

SCHEMA="heptakernel.task-rusage-adjusted-snapshot-host.v1"
PLAN_SCHEMA="heptakernel.task-rusage-adjusted-snapshot-campaign.v1"
COUNTER_SCHEMA="heptakernel.task-rusage-adjusted-snapshot-counter-prefix.v1"
OPS=("snapshot",)
SHAPES={"snapshot":(40,96,536)}
EXPORT_BY_OP={"snapshot":native.EXPORT}
GUARD=64
SEED=0x158100
sha=native.sha
identity=native.identity
write_json=native.write_json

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
        assert line==json_line(value),"Noncanonical or altered original JSONL"
        rows.append((value,sha(line)))
    return rows

def guard(root_id,side):
    return bytes.fromhex(sha(("rusage-adjusted:"+root_id+":"+side).encode()))*2

def envelope(root_id,payload):
    return guard(root_id,"before")+payload+guard(root_id,"after")

def scope():
    return dict(real_task_accounting_sampled=False,actual_getrusage_calls=0,
                actual_wait4_calls=0,user_memory_access=False,protected_pointers_tested=False,
                fault_behavior_qualified=False,syscall_complete=False,full_linux_acceptance="HOLD")

def campaign():
    """Independent full-work expectations, including preserved public prefixes."""
    rng=random.Random(SEED);roots={};state={};calls=[];uses=collections.Counter()
    def root(label,raw):
        assert type(raw)is bytes and 0<=len(raw)<=537
        name=f"r{len(roots):04d}";roots[name]=dict(id=name,label=label,bytes=len(raw),initial_hex=raw.hex())
        state[name]=raw;return name
    def call(label,current,sample,work):
        names=[current,sample,work];assert len(set(names))==3
        before={name:state[name].hex()for name in names}
        code,new_work,disposition=oracle.evaluate(state[current],state[sample],state[work]);state[work]=new_work
        assert state[current].hex()==before[current]and state[sample].hex()==before[sample]
        calls.append(dict(index=len(calls),label=label,operation="snapshot",inputs=[current,sample],output=work,
            expected_return=code,disposition=disposition,before=before,after={name:state[name].hex()for name in names}))
        uses.update(names)
    def isolated(label,current,sample,work=None):
        if work is None:work=oracle.initial_work(seed=(0xA5+len(calls))&255)
        call(label,root(label+":current",current),root(label+":sample",sample),root(label+":work",work))
    M=oracle.MASK;cpu=oracle.cpu;usage=oracle.usage;cur=cpu.current
    base=usage.make_sample(utime_ns=M,stime_ns=M-1,maxrss_pages=17,minflt=3,majflt=5,
        read_bytes=513,write_bytes=1025,nvcsw=7,nivcsw=11)
    isolated("all-fields-and-poisoned-sample-cpu",cur(3,7,10000000000),base)
    for page in (10,12,16,63):
        for enabled in (0,1):
            isolated(f"resource:page{page}:io{enabled}",cur(1,1,2000),usage.make_sample(page=page,enabled=enabled,
                maxrss_pages=M,minflt=M,majflt=M,read_bytes=M,write_bytes=M,nvcsw=M,nivcsw=M))
    for value in (0,1,999,1000,999999999,1000000000,(1<<63)-1,1<<63,M-1000,M):
        isolated("precise-signed-time:"+str(value),cur(value,M-value,0,native=True),base,oracle.initial_work(M,M))
    for label,current,work in (
        ("stale-ratio-wrap-ignored",cur(M,M,99),oracle.initial_work(80,20)),
        ("zero-ticks",cur(0,0,100),oracle.initial_work()),
        ("user-clamp",cur(1,99,120),oracle.initial_work(90,10)),
        ("system-clamp",cur(99,1,120),oracle.initial_work(10,90)),
        ("wide-product",cur(1,(1<<63)-1,M),oracle.initial_work()),
        ("maximum-ratio",cur(1,M-1,M),oracle.initial_work()),
        ("previous-total-refusal",cur(1,1,M),oracle.initial_work(M,1)),
        ("active-ratio-refusal",cur(M,1,M),oracle.initial_work())):
        isolated(label,current,base,work)
    for value in (0,2,(1<<32)+1,M):
        isolated("current-version:"+str(value),cur(1,1,100,version=value),base)
        isolated("previous-version:"+str(value),cur(1,1,100),base,oracle.initial_work(previous_version=value))
    for value in (2,1<<32,(1<<32)+1,M):
        isolated("accounting-mode:"+str(value),struct.pack("<5Q",1,value,1,1,100),base)
    for field,values in (("version",(0,2,(1<<32)+1,M)),("page",(0,9,64,1<<32,M)),("enabled",(2,1<<32,(1<<32)+1,M))):
        for value in values:
            isolated(f"sample-refusal:{field}:{value}",cur(3,7,100),usage.make_sample(**{field:value}),oracle.initial_work(1,1))
    isolated("cpu-refusal-before-invalid-sample",cur(1,1,100,version=0),usage.make_sample(version=0))
    for which,sizes in (("current",(0,1,39,41)),("sample",(0,1,95,97)),("work",(0,1,535,537))):
        for size in sizes:
            args=[cur(1,1,100),base,oracle.initial_work()];args[{"current":0,"sample":1,"work":2}[which]]=bytes([0xC3])*size
            isolated(f"shape:{which}:{size}",*args)
    fields=("utime_ns","stime_ns","maxrss_pages","minflt","majflt","read_bytes","write_bytes","nvcsw","nivcsw")
    for index in range(48):
        total=rng.randrange(2,M+1);system=rng.randrange(1,total)
        current=cur(total-system,system,rng.randrange(1,M+1),native=index%5==0)
        sample=usage.make_sample(page=rng.choice((10,12,16,63)),enabled=index%2,
                                **{field:rng.getrandbits(64)for field in fields})
        isolated(f"random-composed:{index}",current,sample)
    histories=8;history_steps=12
    for sequence in range(histories):
        work=root(f"history:{sequence}:work",oracle.initial_work(seed=sequence))
        sample=root(f"history:{sequence}:sample",base)
        refused_sample=root(f"history:{sequence}:invalid-sample",usage.make_sample(enabled=2))
        runtime=0
        for step in range(history_steps):
            runtime+=rng.randrange(1,1<<40);total=rng.randrange(2,M+1);system=rng.randrange(1,total)
            current_bytes=cur(total-system,system,0 if step==8 else runtime,native=step==10)
            if step==3:current_bytes=cur(M,1,M)
            current=root(f"history:{sequence}:current:{step}",current_bytes)
            call(f"history:{sequence}:step:{step}",current,refused_sample if step==6 else sample,work)
    disposition=collections.Counter(row["disposition"]for row in calls)
    totals=dict(entries=len(calls),by_operation={"snapshot":len(calls)},allocations=len(roots),root_uses=sum(uses.values()),
        reused_root_uses=sum(n-1 for n in uses.values()),successes=sum(row["expected_return"]==0 for row in calls),
        refusals=sum(row["expected_return"]==oracle.INVALID for row in calls),by_disposition=dict(sorted(disposition.items())),
        random_composed_cases=48,chained_histories=histories,history_transitions=histories*history_steps,
        journal_records=4*len(calls),entry_source_checks=2*len(calls))
    assert set(uses)==set(roots)and totals["successes"]+totals["refusals"]==totals["entries"]
    assert set(disposition)=={"success","shape_refused","cpu_refused","normalize_refused"}
    explicit=calls[0];public=bytes.fromhex(explicit["after"][explicit["output"]])[:144]
    assert struct.unpack("<18Q",public)==(3,0,7,0,68,0,0,0,3,5,0,1,2,0,0,0,7,11)
    return dict(schema=PLAN_SCHEMA,seed=SEED,roots=roots,calls=calls,totals=totals,
                final_payloads={name:raw.hex()for name,raw in state.items()})

def initial_prefix(plan):
    return dict(schema=COUNTER_SCHEMA,planned_entries=plan["totals"]["entries"],status="RUNNING",phase="INITIAL",
                attempts=0,returns=0,raw_records=0,verified=0,entry_source_checks=0,last_entry=None,
                attempts_by_operation=dict.fromkeys(OPS,0),verified_by_operation=dict.fromkeys(OPS,0))

def next_prefix(prefix,phase,call):
    result=json.loads(json.dumps(prefix));index=call["index"];op=call["operation"]
    assert result["status"]=="RUNNING"
    if phase=="ATTEMPT":
        assert result["phase"]in ("INITIAL","VERIFIED")and index==result["verified"]
        result["attempts"]+=1;result["attempts_by_operation"][op]+=1;result["entry_source_checks"]+=1
    elif phase=="RETURN":
        assert result["phase"]=="ATTEMPT"and result["last_entry"]==index;result["returns"]+=1
    elif phase=="RAW":
        assert result["phase"]=="RETURN"and result["last_entry"]==index;result["raw_records"]+=1
    elif phase=="VERIFIED":
        assert result["phase"]=="RAW"and result["last_entry"]==index
        result["verified"]+=1;result["verified_by_operation"][op]+=1;result["entry_source_checks"]+=1
    else:raise AssertionError("Unknown persistence phase")
    result.update(phase=phase,last_entry=index);return result

def validate_prefix(prefix,plan,*,require_complete=False):
    """Validate a last persisted prefix; absent counters are never implicit zero."""
    assert type(prefix)is dict and set(prefix)==set(initial_prefix(plan))
    assert prefix["schema"]==COUNTER_SCHEMA
    for name in ("planned_entries","attempts","returns","raw_records","verified","entry_source_checks"):
        assert type(prefix[name])is int and prefix[name]>=0
    assert prefix["planned_entries"]==plan["totals"]["entries"]
    a,r,w,v=(prefix[name]for name in ("attempts","returns","raw_records","verified"))
    assert 0<=v<=w<=r<=a<=plan["totals"]["entries"]and a-v<=1
    phase=prefix["phase"];assert phase in ("INITIAL","ATTEMPT","RETURN","RAW","VERIFIED","DONE")
    if phase=="INITIAL":assert (a,r,w,v,prefix["entry_source_checks"],prefix["last_entry"])==(0,0,0,0,0,None)
    elif phase=="ATTEMPT":assert (a,r,w)==(v+1,v,v)
    elif phase=="RETURN":assert (a,r,w)==(v+1,v+1,v)
    elif phase=="RAW":assert (a,r,w)==(v+1,v+1,v+1)
    else:assert a==r==w==v and (v>0 or phase=="DONE")
    if phase!="INITIAL":assert type(prefix["last_entry"])is int and prefix["last_entry"]==a-1
    assert prefix["entry_source_checks"]==2*v+(1 if a>v else 0)
    for field,count in (("attempts_by_operation",a),("verified_by_operation",v)):
        rows=prefix[field];assert type(rows)is dict and set(rows)==set(OPS)
        assert all(type(value)is int and value>=0 for value in rows.values())
        assert rows=={op:sum(row["operation"]==op for row in plan["calls"][:count])for op in OPS}
    assert prefix["status"]==("PASS"if phase=="DONE"else"RUNNING")
    if phase=="DONE"or require_complete:
        assert phase=="DONE"and a==plan["totals"]["entries"]
        assert prefix["verified_by_operation"]==plan["totals"]["by_operation"]
    return prefix

def persisted_prefix(path,plan):
    path=Path(path)
    if not path.is_file():return dict(state="UNKNOWN",reason="No counters original exists",counts=None)
    raw=path.read_bytes()
    try:prefix=validate_prefix(json.loads(raw),plan)
    except (AssertionError,ValueError,TypeError,KeyError)as error:
        return dict(state="INVALID",original=identity(path),reason=repr(error),counts=None)
    return dict(state="LAST_PERSISTED_PREFIX",original=identity(path),counts=prefix,
                terminal_subject_outcome="PASS"if prefix["phase"]=="DONE"else"UNKNOWN")

def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    plan=campaign();binding=native.source_binding();inputs=native.save_inputs(output)
    write_json(output/"campaign.json",plan)
    result=dict(schema=SCHEMA,status="PREPARED",output=str(output),binding=binding,
                source_inputs=inputs,source_check=native.verify_inputs(output,inputs),
                python=identity(Path(sys.executable)),campaign=identity(output/"campaign.json"),
                totals=plan["totals"],subject_entry_calls=0,native_compilation_performed=False,
                native_library_loaded=False,host_runtime_qualified=False,**scope())
    write_json(output/"report.json",result);return result

class Root:
    """Only live ordinary allocations; exact logical sizes and disjoint ranges."""
    def __init__(self,row):
        self.id=row["id"];self.length=row["bytes"]
        initial=bytes.fromhex(row["initial_hex"]);assert len(initial)==self.length
        raw=envelope(self.id,initial);self.owner=C.create_string_buffer(raw,len(raw))
        self.allocation_address=C.addressof(self.owner);self.address=self.allocation_address+GUARD
        self.metadata=dict(id=self.id,bytes=self.length,allocation_address=self.allocation_address,
                           address=self.address,allocation_bytes=len(raw))
        assert self.address%8==0 and self.full()==raw
    def full(self):return bytes(self.owner)
    def arguments(self):return [self.address,self.length]

def validate_allocations(plan,allocations):
    assert type(allocations)is dict and set(allocations)==set(plan["roots"])
    spans=[]
    for name,row in allocations.items():
        assert set(row)=={"id","bytes","allocation_address","address","allocation_bytes"}
        assert row["id"]==name and row["bytes"]==plan["roots"][name]["bytes"]
        assert type(row["bytes"])is int and 0<=row["bytes"]<(1<<64)
        for key in ("allocation_address","address","allocation_bytes"):
            assert type(row[key])is int and 0<row[key]<(1<<64)
        assert row["address"]==row["allocation_address"]+GUARD and row["address"]%8==0
        assert row["allocation_bytes"]==row["bytes"]+2*GUARD
        end=row["allocation_address"]+row["allocation_bytes"];assert end<(1<<64)
        spans.append((row["allocation_address"],end))
    spans.sort();assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    return dict(allocations=len(spans),all_live_allocations_disjoint=True,
                guard_bytes_each_side=GUARD,exact_logical_lengths=True)

def load_library(path):
    path=Path(path).resolve();original=identity(path);parsed=native.elf(path.read_bytes())
    section=parsed["sections"][".text"];library=C.CDLL(str(path));functions={};base=None;addresses={}
    for op in OPS:
        name=EXPORT_BY_OP[op];function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_size_t]*len(SHAPES[op]);function.restype=C.c_uint64
        address=C.cast(function,C.c_void_p).value;assert address
        offset=parsed["symbols"][name]["value"];candidate=address-offset
        if base is None:base=candidate
        assert candidate==base;addresses[op]=address;functions[op]=function
    loaded=dict(library=original,load_base=base,text_address=base+section["address"],
                text_bytes=section["size"],text_sha256=sha(section["data"]),function_addresses=addresses,
                export_offsets={op:parsed["symbols"][EXPORT_BY_OP[op]]["value"]for op in OPS})
    check_loaded(loaded,section["data"])
    return library,functions,loaded,section["data"]

def check_loaded(loaded,expected_text):
    assert identity(loaded["library"]["path"])==loaded["library"]
    assert len(expected_text)==loaded["text_bytes"]and sha(expected_text)==loaded["text_sha256"]
    assert C.string_at(loaded["text_address"],loaded["text_bytes"])==expected_text
    return loaded["text_sha256"]

def verify_loaded_record(loaded,native_result):
    path=Path(native_result["shared_library"]["path"]);parsed=native.elf(path.read_bytes());section=parsed["sections"][".text"]
    assert loaded["library"]==native_result["shared_library"]
    assert type(loaded["load_base"])is int and loaded["load_base"]>0
    assert loaded["text_address"]==loaded["load_base"]+section["address"]
    assert (loaded["text_bytes"],loaded["text_sha256"])==(section["size"],sha(section["data"]))
    assert set(loaded["function_addresses"])==set(loaded["export_offsets"])==set(OPS)
    for op in OPS:
        offset=parsed["symbols"][EXPORT_BY_OP[op]]["value"]
        assert loaded["export_offsets"][op]==offset
        assert loaded["function_addresses"][op]==loaded["load_base"]+offset

def validate_observation(call,observed,allocations,source_check,loaded):
    assert set(observed)=={"index","label","operation","inputs","output","return_code","roots",
                           "source_check_before","loaded_text_sha256_before","function_address"}
    for key in ("index","label","operation","inputs","output"):assert observed[key]==call[key]
    assert type(observed["return_code"])is int and observed["return_code"]==call["expected_return"]
    assert observed["source_check_before"]==source_check
    assert observed["loaded_text_sha256_before"]==loaded["text_sha256"]
    assert observed["function_address"]==loaded["function_addresses"][call["operation"]]
    names=[*call["inputs"],call["output"]];assert set(observed["roots"])==set(names)
    for name in names:
        row=observed["roots"][name];assert set(row)=={"allocation","before_hex","after_hex"}
        assert row["allocation"]==allocations[name]
        assert row["before_hex"]==envelope(name,bytes.fromhex(call["before"][name])).hex()
        assert row["after_hex"]==envelope(name,bytes.fromhex(call["after"][name])).hex()
    return True

def verify_records(plan,allocations,observations,journal,prefix,source_check,loaded,final_roots):
    """Complete saved-observation audit; all operations here are plain data."""
    validate_allocations(plan,allocations);validate_prefix(prefix,plan,require_complete=True)
    assert len(observations)==plan["totals"]["entries"]and len(journal)==plan["totals"]["journal_records"]
    expected_prefix=initial_prefix(plan)
    for call,(observed,raw_sha)in zip(plan["calls"],observations,strict=True):
        validate_observation(call,observed,allocations,source_check,loaded)
        for offset,phase in enumerate(("ATTEMPT","RETURN","RAW","VERIFIED")):
            row,_=journal[4*call["index"]+offset];expected_prefix=next_prefix(expected_prefix,phase,call)
            wanted=dict(entry=call["index"],operation=call["operation"],phase=phase,counters=expected_prefix)
            if phase in ("RAW","VERIFIED"):wanted["raw_record_sha256"]=raw_sha
            if phase=="VERIFIED":wanted.update(source_check_after=source_check,loaded_text_sha256_after=loaded["text_sha256"])
            assert row==wanted
    expected_prefix.update(status="PASS",phase="DONE");assert prefix==expected_prefix
    assert final_roots=={name:envelope(name,bytes.fromhex(raw)).hex()for name,raw in plan["final_payloads"].items()}
    return dict(status="PASS",**plan["totals"],full_current_and_saved_inputs=True,
                four_phase_journal_equal=True,full_original_observations=True,ordinary_disjoint_roots=True)

def output_files(output):
    output=Path(output)
    return {str(path.relative_to(output)):identity(path)for path in sorted(output.rglob("*"))
            if path.is_file()and path!=output/"report.json"}

def run(output,native_report):
    result=prepare(output);output=Path(result["output"]);plan=json.loads((output/"campaign.json").read_bytes())
    result.update(status="STARTED",subject_entry_calls=None);write_json(output/"report.json",result)
    try:
        report_path=Path(native_report).resolve();original=report_path.read_bytes();native_result=json.loads(original)
        native.verify(native_result)
        assert report_path.read_bytes()==original
        (output/"native-report.original.json").write_bytes(original)
        result.update(native_report=identity(report_path),native_report_saved=identity(output/"native-report.original.json"))
        library,functions,loaded,text=load_library(native_result["shared_library"]["path"])
        result.update(native_library_loaded=True,loaded=loaded)
        roots={name:Root(row)for name,row in plan["roots"].items()};allocations={name:root.metadata for name,root in roots.items()}
        result["ownership"]=validate_allocations(plan,allocations);write_json(output/"allocations.json",allocations)
        prefix=initial_prefix(plan);write_json(output/"counters.json",prefix)
        (output/"observations.jsonl").write_bytes(b"");(output/"journal.jsonl").write_bytes(b"")
        def persist(phase,call,**extra):
            nonlocal prefix
            updated=next_prefix(prefix,phase,call);validate_prefix(updated,plan)
            row=dict(entry=call["index"],operation=call["operation"],phase=phase,counters=updated,**extra)
            append_line(output/"journal.jsonl",row);write_json(output/"counters.json",updated);prefix=updated
        for call in plan["calls"]:
            before_check=native.verify_inputs(output,result["source_inputs"]);assert before_check==result["source_check"]
            before_text=check_loaded(loaded,text);names=[*call["inputs"],call["output"]]
            before={name:roots[name].full().hex()for name in names}
            assert before=={name:envelope(name,bytes.fromhex(call["before"][name])).hex()for name in names}
            arguments=[value for name in names for value in roots[name].arguments()]
            persist("ATTEMPT",call)
            code=functions[call["operation"]](*arguments)
            persist("RETURN",call)
            observed=dict(index=call["index"],label=call["label"],operation=call["operation"],
                inputs=call["inputs"],output=call["output"],return_code=code,
                roots={name:dict(allocation=allocations[name],before_hex=before[name],after_hex=roots[name].full().hex())for name in names},
                source_check_before=before_check,loaded_text_sha256_before=before_text,
                function_address=loaded["function_addresses"][call["operation"]])
            raw_sha=append_line(output/"observations.jsonl",observed);persist("RAW",call,raw_record_sha256=raw_sha)
            validate_observation(call,observed,allocations,result["source_check"],loaded)
            after_check=native.verify_inputs(output,result["source_inputs"]);assert after_check==result["source_check"]
            after_text=check_loaded(loaded,text)
            persist("VERIFIED",call,raw_record_sha256=raw_sha,source_check_after=after_check,loaded_text_sha256_after=after_text)
        final_roots={name:root.full().hex()for name,root in roots.items()};write_json(output/"final-roots.json",final_roots)
        completed=dict(prefix,status="PASS",phase="DONE");validate_prefix(completed,plan,require_complete=True)
        verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
                                read_lines(output/"journal.jsonl"),completed,result["source_check"],loaded,final_roots)
        native.verify(native_result);assert report_path.read_bytes()==original
        assert native.verify_inputs(output,result["source_inputs"])==result["source_check"]
        check_loaded(loaded,text)
        # Every Root owner and the CDLL remain live through these final readbacks.
        assert len(roots)==plan["totals"]["allocations"]and library is not None
        write_json(output/"counters.json",completed)
        result.update(status="PASS",subject_entry_calls=plan["totals"]["entries"],host_runtime_qualified=True,
                      verification=verified,last_persisted_prefix=persisted_prefix(output/"counters.json",plan),
                      all_roots_retained_to_final_readback=True,all_artifacts=output_files(output))
        write_json(output/"report.json",result);return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),host_runtime_qualified=False,subject_entry_calls=None,
                      last_persisted_prefix=persisted_prefix(output/"counters.json",plan))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Failure report save failed: "+repr(save_error))
        raise

def verify_saved(report_path):
    report_path=Path(report_path).resolve();report_identity=identity(report_path);original_report=report_path.read_bytes()
    result=json.loads(original_report);assert result["schema"]==SCHEMA and result["status"]=="PASS"
    output=Path(result["output"]);assert report_path==output/"report.json"
    assert result["binding"]==native.source_binding()and result["python"]==identity(Path(sys.executable))
    assert result["source_check"]==native.verify_inputs(output,result["source_inputs"])
    assert result["campaign"]==identity(output/"campaign.json")
    plan=json.loads((output/"campaign.json").read_bytes());assert plan==campaign()and result["totals"]==plan["totals"]
    assert result["all_artifacts"]==output_files(output)
    assert result["native_report_saved"]==identity(output/"native-report.original.json")
    for field in ("native_report","native_report_saved"):assert result[field]==identity(result[field]["path"])
    original=Path(result["native_report"]["path"]).read_bytes()
    assert original==Path(result["native_report_saved"]["path"]).read_bytes()
    native_result=native.verify(json.loads(original))
    assert Path(result["native_report"]["path"]).read_bytes()==original
    verify_loaded_record(result["loaded"],native_result)
    allocations=json.loads((output/"allocations.json").read_bytes())
    assert result["ownership"]==validate_allocations(plan,allocations)
    verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
        read_lines(output/"journal.jsonl"),json.loads((output/"counters.json").read_bytes()),
        result["source_check"],result["loaded"],json.loads((output/"final-roots.json").read_bytes()))
    assert result["verification"]==verified
    assert result["last_persisted_prefix"]==persisted_prefix(output/"counters.json",plan)
    assert result["subject_entry_calls"]==plan["totals"]["entries"]
    assert result["host_runtime_qualified"]is result["native_library_loaded"]is result["all_roots_retained_to_final_readback"]is True
    assert result["native_compilation_performed"]is False
    for key,value in scope().items():assert result[key]==value
    assert report_path.read_bytes()==original_report and identity(report_path)==report_identity
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path);parser.add_argument("--native-report",type=Path)
    parser.add_argument("--prepare-only",action="store_true");parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.output is None and args.native_report is None and not args.prepare_only
        result=verify_saved(args.verify_only)
    elif args.prepare_only:
        assert args.output and args.native_report is None
        result=prepare(args.output)
    else:
        assert args.output and args.native_report
        result=run(args.output,args.native_report)
    print(json.dumps(dict(status=result["status"],subject_entry_calls=result["subject_entry_calls"],
                          mode="saved-readback"if args.verify_only else("prepared-data"if args.prepare_only else"native-host"),
                          new_subject_entry_calls=0 if args.verify_only or args.prepare_only else result["subject_entry_calls"],
                          planned=result["totals"],host_runtime_qualified=result["host_runtime_qualified"],
                          syscall_complete=False),sort_keys=True))
if __name__=="__main__":main()

