#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and replay the complete native HIA wait4-options v2 reap graph."""
from __future__ import annotations
import argparse, ctypes as C, json, os, signal, sys, time
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import task_accounting_reap_v2_build_support as native
import task_accounting_reap_v2_oracle as oracle
SCHEMA="heptakernel.task-accounting-reap-host.v2"
sha,identity,write_json=native.sha,native.identity,native.write_json

class RootBuffer:
    def __init__(self,name,payload):
        self.front=oracle.pattern(name+"/front",64);self.back=oracle.pattern(name+"/back",64)
        self.size=len(payload);raw=self.front+payload+self.back
        self.buffer=C.create_string_buffer(raw,len(raw));self.pointer=C.addressof(self.buffer)+64
    def envelope(self):return C.string_at(self.pointer-64,self.size+128)
    def payload(self):
        raw=self.envelope()
        assert raw[:64]==self.front and raw[-64:]==self.back
        return raw[64:-64]

def load_library(built):
    path=Path(built["shared_library"]["path"]);assert identity(path)==built["shared_library"]
    parsed=native.elf(path.read_bytes());library=C.CDLL(str(path));function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_size_t]*3;function.restype=C.c_uint64
    address=C.cast(function,C.c_void_p).value;base=address-parsed["symbols"][native.EXPORT]["value"]
    text=parsed["sections"][".text"]
    assert C.string_at(base+text["address"],text["size"])==text["data"]
    exports={name:C.cast(getattr(library,name),C.c_void_p).value for name in native.EXPORTS}
    assert exports=={name:base+parsed["symbols"][name]["value"] for name in native.EXPORTS}
    record=dict(library=built["shared_library"],load_base=base,entry_address=address,
        complete_loaded_text_bytes=text["size"],complete_loaded_text_sha256=sha(text["data"]),
        text_address=base+text["address"],all_export_addresses=exports)
    return library,function,record,text["data"]

def guard_cases():
    result=[]
    for index,size in enumerate(oracle.SIZES):
        for wrong in (0,size-1,size+1,(1<<32)+size):
            lengths=list(oracle.SIZES);lengths[index]=wrong
            result.append(dict(name=f"no-access/{index}/{wrong}",lengths=lengths))
    return result

def noaccess(function,lengths):
    read_fd,write_fd=os.pipe();pid=os.fork()
    if pid==0:
        os.close(read_fd)
        try:
            libc=C.CDLL(None,use_errno=True)
            libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_long]
            libc.mmap.restype=C.c_void_p;page=os.sysconf("SC_PAGESIZE")
            pointer=libc.mmap(None,3*page,0,0x22,-1,0)
            if pointer in (None,C.c_void_p(-1).value):raise OSError(C.get_errno(),"mmap PROT_NONE")
            arguments=[]
            for index,length in enumerate(lengths):arguments.extend((pointer+index*page,length))
            actual=int(function(*arguments))
            os.write(write_fd,json.dumps(dict(return_code=actual,prot_none_bytes=3*page)).encode())
            os._exit(0)
        except BaseException:os._exit(100)
    os.close(write_fd);deadline=time.monotonic()+10
    while True:
        observed,status=os.waitpid(pid,os.WNOHANG)
        if observed:break
        if time.monotonic()>deadline:
            os.kill(pid,signal.SIGKILL);_,status=os.waitpid(pid,0);break
        time.sleep(0.005)
    raw=os.read(read_fd,8192);os.close(read_fd)
    return dict(wait_status=status,observation_json=raw.decode("ascii"))

def run(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),subject_entry_calls=0,
        guest_executions=0,actual_wait4_syscalls=0,current_task_authority_authenticated=False,
        faultable_usercopy_qualified=False,default_runtime_integrated=False,full_linux_acceptance="HOLD",builds={})
    try:
        for control in (None,*native.CONTROLS):
            key=control or "production"
            report["builds"][key]=native.build(output/"builds"/key,core_compiler=core_compiler,
                disjoint_compiler_dir=disjoint_compiler_dir,control=control)
            write_json(output/"report.json",report)
        loaded={key:load_library(built) for key,built in report["builds"].items()}
        report["loaded"]={key:row[2] for key,row in loaded.items()}
        roots,counts,categories={},Counter(),Counter();journal=output/"observations.jsonl"
        with journal.open("x") as stream:
            for index,case in enumerate(oracle.campaign()):
                key=case["control"] or "production";_,function,load_record,text=loaded[key];selected=[]
                for name,payload in zip(case["roots"],case["before"],strict=True):
                    if name not in roots:roots[name]=RootBuffer(name,payload)
                    root=roots[name];assert root.payload()==payload,(case["name"],name,"actual retained input")
                    selected.append(root)
                intervals=[(r.pointer-64,r.pointer+r.size+64) for r in selected]
                assert all(a[1]<=b[0] or b[1]<=a[0] for i,a in enumerate(intervals) for b in intervals[i+1:])
                expected_code,expected,detail=oracle.prediction(case["before"],case["lengths"],case["control"])
                attempt=dict(event="ATTEMPT",index=index,name=case["name"],operation=key,lengths=list(case["lengths"]),
                    root_ids=case["roots"],before=[r.payload().hex() for r in selected],pointers=[r.pointer for r in selected],
                    envelopes=[r.envelope().hex() for r in selected])
                stream.write(json.dumps(attempt,sort_keys=True)+"\n");stream.flush()
                assert C.string_at(load_record["text_address"],len(text))==text
                arguments=[]
                for root,length in zip(selected,case["lengths"],strict=True):arguments.extend((root.pointer,length))
                actual=int(function(*arguments));report["subject_entry_calls"]+=1
                envelopes=[root.envelope() for root in selected]
                after=tuple(raw[64:-64] for raw in envelopes)
                observation=dict(event="RETURN",index=index,name=case["name"],operation=key,return_code=actual,
                    after=[raw.hex() for raw in after],envelopes=[raw.hex() for raw in envelopes])
                stream.write(json.dumps(observation,sort_keys=True)+"\n");stream.flush()
                assert all(raw[:64]==root.front and raw[-64:]==root.back for raw,root in zip(envelopes,selected,strict=True))
                assert actual==expected_code,(case["name"],actual,expected_code)
                assert after==expected,(case["name"],"complete roots differ")
                if actual:assert after[1]==case["before"][1] and after[2][:272]==case["before"][2][:272]
                counts[key]+=1;categories[case["category"]]+=1
            protected=[]
            for case in guard_cases():
                row=dict(**case,**noaccess(loaded["production"][1],case["lengths"]));protected.append(row)
                write_json(output/"protected.json",protected);report["subject_entry_calls"]+=1
                assert row["wait_status"]==0,row
                observed=json.loads(row["observation_json"])
                assert observed["return_code"]==(1<<64)-22 and observed["prot_none_bytes"]>=3*4096
        for key,(_,_,record,text) in loaded.items():
            assert C.string_at(record["text_address"],len(text))==text
            native.verify(report["builds"][key])
        report.update(status="PASS",observations=identity(journal),protected=identity(output/"protected.json"),
            ordinary_entry_calls=sum(counts.values()),by_operation=dict(counts),by_category=dict(categories),
            protected_entry_calls=len(protected),unique_root_allocations=len(roots),
            retained_root_uses=3*sum(counts.values())-len(roots),
            maximum_required_stack_bytes=max(b["stack"]["maximum_required_bytes"] for b in report["builds"].values()))
        write_json(output/"report.json",report);write_json(output/"saved-replay.json",verify(output/"report.json"))
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:write_json(output/"report.json",report)
    return report

def verify(report_path):
    report_path=Path(report_path).resolve();raw=report_path.read_bytes();report=json.loads(raw)
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    for key,built in report["builds"].items():
        native.verify(built);record=report["loaded"][key];assert record["library"]==built["shared_library"]
        parsed=native.elf(Path(record["library"]["path"]).read_bytes());text=parsed["sections"][".text"]
        assert record["complete_loaded_text_bytes"]==text["size"] and record["complete_loaded_text_sha256"]==sha(text["data"])
        assert record["all_export_addresses"]=={n:record["load_base"]+parsed["symbols"][n]["value"] for n in native.EXPORTS}
    assert identity(report["observations"]["path"])==report["observations"]
    observations=[json.loads(line) for line in Path(report["observations"]["path"]).read_bytes().splitlines()]
    cases=oracle.campaign();assert len(observations)==2*len(cases)
    states,pointers,counts,categories={},{},Counter(),Counter()
    for index,case in enumerate(cases):
        attempt,observed=observations[2*index:2*index+2]
        code,expected,_=oracle.prediction(case["before"],case["lengths"],case["control"]);key=case["control"] or "production"
        assert attempt["event"]=="ATTEMPT" and observed["event"]=="RETURN"
        for row in (attempt,observed):assert (row["index"],row["name"],row["operation"])==(index,case["name"],key)
        assert attempt["lengths"]==list(case["lengths"]) and attempt["root_ids"]==case["roots"]
        assert attempt["before"]==[b.hex() for b in case["before"]]
        assert observed["return_code"]==code
        for name,before,after,old,new in zip(case["roots"],case["before"],expected,attempt["envelopes"],observed["envelopes"],strict=True):
            front,back=oracle.pattern(name+"/front",64),oracle.pattern(name+"/back",64)
            assert bytes.fromhex(old)==front+before+back and bytes.fromhex(new)==front+after+back
        assert observed["after"]==[b.hex() for b in expected]
        for name,pointer,before,after in zip(case["roots"],attempt["pointers"],case["before"],expected,strict=True):
            if name in states:assert states[name]==before and pointers[name]==pointer
            else:pointers[name]=pointer
            states[name]=after
        counts[key]+=1;categories[case["category"]]+=1
    assert dict(counts)==report["by_operation"] and dict(categories)==report["by_category"]
    assert identity(report["protected"]["path"])==report["protected"]
    protected=json.loads(Path(report["protected"]["path"]).read_bytes())
    assert len(protected)==len(guard_cases())==report["protected_entry_calls"]
    for actual,expected in zip(protected,guard_cases(),strict=True):
        assert actual["name"]==expected["name"] and actual["lengths"]==expected["lengths"]
        assert actual["wait_status"]==0 and json.loads(actual["observation_json"])["return_code"]==(1<<64)-22
    assert report["ordinary_entry_calls"]==len(cases) and report["subject_entry_calls"]==len(cases)+len(protected)
    assert report["unique_root_allocations"]==len(states) and report["retained_root_uses"]==3*len(cases)-len(states)
    assert report["guest_executions"]==report["actual_wait4_syscalls"]==0
    assert report["default_runtime_integrated"] is False and report["full_linux_acceptance"]=="HOLD"
    assert report_path.read_bytes()==raw
    return dict(status="PASS",original_entry_calls=report["subject_entry_calls"],replay_target_calls=0,
        library_loads=0,compiler_executions=0,guest_executions=0,complete_byte_observations_checked=len(cases),
        protected_observations_checked=len(protected),static_stack_decodes=3,report=identity(report_path))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("core-compiler","disjoint-compiler-dir","output","verify-only"):parser.add_argument("--"+key,type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.core_compiler is args.disjoint_compiler_dir is args.output is None
        print(json.dumps(verify(args.verify_only),sort_keys=True))
    else:
        assert args.core_compiler and args.disjoint_compiler_dir and args.output
        result=run(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
        print(json.dumps({k:result[k] for k in ("status","subject_entry_calls","by_operation","protected_entry_calls",
            "retained_root_uses","maximum_required_stack_bytes")},sort_keys=True))
