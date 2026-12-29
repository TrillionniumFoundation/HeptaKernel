#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native same-allocation capture success/refusal/recovery and saved byte replay."""
from __future__ import annotations
import argparse,base64,copy,gzip,hashlib,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.exec-capture-workspace-reuse.v1"
MASK=(1<<64)-1
MAGIC=3544385972157827912
SIZES=(160,65600,8768)
sha=lambda b:hashlib.sha256(b).hexdigest()
def require(ok,label):
    if not ok:raise AssertionError(label)
def identity(path):
    p=Path(path).resolve();b=p.read_bytes()
    return dict(path=str(p),bytes=len(b),sha256=sha(b))
def packed(data):
    b=bytes(data);return dict(bytes=len(b),sha256=sha(b),base64=base64.b64encode(b).decode())
def unpacked(row):
    b=base64.b64decode(row["base64"],validate=True)
    require(len(b)==row["bytes"] and sha(b)==row["sha256"],"complete stored bytes")
    return b
def write(path,obj):
    Path(path).write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n")
def schedule():
    rows=[dict(name="initial-success",kind="success",lengths=list(SIZES),nr=59,mode=0,trigger=0)]
    for i in range(3):
        for d in (-1,1):
            sizes=list(SIZES);sizes[i]+=d
            rows.append(dict(name=f"ready-shape-{i}-{d}",kind="early",lengths=sizes,nr=59,mode=0,trigger=0))
    for nr in (58,60,0x13579bdf0000003a,0x4000003b):
        rows.append(dict(name=f"ready-number-{nr}",kind="early",lengths=list(SIZES),nr=nr,mode=0,trigger=0))
    rows += [dict(name="admitted-refusal",kind="refusal",lengths=list(SIZES),nr=59,mode=1,trigger=1),
             dict(name="same-allocation-recovery",kind="success",lengths=list(SIZES),nr=59,mode=0,trigger=0)]
    return rows

def imports():
    sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
    import disk_init_production_exec_capture_v1_cases as reference
    return reference
def audit(event,args):
    if event in {"ctypes.dlopen","ctypes.dlsym","ctypes.dlsym/handle","ctypes.call_function",
                 "subprocess.Popen","os.system","os.fork","os.forkpty","os.exec",
                 "os.posix_spawn","os.posix_spawnp","mmap.__new__"}:
        raise RuntimeError("Saved replay forbids execution: "+event)
def dependency_check(report):
    result={}
    for row in report["dependencies"]:
        data=unpacked(row["data"]);ident=row["identity"]
        require(len(data)==ident["bytes"] and sha(data)==ident["sha256"],"dependency identity")
        rel=row["repository_relative"]
        if rel is not None:
            p=Path(rel);require(not p.is_absolute() and ".." not in p.parts,"repository path")
            require((ROOT/p).read_bytes()==data,"current source "+rel)
        require(ident["path"] not in result,"unique dependency")
        result[ident["path"]]=data
    return result
def check(report,reference):
    require(report["schema"]==SCHEMA and report["status"]=="PASS","report scope")
    require(report["guest_executions"]==report["privileged_copy_successes"]==report["new_compilations"]==0,"execution scope")
    require(report["runtime_qualified"] is report["default_runtime_adopted"] is False,"adoption scope")
    require(report["positive_transport"]=="C-double","transport scope")
    fixture=next(x for x in reference.cases() if x["name"]=="ordinary-two-arguments-one-environment")
    pages=sorted(fixture["pages"]);plan=schedule();rows=report["observations"]
    require(len(rows)==report["native_calls"]==len(plan)==13,"exact 13-call schedule")
    sizes=[*SIZES,*([4096]*len(pages))]
    allocations=report["allocations"];require(len(allocations)==len(sizes),"allocations")
    intervals=[]
    for a,n in zip(allocations,sizes,strict=True):
        require(a["root_bytes"]==n and a["allocation_bytes"]==n+128 and
            a["data_address"]==a["base_address"]+64,"allocation geometry")
        intervals.append((a["base_address"],a["base_address"]+a["allocation_bytes"]))
    intervals.sort();require(all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:])),"disjoint buffers")
    prior=None;transfers=0;root_bytes=0;guard_bytes=0
    for index,(row,step) in enumerate(zip(rows,plan,strict=True)):
        require(row["index"]==index and row["step"]==step,"original schedule order")
        require(row["addresses"]==[a["data_address"] for a in allocations],"same live allocations")
        before=[unpacked(x) for x in row["before"]];after=[unpacked(x) for x in row["after"]]
        require(len(before)==len(after)==len(sizes),"complete roots and pages")
        for i,(b,a,n) in enumerate(zip(before,after,sizes,strict=True)):
            guard=reference.pattern(64,1000+i if i<3 else 2000+i-3)
            require(len(b)==len(a)==n+128,"complete backing length")
            require(b[:64]==b[-64:]==a[:64]==a[-64:]==guard,"actual complete guards")
        raw=bytearray(fixture["raw"]);struct.pack_into("<Q",raw,112,step["nr"])
        require(before[0][64:-64]==bytes(raw),"raw call frame")
        require(before[1][64:-64]==fixture["owners"],"unchanged owners")
        require([x[64:-64] for x in before[3:]]==[fixture["pages"][p] for p in pages],"source pages")
        if prior is None:require(before[2][64:-64]==fixture["before"],"initial workspace")
        else:require(before[1:]==prior[1:],"same allocation continuation")
        trace=unpacked(row["trace"]);status=row["return_value"]
        if step["kind"]=="early":
            require(status==(-22&MASK) and after==before and trace==b"","early rejection preserves roots")
            require(reference.get(after[2][64:-64],0)==MAGIC,"old ready retained")
        else:
            expected=reference.oracle(bytes(raw),fixture["owners"],before[2][64:-64],
                fixture["pages"],mode=step["mode"],trigger=step["trigger"])
            require(status==expected["status"],"actual return")
            require(after[2][64:-64]==expected["output"],"complete expected workspace")
            require(trace==expected["transport_trace"],"complete transport observations")
            require(after[:2]==before[:2] and after[3:]==before[3:],"readonly roots and source pages")
            if step["kind"]=="refusal":require(status==(-16&MASK),"admitted EBUSY")
        magic=reference.get(after[2][64:-64],0)
        accepted=status==0 and magic==MAGIC
        require(row["consumer_gate_accepts"] is accepted,"current return guards consumer")
        require(accepted is (step["kind"]=="success"),"consumer admission")
        if step["kind"]=="refusal":require(magic==0,"admitted error invalidates old ready")
        require(len(trace)%256==0,"complete trace entries")
        transfers+=len(trace)//256;root_bytes+=sum(sizes);guard_bytes+=128*len(sizes)
        prior=after
    require(report["loaded_text_before"]==report["loaded_text_after"],"unchanged loaded code")
    counts=dict(native_calls=13,successes=2,early_rejections=10,admitted_rejections=1,
        transport_calls=transfers,after_root_bytes=root_bytes,after_guard_bytes=guard_bytes)
    require(report["counts"]==counts,"derived observation counts")
    return counts
def freeze(paths):
    rows=[]
    for path in sorted(set(map(Path,paths)),key=str):
        p=path.resolve();data=p.read_bytes()
        rows.append(dict(identity=identity(p),repository_relative=str(p.relative_to(ROOT))
            if p.is_relative_to(ROOT) else None,data=packed(data)))
    return rows
def native(args):
    import ctypes as C
    reference=imports()
    import test_disk_init_production_exec_capture_v1 as host
    import disk_init_production_exec_capture_v1_build_support as support
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    built=json.loads(args.build_report.read_bytes());old=json.loads(args.host_report.read_bytes())
    require(old["status"]=="PASS","original host qualification")
    support.verify(built)
    for name,row in old["source_inputs"].items():require(identity(name)==row,"original source identity")
    graph=old["host_graph"]
    require(graph["transport"]=="C-double" and graph["real_physical_transport"] is False,"ordinary host graph")
    object_paths=graph["object_paths"]
    require("27a516ee19e789752b2c3b2ed38c2befe218c3eeebb1a9e5c9ecc9a1ea3d9d92"
        not in [sha(Path(p).read_bytes()) for p in object_paths],"exclude physical copy implementation")
    require(identity(graph["library"]["path"])==graph["library"],"qualified library identity")
    require(graph["object_sha256"]==[sha(Path(p).read_bytes()) for p in object_paths],"qualified objects")
    require(Path(graph["source"]["path"]).read_text()==host.TRANSPORT,"complete controlled transport source")
    require(graph["caller_binding"]==support.contract.linked_binding(Path(object_paths[0]).read_bytes(),
        Path(graph["library"]["path"]),imports=support.IMPORTS,exports=support.EXPORTS),"caller bytes and relocations")
    require(graph["ordinary_binding"]==support.planner.linked_bindings(
        [Path(p).read_bytes() for p in object_paths[1:-1]],Path(graph["library"]["path"])),"ordinary provider bytes")
    fixture=next(x for x in reference.cases() if x["name"]=="ordinary-two-arguments-one-environment")
    roots=[host.Buffer(fixture[k],1000+i) for i,k in enumerate(("raw","owners","before"))]
    pages={a:host.Buffer(v,2000+i) for i,(a,v) in enumerate(sorted(fixture["pages"].items()))}
    buffers=[*roots,*pages.values()]
    require([len(b.data) for b in roots]==list(SIZES),"fixture root geometry")
    paths=set(old["source_inputs"])|set(map(str,host.imported_sources()))|{str(Path(__file__).resolve()),
        str(args.host_report.resolve()),str(args.build_report.resolve()),graph["library"]["path"],*object_paths}
    if "source" in graph:paths.add(graph["source"]["path"])
    if "transport_object" in graph:paths.add(graph["transport_object"]["path"])
    dependencies=freeze(paths)
    harness=host.Harness(graph)
    report=dict(schema=SCHEMA,status="FAIL",guest_executions=0,privileged_copy_successes=0,
        new_compilations=0,runtime_qualified=False,default_runtime_adopted=False,
        positive_transport="C-double",native_calls=0,observations=[],dependencies=dependencies,
        build_report=identity(args.build_report),host_report=identity(args.host_report),
        allocations=[dict(base_address=C.addressof(b.storage),data_address=b.address,
            root_bytes=len(b.data),allocation_bytes=len(b.full())) for b in buffers])
    report["loaded_text_before"]=host.loaded_text(harness.library,harness.fn,graph["library"]["path"])
    try:
        with gzip.open(out/"calls.jsonl.gz","wt",encoding="utf-8") as journal:
            for index,step in enumerate(schedule()):
                raw=bytearray(fixture["raw"]);struct.pack_into("<Q",raw,112,step["nr"])
                C.memmove(roots[0].address,bytes(raw),len(raw))
                harness.library.capture_transport_reset(step["mode"],step["trigger"])
                for address,buffer in pages.items():
                    require(harness.library.capture_transport_add(address,buffer.address,len(buffer.data))==0,"page map")
                before=[b.full() for b in buffers]
                argv=[v for b,n in zip(roots,step["lengths"],strict=True) for v in (b.address,n)]
                status=harness.fn(*argv)
                after=[b.full() for b in buffers]
                n=harness.library.capture_transport_bytes()
                require(n%256==0 and n<=4096*256,"bounded transport trace")
                trace=C.string_at(harness.library.capture_transport_trace(),n)
                row=dict(index=index,step=step,addresses=[b.address for b in buffers],
                    before=[packed(b) for b in before],after=[packed(b) for b in after],
                    return_value=status,trace=packed(trace),
                    consumer_gate_accepts=status==0 and reference.get(after[2][64:-64],0)==MAGIC)
                journal.write(json.dumps(row,sort_keys=True)+"\n");journal.flush()
                report["observations"].append(row);report["native_calls"]+=1
        report["loaded_text_after"]=host.loaded_text(harness.library,harness.fn,graph["library"]["path"])
        report["counts"]=dict(native_calls=13,successes=2,early_rejections=10,admitted_rejections=1,
            transport_calls=sum(x["trace"]["bytes"]//256 for x in report["observations"]),
            after_root_bytes=13*sum(len(b.data) for b in buffers),
            after_guard_bytes=13*128*len(buffers))
        for row in dependencies:require(identity(row["identity"]["path"])==row["identity"],"frozen dependency")
        report["status"]="PASS";check(report,reference)
    except BaseException as exc:
        report["status"]="FAIL";report["error"]=type(exc).__name__+": "+str(exc);raise
    finally:
        (out/"report.json.gz").write_bytes(gzip.compress(json.dumps(report,sort_keys=True).encode(),mtime=0))
        summary={k:v for k,v in report.items() if k not in {"observations","dependencies"}}
        summary["full_report"]=identity(out/"report.json.gz")
        summary["dependency_count"]=len(dependencies)
        write(out/"summary.json",summary)
        print(json.dumps(summary,sort_keys=True),flush=True)
def replay(args):
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    with gzip.open(args.replay_report,"rb") as stream:data=stream.read(128*1024*1024+1)
    require(len(data)<=128*1024*1024,"bounded saved report")
    report=json.loads(data);dependency_check(report);reference=imports()
    sys.addaudithook(audit)
    counts=check(report,reference);controls=[]
    for label in ("return","length","workspace","continuation","trace","consumer","code","missing-call"):
        changed=copy.deepcopy(report);row=changed["observations"][1]
        if label=="return":row["return_value"]=0
        elif label=="length":row["step"]["lengths"][0]=160
        elif label=="workspace":
            raw=bytearray(unpacked(row["after"][2]));raw[64+320]^=1;row["after"][2]=packed(raw)
        elif label=="continuation":
            row=changed["observations"][2];raw=bytearray(unpacked(row["before"][2]))
            raw[64+320]^=1;row["before"][2]=packed(raw)
        elif label=="trace":row["trace"]=packed(bytes(256))
        elif label=="consumer":row["consumer_gate_accepts"]=True
        elif label=="code":changed["loaded_text_after"]["sha256"]="0"*64
        elif label=="missing-call":changed["observations"].pop()
        rejected=False
        try:check(changed,reference)
        except AssertionError:rejected=True
        require(rejected,"saved negative control "+label);controls.append(dict(name=label,rejected=True))
    probes=[]
    for event in ("ctypes.dlopen","subprocess.Popen","mmap.__new__"):
        rejected=False
        try:sys.audit(event)
        except RuntimeError:rejected=True
        require(rejected,"execution event guard")
        probes.append(dict(event=event,rejected=True,method="synthetic-audit-event"))
    require(check(report,reference)==counts,"unaltered positive replay after controls")
    result=dict(schema=SCHEMA+".replay",status="PASS",saved_report=identity(args.replay_report),
        counts=counts,controls=controls,negative_controls_rejected=len(controls),positive_replays=2,
        execution_guard_probes=probes,new_native_calls=0,new_compilations=0,guest_executions=0,
        target_library_loads=0,subprocesses=0,runtime_qualified=False,default_runtime_adopted=False)
    write(out/"report.json",result);print(json.dumps(result,sort_keys=True),flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build-report",type=Path);p.add_argument("--host-report",type=Path)
    p.add_argument("--replay-report",type=Path);p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    if args.replay_report:
        require(args.build_report is None and args.host_report is None,"exclusive replay mode");replay(args)
    else:
        require(args.build_report is not None and args.host_report is not None,"native dependency reports");native(args)
if __name__=="__main__":main()
