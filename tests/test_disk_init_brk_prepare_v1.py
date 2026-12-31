#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary brk preparation, full buffers and retained refusal behavior."""
from __future__ import annotations
import argparse,ctypes as C,gzip,hashlib,json,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_brk_prepare_v1_reference as model
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write_json(path,data):path.write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
def open_native(build):
    import disk_init_brk_prepare_v1_build_support as native
    native.verify(build)
    library=C.CDLL(build["shared_library"]["path"])
    fn=getattr(library,native.EXPORT);fn.restype=C.c_uint64
    fn.argtypes=[C.c_void_p,C.c_uint64]*3
    return library,fn
def memory_record(view,actual):
    record=view.check(actual)
    record.update(initial_mapping_hex=view.initial.hex(),
      observed_mapping_hex=bytes(view.mapping[view.prefix:view.prefix+view.accessible_size]).hex(),
      payload_offset=view.offset)
    return record
def observe(fn,case,*,guard=False,alias=False):
    from hia_link_views_support import GuardedView
    before=case["before"];lengths=case["lengths"]
    views=[];memory=[];arguments=[]
    try:
        for index,raw in enumerate(before):
            if alias and index==1:
                assert raw==before[0][96:160]
                arguments.extend((views[0].address+96,lengths[1]))
                continue
            view=GuardedView(raw,readonly=index<2,salt=0xa5+index*13,guard_end=guard)
            views.append(view);arguments.extend((view.address,lengths[index]))
        status=fn(*arguments)
        if alias:
            after=[C.string_at(views[0].address,168),C.string_at(views[0].address+96,64),
                   C.string_at(views[1].address,160)]
            memory=[memory_record(views[0],after[0]),memory_record(views[1],after[2])]
        else:
            after=[C.string_at(view.address,len(raw)) for view,raw in zip(views,before)]
            memory=[memory_record(view,actual) for view,actual in zip(views,after)]
        return {"id":case["id"],"phase":case["phase"],"lengths":list(lengths),
          "before":[r.hex() for r in before],"after":[r.hex() for r in after],
          "status":status,"memory":memory,"readonly_state_alias":alias,"protected":guard}
    finally:
        for view in reversed(views):view.close()
def compare(record):
    before=[bytes.fromhex(r) for r in record["before"]]
    actual=[bytes.fromhex(r) for r in record["after"]]
    expected=model.reference(before,record["lengths"])
    return record["status"]==expected["status"] and actual==expected["after"]
def check_memory(record):
    before=[bytes.fromhex(r) for r in record["before"]]
    after=[bytes.fromhex(r) for r in record["after"]]
    indices=[0,2] if record["readonly_state_alias"] else [0,1,2]
    assert len(record["memory"])==len(indices)
    for index,item in zip(indices,record["memory"]):
        initial=bytes.fromhex(item["initial_mapping_hex"])
        observed=bytes.fromhex(item["observed_mapping_hex"]);offset=item["payload_offset"]
        assert initial[offset:offset+len(before[index])]==before[index]
        wanted=bytearray(initial);wanted[offset:offset+len(after[index])]=after[index]
        assert bytes(wanted)==observed
        assert sha(initial)==item["initial_complete_mapping_sha256"]
        assert sha(observed)==item["observed_complete_mapping_sha256"]==item["expected_complete_mapping_sha256"]
        assert item["logical_bytes"]==len(after[index]) and item["canaries_unchanged"]is True
        assert item["payload_hex"]==after[index].hex()
        assert item["readonly_mapping"]==(index<2)
        assert item["exact_logical_end_has_prot_none_page"]==record["protected"]
    assert before[:2]==after[:2]
def model_campaign():
    literals=model.verify_inherited_literals(ROOT);rows=model.corpus();counts=Counter()
    for row in rows:
        wanted=model.reference(row["before"],row["lengths"]);counts[str(wanted["admission"])]+=1
        assert wanted["after"][:2]==row["before"][:2]
        if wanted["admission"]in(1,2):assert wanted["after"][2][32:]==row["before"][2][32:]
        if wanted["status"]!=0:assert wanted["after"]==row["before"]
    # Boundary assertions target the ordering defect, independent of native output.
    reduced=model.reference(model.seed(0x202124,limit=0x6123))
    assert reduced["admission"]==2 and reduced["model_planner_calls"]==0
    clipped=model.reference(model.seed(0x203001,ceiling=0x202fff))
    assert clipped["admission"]==0 and model.word(clipped["after"][2],32+24)==4
    assert model.word(clipped["after"][2],16)==0x202123
    return {"status":"MODEL_PASS","new_prepare_cases":len(rows),"inherited_admission":literals,
      "decisions":dict(counts),"native_calls":0}
def retained(fn,journal):
    from hia_link_views_support import GuardedView
    state=model.seed()[1];initial=model.seed()[2]
    state_view=GuardedView(state,readonly=True,guard_end=True)
    output_view=GuardedView(initial,guard_end=True);count=0
    try:
        for index,(requested,limit,stale) in enumerate(((0x203001,model.MASK,False),(0,0,False),
            (0x202124,0x6123,False),(0x201001,model.MASK,False),(0x202123,model.MASK,True),
            (0x202123,model.MASK,False),(0x240001,model.MASK,False),(0,model.MASK,False))):
            request=model.seed(requested,limit=limit)[0]
            if stale:request=model.put(request,56,18)
            previous=C.string_at(output_view.address,160)
            request_view=GuardedView(request,readonly=True,guard_end=True)
            try:
                before=[request,state,previous]
                status=fn(request_view.address,168,state_view.address,64,output_view.address,160)
                after=[C.string_at(request_view.address,168),C.string_at(state_view.address,64),
                       C.string_at(output_view.address,160)]
                # Capture the actual preceding owner's full allocation, not a fresh expected buffer.
                prior_map=bytearray(output_view.initial)
                prior_map[output_view.offset:output_view.offset+160]=previous
                old_initial=output_view.initial;output_view.initial=bytes(prior_map)
                memory=[memory_record(request_view,after[0]),memory_record(state_view,after[1]),
                        memory_record(output_view,after[2])]
                output_view.initial=old_initial
                record={"id":f"retained/{index}","phase":"retained","lengths":list(model.SIZES),
                  "before":[b.hex() for b in before],"after":[b.hex() for b in after],"status":status,
                  "memory":memory,"readonly_state_alias":False,"protected":True}
                assert compare(record);check_memory(record)
                journal.write(json.dumps(record,sort_keys=True)+"\n");count+=1
            finally:request_view.close()
    finally:output_view.close();state_view.close()
    return count

def execute(output,*,build_report=None,core_compiler=None,disjoint_compiler_dir=None):
    import disk_init_brk_prepare_v1_build_support as native
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report={"schema":"heptakernel.disk-init-brk-prepare-host.v1","status":"FAIL",
      "output":str(output),"physical_backend_calls":0,"finish_calls":0,
      "syscall12_installed":False,"full_linux_acceptance":"HOLD"}
    try:
        report["model"]=model_campaign()
        if build_report:
            build_path=Path(build_report).resolve();built=json.loads(build_path.read_bytes())
        else:
            build_path=output/"build"/"report.json"
            built=native.build(output/"build",core_compiler=core_compiler,disjoint_compiler_dir=disjoint_compiler_dir)
        library,fn=open_native(built);counts=Counter();decisions=Counter();journal_path=output/"observations.jsonl.gz"
        with gzip.open(journal_path,"wt",encoding="utf-8") as journal:
            for index,case in enumerate(model.corpus()):
                guard=case["phase"]=="shape" or index%13==0
                record=observe(fn,case,guard=guard)
                assert compare(record),(case["id"],record)
                check_memory(record)
                journal.write(json.dumps(record,sort_keys=True)+"\n")
                counts["prepare_calls"]+=1;counts["normal_returns"]+=1
                counts["protected_calls"]+=int(guard)
                counts["case/"+case["phase"]]+=1
                decisions[str(model.reference(case["before"],case["lengths"])["admission"])]+=1
            for index,(requested,limit) in enumerate(((0,0),(0x200000,model.MASK),
                (0x202123,model.MASK),(0x202124,0x6123),(0x203001,model.MASK),
                (0x201001,model.MASK),(0x240001,model.MASK),(model.MASK,model.MASK))):
                case={"id":f"readonly-alias/{index}","phase":"readonly-alias",
                      "before":list(model.seed(requested,limit=limit)),"lengths":model.SIZES}
                record=observe(fn,case,guard=True,alias=True)
                assert compare(record);check_memory(record)
                journal.write(json.dumps(record,sort_keys=True)+"\n")
                counts["prepare_calls"]+=1;counts["normal_returns"]+=1
                counts["protected_calls"]+=1;counts["readonly_alias_calls"]+=1
            retained_count=retained(fn,journal)
            counts["prepare_calls"]+=retained_count;counts["normal_returns"]+=retained_count
            counts["protected_calls"]+=retained_count;counts["retained_calls"]=retained_count
            for which,size in enumerate(model.SIZES):
                for length in (0,1,size-1,size+1,(1<<32)+size,1<<63,model.MASK):
                    lengths=list(model.SIZES);lengths[which]=length
                    status=fn(0,lengths[0],0,lengths[1],0,lengths[2])
                    assert status==model.MASK-21
                    journal.write(json.dumps({"id":f"raw-shape/{which}/{length}","phase":"raw-noaccess",
                       "lengths":lengths,"all_pointers_null":True,"status":status},sort_keys=True)+"\n")
                    counts["prepare_calls"]+=1;counts["normal_returns"]+=1;counts["raw_noaccess_calls"]+=1
        native.verify(built)
        controls=[];control_path=output/"controls.jsonl.gz"
        with gzip.open(control_path,"wt",encoding="utf-8") as journal:
            if core_compiler and disjoint_compiler_dir:
                for variant in native.variants((ROOT/native.author.SOURCE).read_bytes()):
                    control=native.build(output/"controls"/variant,core_compiler=core_compiler,
                      disjoint_compiler_dir=disjoint_compiler_dir,variant=variant)
                    control_library,control_fn=open_native(control)
                    case=model.corpus()[0];observed=observe(control_fn,case,guard=True)
                    assert not compare(observed),(variant,"not detected")
                    check_memory(observed);observed["variant"]=variant
                    journal.write(json.dumps(observed,sort_keys=True)+"\n")
                    controls.append({"variant":variant,"detected":True,"calls":1,
                        "build_report":native.identity(output/"controls"/variant/"report.json")})
        report.update(status="PASS",build_report=native.identity(build_path),build=built,
          observations=native.identity(journal_path),control_observations=native.identity(control_path),
          counts=dict(counts),decisions=dict(decisions),controls=controls,
          incorrect_subject_calls=len(controls),total_subject_calls=counts["prepare_calls"]+len(controls),
          complete_buffers_and_mappings_checked=True,original_hia_providers_unchanged=True)
        write_json(output/"report.json",report)
        report["saved_replay"]=replay(output/"report.json")
    except BaseException as error:report.update(status="FAIL",error=repr(error));raise
    finally:write_json(output/"report.json",report)
    return report
def replay(path):
    import disk_init_brk_prepare_v1_build_support as native
    path=Path(path).resolve();report=json.loads(path.read_bytes())
    assert report["schema"]=="heptakernel.disk-init-brk-prepare-host.v1" and report["status"]=="PASS"
    assert native.identity(report["build_report"]["path"])==report["build_report"]
    built=json.loads(Path(report["build_report"]["path"]).read_bytes())
    assert report["build"]==built;native.verify(built)
    assert model_campaign()==report["model"]
    expected_rows={r["id"]:r for r in model.corpus()};seen=set();counts=Counter()
    stream=report["observations"];assert native.identity(stream["path"])==stream
    last_retained=None
    with gzip.open(stream["path"],"rt",encoding="utf-8") as journal:
        for line in journal:
            record=json.loads(line);name=record["id"];assert name not in seen;seen.add(name)
            counts["prepare_calls"]+=1;counts["normal_returns"]+=1
            if record["phase"]=="raw-noaccess":
                assert record["all_pointers_null"]is True and tuple(record["lengths"])!=model.SIZES
                assert record["status"]==model.MASK-21;counts["raw_noaccess_calls"]+=1
                continue
            assert compare(record),name;check_memory(record)
            if name in expected_rows:
                case=expected_rows[name]
                assert record["before"]==[r.hex() for r in case["before"]]
                assert record["lengths"]==list(case["lengths"]) and record["phase"]==case["phase"]
                counts["case/"+case["phase"]]+=1
            if record["phase"]=="retained":
                if last_retained is not None:assert record["before"][2]==last_retained
                last_retained=record["after"][2];counts["retained_calls"]+=1
            if record["readonly_state_alias"]:
                assert bytes.fromhex(record["before"][0])[96:160].hex()==record["before"][1]
                counts["readonly_alias_calls"]+=1
            counts["protected_calls"]+=int(record["protected"])
    assert set(expected_rows)<=seen and dict(counts)==report["counts"]
    expected_total=len(expected_rows)+8+8+21
    assert counts["prepare_calls"]==expected_total
    controls=report["control_observations"];assert native.identity(controls["path"])==controls
    control_rows=[]
    with gzip.open(controls["path"],"rt",encoding="utf-8") as journal:
        for line in journal:
            row=json.loads(line);assert not compare(row);check_memory(row);control_rows.append(row)
    assert len(control_rows)==len(report["controls"])==report["incorrect_subject_calls"]
    for observed,control in zip(control_rows,report["controls"]):
        assert observed["variant"]==control["variant"] and control["detected"]is True
        assert native.identity(control["build_report"]["path"])==control["build_report"]
        native.verify(json.loads(Path(control["build_report"]["path"]).read_bytes()))
    return {"status":"PASS","saved_positive_records":counts["prepare_calls"],
      "saved_incorrect_subject_records":len(control_rows),"native_calls":0,"subject_libraries_loaded":0}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path);p.add_argument("--build-report",type=Path)
    p.add_argument("--core-compiler",type=Path);p.add_argument("--disjoint-compiler-dir",type=Path)
    p.add_argument("--model-only",action="store_true");p.add_argument("--replay-report",type=Path)
    a=p.parse_args()
    if a.model_only:
        result=model_campaign()
        if a.output:a.output.mkdir(parents=True,exist_ok=False);write_json(a.output/"report.json",result)
    elif a.replay_report:
        result=replay(a.replay_report)
        if a.output:a.output.mkdir(parents=True,exist_ok=False);write_json(a.output/"report.json",result)
    else:
        if a.output is None:p.error("--output is required")
        if a.build_report is None and not(a.core_compiler and a.disjoint_compiler_dir):
            p.error("provide a build report or both compiler paths")
        result=execute(a.output,build_report=a.build_report,core_compiler=a.core_compiler,
                       disjoint_compiler_dir=a.disjoint_compiler_dir)
    print(json.dumps({k:v for k,v in result.items() if k in ("status","counts","total_subject_calls",
        "new_prepare_cases","inherited_admission","saved_positive_records","native_calls","saved_replay")},sort_keys=True))
if __name__=="__main__":main()
