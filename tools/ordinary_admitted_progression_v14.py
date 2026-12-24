#!/usr/bin/env python3
"""Read-only historical admission join; never count overlapping calls as new native scope."""
import argparse,hashlib,json,copy
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/"compatibility/native-linux-ordinary-admitted-progression-v14-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def check(d):
    p=ROOT/d["path"];assert p.is_relative_to(ROOT) and p.resolve()==p and not p.is_symlink()
    b=p.read_bytes();assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==d["git_blob"]
    return b
def abi(d):return {k:v for k,v in d.items() if k!="proof"}
def strict(d,status):
    x=d["raw"];assert type(x)==int and x>=0 and d["capacity"]==16384 and d["conservative"]==3*(x+8)+4096 and d["conservative"]<=16384 and d[status]=="PASS";return d["conservative"]
def join(versions):
    prev={};first={};vals={};summary=[];prior_all=None
    for i,p in enumerate(versions,1):
        a,c,x,m,full=(p[k] for k in ("manifest","c","cross","math","combined"))
        admitted=a["admitted"];held=set(a["excluded_scalar_hold"]);total=set(admitted)|held;assert len(total)==290 and len(admitted)+len(held)==290 and a["excluded_buffer_count"]==22
        if prior_all is None:prior_all=total
        assert total==prior_all and set(prev)<=set(admitted) and all(abi(d)==abi(admitted[n]) for n,d in prev.items())
        now=set(admitted)-set(prev);assert len(now)==[247,2,3,4,5,5,6,5,2,2,2,2,4,1][i-1]
        assert a["margin"]=="3*(raw+8)+4096" and a["capacity"]==16384 and a["whole_linux_acceptance"]=="HOLD" and not a["production_changed"]
        oldsets=[set(d["stack"]) for d in x["combos"].values()];mathsets=[set(d["rows"]) for d in m["sides"].values()]
        assert len(oldsets)==4 and len(mathsets)==2 and all(s==oldsets[0] for s in oldsets) and all(s==mathsets[0] for s in mathsets)
        assert len(oldsets[0])==124 and not oldsets[0]&mathsets[0] and oldsets[0]|mathsets[0]==set(admitted)
        measured={}
        for n in oldsets[0]:measured[n]=max(strict(q["stack"][n],"strict_gate") for q in x["combos"].values())
        for n in mathsets[0]:measured[n]=max(strict(q["rows"][n],"status") for q in m["sides"].values())
        assert x["original_124_maximum"]==15568 and max(measured.values())<=16384 and not m["within_but_unproven"]
        cls=x["math_only_arithmetic_classification"];assert set(cls)==mathsets[0]|held
        for n in cls:
            d=cls[n];bound=3*(d["pinned_math_internal_bound"]+8)+4096;assert bound==d["old_margin_formula_value"] and (bound>16384)==(n in held)
        assert len(c["positive"])==4 and len(full["positive"])==4 and c["admitted_unique"]==len(admitted) and c["excluded_scalar_hold"]==len(held)
        for q in c["positive"].values():
            o=q["observed"];assert q["actual_dynamic_symbols"]==q["actual_jump_slots"]==len(admitted) and o["distinct_native_exports_called"]==len(admitted) and o["actual_native_calls"]==c["admitted_rows"] and o["actual_stack_bytes"]==16384 and o["caller_reserve_bytes_verified"]==4096 and o["actual_guard_faults"]==2 and o["mismatches"]==0
        for q in full["positive"].values():assert q["observed"]["actual_native_calls"]==5238 and q["observed"]["actual_stack_bytes"]==16384 and q["observed"]["mismatches"]==0
        assert c["actual_native_calls"]==4*c["admitted_rows"] and full["actual_alternate_native_calls"]==4*5238 and len(full["historical_controls"])==2 and all(q["exit"]==-11 for q in full["historical_controls"].values())
        for n in total:
            vals.setdefault(n,{})[str(i)]=dict(kind="actual_independent_bound",bytes=measured[n]) if n in measured else dict(kind="arithmetic_only_over_bound",bytes=cls[n]["old_margin_formula_value"])
        first.update({n:i for n in now});summary.append(dict(version=i,admitted=len(admitted),hold=len(held),newly_admitted=sorted(now) if i>1 else [],max_independent_conservative=max(measured.values()),actual_admitted_calls=c["actual_native_calls"],actual_full_scalar_calls=full["actual_alternate_native_calls"],actual_old_failure_controls=2,whole_scalar_conservative=("PASS_290_ORDINARY_SCALAR_ONLY" if i==14 else "HOLD")));prev=admitted
    assert len(prev)==290 and not held and c["full_290_conservative_gate"]=="PASS_290_ORDINARY_SCALAR_ONLY" and m["combined_conservative_gate"]=="PASS_290_ORDINARY_SCALAR_ONLY"
    return dict(status="PASS_HISTORICAL_JOIN",whole_linux_acceptance="HOLD",production_changed=False,scope="exact historical evidence join only, not new native execution or additive scope",versions=summary,latest_admitted=len(prev),latest_hold=len(held),per_name={n:dict(first_admission=first[n],first_bound=vals[n][str(first[n])],final_bound=vals[n]["14"]) for n in sorted(vals)},remaining_arithmetic_hold=[],final_scalar_conservative_gate="PASS_290_ORDINARY_SCALAR_ONLY",whole_math_including_buffers_conservative_gate="HOLD",excluded_buffers=22,actual_kernel_caller_qualified=False)
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",required=True,type=Path);a=p.parse_args();o=a.output.resolve();assert not o.exists() and not o.is_relative_to(ROOT)
    l=json.loads(LOCK.read_bytes());assert l["schema"]=="heptakernel.ordinary-admitted-progression.v14" and len(l["versions"])==14
    data=[]
    for r in l["versions"]:
        b={k:check(d) for k,d in r.items()};p={k:json.loads(v) for k,v in b.items() if k!="header"};assert ident(b["manifest"])==p["c"]["source_lock"] and ident(b["header"])==p["c"]["header"];data.append(p)
    d=join(data);extra={k:json.loads(check(r)) for k,r in l["final_extra"].items()}
    cpp=extra["cpp"];assert cpp["unique_exports"]==cpp["compile_time_type_assertions"]==290 and cpp["actual_native_calls"]==20952 and len(cpp["positive"])==4 and cpp["missing_c_linkage_refused"]
    for q in cpp["positive"].values():
        assert q["actual_unmangled_dynamic_symbols"]==q["actual_jump_slots"]==290 and q["observed"]==next(iter(data[-1]["c"]["positive"].values()))["observed"]
    e=extra["entry"];cold=extra["cold"];assert e["status"]=="PASS_ORDINARY_ADMITTED_ENTRY_V14_ALL_290_SCALAR_ONLY" and cold["status"]=="PASS_COMPLETE_290_SCALAR_COLD"
    for k in ("admitted_scalar_exports","admitted_native_calls","cpp_native_calls","linear_native_calls","linear_original_c_calls","excluded_scalar_hold","excluded_buffers","full_290_conservative_gate"):assert e[k]==cold["entry_outcome"][k]
    assert cold["cold_source_files"]==32 and cold["c_and_cpp_four_each_consumer_identity_exact"] and cold["wrong_source_preflight_refused"]
    d["final_closed_scoped_recipe"]=dict(actual_c_calls=e["admitted_native_calls"],actual_cpp_calls=e["cpp_native_calls"],actual_linear_native=e["linear_native_calls"],actual_linear_original_c=e["linear_original_c_calls"],cold_source_files=32,zero_scalar_hold=True)
    controls={}
    def reject(name,fn):
        t=copy.deepcopy(data);fn(t)
        try:join(t)
        except AssertionError:controls[name]=True
        else:raise AssertionError(name)
    reject("nonmonotone_admission",lambda t:t[-1]["manifest"]["admitted"].pop(next(iter(t[0]["manifest"]["admitted"]))))
    reject("changed_prior_abi",lambda t:t[-1]["manifest"]["admitted"][next(iter(t[0]["manifest"]["admitted"]))].update(result="wrong"))
    reject("wrong_guard",lambda t:next(iter(t[-1]["c"]["positive"].values()))["observed"].update(actual_stack_bytes=32768))
    reject("wrong_call_count",lambda t:t[-1]["c"].update(actual_native_calls=1))
    d["controls"]=controls;d["lock"]=ident(LOCK.read_bytes());o.mkdir();(o/"report.json").write_text(json.dumps(d,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:d[k] for k in ("status","latest_admitted","latest_hold","controls")}))
if __name__=="__main__":main()
