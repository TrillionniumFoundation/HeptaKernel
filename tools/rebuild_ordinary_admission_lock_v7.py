#!/usr/bin/env python3
"""Mechanically derive the v7 272-name ordinary admission manifest."""
import argparse, copy, hashlib, json
from pathlib import Path
import generate_ordinary_combined_scalar_c_abi as u
ROOT=Path(__file__).resolve().parents[1]
EV=ROOT/"docs/evidence"
LOCK=ROOT/"compatibility/native-linux-ordinary-admitted-scalar-16k-v7-lock.json"
CROSS=EV/"native-linux-ordinary-cross-dso-alternate-stack-v7-20261224.json"
MATH=EV/"native-linux-ordinary-math-alternate-within-stack-v7-20261224.json"
PINS={CROSS:"4566dc645e945053b8f13183531c8528ec888f9352f88564445f5fd307f58536",MATH:"8aa50d2020d33680f6bac96aebf6947ab7e0904405f8f035c8f4f026bc173f5f",u.LOCK:"da9893c93f430eca82ae68c6416b8a1516e424e0b0b84292c67e28ababb372a7"}
def pinned(p):
    b=p.read_bytes();assert hashlib.sha256(b).hexdigest()==PINS[p];return b
def strict(d,status_key):
    raw=d["raw"];assert type(raw)==int and raw>=0
    bound=3*(raw+8)+4096
    assert d["capacity"]==16384 and d["conservative"]==bound and bound<=16384 and d[status_key]=="PASS"
def build(names,old,scalar,x,y):
    assert x["status"]=="PASS_ORIGINAL_124_STACK_WITH_ALTERNATE_V7_290_CONSERVATIVE_HOLD" and x["combined_290_conservative_gate"]=="HOLD"
    assert y["combined_conservative_gate"]=="HOLD" and y["within_but_unproven"]==[]
    assert len(x["combos"])==4 and len(y["sides"])==2 and len(old)==124
    for d in x["combos"].values():
        assert set(d["stack"])==set(old) and d["exact_original_124_stack_bounds_equal"]
        for row in d["stack"].values():strict(row,"strict_gate")
    math_only=set(scalar)-set(old);assert len(math_only)==166
    cls=x["math_only_arithmetic_classification"];assert set(cls)==math_only
    within=set()
    for n,d in cls.items():
        raw=d["pinned_math_internal_bound"];assert type(raw)==int and raw>=0
        b=3*(raw+8)+4096;assert d["old_margin_formula_value"]==b
        if b<=16384:within.add(n)
    assert len(within)==148
    for s in y["sides"].values():
        assert set(s["rows"])==within and s["pass_count"]==148 and s["hold_count"]==0
        for row in s["rows"].values():strict(row,"status")
    selected=set(old)|within;assert len(selected)==272 and len(names)==290
    admitted={n:d|{"proof":"exact_old_124_cross_dso_alternate_v7" if n in old else "exact_math_only_both_orders_v7"} for n,d in names if n in selected}
    excluded=sorted({n for n,d in names}-selected);assert len(excluded)==18 and set(excluded)==math_only-within
    assert x["math_only_over_bound"]==y["excluded_over_old_bound"]==len(excluded)
    l=json.loads(pinned(u.LOCK))
    return dict(schema="heptakernel.ordinary-admitted-scalar-16k.v7",capacity=16384,margin="3*(raw+8)+4096",combined_lock=u.ident(pinned(u.LOCK)),cross_stack_receipt=u.ident(pinned(CROSS)),math_within_receipt=u.ident(pinned(MATH)),admitted=admitted,excluded_scalar_hold=excluded,excluded_buffer_count=len(l["excluded_buffer_exports"]),production_changed=False,whole_linux_acceptance="HOLD")
def main():
    assert __debug__
    p=argparse.ArgumentParser(__doc__);p.add_argument("--math-catalog",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();o=a.output.resolve();assert not o.exists() and not o.is_relative_to(ROOT)
    names,old,scalar=u.combined(a.math_catalog);x=json.loads(pinned(CROSS));y=json.loads(pinned(MATH));d=build(names,old,scalar,x,y)
    b=(json.dumps(d,indent=2,sort_keys=True)+"\n").encode();assert b==LOCK.read_bytes()
    oldbytes=(ROOT/"compatibility/native-linux-ordinary-admitted-scalar-16k-v6-lock.json").read_bytes();assert hashlib.sha256(oldbytes).hexdigest()=="dbde29f3fc450e58eadd8d5c2336249508e0199222cc51d94fa2d7fa1993a47b"
    oldad=json.loads(oldbytes)["admitted"];new=set(d["admitted"])-set(oldad)
    assert set(oldad)<set(d["admitted"]) and new=={"native_linux_div_s64_round_closest_width_flags_v1","native_linux_div_s64_round_closest_width_kernel_value_v1","native_linux_minmax_explicit_type_flags_v1","native_linux_minmax_explicit_type_value_v1","native_linux_round_closest_mixed_kernel_value_linked_v1","native_linux_round_closest_mixed_kernel_value_v1"}
    assert all({k:v for k,v in x.items() if k!="proof"}=={k:v for k,v in d["admitted"][n].items() if k!="proof"} for n,x in oldad.items())
    controls={}
    def reject(name,c,m):
        try:build(names,old,scalar,c,m)
        except AssertionError:controls[name]=True
        else:raise AssertionError("mutation accepted: "+name)
    c=copy.deepcopy(x);q=next(iter(c["combos"].values()))["stack"];q.pop(next(iter(q)));reject("missing_cross_entry",c,y)
    m=copy.deepcopy(y);q=next(iter(m["sides"].values()))["rows"];q[next(iter(q))]["conservative"]-=1;reject("forged_math_formula",x,m)
    m=copy.deepcopy(y);q=next(iter(m["sides"].values()))["rows"];q.pop(next(iter(q)));reject("missing_math_order_entry",x,m)
    c=copy.deepcopy(x);q=c["math_only_arithmetic_classification"];r=next(iter(q.values()));r["old_margin_formula_value"]-=1;reject("forged_classification",c,y)
    m=copy.deepcopy(y);q=next(iter(m["sides"].values()))["rows"];r=next(iter(q.values()));r["raw"]=4096;r["conservative"]=3*(4096+8)+4096;reject("over_bound_despite_pass",x,m)
    o.mkdir();(o/"reconstructed-lock.json").write_bytes(b)
    report=dict(status="PASS",reconstructed=u.ident(b),byte_identical_to_committed=True,source_count=290,old_266_abi_unchanged=True,newly_admitted=sorted(new),admitted=272,old_original_claims_checked=124*4,math_only_proofs_checked=148*2,math_only_classified=166,held_scalar=18,excluded_buffers=22,controls=controls,whole_linux_acceptance="HOLD",production_changed=False,scope="reconstruction of already observed exact source and stack receipt rows; no new native execution")
    (o/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
