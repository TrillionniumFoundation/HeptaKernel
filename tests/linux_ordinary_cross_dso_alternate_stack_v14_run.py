#!/usr/bin/env python3
"""Rebind exact original ordinary stack proof to separate alternate math ELF."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"tests"))
import linux_ordinary_cross_dso_stack_v1_run as original
LOCK=ROOT/"compatibility/native-linux-ordinary-cross-dso-convergence-v1-lock.json"
ALT=ROOT/"docs/evidence/native-linux-ordinary-combined-scalar-alternate-v14-20261224.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("alternate-output","original-pack-proof","alternate-static-receipt","alternate-catalog","output"):p.add_argument("--"+opt,type=Path,required=True)
    p.add_argument("--combo")
    a=p.parse_args();d=a.alternate_output.resolve(strict=True);o=a.output.resolve();proof=a.original_pack_proof.resolve(strict=True)
    l=json.loads(LOCK.read_bytes());alt=json.loads(ALT.read_bytes());baseline=json.loads((proof/"report.json").read_bytes())
    assert alt["status"]=="PASS_ALTERNATE_V14_ACTUAL_16K_SCALAR_STATIC_PENDING" and alt["actual_new_host_guard_gate"]=="PASS" and alt["whole_math_including_buffers_conservative_gate"]=="HOLD" and alt["full_290_conservative_gate"]=="PENDING_INDEPENDENT_REPROOF"
    pl=json.loads((ROOT/"compatibility/native-linux-ordinary-scalar-pack-entry-v1.json").read_bytes())["prior_receipt"];b=(ROOT/pl["path"]).read_bytes()
    assert ident(b)=={k:pl[k] for k in ("bytes","sha256")} and json.loads(b)["stack"]==baseline["stack"]
    if a.combo:
        name=a.combo;assert name in alt["positive"];side=name.split("-extension-")[0];assert side in ("forward","reverse")
        arm=alt["positive"][name];assert arm["observed"]["math_provider_loaded"]==1 and arm["observed"]["old_full_pack_loaded"]==0
        assert arm["observed"]["actual_stack_bytes"]==16384 and arm["observed"]["caller_reserve_bytes_verified"]==4096
        # Same proof routine, exact new loaded math library identity and original
        # unchanged extension; no rewriting of either actual ELF/code.
        l["math_library"]=arm["math"];r=dict(positive={side:dict(extension=arm["extension"])})
        q=original.proof_side(side,d/name,l,r,baseline)
        o.write_text(json.dumps(q,sort_keys=True,indent=2)+"\n");return
    assert a.output==o and not o.exists() and not o.is_relative_to(ROOT);o.mkdir()
    s=a.alternate_static_receipt.read_bytes();assert ident(s)=={k:alt["math_static_receipt"][k] for k in ("bytes","sha256")} and blob(s)==alt["math_static_receipt"]["git_blob"]
    static=json.loads(s);c=a.alternate_catalog.read_bytes();assert ident(c)==alt["math_alternate_catalog"];catalog=json.loads(c)
    r=dict(status="FAIL",new_typed_gate_admission_claimed=False,production_changed=False,whole_linux_acceptance="HOLD",alternate_receipt=ident(ALT.read_bytes()),actual_kernel_caller_qualified=False,combos={})
    try:
        for n in alt["positive"]:
            out=o/(n+".json")
            args=[sys.executable,"-B",str(Path(__file__).resolve()),"--alternate-output",str(d),"--original-pack-proof",str(proof),"--alternate-static-receipt",str(a.alternate_static_receipt),"--alternate-catalog",str(a.alternate_catalog),"--output",str(out),"--combo",n]
            z=subprocess.run(args,capture_output=True,timeout=180);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr);assert z.returncode==0,n
            r["combos"][n]=json.loads(out.read_bytes())
        oldnames=set(next(iter(r["combos"].values()))["stack"]);assert len(oldnames)==124
        math_scalar={n for n,x in catalog["exports"].items() if x["effects"] in ([],["trap"]) and not any(t in ("readbuf","mutbuf") for t in x["hia_arguments"])};assert len(math_scalar)==199 and len(oldnames|math_scalar)==290
        # Do not present another agent's internal bound as this script's
        # independent direct proof. Apply the old formula only as arithmetic
        # classification of that pinned independent bound for math-only entries.
        bounds={}
        for n in sorted(math_scalar-oldnames):
            q=static["actual_exports"][n];v=q["conservative_call_stack_bytes"];b=3*(v+8)+4096
            bounds[n]=dict(pinned_math_internal_bound=v,math_frame_depth=q["max_depth_frames"],old_margin_formula_value=b,classification="HOLD_OVER_OLD_ARITHMETIC_BOUND" if b>16384 else "WITHIN_OLD_ARITHMETIC_BOUND_NOT_CROSS_REPROOF")
        assert len(bounds)==166;hold=sum(x["classification"].startswith("HOLD") for x in bounds.values());assert hold==0
        r.update(status="PASS_ORIGINAL_124_STACK_WITH_ALTERNATE_V14_290_SCALAR_ARITHMETIC_WITHIN_PENDING_INDEPENDENT",original_124_exact_static_bounds=4*124,original_124_maximum=max(x["maximum"] for x in r["combos"].values()),math_only_arithmetic_classification=bounds,math_only_over_bound=hold,math_only_within_bound=len(bounds)-hold,combined_290_conservative_gate="PENDING_INDEPENDENT_REPROOF",alternate_full_actual_290_host_gate="PASS")
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["original_124_exact_static_bounds"],r["original_124_maximum"],"math-only",r["math_only_within_bound"],r["math_only_over_bound"])
if __name__=="__main__":main()
