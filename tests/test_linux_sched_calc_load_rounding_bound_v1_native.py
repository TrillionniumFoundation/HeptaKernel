#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact rational finite-horizon rounding bound for copied fixed-point arithmetic."""
import argparse,hashlib,json,random,struct
from fractions import Fraction
from pathlib import Path
from test_linux_sched_loadavg_values_lp64_v1_native import ROOT,check,oracle,cref,power,PIN,MAX,sha
from test_linux_sched_calc_load_convergence_v1_native import Q,B,error_model
from test_linux_sched_calc_load_scalar_lp64_v1_native import NAME as L,typed as ltyped
from test_linux_sched_calc_load_n_scalar_lp64_v1_native import NAME as N,typed as ntyped,caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    objs={};ids={}
    for n,build,folder in [(L,objbuild,'calc-load-scalar-v1'),(N,caller,'calc-load-n-scalar-v1')]:
        src=(ROOT/'src'/(n+'.hepta')).read_bytes();pair=[build(co,src,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair
        ids[n]={'source':sha(src),'object':sha(pair[0].read_bytes())};r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[L][i],objs[N][i]],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    ls=[ltyped(v) for v in libs];ns=[ntyped(v) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x529a);digest=hashlib.sha256();steps=exact_cases=0;max_coeff=Fraction(0);max_error=0;bound_ratio=Fraction(0)
    rows=[(d,e,n) for d in (0,1,2,B) for e in (0,1,1024,1884,2014,2037,2047,Q) for n in (0,1,2,3,7,8,16,64)]
    rows += [(rng.randrange(B+1),rng.randrange(Q+1),rng.randrange(65)) for _ in range(128)]
    for d,e,k in rows:
        # Analyze nonnegative error; original upward/downward symmetry was established independently.
        q=Fraction(e,Q);qk=q**k;p=power(e,11,k);pfrac=Fraction(p,Q)
        assert 0<=p<=Q
        coeff_err=abs(pfrac-qk);assert coeff_err<=min(Fraction(1),Fraction(k,2*Q))
        max_coeff=max(max_coeff,coeff_err)
        S=sum((q**j for j in range(k)),Fraction(0))
        x=d;serial=[d]*2
        for j in range(k):
            y=error_model(x,e,0);assert y==x*e//Q
            for i,f in enumerate(ls):serial[i]=f(serial[i],e,0);assert serial[i]==y
            assert all(cref(c,(x,e,0,1,11))[2]==y for c in cs)
            x=y;steps+=1;digest.update(struct.pack('<3Q',d,e,y))
        y=d*p//Q
        assert all(f(d,e,0,k)==y for f in ns) and all(cref(c,(d,e,0,k,11))[3]==y for c in cs)
        # All comparisons are exact rational; no floating-point tolerance.
        serial_round=d*qk-x;fast_round=d*pfrac-y
        assert (serial_round==0 and S==0) or 0<=serial_round<S
        assert 0<=fast_round<1
        err=abs(y-x);bound=d*min(Fraction(1),Fraction(k,2*Q))+max(S,Fraction(1))
        assert err<=bound
        if k==0:assert err==0
        max_error=max(max_error,err);bound_ratio=max(bound_ratio,Fraction(err)/bound)
        exact_cases+=1;digest.update(struct.pack('<6Q',d,e,k,p,x,y))
    report=dict(status='PASS',scope='conditional ordinary supplied fixed-point accelerated versus serial rounding bound; exact rational arithmetic, no actual scheduler or state',comparison_cases=steps+exact_cases,serial_steps=steps,exact_rational_endpoint_cases=exact_cases,maximum_observed_coefficient_error=[max_coeff.numerator,max_coeff.denominator],maximum_observed_integer_endpoint_difference=max_error,maximum_observed_bound_ratio=[bound_ratio.numerator,bound_ratio.denominator],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
