#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Conditional integer recurrence convergence for ordinary supplied fixed point values."""
import argparse,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_loadavg_values_lp64_v1_native import ROOT,check,oracle,cref,average,power,PIN,MAX,sha
from test_linux_sched_calc_load_scalar_lp64_v1_native import NAME as L,typed as ltyped
from test_linux_sched_calc_load_n_scalar_lp64_v1_native import NAME as N,typed as ntyped,caller
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
Q=2048;B=MAX//Q
def error_model(l,e,a):
    d=l-a;return a+(1 if d>=0 else -1)*(abs(d)*e//Q)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    objs={};ids={}
    for n,build,folder in [(L,objbuild,'calc-load-scalar-v1'),(N,caller,'calc-load-n-scalar-v1')]:
        src=(ROOT/'src'/(n+'.hepta')).read_bytes();pair=[build(co,src,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair
        ids[n]={'source':sha(src),'object':sha(pair[0].read_bytes())};r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[L][i],objs[N][i]],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    ls=[ltyped(v) for v in libs];ns=[ntyped(v) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    digest=hashlib.sha256();rng=random.Random(0x1851);one=steps=fast=equal=ahead=behind=0
    es=(0,1,1023,1024,1884,2014,2037,2047,2048)
    rows=[(l,e,a) for l in (0,1,2,1023,1024,2047,2048,B-1,B) for e in es for a in (0,1,2,1024,B)]
    rows += [(rng.randrange(B+1),rng.randrange(Q+1),rng.randrange(B+1)) for _ in range(4096)]
    for l,e,a in rows:
        want=error_model(l,e,a);assert want==average(l,e,a)
        assert all(f(l,e,a)==want for f in ls) and all(cref(c,(l,e,a,1,11))[2]==want for c in cs)
        assert min(l,a)<=want<=max(l,a) and abs(want-a)==abs(l-a)*e//Q
        assert l==a or e==Q or abs(want-a)<abs(l-a);one+=1;digest.update(struct.pack('<4Q',l,e,a,want))
    # Both explicitly directed inequivalence witnesses of original accelerated fixed power.
    streams=[(2,1884,0,2),(1086,1884,0,2),(0,1884,2,2),(0,1884,1086,2),(B,0,0,8),(0,2048,B,8),(0,2047,B,64),(B,2047,0,64)]
    streams += [(rng.randrange(B+1),rng.choice(es),rng.randrange(B+1),rng.randrange(1,65)) for _ in range(128)]
    witness={}
    for l,e,a,n in streams:
        serial=[l]*2;x=l
        for k in range(n):
            want=error_model(x,e,a)
            for i,f in enumerate(ls):serial[i]=f(serial[i],e,a);assert serial[i]==want
            assert all(cref(c,(x,e,a,1,11))[2]==want for c in cs)
            steps+=1;digest.update(struct.pack('<4Q',x,e,a,want));x=want
        pn=power(e,11,n);assert 0<=pn<=Q
        accelerated=error_model(l,pn,a)
        assert all(f(l,e,a,n)==accelerated for f in ns) and all(cref(c,(l,e,a,n,11))[3]==accelerated for c in cs)
        assert min(l,a)<=accelerated<=max(l,a);fast+=1
        d=abs(accelerated-a)-abs(x-a)
        if d>0:ahead+=1;witness.setdefault('accelerated_farther',[l,e,a,n,x,accelerated])
        elif d<0:behind+=1;witness.setdefault('accelerated_closer',[l,e,a,n,x,accelerated])
        else:equal+=1
        digest.update(struct.pack('<6Q',l,e,a,n,x,accelerated))
        for f in ns:assert f(l,e,a,0)==l and f(l,e,a,1)==error_model(l,e,a)
    assert ahead and behind and witness['accelerated_farther']==[2,1884,0,2,0,1] and witness['accelerated_closer']==[1086,1884,0,2,919,918]
    # The conditional theorem must not leak outside the nonwrapping domain.
    wrap=(MAX,Q,0);w=average(*wrap);assert all(f(*wrap)==w for f in ls) and all(cref(c,wrap+(1,11))[2]==w for c in cs)
    assert w!=error_model(*wrap);digest.update(struct.pack('<4Q',*wrap,w))
    report=dict(status='PASS',scope='conditional ordinary copied fixed-point recurrence, no actual scheduling or clock',one_step_cases=one,serial_steps=steps,accelerated_endpoint_cases=fast,comparison_cases=one+steps+fast+1,serial_streams=len(streams),accelerated_farther_cases=ahead,accelerated_closer_cases=behind,accelerated_equal_cases=equal,witnesses=witness,domain_nonwrap_max=B,outside_domain_wrapping_counterexample=[*wrap,w],provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
