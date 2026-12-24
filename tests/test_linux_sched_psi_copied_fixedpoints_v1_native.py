#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed-point interval for ordinary supplied percentage recurrence, no actual PSI."""
import argparse,hashlib,json,random,struct
from fractions import Fraction
from pathlib import Path
from test_linux_sched_psi_avgs_lp64_v2_native import NAME,SAMPLE,LOCK,native_import
from test_linux_sched_psi_avgs_lp64_v1_native import ROOT,P1,P2,P3,EXPS,check,oracle,cref,power,model
from test_linux_sched_nice_values_v1_native import PIN,sha,blob
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
Q=2048
def fp(x,e,p,P):return P-e*(P-p*x//Q)//Q
def bounds(e,p,P):
    f=lambda x:fp(x,e,p,P)-x
    l,r=0,P
    while l<r:
        m=(l+r)//2
        if f(m)>0:l=m+1
        else:r=m
    lo=l;l,r=0,P
    while l<r:
        m=(l+r+1)//2
        if f(m)<0:r=m-1
        else:l=m
    hi=l
    assert 0<=lo<=hi<=P and f(lo)==f(hi)==0
    assert lo==0 or f(lo-1)>0
    assert hi==P or f(hi+1)<0
    return lo,hi
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('psi','math','loadavg'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext=check(a);lock=json.loads(LOCK.read_text());samp=lock['sample'];sb=(ROOT/samp['source_path']).read_bytes();sl=(ROOT/samp['source_lock_path']).read_bytes();assert sha(sb)==samp['source_sha256'] and blob(sb)==samp['source_blob'] and blob(sl)==samp['source_lock_blob']
    specs={NAME:{P1:3,P2:3,SAMPLE:1},P1:{},P2:{P1:1},P3:{},SAMPLE:{P3:1}}
    objs={};ids={};r=json.loads((ROOT/'validation/native-linux-sched-psi-avgs-v2-20261224/receipt.json').read_text())
    keys={P1:'calc_load',P2:'calc_load_n',P3:'div_u64',SAMPLE:'psi_sample'}
    for n,im in specs.items():
        src=(ROOT/'src'/(n+'.hepta')).read_bytes()
        pair=[native_import(co,src,b,n+'-'+v,im) if im else objbuild(co,src,b,n+'-'+v) for v in ('a','b')]
        assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(src),'object':sha(pair[0].read_bytes())}
        z=r['provider_identities'][keys[n]] if n in keys else {'source':r['source_sha256'],'object':r['native_object_sha256']}
        assert all(ids[n][k]==z[k] for k in ids[n])
    libs=[linked([objs[n][i] for n in specs],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[export(l,NAME) for l in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    digest=hashlib.sha256();cases=0
    def ev(values,m,t,d):
        nonlocal cases
        row=tuple(values)+(m,t,d);P=(t*100//d)*Q;want=tuple(fp(x,e,power(e,11,m),P) for x,e in zip(values,EXPS))
        assert model(row)==(0,want) and all(cref(c,row)==want for c in cs) and all(call(f,row,3)==(0,want) for f in fs)
        digest.update(struct.pack('<9Q',*row,*want));cases+=1;return want
    rng=random.Random(0x6505);maxwidth=0;maxwitness=None;endpoints=0;records={}
    settings=[(pct,m) for pct in (0,1,2,50,99,100) for m in (0,1,2,3,31,60,1000,1<<30)]
    settings += [(rng.randrange(101),rng.randrange(1000)) for _ in range(64)]
    for pct,m in settings:
        P=pct*Q;pows=[power(e,11,m) for e in EXPS];iv=[bounds(e,k,P) for e,k in zip(EXPS,pows)]
        lo=tuple(v[0] for v in iv);hi=tuple(v[1] for v in iv)
        assert ev(lo,m,pct,100)==lo and ev(hi,m,pct,100)==hi
        before=tuple(max(0,x-1) for x in lo);after=tuple(min(P,x+1) for x in hi)
        a0=ev(before,m,pct,100);a1=ev(after,m,pct,100)
        assert all(a>=x for a,x in zip(a0,before)) and all(a<=x for a,x in zip(a1,after))
        for e,k,(l,h) in zip(EXPS,pows,iv):
            q=Fraction(e,Q);pfrac=Fraction(k,Q);beta=1-q*pfrac;star=(1-q)*P/beta
            for x in (l,h):assert star-q/beta<x<star+1/beta
            assert h-l<=int((1+q)/beta)
            if h-l+1>maxwidth:maxwidth=h-l+1;maxwitness=[pct,m,e,l,h]
        if (pct,m) in [(100,1),(1,2),(100,0)]:records[f'{pct}:{m}']=[list(v) for v in iv]
        endpoints+=len(iv)
    # Actual prior output fed until stable from both abstract endpoints, not a runtime task.
    serialsteps=0
    for pct,m in ((100,1),(1,2),(100,0)):
        P=pct*Q;iv=[bounds(e,power(e,11,m),P) for e in EXPS]
        for start,target,sign in [((0,)*3,tuple(v[0] for v in iv),1),((P,)*3,tuple(v[1] for v in iv),-1)]:
            x=start
            for step in range(4096):
                y=ev(x,m,pct,100);serialsteps+=1
                assert all(sign*(v-u)>=0 for u,v in zip(x,y))
                if y==x:assert y==target;break
                x=y
            else:raise AssertionError('finite witness did not converge within explicit test horizon')
    assert records['100:1']==[[112597,112601],[104095,104111],[102693,102810]]
    report=dict(status='PASS',scope='conditional ordinary supplied percentage recurrence integer fixed-point interval, no actual PSI, scheduler, CPU or control',comparison_cases=cases,interval_endpoint_pairs=endpoints,prior_output_fed_serial_steps=serialsteps,max_observed_fixed_interval_integer_count=maxwidth,max_observed_interval_witness=maxwitness,directed_intervals=records,provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
