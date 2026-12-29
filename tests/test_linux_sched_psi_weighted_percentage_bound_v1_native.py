#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Conditional supplied weighted percentage convexity; no actual PSI/CPU/state."""
import argparse,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_psi_statistical_chain_v2_native import ROOT,W,A,F,P1,P2,P3,P4,V2_LOCK,data,receipt,model,chain,oracle,cref,weighted_check,avgs_check,fields_check,weighted_caller,typed_import,fields_caller,n_caller,pack
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export
M32=(1<<32)-1;Q=2048;CAP=100*Q
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('psi','minmax','math','time','loadavg'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext=weighted_check(a);assert avgs_check(a)==ext and fields_check(a)==ext
    lock=json.loads(V2_LOCK.read_text());samp=lock['sample'];assert blob(data(P4))==samp['source_blob'] and blob((ROOT/samp['source_lock_path']).read_bytes())==samp['source_lock_blob']
    builders={W:weighted_caller,A:lambda c,s,b,l:typed_import(c,s,b,l,{P1:3,P2:3,P4:1}),F:fields_caller,P1:objbuild,P2:n_caller,P3:objbuild,P4:lambda c,s,b,l:typed_import(c,s,b,l,{P3:1})}
    receipts={W:'psi-weighted-sample-v1',A:'psi-avgs-v2',F:'psi-fields-v1',P1:'calc-load-scalar-v1',P2:'calc-load-n-scalar-v1'}
    objs={};ids={}
    for n,builder in builders.items():
        s=data(n);pair=[builder(co,s,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
        if n in receipts:
            r=json.loads(receipt(receipts[n]).read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
        else:
            e=ext if n==P3 else samp;assert ids[n]=={'source':e['source_sha256'],'object':e['object_sha256']}
    libs=[linked([objs[n][i] for n in builders],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[tuple(export(l,n) for n in (W,A,F)) for l in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x7812);digest=hashlib.sha256();rows=0;zeros=maxweight=0
    def evaluate(pairs,period,prior,m):
        nonlocal rows
        row=pack(pairs)+tuple(prior)+(m,period,0);rc,z=model(row);assert rc==0
        assert all(cref(c,row)==z for c in cs) and all(chain(f,row)==(0,z) for f in fs)
        digest.update(struct.pack('<36Q',*row,*z));rows+=1;return z
    def domain(pairs,period,prior,m):
        nonlocal zeros,maxweight
        w=sum(w for t,w in pairs);d=sum(t*w for t,w in pairs)
        assert period>0 and period<=M32 and all(0<=t<=period and 0<=q<=M32 for t,q in pairs) and w<=M32
        assert d<=M32*M32<=MAX
        z=evaluate(pairs,period,prior,m);mean=d//max(w,1)
        assert z[:3]==(d,w,mean)
        if w:
            active=[t for t,q in pairs if q];assert min(active)<=mean<=max(active)<=period
        else:assert mean==0;zeros+=1
        assert mean*100<=M32*100<=MAX and 0<=mean*100//period<=100
        assert all(0<=v<=CAP for v in z[3:6])
        for i in (6,8,10):assert 0<=z[i]<=100 and (z[i]<100 or z[i+1]==0)
        maxweight+=int(w==M32)
    for period in (1,2,99,100,M32):
        for pairs in ([],[(period,0)],[(period,M32)],[(0,M32-1),(period,1)],[(period,M32-1),(0,1)],[(period,1),(period,2)]):
            for m in (0,1,60):domain(pairs,period,(0,CAP//2,CAP),m)
    for j in range(2048):
        period=rng.randrange(1,M32+1);remaining=M32;n=rng.randrange(9);pairs=[]
        for i in range(n):
            w=rng.randrange(remaining+1);remaining-=w
            pairs.append((rng.randrange(period+1),w))
        if j%3==0 and pairs:
            t,w=pairs[-1];pairs[-1]=(t,w+remaining)
        domain(pairs,period,tuple(rng.randrange(CAP+1) for _ in range(3)),rng.randrange(1000))
    normal_rows=rows
    # Conditional bound must not be silently extended to divisor narrowing.
    bad=evaluate([(1,M32),(1,2)],1,(0,0,0),0)
    assert bad[:3]==(1<<32|1,1<<32|1,1<<32|1) and min(bad[3:6])>CAP
    # Original low32 zero is outside C-defined divisor domain; guarded adapter only.
    row=pack([(1,M32),(1,1)])+(0,0,0,0,1,0)
    assert model(row)==(ERR,None) and all(chain(f,row)==(ERR,None) for f in fs)
    report=dict(status='PASS',scope='conditional ordinary supplied weighted percentage arithmetic convexity and original narrowing counterexample, no actual PSI/CPU/control',comparison_cases=rows,normalized_domain_rows=normal_rows,zero_weight_rows=zeros,max_u32_weight_rows=maxweight,defined_narrowing_counterexample=list(bad),zero_low32_divisor_refusal=True,provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
