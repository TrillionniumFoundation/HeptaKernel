#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact supplied tick sum-before-convert carry identity, no actual clock or CPU."""
import argparse,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_proc_stat_ticks_chain_v1_native import ROOT,NAME,PROVIDER,TICK,source_check,stat_oracle,stat_cref,pack,ORDER,tick_oracle,PIN,MAX,sha
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
Q=1<<64
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--times-provider-root',type=Path,required=True)
    for n in ('proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;ext,ts=source_check(a)
    src=(ROOT/'src'/(NAME+'.hepta')).read_bytes();r=json.loads((ROOT/'validation/native-linux-sched-proc-stat-sum-v1-20261224/receipt.json').read_text())
    objs={};ids={}
    for n,s,sh in [(NAME,src,r['native_object_sha256']),('linux_times_values_v1',ts,ext['object_sha256'])]:
        pair=[objbuild(co,s,b,n+'-'+v) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes() and sha(pair[0].read_bytes())==sh;objs[n]=pair;ids[n]={'source':sha(s),'object':sh}
    libs=[linked([objs[n][i] for n in objs],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[(export(l,NAME),export(l,PROVIDER)) for l in libs]
    cs=[stat_oracle(b,o,c,s) for c in (False,True) for o,s in [('O0',False),('O2',False),('O1',True)]]
    ts=[tick_oracle(b,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x987c);digest=hashlib.sha256();cases=lanes=wraplanes=0;carries=set();wrapcounts=set();min_diff=0;max_diff=0
    groups=[[],[(MAX,)*10],[(MAX,)*10]*4]
    for n in range(1,5):
        # All carry counts 0..n-1 are reachable independently of whole ticks.
        for carry in range(n):
            v=[tuple((TICK-1 if j<=carry else 0)+(i+1)*TICK for i in range(10)) for j in range(n)]
            groups.append(v)
        groups.extend([[(TICK-1,)*10]*n,[(MAX,)*10]*n])
    for j in range(2048):
        n=rng.randrange(5);limit=MAX if j%2 else MAX//max(1,n)
        groups.append([tuple(rng.randrange(limit+1) for _ in range(10)) for _ in range(n)])
    for g in groups:
        n=len(g);row=pack(g);raw=[];ticks=[]
        for i in ORDER:
            s=sum(v[i] for v in g);k=s//Q;rems=sum(v[i]%TICK for v in g);before=sum(v[i]//TICK for v in g)
            x=s%Q;y=x//TICK;diff=y-before
            assert diff==(rems-k*Q)//TICK
            if not k:
                assert 0<=diff<=max(0,n-1);carries.add((n,diff));max_diff=max(max_diff,diff)
            else:
                assert 1<=k<=n-1;wrapcounts.add(k);wraplanes+=1;min_diff=min(min_diff,diff)
            raw.append(x);ticks.append(y);lanes+=1
        raw,ticks=tuple(raw),tuple(ticks)
        assert all(stat_cref(c,row)==raw for c in cs) and all(tuple(f(v) for v in raw)==ticks for f in ts)
        for f,h in fs:assert call(f,row,10)==(0,raw) and tuple(call(h,(v,),1)[1][0] for v in raw)==ticks
        digest.update(struct.pack('<61Q',*row,*raw,*ticks));cases+=1
    assert all((n,c) in carries for n in range(1,5) for c in range(n)) and wrapcounts=={1,2,3} and max_diff==3
    report=dict(status='PASS',scope='ordinary supplied aggregate raw-to-tick exact carry identity, no actual CPU/clock/files/state',comparison_cases=cases,scalar_lane_checks=lanes,wrapped_raw_sum_lanes=wraplanes,observed_wrapped_sum_counts=sorted(wrapcounts),no_wrap_carry_pairs=sorted(carries),max_observed_nonwrap_tick_difference=max_diff,min_observed_wrapped_tick_difference=min_diff,provider_identities=ids,compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
