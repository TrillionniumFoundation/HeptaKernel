#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact finite monotone timing-lag thresholds for supplied gaps 1..D."""
import argparse,collections,hashlib,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,SRC,NAME,LOCK,M32
from test_linux_sched_win_minmax_bounded_jitter_v1_native import advance
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
def prove(w,D):
    # Age triple measured from newest supplied sample, all values strict.
    prev={(0,0,0):None};q=collections.deque(prev)
    while q:
        s=q.popleft()
        for d in range(1,D+1):
            z=advance(s,w,d)
            if z not in prev:prev[z]=(s,d);q.append(z)
    # Mark any supplied historical sample, then explore all subsequent
    # elapsed times up to W. The oldest exact in-window sample is among
    # those mark candidates; its lag is elapsed minus retained age.
    dp=[{} for _ in range(w+1)];dp[0]={s:None for s in prev}
    for t in range(w):
        for s in dp[t]:
            for d in range(1,min(D,w-t)+1):
                dp[t+d].setdefault(advance(s,w,d),(s,d))
    upper=max(t-s[0] for t in range(w+1) for s in dp[t])
    s=min(dp[w],key=lambda s:(s[0],s));assert w-s[0]==upper
    t=w;tail=[]
    while t:s,d=dp[t][s];tail.append(d);t-=d
    head=[]
    while prev[s] is not None:s,d=prev[s];head.append(d)
    return prev,upper,list(reversed(head)),list(reversed(tail)),sum(map(len,dp))
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    source=SRC.read_bytes();r=json.loads(BASE.read_text());assert r['status']=='PASS' and sha(source)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(co,source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();edges=serial=0;proof=[]
    for w in range(1,17):
        for D in range(1,min(w,3)+1):
            prev,bound,head,tail,marked=prove(w,D)
            want_bound=(w-1)//2 if D==1 else w-1 if D==2 else w
            assert bound==want_bound and sum(tail)==w
            for mode in (0,1):
                sign=1 if mode==0 else -1;base=500;t0=M32-1
                for s in sorted(prev):
                    old=tuple(x for age in s for x in ((t0-age)&M32,base-sign*age))
                    for d in range(1,D+1):
                        t=(t0+d)&M32;v=base+sign*d;z=advance(s,w,d)
                        want=(v-sign*z[0],)+tuple(x for age in z for x in ((t-age)&M32,v-sign*age))
                        row=(mode,w,t,v)+old;assert all(cref(c,row)==want for c in cs) and all(call(f,row,7)==(0,want) for f in fs)
                        edges+=1;digest.update(struct.pack('<17Q',*row,*want))
                s=(0,0,0);t=0;start=M32-2;state=(start,base)*3;fs_state=[state]*len(fs);cs_state=[state]*len(cs);history=[0]
                for d in head+tail:
                    t+=d;history.append(t);s=advance(s,w,d);v=base+sign*t;raw=(mode,w,(start+t)&M32,v)
                    want=(v-sign*s[0],)+tuple(x for age in s for x in ((start+t-age)&M32,v-sign*age))
                    for j,f in enumerate(fs):
                        rc,z=call(f,raw+fs_state[j],7,skew=serial%8);assert rc==0 and z==want;fs_state[j]=z[1:]
                    for j,c in enumerate(cs):
                        z=cref(c,raw+cs_state[j]);assert z==want;cs_state[j]=z[1:]
                    serial+=1;digest.update(struct.pack('<11Q',*raw,*want))
                assert t-w in history and t-s[0]-min(x for x in history if t-x<=w)==bound
            proof.append(dict(window=w,max_gap=D,tight_lag=bound,reachable_age_states=len(prev),marked_elapsed_states=marked,witness_prefix=head,witness_last_window=tail))
    assert len(proof)==45
    report=dict(status='PASS',scope='finite exact monotone supplied-sample age state proof, windows 1..16 and gaps 1..min(W,3), no alias; not a generalized theorem for larger windows',comparison_cases=edges+serial,reachable_transition_checks=edges,serial_witness_steps=serial,proof=proof,base_receipt_sha256=sha(BASE.read_bytes()),
       source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='proof'},sort_keys=True))
    print([(x['window'],x['max_gap'],x['tight_lag']) for x in proof])
if __name__=='__main__':main()
