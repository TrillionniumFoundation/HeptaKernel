#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite exact age-state reachability for supplied strictly monotone samples, steps 1/2."""
import argparse,collections,hashlib,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,SRC,NAME,LOCK,M32
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
def advance(s,w,d):
    a,b,c=(x+d for x in s)
    if c>w:return (0,0,0)
    if a>w:
        a,b,c=b,c,0
        if a>w:a,b,c=b,c,0
    elif b==a and a>w//4:b=c=0
    elif c==b and a>w//2:c=0
    assert w>=a>=b>=c>=0;return a,b,c
def graph(w):
    initial=((0,0,0),0);prev={initial:(None,None)};q=collections.deque([initial])
    while q:
        st,t=q.popleft()
        for d in (1,2):
            n=(advance(st,w,d),min(w+1,t+d))
            if n not in prev:prev[n]=((st,t),d);q.append(n)
    warm=sorted(st for st,t in prev if t==w+1);assert warm;mn=min(s[0] for s in warm);assert mn==1
    # Mark a supplied sample at any reachable warm state; search exact W
    # subsequent time units. This avoids tracking all historical values.
    dp=[{} for _ in range(w+1)];dp[0]={s:None for s in warm}
    for t in range(w):
        for st in dp[t]:
            for d in (1,2):
                if t+d<=w:dp[t+d].setdefault(advance(st,w,d),(st,d))
    targets=sorted(s for s in dp[w] if s[0]==mn);assert targets
    s=targets[0];t=w;tail=[]
    while t:s,d=dp[t][s];tail.append(d);t-=d
    tail.reverse();state=(s,w+1);head=[]
    while prev[state][0] is not None:state,d=prev[state];head.append(d)
    history=list(reversed(head))+tail;assert sum(tail)==w
    return prev,warm,mn,history,len(head)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    source=SRC.read_bytes();r=json.loads(BASE.read_text());assert r['status']=='PASS' and sha(source)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(co,source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();transitions=serial=0;proof=[]
    for w in (8,16,32):
        prev,warm,mn,path,mark=graph(w)
        # The abstraction retains every reachable age triple. Test each outgoing
        # transition at ordinary timestamps near modular wrap in both directions.
        states=sorted({s for s,t in prev})
        for mode in (0,1):
            sign=1 if mode==0 else -1;t0=M32-1;base=1000
            for s in states:
                old=tuple(x for age in s for x in ((t0-age)&M32,base-sign*age))
                for d in (1,2):
                    age=advance(s,w,d);t=(t0+d)&M32;v=base+sign*d
                    want=(v-sign*age[0],)+tuple(x for z in age for x in ((t-z)&M32,v-sign*z))
                    row=(mode,w,t,v)+old;assert all(cref(c,row)==want for c in cs) and all(call(f,row,7)==(0,want) for f in fs);transitions+=1;digest.update(struct.pack('<17Q',*row,*want))
            t=0;history=[0];s=(0,0,0);start=M32-2;value=lambda t:base+sign*t
            states_native=[(start,value(0))*3 for _ in fs];states_c=[states_native[0] for _ in cs]
            for i,d in enumerate(path,1):
                t+=d;history.append(t);s=advance(s,w,d);raw=(mode,w,(start+t)&M32,value(t));want=(value(t-s[0]),)+tuple(x for age in s for x in ((start+t-age)&M32,value(t-age)))
                for j,f in enumerate(fs):
                    rc,out=call(f,raw+states_native[j],7,skew=i%8);assert rc==0 and out==want;states_native[j]=out[1:]
                for j,c in enumerate(cs):
                    out=cref(c,raw+states_c[j]);assert out==want;states_c[j]=out[1:]
                serial+=1;digest.update(struct.pack('<11Q',*raw,*want))
            assert sum(path[mark:])==w and t-w in history and s[0]==1
            oldest=min(x for x in history if t-x<=w);gap=(t-s[0])-oldest
            assert gap==w-1 and abs(value(t-s[0])-value(oldest))==w-1
        proof.append(dict(window=w,reachable_capped_elapsed_states=len(prev),distinct_age_states=len(states),warm_reachable_age_states=len(warm),minimum_warm_retained_age=mn,tight_time_lag=w-1,uniform_unit_step_tight_lag=(w+1)//2-1,witness_mark_index=mark,witness_increments=path,witness_final_time=t))
    report=dict(status='PASS',scope='complete finite age abstraction for supplied strictly monotone step 1/2 streams at three fixed windows, independent proof and original C/native; no original KUnit or live clock/state',comparison_cases=transitions+serial,reachable_transition_checks=transitions,serial_witness_checks=serial,proof=proof,base_receipt_sha256=sha(BASE.read_bytes()),source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,compiler_sha256=PIN,full_upstream_verified=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='proof'},sort_keys=True));print([(v['window'],v['reachable_capped_elapsed_states'],v['warm_reachable_age_states'],v['tight_time_lag'],len(v['witness_increments'])) for v in proof])
if __name__=='__main__':main()
