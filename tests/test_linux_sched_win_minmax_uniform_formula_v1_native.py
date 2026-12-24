#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Analytic strict monotone unit steps: retained-time gap cycle, finite horizon."""
import argparse,hashlib,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,SRC,NAME,LOCK,M32
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
def arrivals(w):
    q,h=w//4,w//2
    return (q+1,h+1),((w+1,q),(w+q+2,h-q-1),(w+h+2,w-h-1))
def bound(w,H):
    return max([0]+[lag for t,lag in arrivals(w)[1] if t<=H])
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    source=SRC.read_bytes();r=json.loads(BASE.read_text());assert r['status']=='PASS' and sha(source)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(co,source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();checks=serial=0;proof=[]
    windows=list(range(2,65))+[127,128,129,1023,1024,1025,65535,65536,65537,1<<30,(1<<31)-1,1<<31,2863311528,2863311529,2863311530,2863311531,M32-2,M32-1,M32]
    for w in windows:
        (quarter,half),first3=arrivals(w);q,h=w//4,w//2
        gaps=(q+1,h-q,w-h);assert min(gaps)>0 and sum(gaps)==w+1 and max(gaps)==(w+1)//2
        events=[(quarter,(0,quarter,quarter)),(half,(0,quarter,half))]
        state=events[-1][1]
        for _ in range(6):
            t=state[0]+w+1
            if t>M32:break
            z=(state[1],state[2],t);events.append((t,z));state=z
        assert all(t==v[2] for t,v in events)
        for mode in (0,1):
            value=(lambda t:t) if mode==0 else (lambda t:M32-t)
            start=M32-3
            def pack(st):return tuple(x for t in st for x in ((start+t)&M32,value(t)))
            def expected(st):return (value(st[0]),)+pack(st)
            def row(t,st):return (mode,w,(start+t)&M32,value(t))+pack(st)
            prior=(0,0,0);last=0
            for t,next_state in events:
                if t>last+1: # last non-event transition immediately before
                    inp=row(t-1,prior);want=expected(prior)
                    assert all(cref(c,inp)==want for c in cs) and all(call(f,inp,7)==(0,want) for f in fs)
                    checks+=1;digest.update(struct.pack('<17Q',*inp,*want))
                inp=row(t,prior);want=expected(next_state)
                assert all(cref(c,inp)==want for c in cs) and all(call(f,inp,7)==(0,want) for f in fs)
                checks+=1;digest.update(struct.pack('<17Q',*inp,*want))
                prior=next_state;last=t
                if t>w:
                    lag=prior[0]-(t-w);assert lag in {x-1 for x in gaps} and 0<=lag<=bound(w,t)
            # Exhaustive sequential prefix for small W checks running-max
            # bound at every horizon, not merely at discontinuities.
            if w<=64:
                state=(0,0,0);current_max=0;native_states=[pack(state)]*len(fs);c_states=[pack(state)]*len(cs)
                for t in range(1,4*(w+1)+1):
                    if state[0]+w+1==t:state=(state[1],state[2],t)
                    elif t==quarter:state=(0,t,t)
                    elif t==half:state=(0,quarter,t)
                    want=expected(state);prefix=(mode,w,(start+t)&M32,value(t))
                    for j,f in enumerate(fs):
                        rc,z=call(f,prefix+native_states[j],7,skew=t%8);assert rc==0 and z==want;native_states[j]=z[1:]
                    for j,c in enumerate(cs):
                        z=cref(c,prefix+c_states[j]);assert z==want;c_states[j]=z[1:]
                    current_max=max(current_max,state[0]-max(0,t-w));assert current_max==bound(w,t)
                    serial+=1;digest.update(struct.pack('<11Q',*prefix,*want))
        proof.append(dict(window=w,gap_cycle=gaps,first_slide_peaks=first3,universal_upper=(w-1)//2,u32_max_horizon_tight_lag=bound(w,M32)))
    report=dict(status='PASS',scope='analytic unit-gap strict monotone retained-time recurrence and exact finite supplied u32 horizon formula, independent original C/native checks; no time source',
        comparison_cases=checks+serial,analytic_milestone_checks=checks,serial_prefix_checks=serial,profiles=proof,base_receipt_sha256=sha(BASE.read_bytes()),source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,
        full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='profiles'},sort_keys=True));print(proof[-7:])
if __name__=='__main__':main()
