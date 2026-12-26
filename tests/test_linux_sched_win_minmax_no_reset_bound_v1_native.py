#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Proof obligations for universal nonaliased monotone gap<=2 upper bound."""
import argparse,collections,hashlib,itertools,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,SRC,NAME,LOCK,M32
from test_linux_sched_win_minmax_bounded_jitter_v1_native import advance
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
def obligations(w,s,d):
    a,b,c=(x+d for x in s)
    assert c<=w # invariant c_previous<=W-2 and d<=2
    z=advance(s,w,d);x,y,t=z
    assert 1<=x<=w and x>=y>=t>=0
    if a>w:
        reason='slide'
        assert t==0
    elif a==b and a>w//4:
        reason='quarter'
        assert t==0
    elif b==c and a>w//2:
        reason='half'
        assert t==0
    elif a==b:
        reason='unchanged_first_equal'
        assert t<=a<=w//4<=w-2
    elif b==c:
        reason='unchanged_last_equal'
        assert t<=a-1<=w//2-1<=w-2
    else:
        reason='unchanged_distinct'
        assert t<=a-2<=w-2
    assert t<=w-2
    return z,reason
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    source=SRC.read_bytes();r=json.loads(BASE.read_text());assert r['status']=='PASS' and sha(source)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(co,source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();hits=collections.Counter();cases=small=wide=alias_refused_domain=0
    windows=tuple(range(2,17))+(31,32,33,63,64,65,255,256,257,1023,1024,1025,(1<<16)-1,1<<16,(1<<31)-1,1<<31,M32-2,M32-1,M32)
    for w in windows:
        values=range(w+1) if w<=16 else sorted({x+i for x in (0,w//4,w//2,w) for i in (-2,-1,0,1,2) if 0<=x+i<=w})
        for c,b0,a0 in itertools.combinations_with_replacement(values,3):
            if c>w-2:continue
            for d in (1,2):
                # Pure supplied age arithmetic only; exclude histories where
                # an elapsed timestamp word no longer represents that age.
                if a0+d>M32:alias_refused_domain+=1;continue
                s=(a0,b0,c);z,reason=obligations(w,s,d)
                for mode in (0,1):
                    sign=1 if mode==0 else -1;base=M32-d if mode==0 else d;t0=M32-1
                    t=(t0+d)&M32;v=base+sign*d
                    old=tuple(x for age in s for x in ((t0-age)&M32,base-sign*age))
                    want=(v-sign*z[0],)+tuple(x for age in z for x in ((t-age)&M32,v-sign*age))
                    row=(mode,w,t,v)+old
                    assert all(cref(f,row)==want for f in cs) and all(call(f,row,7,skew=cases%8)==(0,want) for f in fs)
                    hits[reason]+=1;cases+=1;small+=w<=16;wide+=w>16;digest.update(struct.pack('<17Q',*row,*want))
    assert len(hits)==6 and small+wide==cases and alias_refused_domain>0
    report=dict(status='PASS',scope='universal integer invariant proof for strict monotone supplied samples W>=2, increments 1/2, nonaliased elapsed words; finite original C/native proof-obligation validation, not universal exhaustive tests',comparison_cases=cases,small_exhaustive_ordered_state_obligations=small,wide_boundary_state_obligations=wide,
       mathematical_alias_excluded_cases=alias_refused_domain,windows=list(windows),branch_obligation_counts=dict(hits),base_receipt_sha256=sha(BASE.read_bytes()),source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,
       full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
