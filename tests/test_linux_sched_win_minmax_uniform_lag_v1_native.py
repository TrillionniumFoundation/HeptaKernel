#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derived exact temporal lag bound for ordinary uniformly sampled strictly monotone values."""
import argparse,hashlib,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,model,SRC,NAME,LOCK,M32
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
def ranks(M,last):
    if M<2:return None
    q=M//4+1;h=M//2+1;e=M+1;assert 0<q<h<e
    a=[0,q,h]
    while a[-1]<last+2*e:a.append(a[-3]+e)
    return q,h,e,a
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    source=SRC.read_bytes();r=json.loads(BASE.read_text());assert r['status']=='PASS' and sha(source)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(co,source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();streams=steps=wraps=bound_witnesses=0;max_observed=0;params=set()
    for M in (*range(33),63,64,127,255):
        for stride in (1,3,17,1024):
            for rem in sorted({0,stride-1}):
                win=M*stride+rem;assert win<=M32 and (M+1)*stride<=M32 and win//stride==M
                last=4*(M+1)+2
                schedule=ranks(M,last);bound=max(0,(M+1)//2-1)
                if schedule:
                    q,h,e,aa=schedule
                    assert q==win//4//stride+1 and h==win//2//stride+1
                    assert max(q,h-q,e-h)-1==bound
                for mode in (0,1):
                    gain=7 if (M+stride+rem)%2 else 1;base=M32 if mode else 0;sign=-1 if mode else 1
                    value=lambda j:base+sign*gain*j
                    start=M32-2*stride;timestamp=lambda j:(start+j*stride)&M32
                    states=[(timestamp(0),value(0))*3 for _ in fs];cstates=[states[0] for _ in cs];py=states[0];idx=0;maxlag=0
                    for j in range(1,last+1):
                        row=(mode,win,timestamp(j),value(j));status,want=model(row+py);assert status==0;py=want[1:]
                        for i,f in enumerate(fs):
                            rc,z=call(f,row+states[i],7,skew=j%8);assert rc==0 and z==want;states[i]=z[1:]
                        for i,c in enumerate(cs):
                            z=cref(c,row+cstates[i]);assert z==want;cstates[i]=z[1:]
                        oldest=max(0,j-M)
                        actual=(want[0]-base)//(sign*gain);assert oldest<=actual<=j
                        lag=actual-oldest;maxlag=max(maxlag,lag);assert lag<=bound
                        assert abs(want[0]-value(oldest))==gain*lag
                        if schedule:
                            q,h,e,aa=schedule
                            if j<q:pred=(0,0,0)
                            elif j<h:pred=(0,q,q)
                            elif j<e:pred=(0,q,h)
                            else:
                                while aa[idx]<oldest:idx+=1
                                pred=tuple(aa[idx:idx+3])
                            expected=(value(pred[0]),)+tuple(z for k in pred for z in (timestamp(k),value(k)))
                            assert want==expected
                        else:assert actual==oldest
                        wraps+=int(start+j*stride>M32)
                        steps+=1;digest.update(struct.pack('<11Q',*row,*want))
                    assert maxlag==bound;streams+=1;bound_witnesses+=int(bound>0);max_observed=max(maxlag,max_observed);params.add((M,stride,rem))
    report=dict(status='PASS',scope='derived exact rank-lag bound for strictly monotone uniformly spaced mathematical samples only, no actual clock or state; no original KUnit claim',comparison_cases=steps,serial_streams=streams,parameter_profiles=len(params),nonzero_tight_bound_witness_streams=bound_witnesses,observed_max_rank_lag=max_observed,wrapped_timestamp_steps=wraps,base_receipt_sha256=sha(BASE.read_bytes()),source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),native_cold_objects_identical=True,linked_shared_cold_identical=True,compiler_sha256=PIN,full_upstream_verified=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
