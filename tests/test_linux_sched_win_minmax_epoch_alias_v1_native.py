#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two histories with identical observed timestamp words, but different exact windows."""
import argparse,hashlib,json,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_win_minmax_copy_v1_native import check,oracle,cref,model,SRC,NAME,LOCK,M32
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'validation/native-linux-sched-win-minmax-v1-20261224/receipt.json'
CYCLE=1<<32
def exact(mode,w,t,samples):
    current=[v for x,v in samples if 0<=t-x<=w]
    return min(current) if mode==0 else max(current)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.original)
    source=SRC.read_bytes();r=json.loads(BASE.read_text());assert r['status']=='PASS' and sha(source)==r['source_sha256'] and sha(LOCK.read_bytes())==r['source_lock_sha256']
    objs=[objbuild(co,source,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'linked-'+str(i)) for i,o in enumerate(objs)];assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(l,NAME) for l in libs];cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    digest=hashlib.sha256();pairs=alias=control=0;raw_wrap=0
    windows=(1,2,3,4,8,16,31,32,127,1024,65536,1<<31,M32)
    for mode in (0,1):
        for w in windows:
            ds=sorted({1,max(1,w//4),max(1,w//2),w} | ({w+1} if w<M32 else set()))
            for d in ds:
                for start in (0,7,M32-w, M32-1,M32):
                    for old,new in ((0,M32),(10,39),(M32-1,M32)):
                        if mode:old,new=new,old
                        for cycles in (1,2,7):
                            # Both histories begin from the exact same initial sample.
                            # Only the unobserved number of elapsed cycles differs.
                            ta=start+d;tb=ta+CYCLE*cycles;raw=ta&M32
                            row=(mode,w,raw,new)+ (start,old)*3
                            assert raw==tb&M32
                            wa=exact(mode,w,ta,((start,old),(ta,new)))
                            wb=exact(mode,w,tb,((start,old),(tb,new)))
                            want=model(row);assert want[0]==0 and want[1][0]==wa
                            assert all(cref(c,row)==want[1] for c in cs) and all(call(f,row,7,skew=pairs%8)==want for f in fs)
                            if d<=w:assert wa==old and wb==new and wa!=wb;alias+=1
                            else:assert wa==wb==new;control+=1
                            raw_wrap+=ta>M32
                            digest.update(struct.pack('<22Q',*row,*want[1],ta,tb,wa,wb,cycles));pairs+=1
    assert alias and control and raw_wrap and alias+control==pairs
    report=dict(status='PASS',scope='two supplied mathematical histories with identical raw 32-bit words; exact finite-window extrema cannot distinguish unobserved full cycles; isolated copy only',
       comparison_cases=pairs,paired_hypothetical_histories=2*pairs,distinct_expected_alias_pairs=alias,same_expected_negative_control_pairs=control,near_wrap_pairs=raw_wrap,windows=list(windows),extra_cycles=[1,2,7],
       no_epoch_information_theorem=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,base_receipt_sha256=sha(BASE.read_bytes()),
       source_sha256=sha(source),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,
       transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
