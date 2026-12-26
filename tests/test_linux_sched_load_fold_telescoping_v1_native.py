#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact additive telescoping of ordinary supplied signed numeric differences."""
import argparse,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_load_fold_lp64_v1_native import ROOT,NAME,SRC,check,oracle,cref,model,i64,M32,S
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--fair-original',type=Path,required=True);p.add_argument('--loadavg-original',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a)
    s=SRC.read_bytes();r=json.loads((ROOT/'validation/native-linux-sched-load-fold-v1-20261224/receipt.json').read_text());objs=[objbuild(co,s,b,'cold-'+v) for v in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(s)==r['source_sha256'] and sha(objs[0].read_bytes())==r['native_object_sha256']
    libs=[linked([o],b,'link-'+str(i)) for i,o in enumerate(objs)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[export(l,NAME) for l in libs];cs=[oracle(b,o,t) for o,t in [('O0',False),('O2',False),('O1',True)]]
    rng=random.Random(0x7159);digest=hashlib.sha256();valid=bad=zeros=wide=0
    # Construct desired signed next values through supplied zero running/adjust fields.
    streams=[(-S,[(0,0,-1&MAX),(0,0,0),(0,0,S-1)]),(S-1,[(0,0,0),(0,0,S),(0,0,S)]),(0,[(0,0,1),(0,0,1),(M32+1,0,0),(0,S,0),(0,0,0)])]
    for j in range(128):
        init=rng.randrange(-S,S);v=[]
        for k in range(64):
            if k%4==0:v.append((rng.randrange(M32+1),rng.randrange(1<<64),rng.randrange(1<<64)))
            else:v.append((0,0,rng.randrange(1<<64)))
        streams.append((init,v))
    for stream_index,(init,seq) in enumerate(streams):
        olds=[init&MAX]*2;old=init;delta_sum=0
        for v in seq:
            row=v+(old&MAX,);rc,out=model(*row)
            if rc:
                for j,f in enumerate(fs):assert call(f,v+(olds[j],),2)==(ERR,None)
                bad+=1;digest.update(struct.pack('<7Q',*row,ERR,0,0));continue
            delta,active=map(i64,out);assert active-old==delta
            assert all(cref(f,row)==out for f in cs)
            delta_sum+=delta;old=active
            for j,f in enumerate(fs):
                rc0,new=call(f,v+(olds[j],),2);assert (rc0,new)==(0,out);olds[j]=new[1]
            assert delta_sum==old-init
            valid+=1;zeros+=int(delta==0);digest.update(struct.pack('<7Q',*row,0,*out))
        wide+=int(not -S<=delta_sum<S)
        if stream_index==0:assert delta_sum==MAX
        elif stream_index==1:assert delta_sum==-MAX
    assert wide>=2
    report=dict(status='PASS',scope='ordinary copied signed numeric fold telescoping only, no actual runqueue, atomic, CPU or process state',comparison_cases=valid,serial_streams=len(streams),guarded_domain_refusals=bad,zero_deltas=zeros,streams_with_exact_sum_outside_signed64=wide,directed_sum_positive=MAX,directed_sum_negative=-MAX,source_sha256=sha(s),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
