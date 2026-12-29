#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Paired ordinary supplied value microbenchmark, no actual kernel bitmap."""
import argparse,ctypes as C,json,statistics,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_supplied_memweight_v1_native import LOCK,PROVIDER
from test_linux_sched_supplied_bitmap_pair_weight_v1_native import ROOT,N as OLD,IMPORTS as OLD_IMP,val,models
from test_linux_sched_supplied_bitmap_pair_weight_v2_native import N,IMP,native
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
HARNESS='''
#include <stddef.h>
#include <stdint.h>
typedef uint64_t (*candidate)(const void *,size_t,const void *,size_t,uint64_t);
uint64_t bench(candidate f,const void *a,size_t al,const void *b,size_t bl,uint64_t n,uint64_t reps) {
 uint64_t sum=0;
 for(uint64_t i=0;i<reps;i++) sum+=f(a,al,b,bl,n);
 return sum;
}
'''
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    lock=json.loads(LOCK.read_text());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    prior=json.loads((ROOT/'validation/native-linux-sched-supplied-bitmap-pair-weight-v1-20261224/receipt.json').read_text());new=json.loads((ROOT/'validation/native-linux-sched-supplied-bitmap-pair-weight-v2-20261224/receipt.json').read_text())
    h=(root/PROVIDER).read_bytes();assert (sha(h),blob(h))==(lock['paths'][PROVIDER]['sha256'],lock['paths'][PROVIDER]['blob'])
    o=(ROOT/'src'/(OLD+'.hepta')).read_bytes();s=(ROOT/'src'/(N+'.hepta')).read_bytes();assert sha(o)==prior['source_sha256'] and sha(s)==new['source_sha256']
    objs=[compile_hia(co,x,b,n,i) for x,n,i in ((o,'old',OLD_IMP),(s,'new',IMP),(h,'hweight',{}))]
    assert [sha(x.read_bytes()) for x in objs]==[prior['native_object_sha256'],new['native_object_sha256'],lock['provider_object_sha256']]
    lib=linked(objs,b,'both');fs=[C.cast(native(lib,n),C.c_void_p) for n in (OLD,N)]
    cp=b/'bench.c';cp.write_text(HARNESS);so=b/'bench.so';run(['gcc','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',cp,'-o',so]);f=C.CDLL(str(so)).bench;f.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];f.restype=C.c_uint64
    rows=[];calls=0
    for n in (0,1,7,8,63,64,65,127,128,129,1024,8192,32768):
        for m in (1,4):
            ln=(n+7)//8;data0=bytes(val(i,m,31,0) for i in range(ln));data1=bytes(val(i,m,31,1) for i in range(ln))
            x=C.create_string_buffer(data0);y=C.create_string_buffer(data1);w0,w1=models(data0,data1,n);want=w0|(w1<<32)
            reps=min(8192,max(64,131072//max(1,ln)));times=[[],[]]
            for fun in fs:assert f(fun,x,ln,y,ln,n,8)==8*want
            calls+=16
            for k in range(8):
                for i in ((0,1) if (k+len(rows))%2==0 else (1,0)):
                    t=time.perf_counter_ns();v=f(fs[i],x,ln,y,ln,n,reps);dt=time.perf_counter_ns()-t
                    assert v==(want*reps)&((1<<64)-1);times[i].append(dt/reps);calls+=reps
            med=[statistics.median(z) for z in times]
            rows.append(dict(nbits=n,mode=m,reps=reps,old_ns=times[0],new_ns=times[1],medians_ns=med,old_over_new=med[0]/med[1]))
    grouped={}
    for label,select in [('short',lambda r:r['nbits']<64),('one_or_two_groups',lambda r:64<=r['nbits']<=129),('large',lambda r:r['nbits']>=1024),('all',lambda r:True)]:
        x=[r['old_over_new'] for r in rows if select(r)];grouped[label]=dict(profiles=len(x),faster=sum(v>1 for v in x),min=min(x),median=statistics.median(x),max=max(x))
    rec=dict(status='PASS',scope='isolated ordinary same C caller paired native value microbenchmark only',actual_calls=calls,profiles=len(rows),rounds=8,grouped=grouped,rows=rows,object_sha256=[sha(x.read_bytes()) for x in objs],harness_sha256=sha(HARNESS.encode()),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in rec.items() if k!='rows'},sort_keys=True))
if __name__=='__main__':main()
