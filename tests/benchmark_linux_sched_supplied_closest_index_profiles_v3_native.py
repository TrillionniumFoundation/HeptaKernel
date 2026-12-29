#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Paired ordinary native microbenchmark of frozen V2/V3 pure numeric scans."""
import argparse,ctypes as C,hashlib,json,statistics,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_supplied_closest_index_profiles_v3_native import ROOT,LOCK,SRC,OLD,OLD_RECEIPT,NEW_NAMES,OLD_NAMES
from test_linux_sched_supplied_closest_index_profiles_v2_native import ilp_model,getfn
from test_linux_sched_supplied_closest_index_lp64_v1_native import model,U32
CURRENT=ROOT/'validation/native-linux-sched-supplied-closest-index-profiles-v3-20261224/receipt.json'
HARNESS=r'''
#include <stdint.h>
typedef uint64_t (*numeric_scan)(const void*,uint64_t,int64_t,uint64_t);
uint64_t bench(numeric_scan f,const void *p,uint64_t len,int64_t q,uint64_t mode,uint64_t n) {
    uint64_t total=0;
    for(uint64_t i=0;i<n;++i)total+=f(p,len,q,mode);
    return total;
}
'''
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--rounds',type=int,default=7);a=p.parse_args();assert 5<=a.rounds<=15
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());assert sha(a.compiler.read_bytes())==PIN
    old=json.loads(OLD_RECEIPT.read_bytes());new=json.loads(CURRENT.read_bytes());lock=json.loads(LOCK.read_bytes());assert old['status']==new['status']=='PASS' and lock['prior_v2']['source_sha256']==sha(OLD.read_bytes()) and new['source_sha256']==sha(SRC.read_bytes())
    o=objbuild(a.compiler.resolve(),OLD.read_bytes(),b,'v2');n=objbuild(a.compiler.resolve(),SRC.read_bytes(),b,'v3');assert sha(o.read_bytes())==old['native_object_sha256'] and sha(n.read_bytes())==new['native_object_sha256']
    libs=[linked([o],b,'v2'),linked([n],b,'v3')]
    fss=[[getfn(lib,n) for n in names] for lib,names in zip(libs,(OLD_NAMES,NEW_NAMES))]
    c=b/'bench.c';c.write_text(HARNESS);so=b/'bench.so';run(['gcc','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',c,'-o',so]);bench=C.CDLL(str(so)).bench
    bench.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_int64,C.c_uint64,C.c_uint64];bench.restype=C.c_uint64
    rows=[]
    for w in (0,1):
        for n in (16,64,256):
            reps=32768//n
            for mode in range(4):
                asc=[4*i if mode&2 else 4*i-2*n for i in range(n)];arr=asc[::-1] if mode&1 else asc
                buf=(C.c_uint32*n)(*(x&U32 for x in arr));ptr=C.cast(buf,C.c_void_p)
                for label,q in (('early',asc[0]-1),('mid',asc[n//2]),('late',asc[-1]+1)):
                    want=(model if w==0 else ilp_model)(tuple(arr),q,mode);assert want!=ERR
                    fs=[C.cast(v[w],C.c_void_p) for v in fss]
                    for f in fs:assert bench(f,ptr,4*n,q,mode,8)==8*want
                    times=[[],[]]
                    for k in range(a.rounds):
                        order=(0,1) if k%2==0 else (1,0)
                        for i in order:
                            start=time.perf_counter_ns();value=bench(fs[i],ptr,4*n,q,mode,reps);elapsed=time.perf_counter_ns()-start;assert value==want*reps;times[i].append(elapsed/reps)
                    med=[statistics.median(t) for t in times];rows.append(dict(profile='LP64' if w==0 else 'ILP32',length=n,mode=mode,query_position=label,rounds=a.rounds,repetitions_per_round=reps,
                        old_ns_per_call=times[0],new_ns_per_call=times[1],median_old_ns=med[0],median_new_ns=med[1],speed_ratio=med[0]/med[1]))
    ratios=[r['speed_ratio'] for r in rows];groups={}
    for key in ('early','mid','late'):
        vals=[r['speed_ratio'] for r in rows if r['query_position']==key];groups[key]=dict(min=min(vals),median=statistics.median(vals),max=max(vals),faster=sum(x>1 for x in vals),profiles=len(vals))
    result=dict(status='PASS',scope='paired isolated user-mode supplied-array microbenchmark, same compiled C caller; no production/system timing claim',profiles=len(rows),rounds=a.rounds,median_ratio=statistics.median(ratios),minimum_ratio=min(ratios),maximum_ratio=max(ratios),faster_profiles=sum(x>1 for x in ratios),grouped=groups,
       actual_calls=sum(2*r['rounds']*r['repetitions_per_round']+16 for r in rows),old_object_sha256=old['native_object_sha256'],new_object_sha256=new['native_object_sha256'],compiler_sha256=PIN,benchmark_c_sha256=sha(HARNESS.encode()),rows=rows,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='rows'},sort_keys=True))
if __name__=='__main__':main()
