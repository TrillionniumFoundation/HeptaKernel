#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Paired ordinary scalar fold/remainder benchmark, no codec or system state."""
import argparse,ctypes as C,json,statistics,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_modnn_remainder_link_v2_native import ROOT,LOCK,SRC,OLD,OLD_RECEIPT,SYMBOL,get,oldget
from test_linux_sched_supplied_modnn_fold_values_v1_native import fold,MAX
CUR=ROOT/'validation/native-linux-sched-supplied-modnn-remainder-link-v2-20261224/receipt.json'
HARNESS=r'''
#include <stdint.h>
typedef int64_t (*op)(int64_t,uint64_t,uint64_t);
int64_t bench(op fn,int64_t x,uint64_t m,uint64_t d,uint64_t reps){
 int64_t total=0;for(uint64_t i=0;i<reps;i++)total+=fn(x,m,d);return total;
}
'''
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--rounds',type=int,default=7);a=p.parse_args();assert 5<=a.rounds<=15
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir()) and sha(a.compiler.read_bytes())==PIN
    old=json.loads(OLD_RECEIPT.read_bytes());new=json.loads(CUR.read_bytes());lock=json.loads(LOCK.read_bytes());pin=lock['provider']
    assert sha(OLD.read_bytes())==old['source_sha256'] and sha(SRC.read_bytes())==new['source_sha256'];provider=(a.provider_root/pin['path']).read_bytes();assert sha(provider)==pin['sha256'] and blob(provider)==pin['blob']
    o=objbuild(a.compiler.resolve(),OLD.read_bytes(),b,'fold');caller_obj=compile_hia(a.compiler.resolve(),SRC.read_bytes(),b,'rem',{SYMBOL:1});d=objbuild(a.compiler.resolve(),provider,b,'div')
    assert sha(o.read_bytes())==old['native_object_sha256'] and sha(caller_obj.read_bytes())==new['native_object_sha256'] and sha(d.read_bytes())==pin['native_object_sha256']
    fs=[C.cast(oldget(linked([o],b,'fold')),C.c_void_p),C.cast(get(linked([caller_obj,d],b,'rem')),C.c_void_p)]
    c=b/'bench.c';c.write_text(HARNESS);so=b/'bench.so';run(['gcc','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',c,'-o',so]);bench=C.CDLL(str(so)).bench;bench.argtypes=[C.c_void_p,C.c_int64,C.c_uint64,C.c_uint64,C.c_uint64];bench.restype=C.c_int64
    rows=[];reps=32768
    for m in (1,2,3,4,8,15,16,24,30):
        n=(1<<m)-1
        for label,x in (('negative',-123),('already_reduced',n-1),('one_fold',n),('wide',MAX),('mid',MAX//2)):
            want,steps=fold(x,m,n)
            for f in fs:assert bench(f,x,m,n,8)==8*want
            times=[[],[]]
            for k in range(a.rounds):
                for i in ((0,1) if k%2==0 else (1,0)):
                    t=time.perf_counter_ns();v=bench(fs[i],x,m,n,reps);elapsed=time.perf_counter_ns()-t;assert v==want*reps;times[i].append(elapsed/reps)
            med=[statistics.median(v) for v in times]
            rows.append(dict(mm=m,mode=label,model_fold_steps=steps,old_ns=times[0],new_ns=times[1],median_fold_ns=med[0],median_remainder_ns=med[1],speed_ratio=med[0]/med[1],rounds=a.rounds,repetitions_per_round=reps))
    groups={}
    for group in ('negative','already_reduced','one_fold','wide','mid','all'):
        vals=[r['speed_ratio'] for r in rows if group=='all' or r['mode']==group]
        groups[group]=dict(min=min(vals),median=statistics.median(vals),max=max(vals),faster=sum(v>1 for v in vals),profiles=len(vals))
    result=dict(status='PASS',scope='ordinary isolated native arithmetic scalar benchmark using same C caller; not codec/system performance',profiles=len(rows),rounds=a.rounds,grouped=groups,actual_calls=len(rows)*(2*a.rounds*reps+16),
      old_object_sha256=sha(o.read_bytes()),new_caller_object_sha256=sha(caller_obj.read_bytes()),linked_provider_object_sha256=sha(d.read_bytes()),compiler_sha256=PIN,benchmark_c_sha256=sha(HARNESS.encode()),rows=rows,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='rows'},sort_keys=True))
if __name__=='__main__':main()
