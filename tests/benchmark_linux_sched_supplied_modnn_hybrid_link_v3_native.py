#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three-way ordinary scalar fold/remainder/hybrid benchmark."""
import argparse,ctypes as C,itertools,json,statistics,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_modnn_hybrid_link_v3_native import ROOT,LOCK,SRC,OLD,OLD_RECEIPT,V2,V2_RECEIPT,SYMBOL,get,oldget
from test_linux_sched_supplied_modnn_remainder_link_v2_native import get as getv2
from test_linux_sched_supplied_modnn_fold_values_v1_native import fold,MAX
from benchmark_linux_sched_supplied_modnn_remainder_link_v2_native import HARNESS
CUR=ROOT/'validation/native-linux-sched-supplied-modnn-hybrid-link-v3-20261224/receipt.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--rounds',type=int,default=6);a=p.parse_args();assert a.rounds in (6,12)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir()) and sha(a.compiler.read_bytes())==PIN
    prior=json.loads(OLD_RECEIPT.read_bytes());mid=json.loads(V2_RECEIPT.read_bytes());new=json.loads(CUR.read_bytes());lock=json.loads(LOCK.read_bytes());pin=lock['provider']
    for p0,r in ((OLD,prior),(V2,mid),(SRC,new)):assert r['status']=='PASS' and sha(p0.read_bytes())==r['source_sha256']
    src=(a.provider_root/pin['path']).read_bytes();assert sha(src)==pin['sha256'] and blob(src)==pin['blob']
    o=objbuild(a.compiler.resolve(),OLD.read_bytes(),b,'fold');c2=compile_hia(a.compiler.resolve(),V2.read_bytes(),b,'direct',{SYMBOL:1});c3=compile_hia(a.compiler.resolve(),SRC.read_bytes(),b,'hybrid',{SYMBOL:1});d=objbuild(a.compiler.resolve(),src,b,'div')
    assert sha(o.read_bytes())==prior['native_object_sha256'] and sha(c2.read_bytes())==mid['native_object_sha256'] and sha(c3.read_bytes())==new['native_object_sha256'] and sha(d.read_bytes())==pin['native_object_sha256']
    fs=[C.cast(oldget(linked([o],b,'fold')),C.c_void_p),C.cast(getv2(linked([c2,d],b,'direct')),C.c_void_p),C.cast(get(linked([c3,d],b,'hybrid')),C.c_void_p)]
    c=b/'bench.c';c.write_text(HARNESS);so=b/'bench.so';run(['gcc','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',c,'-o',so]);bench=C.CDLL(str(so)).bench;bench.argtypes=[C.c_void_p,C.c_int64,C.c_uint64,C.c_uint64,C.c_uint64];bench.restype=C.c_int64
    rows=[];reps=32768;orders=tuple(itertools.permutations(range(3)))
    for m in (1,2,3,4,8,15,16,24,30):
        n=(1<<m)-1
        for label,x in (('negative',-123),('already_reduced',n-1),('one_fold',n),('wide',MAX),('mid',MAX//2)):
            want,steps=fold(x,m,n)
            for f in fs:assert bench(f,x,m,n,8)==8*want
            times=[[],[],[]]
            for k in range(a.rounds):
                for i in orders[(k+len(rows))%6]:
                    t=time.perf_counter_ns();v=bench(fs[i],x,m,n,reps);elapsed=time.perf_counter_ns()-t;assert v==want*reps;times[i].append(elapsed/reps)
            med=[statistics.median(v) for v in times]
            rows.append(dict(mm=m,mode=label,model_fold_steps=steps,v1_ns=times[0],v2_ns=times[1],v3_ns=times[2],medians_ns=med,v1_over_v3=med[0]/med[2],v2_over_v3=med[1]/med[2],v1_over_v2=med[0]/med[1],rounds=a.rounds,repetitions_per_round=reps))
    groups={}
    for group in ('negative','already_reduced','one_fold','wide','mid','all'):
        groups[group]={}
        for key in ('v1_over_v3','v2_over_v3','v1_over_v2'):
            vals=[r[key] for r in rows if group=='all' or r['mode']==group];groups[group][key]=dict(min=min(vals),median=statistics.median(vals),max=max(vals),faster=sum(v>1 for v in vals),profiles=len(vals))
    result=dict(status='PASS',scope='three-way isolated ordinary native scalar arithmetic benchmark with same compiled C caller, no actual codec or kernel timing',profiles=len(rows),rounds=a.rounds,grouped=groups,actual_calls=len(rows)*(3*a.rounds*reps+24),
      object_sha256={'v1':sha(o.read_bytes()),'v2':sha(c2.read_bytes()),'v3':sha(c3.read_bytes()),'provider':sha(d.read_bytes())},compiler_sha256=PIN,benchmark_c_sha256=sha(HARNESS.encode()),rows=rows,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='rows'},sort_keys=True))
if __name__=='__main__':main()
