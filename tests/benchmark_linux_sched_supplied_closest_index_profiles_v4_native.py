#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Counterbalanced pure copied numeric benchmark across V2/V3/V4 exact objects."""
import argparse,ctypes as C,itertools,json,statistics,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_supplied_closest_index_profiles_v4_native import ROOT,SRC,OLD,OLD_RECEIPT,NEW_NAMES,OLD_NAMES
from test_linux_sched_supplied_closest_index_profiles_v2_native import ilp_model,getfn
from test_linux_sched_supplied_closest_index_lp64_v1_native import model,U32
from benchmark_linux_sched_supplied_closest_index_profiles_v3_native import HARNESS
V2=ROOT/'src/linux_sched_supplied_closest_index_profiles_v2.hepta';V2_RECEIPT=ROOT/'validation/native-linux-sched-supplied-closest-index-profiles-v2-20261224/receipt.json'
V2_NAMES=('native_linux_sched_supplied_closest_index_lp64_v2','native_linux_sched_supplied_closest_index_ilp32_v1')
CURRENT=ROOT/'validation/native-linux-sched-supplied-closest-index-profiles-v4-20261224/receipt.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--rounds',type=int,default=6);a=p.parse_args();assert a.rounds in (6,12)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());assert sha(a.compiler.read_bytes())==PIN
    sources=[V2,OLD,SRC];receipts=[json.loads(p.read_bytes()) for p in (V2_RECEIPT,OLD_RECEIPT,CURRENT)];libs=[]
    for i,(s,r) in enumerate(zip(sources,receipts),2):
        d=s.read_bytes();assert r['status']=='PASS' and sha(d)==r['source_sha256'];o=objbuild(a.compiler.resolve(),d,b,f'v{i}');assert sha(o.read_bytes())==r['native_object_sha256'];libs.append(linked([o],b,f'v{i}'))
    fss=[[getfn(lib,n) for n in names] for lib,names in zip(libs,(V2_NAMES,OLD_NAMES,NEW_NAMES))]
    c=b/'bench.c';c.write_text(HARNESS);so=b/'bench.so';run(['gcc','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',c,'-o',so]);bench=C.CDLL(str(so)).bench;bench.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_int64,C.c_uint64,C.c_uint64];bench.restype=C.c_uint64
    rows=[];perms=tuple(itertools.permutations(range(3)))
    for w in (0,1):
        for n in (16,64,256):
            reps=32768//n
            for mode in range(4):
                asc=[4*i if mode&2 else 4*i-2*n for i in range(n)];arr=asc[::-1] if mode&1 else asc
                buf=(C.c_uint32*n)(*(x&U32 for x in arr));ptr=C.cast(buf,C.c_void_p)
                for label,q in (('early',asc[0]-1),('mid',asc[n//2]),('late',asc[-1]+1)):
                    want=(model if w==0 else ilp_model)(tuple(arr),q,mode);assert want!=ERR;fs=[C.cast(v[w],C.c_void_p) for v in fss]
                    for f in fs:assert bench(f,ptr,4*n,q,mode,8)==8*want
                    times=[[],[],[]]
                    for k in range(a.rounds):
                        # All six orders occur once per six rounds.
                        for i in perms[(k+len(rows))%6]:
                            start=time.perf_counter_ns();value=bench(fs[i],ptr,4*n,q,mode,reps);elapsed=time.perf_counter_ns()-start;assert value==want*reps;times[i].append(elapsed/reps)
                    med=[statistics.median(t) for t in times];rows.append(dict(profile='LP64' if w==0 else 'ILP32',length=n,mode=mode,query_position=label,rounds=a.rounds,repetitions_per_round=reps,
                        v2_ns=times[0],v3_ns=times[1],v4_ns=times[2],medians_ns=med,v2_over_v4=med[0]/med[2],v3_over_v4=med[1]/med[2],v2_over_v3=med[0]/med[1]))
    groups={}
    for group in ('early','mid','late','all'):
        groups[group]={}
        for key in ('v2_over_v4','v3_over_v4','v2_over_v3'):
            vals=[r[key] for r in rows if group=='all' or r['query_position']==group];groups[group][key]=dict(min=min(vals),median=statistics.median(vals),max=max(vals),faster=sum(x>1 for x in vals),profiles=len(vals))
    result=dict(status='PASS',scope='counterbalanced three exact native ordinary copied numeric versions with same C caller and checked returned indexes; no production timing claim',profiles=len(rows),rounds=a.rounds,grouped=groups,
       actual_calls=sum(3*r['rounds']*r['repetitions_per_round']+24 for r in rows),object_sha256={f'v{i}':r['native_object_sha256'] for i,r in enumerate(receipts,2)},compiler_sha256=PIN,benchmark_c_sha256=sha(HARNESS.encode()),rows=rows,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='rows'},sort_keys=True))
if __name__=='__main__':main()
