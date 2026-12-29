#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied quota refill -> slice -> bounded ordered amount projection."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_entity_lag_values_lp64_v1_native import check,FIX
from test_linux_sched_cfs_refill_values_lp64_v1_native import model as refill_model,LOCK as REFILL_LOCK
from test_linux_sched_cfs_assign_values_lp64_v1_native import model as assign_model,LOCK as ASSIGN_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
PRIMITIVES={
 'refill':('linux_sched_cfs_refill_values_lp64_v1','native-linux-sched-cfs-refill-v1-20261224'),
 'assign':('linux_sched_cfs_assign_values_lp64_v1','native-linux-sched-cfs-assign-v1-20261224'),
}
def chain(fs,row,counts=None):
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        return (refill_model if role=='refill' else assign_model)(params)
    rc,r=invoke('refill',row[:7],5)
    if rc:return 'refill',None
    quota=row[0];n=row[7];idle=row[8];remaining=row[9:]
    if n>7 or idle>255:return 'domain',None
    pool=r[0];result=list(r)
    for i in range(n):
        rc,a=invoke('assign',(quota,pool,remaining[i],r[4],idle),7)
        if rc:return 'assign',None
        result.extend(a);pool=a[2];idle=a[4]
    return 'accepted',tuple(result+[0]*(7*(7-n)))
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
typedef uint8_t u8;
#define unlikely(x) (x)
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define RUNTIME_INF ((u64)~0ULL)
#define NSEC_PER_USEC 1000L
#define lockdep_assert_held(x) ((void)(x))
static unsigned int sysctl_sched_cfs_bandwidth_slice;
struct cfs_bandwidth {u64 quota,runtime,burst,runtime_snap,burst_time;int nr_burst;u8 idle;int lock;};
struct cfs_rq {s64 runtime_remaining;};
static int intent;
static void start_cfs_bandwidth(struct cfs_bandwidth *unused){(void)unused;intent++;}
'''+(FIX/'cfs-refill.c').read_bytes()+(FIX/'cfs-assign.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_bandwidth bw={.quota=in[0],.runtime=in[1],.burst=in[2],.runtime_snap=in[3],.burst_time=in[4],.idle=in[8]};
    u32 count=in[5];memcpy(&bw.nr_burst,&count,4);sysctl_sched_cfs_bandwidth_slice=in[6];
    __refill_cfs_bandwidth_runtime(&bw);
    out[0]=bw.runtime;out[1]=bw.runtime_snap;out[2]=bw.burst_time;out[3]=(u32)bw.nr_burst;out[4]=sched_cfs_bandwidth_slice();
    for(u64 i=0;i<in[7];i++){
        struct cfs_rq rq={0};memcpy(&rq.runtime_remaining,&in[9+i],8);intent=0;
        u64 *o=out+5+7*i;o[0]=out[4]-rq.runtime_remaining;
        o[6]=__assign_cfs_rq_runtime(&bw,&rq,out[4]);
        o[1]=(u64)rq.runtime_remaining-in[9+i];o[2]=bw.runtime;o[3]=(u64)rq.runtime_remaining;o[4]=bw.idle;o[5]=intent;
    }
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.lag_original)
    for lk,patterns in [(REFILL_LOCK,(rb'static inline u64 sched_cfs_bandwidth_slice\([\s\S]*?\n\}',rb'void __refill_cfs_bandwidth_runtime\([\s\S]*?\n\}')),(ASSIGN_LOCK,(rb'static int __assign_cfs_rq_runtime\([\s\S]*?\n\}',))]:
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:
            raw=(a.fair_original/'fair.c').read_bytes();assert b'\n\n'.join(re.search(p,raw).group(0) for p in patterns)+b'\n'==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'budget-chain'));linked(cold,b,'budget-chain-cold-b')
    assert (b/'budget-chain.so').read_bytes()==(b/'budget-chain-cold-b.so').read_bytes()
    rng=random.Random(0xcf521);rows=[]
    for k in range(8192):
        quota=rng.choice([0,MAX,rng.randrange(1<<64)])
        pool=rng.choice([0,rng.randrange(1<<64)])
        if k%2:quota=rng.randrange(1<<24);pool=rng.randrange(1<<24)
        rows.append((quota,pool,rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(8),rng.randrange(256),
           *(rng.choice([0,MAX,rng.randrange(1<<63,1<<64)]) for _ in range(7))))
    baseline=[0]*16;baseline[0]=100;baseline[6]=1;baseline[7]=7
    for j,v in ((5,1<<32),(7,8),(8,256),(11,1)):
        r=baseline.copy();r[j]=v;rows.append(tuple(r))
    rows.append(tuple(baseline))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();calls=0;drained=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);calls+=row[7];drained+=bool(row[7] and values[0] and not values[5+7*(row[7]-1)+2])
            for c in cs:
                out=(C.c_uint64*54)();c((C.c_uint64*16)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<70Q',*row,*values))
    assert all(stages.get(x,0)>0 for x in ('accepted','refill','domain','assign')) and drained
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('refill',sources['assign'],objs[1],hashes['refill'])
    except ValueError:rejected.append('wrong_refill_identity')
    else:raise AssertionError('wrong provider')
    muts={'refill':(b'smaller:bool = compare.lt(new_runtime,bound)',b'smaller:bool = compare.gt(new_runtime,bound)'),
        'assign':(b'limited_by_pool:bool = compare.lt(sp,sn)',b'limited_by_pool:bool = compare.gt(sp,sn)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1
        mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    receipt={'status':'PASS','scope':'ordinary linked copied CFS refill/slice and bounded ordered amount projection','comparison_cases':len(accepted),
        'accepted_assignment_values':calls,'drained_pool_cases':drained,'stage_counts':stages,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'budget-chain.so').read_bytes()),'provider_identities':hashes,
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
