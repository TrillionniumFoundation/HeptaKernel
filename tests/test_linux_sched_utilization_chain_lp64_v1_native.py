#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real linked ordinary copied PELT/util-est/capacity chain vs original C."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import struct
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import model as clock_model,call,objbuild,linked,export,primitive_chain,check as check_clock
from test_linux_sched_pelt_average_lp64_v1_native import model as avg_model
from test_linux_sched_util_change_values_v1_native import model as change_model,verify
from test_linux_sched_util_est_values_lp64_v1_native import model as util_model
from test_linux_sched_capacity_values_lp64_v1_native import model as capacity_model,verify as verify_capacity
ROOT=Path(__file__).resolve().parents[1]
PFIX=ROOT/'tests/linux_reference/sched_pelt_locked'
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
LOCK=ROOT/'compatibility/native-linux-sched-utilization-chain-v1-source-lock.json'
M32=(1<<32)-1
PRIMITIVES={
 'clock':('linux_sched_pelt_update_clock_values_lp64_v1','native-linux-sched-pelt-clock-values-v1-20261224'),
 'accumulate':('linux_sched_pelt_accumulate_values_lp64_v1','native-linux-sched-pelt-accumulate-v1-20261224'),
 'decay':('linux_sched_pelt_decay_v1','native-linux-sched-pelt-v1-20261224'),
 'segments':('linux_sched_pelt_segments_v1','native-linux-sched-pelt-segments-v1-20261224'),
 'average':('linux_sched_pelt_average_lp64_v1','native-linux-sched-pelt-average-v1-20261224'),
 'change':('linux_sched_util_change_values_v1','native-linux-sched-util-change-v1-20261224'),
 'util':('linux_sched_util_est_values_lp64_v1','native-linux-sched-util-est-v1-20261224'),
 'capacity':('linux_sched_capacity_values_lp64_v1','native-linux-sched-capacity-values-v1-20261224'),
}
def calculate(row):
    rc,clock=clock_model(*row[:9])
    if rc:return 'clock',None
    oldload,oldrun,oldutil,feature,est,root,weight,*capacity=row[9:]
    if clock[0]:
        rc,avg=avg_model(weight,clock[2],clock[3],clock[4],clock[5]);assert rc==0
        rc,changed=change_model(feature,est)
        if rc:return 'change',None
        est=changed[0]
    else:avg=(0,oldload,oldrun,oldutil)
    rc,util=util_model(feature,est,avg[3],avg[2],root)
    if rc:return 'util',None
    rc,after=util_model(0,util[0],avg[3],avg[2],root);assert rc==0
    post=after[2]
    rc,cap=capacity_model(post,*capacity)
    if rc:return 'capacity',None
    return 'accepted',clock+avg+(est,)+util+(post,)+cap

def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    ph=(PFIX/'sched-pelt.h').read_bytes()
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef int64_t s64;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
#define min(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a<__b?__a:__b; })
#define min_t(t,a,b) ({t __a=(a);t __b=(b);__a<__b?__a:__b;})
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define sched_feat(x) (enabled)
#define trace_sched_util_est_cfs_tp(x) ((void)(x))
#define trace_sched_util_est_se_tp(x) ((void)(x))
static bool enabled;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+ph.replace(b'#include <linux/types.h>',b'')+(FIX/'include-sched-types.h').read_bytes()+
       (PFIX/'capacity-shift.h').read_bytes()+(PFIX/'sched-avg.h').read_bytes()+(PFIX/'mul.c').read_bytes()+
       (PFIX/'decay.c').read_bytes()+(PFIX/'segments.c').read_bytes()+(PFIX/'accumulate.c').read_bytes()+
       (PFIX/'update-clock.c').read_bytes()+(PFIX/'divider.h').read_bytes()+(PFIX/'div-u64.c').read_bytes()+
       (PFIX/'average.c').read_bytes()+(FIX/'util-est-macros.h').read_bytes()+(PFIX/'util-change.c').read_bytes()+b'''
struct sched_entity {struct sched_avg avg;};
struct task_struct {struct sched_entity se;};
struct cfs_rq {struct sched_avg avg;};
'''+(FIX/'util-est.c').read_bytes()+(FIX/'capacity-macros.h').read_bytes()+b'''
static unsigned long cap_mock,orig_mock,hw_mock,freq_mock;
static bool on_mock;
static unsigned long capacity_of(int ignored){(void)ignored;return cap_mock;}
static unsigned long arch_scale_cpu_capacity(int ignored){(void)ignored;return orig_mock;}
static int cpu_rq(int ignored){return ignored;}
static unsigned long hw_load_avg(int ignored){(void)ignored;return hw_mock;}
static unsigned long cpufreq_get_pressure(int ignored){(void)ignored;return freq_mock;}
static bool uclamp_is_used(void){return on_mock;}
'''+(FIX/'capacity-functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out) {
    struct task_struct p={.se.avg={.last_update_time=in[1],.period_contrib=in[2],.load_sum=in[3],.runnable_sum=in[4],
          .util_sum=in[5],.load_avg=in[9],.runnable_avg=in[10],.util_avg=in[11],.util_est=in[13]}};
    struct sched_avg *sa=&p.se.avg;
    enabled=in[12];
    struct cfs_rq enq={.avg.util_est=in[14]},deq={.avg.util_est=in[14]};
    out[0]=___update_load_sum(in[0],sa,in[6],in[7],in[8]);
    out[1]=sa->last_update_time;out[2]=sa->load_sum;out[3]=sa->runnable_sum;out[4]=sa->util_sum;out[5]=sa->period_contrib;
    out[6]=0;
    if(out[0]){
        ___update_load_avg(sa,in[15]);cfs_se_util_change(sa);
        out[6]=get_pelt_divider(sa);
    }
    out[7]=sa->load_avg;out[8]=sa->runnable_avg;out[9]=sa->util_avg;out[10]=sa->util_est;
    out[12]=_task_util_est(&p);out[13]=task_util_est(&p);
    util_est_enqueue(&enq,&p);util_est_dequeue(&deq,&p);out[14]=enq.avg.util_est;out[15]=deq.avg.util_est;
    util_est_update(&p.se);out[11]=sa->util_est;
    out[16]=task_util_est(&p);
    cap_mock=in[18];orig_mock=in[19];hw_mock=in[20];freq_mock=in[21];on_mock=in[22];
    out[17]=get_actual_cpu_capacity(0);out[18]=fits_capacity(out[16],cap_mock);
    out[19]=capacity_greater(cap_mock,orig_mock);out[20]=(u64)util_fits_cpu(out[16],in[16],in[17],0);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None
    return f

def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}

def chain(fs,row,counts,verify_primitive=True):
    def invoke(name,params,n):
        if counts is not None:counts[name]+=1
        return call(fs[name],params,n)
    rc,clock=invoke('clock',row[:9],6)
    if rc:return 'clock',None
    if verify_primitive:
        assert primitive_chain(fs,row[:9],counts)==clock
    oldload,oldrun,oldutil,feature,est,root,weight,*capacity=row[9:]
    if clock[0]:
        rc,avg=invoke('average',(weight,clock[2],clock[3],clock[4],clock[5]),4);assert rc==0
        rc,changed=invoke('change',(feature,est),1)
        if rc:return 'change',None
        est=changed[0]
    else:
        avg=(0,oldload,oldrun,oldutil)
        if counts is not None:counts['unchanged_avg']+=1
    rc,util=invoke('util',(feature,est,avg[3],avg[2],root),5)
    if rc:return 'util',None
    rc,after=invoke('util',(0,util[0],avg[3],avg[2],root),5);assert rc==0
    post=after[2]
    rc,cap=invoke('capacity',(post,*capacity),4)
    if rc:return 'capacity',None
    return 'accepted',clock+avg+(est,)+util+(post,)+cap

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.fair_original,a.pelt_original)
    check_clock(a.pelt_original,a.fair_original);verify_capacity(a.fair_original,a.pelt_original)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];objs2=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b')
        assert x.read_bytes()==y.read_bytes();objs.append(x);objs2.append(y)
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        assert hashes[role]=={'source':saved['source_sha256'],'object':saved['native_object_sha256']}
    lib=linked(objs,b,'util-chain');linked(objs2,b,'util-chain-cold-b')
    assert (b/'util-chain.so').read_bytes()==(b/'util-chain-cold-b.so').read_bytes();fs=funcs(lib)
    rows=[]
    for period in range(1024):
        last=MAX-512 if period%2 else 0
        for raw in (0,1023,1024,1024*(1024-period),2017<<20,1<<52,1<<63,MAX):
            for feature,est,root,caplo,caphi,cap,orig,hw,freq,on in [(0,M32,0,0,1024,1024,1024,0,0,0),
               (1,1<<31|100,0,0,1024,512,1024,100,200,1),(1,100,M32,500,100,0,0,0,0,1)]:
                rows.append(((last+raw)&MAX,last,period,46618,46618*1024,46618*1024,1,1,1,
                   100,100,100,feature,est,root,1024,caplo,caphi,cap,orig,hw,freq,on))
    rng=random.Random(0xcaa)
    for i in range(4096):
        last=rng.randrange(1<<64);raw=rng.randrange(1<<64) if i%2 else rng.randrange(1<<25)
        rows.append(((last+raw)&MAX,last,rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),
            rng.randrange(2),rng.randrange(2),rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),
            rng.randrange(2),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<64),
            rng.randrange(1025),rng.randrange(1025),rng.randrange(1025),rng.randrange(1025),rng.randrange(1025),rng.randrange(1025),rng.randrange(2)))
    base=(1<<20,0,0,0,0,0,1,1,1,0,0,0,1,0,0,1024,0,1024,1024,1024,0,0,1)
    for col,val in [(2,1024),(5,M32+1),(8,2),(12,2),(13,M32+1),(14,M32+1),(22,2)]:
        row=list(base);row[col]=val;rows.append(tuple(row))
    counts={role:0 for role in PRIMITIVES};counts['unchanged_avg']=0;stages={};accepted=[];digest=hashlib.sha256()
    for row in rows:
        want=calculate(row);got=chain(fs,row,counts)
        assert got==want,(row,got,want)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);inp=(C.c_uint64*23)(*row)
            for c in cs:
                out=(C.c_uint64*21)();c(inp,out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<44Q',*row,*values))
    muts={
      'clock_tick':('clock',b'ten_t:u64 = const() {"value":10}',b'ten_t:u64 = const() {"value":9}'),
      'change_flag':('change',b'mask:u64 = const() {"value":2147483647}',b'mask:u64 = const() {"value":2147483646}'),
      'util_margin':('util',b'near:bool = compare.lt(diff,margin)',b'near:bool = compare.le(diff,margin)'),
      'capacity_strict':('capacity',b'fits:bool = compare.lt(util_scale,cap_scale)',b'fits:bool = compare.le(util_scale,cap_scale)'),
    }
    # Explicit mutation controls in addition to generated accepted rows.
    targeted=[list(base) for _ in range(4)]
    targeted[0][0]=512
    targeted[1][13]=1<<31|1
    targeted[2][0]=0;targeted[2][11]=90;targeted[2][10]=90;targeted[2][13]=100
    targeted[3][0]=0;targeted[3][11]=0;targeted[3][13]=0;targeted[3][18]=0;targeted[3][19]=0;targeted[3][22]=0
    detected=[]
    for label,(role,old,new) in muts.items():
        src=sources[role];assert src.count(old)==1
        mut=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mixed=[mut if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+label))
        for row in list(map(tuple,targeted))+accepted:
            if chain(ms,row,None,verify_primitive=False)!=calculate(row):
                detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary linked copied PELT clock/average/util-est/capacity chain',
       'comparison_cases':len(accepted),'stage_counts':stages,'native_calls':counts,'compiled_linked_mutants_detected':detected,
       'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'util-chain.so').read_bytes()),'linked_primitive_hashes':hashes,
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),
       'transcript_sha256':digest.hexdigest(),'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
