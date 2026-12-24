#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Linked copied EEVDF avg->lag->deadline->conditional rebase numeric chain."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import struct
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_vruntime_average_values_lp64_v1_native import model as avg_model,verify as verify_avg
from test_linux_sched_entity_lag_values_lp64_v1_native import model as lag_model,check as check_lag
from test_linux_sched_eevdf_deadline_values_lp64_v1_native import model as deadline_model,check as check_deadline
from test_linux_sched_fair_delta_lp64_v1_native import model as fair_model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
LOCK=ROOT/'compatibility/native-linux-sched-eevdf-chain-v1-source-lock.json'
SMAX=(1<<63)-1; M32=(1<<32)-1; HZ=(100,250,300,1000)
PRIMITIVES={
 'average':('linux_sched_vruntime_average_values_lp64_v1','native-linux-sched-vruntime-average-v1-20261224'),
 'lag':('linux_sched_entity_lag_values_lp64_v1','native-linux-sched-lag-values-v1-20261224'),
 'deadline':('linux_sched_eevdf_deadline_values_lp64_v1','native-linux-sched-eevdf-deadline-v1-20261224'),
 'fair':('linux_sched_fair_delta_lp64_v1','native-linux-sched-fair-delta-v1-20261224'),
 'vruntime':('linux_sched_vruntime_values_v1','native-linux-sched-vruntime-values-v1-20261224'),
}
def model(row):
    avg,base,zero,flag,cv,cw,shift,vr,w,ms,hz,previous,delayed,delayzero,deadline,custom,slice_,base_slice=row
    rc,a=avg_model(0,avg,base,zero,flag,cv,cw,shift)
    if rc:return 'average_first',None
    rc,l=lag_model(a[0],vr,ms,w,hz,previous,delayed,delayzero)
    if rc:return 'lag',None
    rc,d=deadline_model(vr,deadline,custom,slice_,base_slice,w)
    if rc:return 'deadline',None
    final=(a[2],a[3])
    if d[3]:
        rc,a2=avg_model(0,a[2],base,a[3],flag,cv,cw,shift)
        if rc:return 'average_second',None
        final=(a2[2],a2[3])
    return 'accepted',a+l+d+final
def oracle(b,opt,hz,sanitize=False):
    label=f'{opt}-{hz}'+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define CONFIG_64BIT 1
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define clamp(a,b,c) __clamp(a,b,c)
#define WARN_ON_ONCE(x) do {if(x)abort();} while(0)
#define sched_feat(x) (delay_zero_mock)
static bool delay_zero_mock;
static unsigned int sysctl_sched_base_slice;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+f'#define HZ {hz}\n'.encode()+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+
       (FIX/'macros.h').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;u64 vruntime,deadline,slice;s64 vlag;unsigned char on_rq,sched_delayed,custom_slice;};
struct cfs_rq {s64 sum_w_vruntime;u64 sum_weight,zero_vruntime,max_slice;unsigned int sum_shift;struct sched_entity *curr;};
static u64 cfs_rq_max_slice(struct cfs_rq *rq){return rq->max_slice;}
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+(FFIX/'fair-functions.c').read_bytes()+
       (FFIX/'avg-weight.c').read_bytes()+(FFIX/'div-s64.c').read_bytes()+(FFIX/'vruntime-average.c').read_bytes()+
       (FIX/'functions.c').read_bytes()+(FIX/'update-deadline.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    (void)ineligible_vruntime;
    struct sched_entity curr={.vruntime=in[4],.h_load={.weight=in[5]},.on_rq=(in[3]==2)};
    struct cfs_rq rq={.sum_weight=in[1],.zero_vruntime=in[2],.sum_shift=in[6],.max_slice=in[9],.curr=in[3]?&curr:0};
    memcpy(&rq.sum_w_vruntime,&in[0],8);
    struct sched_entity se={.vruntime=in[7],.h_load={.weight=in[8]},.sched_delayed=in[12],
            .deadline=in[14],.custom_slice=in[15],.slice=in[16]};
    memcpy(&se.vlag,&in[11],8);delay_zero_mock=in[13];sysctl_sched_base_slice=in[17];
    out[8]=update_entity_lag(&rq,&se);
    out[0]=rq.zero_vruntime;out[1]=out[0]-in[2];out[2]=(u64)rq.sum_w_vruntime;out[3]=rq.zero_vruntime;
    out[4]=rq.zero_vruntime-se.vruntime;out[5]=calc_delta_fair(rq.max_slice+TICK_NSEC,&se);
    out[6]=(u64)entity_lag(&rq,&se,rq.zero_vruntime);out[7]=(u64)se.vlag;
    out[9]=update_deadline(&rq,&se);out[10]=se.slice;out[11]=se.deadline;out[12]=out[9];
    out[13]=(u64)rq.sum_w_vruntime;out[14]=rq.zero_vruntime;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def verify_provider(role,source,obj,expected):
    actual={'source':sha(source),'object':sha(obj.read_bytes())}
    if actual!=expected:raise ValueError(('provider_identity',role))
    return actual
def chain(fs,row,counts=None,cross=True):
    avg,base,zero,flag,cv,cw,shift,vr,w,ms,hz,previous,delayed,delayzero,deadline,custom,slice_,base_slice=row
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        return call(fs[role],params,n)
    rc,a=invoke('average',(0,avg,base,zero,flag,cv,cw,shift),4)
    if rc:return 'average_first',None
    rc,l=invoke('lag',(a[0],vr,ms,w,hz,previous,delayed,delayzero),5)
    if rc:return 'lag',None
    if cross:
        tick=(1000000000+hz//2)//hz
        rc,limit=invoke('fair',(1,(ms+tick)&MAX,0,w),1);assert rc==0 and limit[0]==l[1]
    rc,d=invoke('deadline',(vr,deadline,custom,slice_,base_slice,w),4)
    if rc:return 'deadline',None
    if cross:
        rc,compare=invoke('vruntime',(vr,deadline),9);assert rc==0 and d[0]==1-compare[1]
        if d[0]:
            rc,delta=invoke('fair',(1,d[1],0,w),1);assert rc==0 and ((vr+delta[0])&MAX)==d[2]
    final=(a[2],a[3])
    if d[3]:
        rc,a2=invoke('average',(0,a[2],base,a[3],flag,cv,cw,shift),4)
        if rc:return 'average_second',None
        final=(a2[2],a2[3])
    return 'accepted',a+l+d+final
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.pelt_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    verify_avg(a.fair_original,a.pelt_original);check_lag(a.fair_original,a.lag_original);check_deadline(a.fair_original)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    cs={hz:[oracle(b,'O0',hz),oracle(b,'O2',hz),oracle(b,'O1',hz,True)] for hz in HZ}
    objs=[];objs2=[];hashes={};sources={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b')
        assert x.read_bytes()==y.read_bytes();objs.append(x);objs2.append(y)
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
    fs=funcs(linked(objs,b,'eevdf-chain'));linked(objs2,b,'eevdf-chain-cold-b')
    assert (b/'eevdf-chain.so').read_bytes()==(b/'eevdf-chain-cold-b.so').read_bytes()
    rows=[]
    edge=[0,1,2,1023,1024,1048576,SMAX,SMAX+1,MAX]
    for hz in HZ:
        for vr in edge:
            for deadline in edge:
                for avg,base,zero,flag,cv,cw,shift,previous,delayed,z,custom,slice_,base_slice in [
                    (0,0,0,2,0,1,0,0,0,0,0,1,700000),(1,1,MAX,2,1,1,0,MAX,1,1,1,1024,10),
                    (MAX,1,0,0,0,0,0,MAX,1,0,0,MAX,0),(SMAX,SMAX,MAX,2,1,1,0,MAX,1,1,1,MAX,M32)]:
                    rows.append((avg,base,zero,flag,cv,cw,shift,vr,1048576,0,hz,previous,delayed,z,deadline,custom,slice_,base_slice))
    rng=random.Random(0xee1)
    for i in range(8192):
        # Mixed realistic copied values and full-width modulo/guard cases.
        avg=rng.randrange(1<<64) if i%2 else rng.randrange(1<<32)
        base=rng.randrange(1<<63) if i%3 else rng.randrange(1024)
        w=rng.choice([0,1,1048576,MAX,rng.randrange(1<<64)])
        rows.append((avg,base,rng.randrange(1<<64),rng.randrange(3),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(11),
            rng.randrange(1<<64),w,rng.randrange(1<<64),rng.choice(HZ),rng.randrange(1<<64),rng.randrange(2),rng.randrange(2),
            rng.randrange(1<<64),rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<32)))
    rows.append((0,0,0,0,0,0,0,0,1048576,0,100,0,0,0,0,0,1,M32+1))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();renewed=0;lag_changed=0
    for row in rows:
        want=model(row);got=chain(fs,row,counts);assert got==want,(row,got,want)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);inp=(C.c_uint64*18)(*row)
            for c in cs[row[10]]:
                out=(C.c_uint64*15)();c(inp,out);assert tuple(out)==values,(row,tuple(out),values)
            renewed+=values[9];lag_changed+=values[8]
            digest.update(struct.pack('<33Q',*row,*values))
    assert renewed and lag_changed
    # Actual linker/loader provider negative controls. Independent exports are
    # resolved as a complete roster before any copied-value call.
    rejected=[]
    missing=linked(objs[1:],b,'missing-average')
    try:funcs(missing)
    except AttributeError:rejected.append('missing_average_export')
    else:raise AssertionError('missing provider accepted')
    wrong_src=(ROOT/'src/linux_sched_nice_values_v1.hepta').read_bytes()
    wrong=objbuild(compiler,wrong_src,b,'wrong-average')
    try:verify_provider('average',wrong_src,wrong,hashes['average'])
    except ValueError:rejected.append('wrong_average_object_identity')
    else:raise AssertionError('wrong object passed actual provider check')
    wrong_link=linked([wrong,*objs[1:]],b,'wrong-average-link')
    try:funcs(wrong_link)
    except AttributeError:rejected.append('wrong_average_export')
    else:raise AssertionError('wrong provider accepted')
    muts={
      'average_rebase':('average',b'newsum:u64 = int.sub.wrap(raa,weighted)',b'newsum:u64 = int.add.wrap(raa,weighted)'),
      'lag_delayzero':('lag',b'both:bool = bool.and(feature,positive)',b'both:bool = bool.or(feature,positive)'),
      'deadline_custom':('deadline',b'branch chc calc(cho,chv,chs,chw) calc(cho,chv,chb,chw)',b'branch chc calc(cho,chv,chb,chw) calc(cho,chv,chs,chw)'),
    }
    detected=[]
    for label,(role,old,new) in muts.items():
        src=sources[role];assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+label))
        for row in accepted:
            if chain(ms,row,None,cross=False)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary linked copied EEVDF average-lag-deadline-and-conditional-rebase chain',
       'comparison_cases':len(accepted),'stage_counts':stages,'native_calls':counts,'renewed':renewed,'lag_changed':lag_changed,
       'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,'linked_shared_cold_identical':True,
       'linked_shared_sha256':sha((b/'eevdf-chain.so').read_bytes()),'linked_primitive_hashes':hashes,
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
