#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied EEVDF lag clamp/delayed copied value results."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_fair_delta_lp64_v1_native import model as delta_model,check_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_entity_lag_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-lag-values-v1-source-lock.json'
SMAX=(1<<63)-1; HZ=(100,250,300,1000)
def signed(v):return v if v<1<<63 else v-(1<<64)
def model(avg,vr,maxslice,weight,hz,previous,delayed,delayzero):
    if not weight or hz not in HZ or max(delayed,delayzero)>1:return ERR,None
    tick=(1000000000+hz//2)//hz
    bound=delta_model(1,(maxslice+tick)&MAX,0,weight)[1]
    if bound>SMAX:return ERR,None
    raw=signed((avg-vr)&MAX)
    clamped=min(max(raw,-bound),bound)
    updated=clamped
    if delayed:
        updated=max(updated,signed(previous))
        if delayzero:updated=min(updated,0)
    return 0,(raw&MAX,bound,clamped&MAX,updated&MAX,int(updated!=raw))
def check(forig,lorig):
    check_source(forig);lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if lorig:
        for n,e in lock['original'].items():
            d=(lorig/n).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        f=(forig/'fair.c').read_bytes();j=(lorig/'vdso-jiffies.h').read_bytes();t=(lorig/'vdso-time64.h').read_bytes();m=(lorig/'minmax.h').read_bytes()
        funcs=re.search(rb'static s64 entity_lag[\s\S]*?\n\}',f).group(0)+b'\n\n'+re.search(rb'static __always_inline\nbool update_entity_lag[\s\S]*?\n\}',f).group(0)+b'\n'
        macros=re.search(rb'#define TICK_NSEC[^\n]*',j).group(0)+b'\n'+re.search(rb'#define NSEC_PER_SEC[^\n]*',t).group(0)+b'\n'+re.search(rb'#define __clamp\(val, lo, hi\)[^\n]*\n[^\n]*',m).group(0)+b'\n'
        assert funcs==(FIX/'functions.c').read_bytes() and macros==(FIX/'macros.h').read_bytes()
def oracle(b,opt,hz,sanitize=False):
    label=f'{opt}-{hz}'+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define sched_feat(x) (delayzero_mock)
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define clamp(a,b,c) __clamp(a,b,c)
_Static_assert(sizeof(long)==8,"LP64 only");
static bool delayzero_mock;
'''+f'#define HZ {hz}\n'.encode()+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+
       (FIX/'macros.h').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;u64 vruntime;s64 vlag;unsigned char sched_delayed;};
struct cfs_rq {u64 average,max_slice;};
static u64 avg_vruntime(struct cfs_rq *rq){return rq->average;}
static u64 cfs_rq_max_slice(struct cfs_rq *rq){return rq->max_slice;}
'''+(FFIX/'fair-functions.c').read_bytes()+(FIX/'functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq rq={.average=in[0],.max_slice=in[2]};
    struct sched_entity se={.vruntime=in[1],.h_load={.weight=in[3]},.sched_delayed=in[6]};
    memcpy(&se.vlag,&in[5],8);delayzero_mock=in[7];
    out[0]=(u64)(rq.average-se.vruntime);out[1]=calc_delta_fair(rq.max_slice+TICK_NSEC,&se);
    out[2]=(u64)entity_lag(&rq,&se,rq.average);out[4]=update_entity_lag(&rq,&se);out[3]=(u64)se.vlag;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*8)(*row);o=(C.c_uint64*5)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.lag_original)
    cs={hz:[oracle(b,'O0',hz),oracle(b,'O2',hz),oracle(b,'O1',hz,True)] for hz in HZ}
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'lag'),'linux_sched_entity_lag_values_lp64_v1')
    edge=(0,1,1024,(1<<31)-1,1<<31,SMAX,SMAX+1,MAX-1,MAX)
    rows=[(avg,vr,ms,w,hz,previous,d,z) for avg in edge for vr in edge for ms,w in [(0,1),(1,1048576),(MAX,1048576),(SMAX,1),(MAX,MAX),(0,0)]
          for hz in HZ for previous,d,z in [(0,0,0),(MAX,1,0),(MAX,1,1),(SMAX,1,1),(SMAX+1,1,0)]]
    rng=random.Random(0x1a9)
    rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.choice(HZ),
       rng.randrange(1<<64),rng.randrange(2),rng.randrange(2)) for _ in range(8192))
    digest=hashlib.sha256();valid=invalid=0;changed=0
    for i,row in enumerate(rows):
        want=model(*row)
        if want[0]:
            invalid+=1;assert call(f,row,5,skew=i%8)==(ERR,None)
        else:
            valid+=1;assert all(cref(c,row)==want[1] for c in cs[row[4]])
            assert call(f,row,5,skew=i%8)==want
            changed+=want[1][-1];digest.update(struct.pack('<13Q',*row,*want[1]))
    for row in [(0,0,0,1,0,0,0,0),(0,0,0,1,1024,0,0,0),(0,0,0,1,1000,0,2,0),(0,0,0,1,1000,0,0,MAX)]:
        assert call(f,row,5)==(ERR,None);invalid+=1
    shapes=0
    for row in [(0,0,0,1,100,0,0,0),(MAX,0,1,MAX,1000,0,1,1)]:
        for il in (0,1,63,64,65,80):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(64,40):assert call(f,row,5,il,ol)==(ERR,None);shapes+=1
    muts={
        'tick':(b'nsec:u64 = const() {"value":1000000000}',b'nsec:u64 = const() {"value":1000000001}',(0,0,0,1048576,100,0,0,0)),
        'signed_order':(b'biased_a:u64 = bit.xor(a,sign)',b'biased_a:u64 = bit.or(a,sign)',(0,1<<62,0,1048576,100,0,0,0)),
        'lower_bound':(b'low:u64 = int.sub.wrap(zero_b,bl)',b'low:u64 = int.add.wrap(zero_b,bl)',(0,MAX//2,0,1048576,100,0,0,0)),
        'delayed_max':(b'previous_higher:bool = call(elc,elp)',b'previous_higher:bool = call(elp,elc)',(0,1,0,1048576,100,0,1,0)),
        'delay_zero':(b'both:bool = bool.and(feature,positive)',b'both:bool = bool.or(feature,positive)',(0,1,0,1048576,100,1,1,0)),
    }
    # TICK_NSEC mutation changes a rounding edge rather than ordinary integral HZ/1000.
    old,new,_=muts['tick'];muts['tick']=(old,b'nsec:u64 = const() {"value":1000001000}',(0,0,0,1048576,100,0,0,0))
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_entity_lag_values_lp64_v1')
        assert call(mut,row,5)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure supplied EEVDF lag clamp and delayed value arithmetic',
       'comparison_cases':valid,'changed_lag_cases':changed,'invalid_domain_refusals':invalid,'shape_refusals':shapes,
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.lag_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
