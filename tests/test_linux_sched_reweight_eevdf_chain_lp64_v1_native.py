#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied EEVDF reweight arithmetic with native numeric helper chain."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_vruntime_average_values_lp64_v1_native import model as avg_model,verify
from test_linux_sched_entity_lag_values_lp64_v1_native import model as lag_model,check as check_lag,HZ
from test_linux_sched_vruntime_values_v1_native import model as compare_model
from test_linux_sched_rescale_entity_values_lp64_v1_native import model as rescale_model
from test_linux_sched_vruntime_sum_values_lp64_v1_native import model as sum_model
from test_linux_sched_load_values_lp64_v1_native import update as load_model,checked as check_load
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked';FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
LOCK=ROOT/'compatibility/native-linux-sched-reweight-eevdf-v1-source-lock.json'
PRIMITIVES={
 'average':('linux_sched_vruntime_average_values_lp64_v1','linux_sched_vruntime_average_values_lp64_v1','native-linux-sched-vruntime-average-v1-20261224'),
 'lag':('linux_sched_entity_lag_values_lp64_v1','linux_sched_entity_lag_values_lp64_v1','native-linux-sched-lag-values-v1-20261224'),
 'compare':('linux_sched_vruntime_values_v1','linux_sched_vruntime_values_v1','native-linux-sched-vruntime-values-v1-20261224'),
 'rescale':('linux_sched_rescale_entity_values_lp64_v1','linux_sched_rescale_entity_values_lp64_v1','native-linux-sched-rescale-entity-v1-20261224'),
 'sum':('linux_sched_vruntime_sum_values_lp64_v1','linux_sched_vruntime_sum_values_lp64_v1','native-linux-sched-vruntime-sum-v1-20261224'),
 'load':('linux_sched_load_values_lp64_v1','linux_sched_load_update_values_lp64_v1','native-linux-sched-load-values-v1-20261224'),
}
M32=(1<<32)-1
def chain(fs,row,counts=None):
    sum_,base,zero,cur,cv,cw,shift,n,maxslice,hz,old,new,inv,vr,vlag,deadline,vprot,rel,on=row
    if cur>3 or shift>10 or n>M32 or inv>M32 or max(rel,on)>1 or hz not in HZ:return 'width',None
    def invoke(role,params,size):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,size)
        if role=='average':return avg_model(*params)
        if role=='lag':return lag_model(*params)
        if role=='compare':return 0,compare_model(*params)
        if role=='rescale':return rescale_model(params)
        if role=='sum':return sum_model(params)
        return load_model(*params)
    if old==new:return 'accepted',(sum_,base,zero,n,old,inv,vr,vlag,deadline,vprot,rel,0,0,0)
    self_=cur==3;av=0;rel_v=0;sub=add=0
    if on:
        rc,a=invoke('average',(0,sum_,base,zero,(2 if on else 1) if self_ else cur,vr if self_ else cv,old if self_ else cw,shift),4)
        if rc:return 'average',None
        av=a[0];sum_,zero=a[2],a[3]
        rc,l=invoke('lag',(av,vr,maxslice,old,hz,0,0,0),5)
        if rc:return 'lag',None
        vlag=l[2];deadline=(deadline-av)&MAX;rel=1
        if self_:
            rc,c=invoke('compare',(vr,vprot),9)
            if rc:return 'compare',None
            if c[1]:vprot=(vprot-av)&MAX;rel_v=1
        n=(n-1)&M32
        if not self_:
            rc,s=invoke('sum',(1,sum_,base,zero,vr,old,shift),6)
            if rc:return 'subtract',None
            sum_,base=s[3],s[4];sub=1
    rc,r=invoke('rescale',(old,new,vlag,deadline,vprot,rel,rel_v),3)
    if rc:return 'rescale',None
    vlag,deadline,vprot=r
    rc,l=invoke('load',(2,old,inv,new),2)
    if rc:return 'load',None
    old,inv=l
    if on:
        if rel_v:vprot=(vprot+av)&MAX
        deadline=(deadline+av)&MAX;rel=0;vr=(av-vlag)&MAX
        if not self_:
            rc,s=invoke('sum',(0,sum_,base,zero,vr,old,shift),6)
            if rc:return 'add',None
            sum_,base=s[3],s[4];add=1
        n=(n+1)&M32
    return 'accepted',(sum_,base,zero,n,old,inv,vr,vlag,deadline,vprot,rel,sub,add,av)
def oracle(b,opt,hz,sanitize=False):
    label=f'{opt}-{hz}'+('-ubsan' if sanitize else '');path=b/(label+'.c')
    rescale=(FIX/'rescale-entity.c').read_bytes().split(b'\n\nstatic void',1)[1]
    prot=re.search(rb'static inline bool protect_slice\([\s\S]*?\n\}',(FIX/'protect-slice.c').read_bytes()).group(0)+b'\n'
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define CONFIG_64BIT 1
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define min(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1<b1?a1:b1;})
#define clamp(a,b,c) __clamp(a,b,c)
#define sched_feat(x) (false)
static bool warning_local(bool v){return v;}
#define WARN_ON_ONCE(x) warning_local(x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
static int deq_intent,enq_intent;
'''+f'#define HZ {hz}\n'.encode()+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+(FIX/'macros.h').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;u64 vruntime,deadline,vprot;s64 vlag;unsigned char on_rq,rel_deadline,sched_delayed;};
struct cfs_rq {s64 sum_w_vruntime;u64 zero_vruntime,sum_weight,max_slice;unsigned int sum_shift,h_nr_queued;struct sched_entity *curr;};
static u64 cfs_rq_max_slice(struct cfs_rq *rq){return rq->max_slice;}
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+(FFIX/'fair-functions.c').read_bytes()+
    (FFIX/'avg-weight.c').read_bytes()+(FFIX/'div-s64.c').read_bytes()+(FFIX/'vruntime-average.c').read_bytes()+
    (FIX/'functions.c').read_bytes()+(FIX/'vruntime-sum.c').read_bytes()+(FFIX/'load-update.c').read_bytes()+prot+b'static void'+rescale+b'''
static void __dequeue_entity(struct cfs_rq *rq,struct sched_entity *se){deq_intent++;sum_w_vruntime_sub(rq,se);}
static void __enqueue_entity(struct cfs_rq *rq,struct sched_entity *se){enq_intent++;__sum_w_vruntime_add(rq,se);}
'''+(FIX/'reweight-eevdf.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    (void)ineligible_vruntime; (void)update_entity_lag; (void)update_load_add; (void)update_load_sub;
    struct sched_entity se={.h_load={.weight=in[10],.inv_weight=in[12]},.vruntime=in[13],.deadline=in[15],.vprot=in[16],.rel_deadline=in[17],.on_rq=in[18]};
    memcpy(&se.vlag,&in[14],8);
    struct sched_entity curr={.vruntime=in[4],.h_load={.weight=in[5]},.on_rq=in[3]==2};
    struct cfs_rq rq={.zero_vruntime=in[2],.sum_weight=in[1],.sum_shift=in[6],.h_nr_queued=in[7],.max_slice=in[8],.curr=in[3]==3?&se:in[3]?&curr:NULL};
    memcpy(&rq.sum_w_vruntime,&in[0],8);deq_intent=enq_intent=0;
    struct cfs_rq copy=rq;
    out[13]=(in[10]!=in[11]&&in[18])?avg_vruntime(&copy):0;
    reweight_eevdf(&rq,&se,in[11],in[18]);out[0]=(u64)rq.sum_w_vruntime;out[1]=rq.sum_weight;out[2]=rq.zero_vruntime;out[3]=rq.h_nr_queued;
    out[4]=se.h_load.weight;out[5]=se.h_load.inv_weight;out[6]=se.vruntime;out[7]=(u64)se.vlag;out[8]=se.deadline;out[9]=se.vprot;out[10]=se.rel_deadline;out[11]=deq_intent;out[12]=enq_intent;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,abi) for role,(_,abi,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.pelt_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.fair_original,a.pelt_original);check_lag(a.fair_original,a.lag_original);check_load(a.fair_original)
    from test_linux_sched_rescale_entity_values_lp64_v1_native import LOCK as RESCALE_LOCK
    from test_linux_sched_vruntime_sum_values_lp64_v1_native import LOCK as SUM_LOCK
    from test_linux_sched_protect_slice_values_lp64_v1_native import check as check_protect
    check_protect(a.fair_original)
    for lk in (LOCK,SUM_LOCK,RESCALE_LOCK):
        lock=json.loads(lk.read_text())
        for e in lock['fixtures'] if 'fixtures' in lock else (lock['fixture'],):
            d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes()
        assert re.search(rb'static void reweight_eevdf\([\s\S]*?\n\}',raw).group(0)+b'\n'==(FIX/'reweight-eevdf.c').read_bytes()
        assert b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'static inline void\n__sum_w_vruntime_add\([\s\S]*?\n\}',rb'static void\nsum_w_vruntime_sub\([\s\S]*?\n\}'))+b'\n'==(FIX/'vruntime-sum.c').read_bytes()
        m=(a.pelt_original/'math64.h').read_bytes()
        assert re.search(rb'#define div64_long\(x, y\)[^\n]*',m).group(0)+b'\n\n'+re.search(rb'static inline s64 div64_s64\([\s\S]*?\n\}',m).group(0)+b'\n\n'+re.search(rb'static void\nrescale_entity\([\s\S]*?\n\}',raw).group(0)+b'\n'==(FIX/'rescale-entity.c').read_bytes()
    cs={hz:[oracle(b,'O0',hz),oracle(b,'O2',hz),oracle(b,'O1',hz,True)] for hz in HZ}
    objs=[];cold=[];sources={};hashes={}
    for role,(name,abi,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'reweight-eevdf'));linked(cold,b,'reweight-eevdf-cold-b')
    assert (b/'reweight-eevdf.so').read_bytes()==(b/'reweight-eevdf-cold-b.so').read_bytes()
    rng=random.Random(0xcef);rows=[]
    for k in range(8192):
        r=[rng.randrange(1<<64) for _ in range(19)]
        r[3]=rng.randrange(4);r[6]=rng.randrange(11);r[7]=rng.randrange(1<<32);r[9]=rng.choice(HZ);r[12]=rng.randrange(1<<32)
        r[17]=rng.randrange(2);r[18]=rng.randrange(2);r[1]=rng.randrange(1<<63)
        if k%2:
            for i in (1,5,8,10,11):r[i]=rng.randrange(1,1<<24)
            r[0]=rng.randrange(-(1<<40),1<<40)&MAX;r[14]=rng.randrange(-(1<<24),1<<24)&MAX
        if k%7==0:r[11]=r[10]
        rows.append(tuple(r))
    base=(0,1,0,0,0,0,0,1,0,1000,1,2,1,0,1,1,1,0,1)
    rows.append(base)
    for j,v in ((3,4),(10,0),(11,0),(6,11)):
        r=list(base);r[j]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();deq=enq=changed=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);deq+=values[11];enq+=values[12];changed+=row[10]!=row[11]
            for c in cs[row[9]]:
                out=(C.c_uint64*14)();c((C.c_uint64*19)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<33Q',*row,*values))
    assert deq==enq and deq and changed
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('sum',sources['average'],objs[0],hashes['sum'])
    except ValueError:rejected.append('wrong_sum_identity')
    else:raise AssertionError('wrong provider')
    muts={'rescale':(b'deadline_new:u64 = call(d_on,dq,cd)',b'deadline_new:u64 = call(d_on,cd,dq)'),
          'sum':(b'product:u64 = int.mul.wrap(key,actual)',b'product:u64 = int.add.wrap(key,actual)'),
          'lag':(b'low:u64 = int.sub.wrap(zero_b,bl)',b'low:u64 = int.add.wrap(zero_b,bl)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    receipt={'status':'PASS','scope':'ordinary linked copied EEVDF reweight numeric helper sequence, no enqueue/dequeue tree operations','comparison_cases':len(accepted),
        'changed_cases':changed,'copied_dequeue_add_pairs':deq,'stage_counts':stages,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'reweight-eevdf.so').read_bytes()),'provider_identities':hashes,'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
