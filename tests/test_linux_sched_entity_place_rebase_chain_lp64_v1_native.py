#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied original avg -> placement -> optional zero-rebase numerical chain."""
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
from test_linux_sched_entity_place_chain_lp64_v1_native import model as place_model,LOCK as PLACE_LOCK,FIX,FFIX
from test_linux_sched_fair_delta_lp64_v1_native import model as fair_model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
PRIMITIVES={
 'average':('linux_sched_vruntime_average_values_lp64_v1','native-linux-sched-vruntime-average-v1-20261224'),
 'fair':('linux_sched_fair_delta_lp64_v1','native-linux-sched-fair-delta-v1-20261224'),
 'place':('linux_sched_entity_place_values_lp64_v1','native-linux-sched-entity-place-chain-v1-20261224'),
 'rebase':('linux_sched_zero_vruntime_values_lp64_v1',None),
}
M32=(1<<32)-1
def chain(fs,row,counts=None):
    sum_,base,zero,cur,cv,cw,shift,n,flags,features,vlag,deadline,rel,custom,slice_,base_slice,ew=row
    def invoke(role,params,size):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,size)
        if role=='average':return avg_model(*params)
        if role=='fair':return (18446744073709551594,None) if not params[3] else (0,(fair_model(*params)[1],))
        if role=='place':return place_model(params)
        s,b,z,d=params;return 0,((s-b*d)&MAX,(z+d)&MAX)
    rc,a=invoke('average',(0,sum_,base,zero,cur,cv,cw,shift),4)
    if rc:return 'average',None
    rc,r=invoke('rebase',(sum_,base,zero,a[1]),2)
    if rc or r!=a[2:]:return 'average_cross',None
    if custom>1 or base_slice>M32:return 'slice',None
    chosen=slice_ if custom else base_slice
    rc,f=invoke('fair',(1,chosen,0,ew),1)
    if rc:return 'fair',None
    rc,p=invoke('place',(a[0],n,flags,features,vlag,deadline,rel,f[0],base,cur,cw,ew,shift),8)
    if rc:return 'place',None
    if p[4]:
        rc,r=invoke('rebase',(r[0],base,r[1],p[5]),2)
        if rc:return 'rebase',None
    return 'accepted',a+(chosen,)+p+r
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    z,avg_rest=(FFIX/'vruntime-average.c').read_bytes().split(b'\n\nu64 avg_vruntime',1)
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#define CONFIG_64BIT 1
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define PLACE_LAG 1
#define PLACE_REL_DEADLINE 2
#define PLACE_DEADLINE_INITIAL 4
#define ENQUEUE_INITIAL 0x00080000
#define ENQUEUE_QUEUED 0x00200000
#define sched_feat(x) ((features_mock&(x))!=0)
static bool warn_local(bool x){return x;}
#define WARN_ON_ONCE(x) warn_local(x)
static u64 features_mock;
static unsigned int sysctl_sched_base_slice;
static int calls;
static u64 saved_delta[2],saved_avg[2],saved_zero[2];
'''+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+(FFIX/'div-s64.c').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;u64 slice,vruntime,deadline;s64 vlag;bool on_rq,custom_slice,rel_deadline;};
struct cfs_rq {s64 sum_w_vruntime;u64 zero_vruntime,sum_weight;unsigned int sum_shift,h_nr_queued;struct sched_entity *curr;};
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+
    (FFIX/'fair-functions.c').read_bytes()+(FFIX/'avg-weight.c').read_bytes()+z.replace(b'void update_zero_vruntime',b'void original_zero_vruntime')+b'''
static inline void update_zero_vruntime(struct cfs_rq *rq,s64 delta){
    original_zero_vruntime(rq,delta);saved_delta[calls]=(u64)delta;saved_avg[calls]=(u64)rq->sum_w_vruntime;saved_zero[calls]=rq->zero_vruntime;calls++;
}
u64 avg_vruntime'''+avg_rest+(FIX/'entity-place.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    (void)ineligible_vruntime;
    struct sched_entity curr={.h_load={.weight=in[5]},.on_rq=in[3]==2,.vruntime=in[4]};
    struct sched_entity se={.h_load={.weight=in[16]},.deadline=in[11],.rel_deadline=in[12],.custom_slice=in[13],.slice=in[14]};
    memcpy(&se.vlag,&in[10],8);
    struct cfs_rq rq={.zero_vruntime=in[2],.sum_weight=in[1],.sum_shift=in[6],.h_nr_queued=in[7],.curr=in[3]?&curr:0};
    memcpy(&rq.sum_w_vruntime,&in[0],8);
    features_mock=in[9];sysctl_sched_base_slice=in[15];calls=0;memset(saved_delta,0,sizeof(saved_delta));
    int flags=(in[8]&1?ENQUEUE_INITIAL:0)|(in[8]&2?ENQUEUE_QUEUED:0);bool restore=(features_mock&PLACE_REL_DEADLINE)&&se.rel_deadline;
    place_entity(&rq,&se,flags);out[0]=saved_zero[0];out[1]=saved_delta[0];out[2]=saved_avg[0];out[3]=saved_zero[0];
    out[4]=se.slice;out[5]=se.vruntime;out[6]=se.deadline;out[7]=se.rel_deadline;
    out[8]=saved_zero[0]-se.vruntime;out[9]=calls-1;out[10]=saved_delta[1];out[11]=(unsigned int)(rq.h_nr_queued-!!(flags&ENQUEUE_QUEUED));
    out[12]=restore?calc_delta_fair(se.slice,&se):se.deadline-se.vruntime;out[13]=(u64)rq.sum_w_vruntime;out[14]=rq.zero_vruntime;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.fair_original,a.pelt_original)
    lock=json.loads(PLACE_LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:assert re.search(rb'static void\nplace_entity\([\s\S]*?\n\}',(a.fair_original/'fair.c').read_bytes()).group(0)+b'\n'==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'place-rebase'));linked(cold,b,'place-rebase-cold-b')
    assert (b/'place-rebase.so').read_bytes()==(b/'place-rebase-cold-b.so').read_bytes()
    rng=random.Random(0xee7f);rows=[]
    for k in range(8192):
        if k%2:
            sum_=rng.randrange(-(1<<40),1<<40)&MAX;base=rng.randrange(1<<24);cw=rng.randrange(1<<24);ew=rng.randrange(1,1<<24);lag=rng.randrange(-(1<<24),1<<24)&MAX
        else:
            sum_=rng.randrange(1<<64);base=rng.randrange(1<<63);cw=rng.randrange(1<<64);ew=rng.randrange(1<<64);lag=rng.randrange(1<<64)
        rows.append((sum_,base,rng.randrange(1<<64),rng.randrange(3),rng.randrange(1<<64),cw,rng.randrange(11),rng.randrange(8),rng.randrange(4),rng.randrange(8),lag,rng.randrange(1<<64),rng.randrange(2),rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<32),ew))
    base=(1,1,0,0,0,0,0,1,0,1,1,0,0,0,0,1000,2)
    rows.append(base)
    for j,v in ((1,1<<63),(13,2),(16,0),(9,8)):
        r=list(base);r[j]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();updates=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);updates+=values[9]
            for c in cs:
                out=(C.c_uint64*15)();c((C.c_uint64*17)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<32Q',*row,*values))
    assert updates and all(stages.get(x,0)>0 for x in ('average','slice','fair','place'))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('fair',sources['place'],objs[2],hashes['fair'])
    except ValueError:rejected.append('wrong_fair_identity')
    else:raise AssertionError('wrong provider')
    muts={'average':(b'newsum:u64 = int.sub.wrap(raa,weighted)',b'newsum:u64 = int.add.wrap(raa,weighted)'),
          'place':(b'active:bool = bool.and(both_e,has_lag)',b'active:bool = bool.and(lagfeat,has_lag)'),
          'rebase':(b'new_sum:u64 = int.sub.wrap(sum,weighted)',b'new_sum:u64 = int.add.wrap(sum,weighted)')}
    # fair source's first product is part of real calculation
    for line in sources['fair'].splitlines():
        if b'int.mul.wrap' in line:muts['fair']=(line,line.replace(b'int.mul.wrap',b'int.add.wrap'));break
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in ((0,0,0,0),(MAX,MAX,MAX,MAX)):
        for il in (0,1,31,32,33,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(32,16):assert call(fs['rebase'],row,2,il,ol)==(18446744073709551594,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied EEVDF average-placement-optional-zero-rebase numeric chain','comparison_cases':len(accepted),
        'second_rebase_cases':updates,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'place-rebase.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['rebase']['source'],'native_object_sha256':hashes['rebase']['object'],
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
