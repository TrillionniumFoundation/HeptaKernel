#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied EEVDF entity placement values with actual native fair-delta provider."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_vruntime_eligible_values_lp64_v1_native import checked, signed
from test_linux_sched_fair_delta_lp64_v1_native import model as fair_model
from test_linux_sched_pelt_average_lp64_v1_native import check
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked';FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
LOCK=ROOT/'compatibility/native-linux-sched-entity-place-v1-source-lock.json'
PRIMITIVES={
 'place':('linux_sched_entity_place_values_lp64_v1',None),
 'fair':('linux_sched_fair_delta_lp64_v1','native-linux-sched-fair-delta-v1-20261224'),
}
M32=(1<<32)-1;SMAX=(1<<63)-1
def model(row):
    avg,n,flags,feat,vlag,deadline,rel,vslice,base,cur,cw,ew,shift=row
    if n>M32 or flags>3 or feat>7 or rel>1 or base>SMAX or cur>2 or shift>10:return ERR,None
    n=(n-int(bool(flags&2)))&M32;lag=0;update=0
    def weight(w):return max(2,w>>shift) if shift else w
    if feat&1 and n and vlag:
        load=base+(weight(cw) if cur==2 else 0);w=weight(ew)
        if max(load,w)>SMAX:return ERR,None
        load=max(1,load);product=signed(vlag)*w
        if not -(1<<63)<=product<=SMAX:return ERR,None
        lag=signed(vlag)+(abs(product)//load)*(-1 if product<0 else 1)
        update=int(w>load)
        if not -(1<<63)<=lag<=SMAX or update and lag==-(1<<63):return ERR,None
    vr=(avg-lag)&MAX
    if feat&2 and rel:deadline=(vr+deadline)&MAX;rel=0
    else:
        if feat&4 and flags&1:vslice//=2
        deadline=(vr+vslice)&MAX
    return 0,(vr,deadline,rel,lag&MAX,update,(-lag)&MAX if update else 0,n,vslice)
def chain(fs,row,counts=None):
    avg,n,flags,feat,lag,d,rel,custom,slice_,base_slice,base,cur,cw,ew,shift=row
    if custom>1 or base_slice>M32:return 'slice',None
    chosen=slice_ if custom else base_slice
    if counts is not None:counts['fair']+=1
    rc,f=call(fs['fair'],(1,chosen,0,ew),1) if fs else (ERR,None) if not ew else (0,(fair_model(1,chosen,0,ew)[1],))
    if rc:return 'fair',None
    params=(avg,n,flags,feat,lag,d,rel,f[0],base,cur,cw,ew,shift)
    if counts is not None:counts['place']+=1
    rc,p=call(fs['place'],params,8) if fs else model(params)
    if rc:return 'place',None
    return 'accepted',(chosen,)+p
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    math=(FIX/'rescale-entity.c').read_bytes().split(b'\n\nstatic void',1)[0]+b'\n'
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define CONFIG_64BIT 1
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define PLACE_LAG 1
#define PLACE_REL_DEADLINE 2
#define PLACE_DEADLINE_INITIAL 4
#define ENQUEUE_INITIAL 0x00080000
#define ENQUEUE_QUEUED 0x00200000
#define sched_feat(x) ((features_mock&(x))!=0)
#define WARN_ON_ONCE(x) (x)
static u64 features_mock,zero_delta;
static unsigned int sysctl_sched_base_slice;
static int zero_intent;
'''+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+math+b'''
struct sched_entity {struct load_weight h_load;u64 slice,vruntime,deadline;s64 vlag;bool on_rq,custom_slice,rel_deadline;};
struct cfs_rq {u64 supplied_avg,sum_weight;unsigned int sum_shift,h_nr_queued;struct sched_entity *curr;};
static u64 avg_vruntime(struct cfs_rq *rq){return rq->supplied_avg;}
static void update_zero_vruntime(struct cfs_rq *unused,s64 delta){(void)unused;zero_intent++;zero_delta=(u64)delta;}
'''+(FFIX/'fair-functions.c').read_bytes()+(FFIX/'avg-weight.c').read_bytes()+(FIX/'entity-place.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_entity curr={.h_load={.weight=in[12]},.on_rq=in[11]==2};
    struct sched_entity se={.h_load={.weight=in[13]},.deadline=in[5],.rel_deadline=in[6],.custom_slice=in[7],.slice=in[8]};
    memcpy(&se.vlag,&in[4],8);
    struct cfs_rq rq={.supplied_avg=in[0],.sum_weight=in[10],.sum_shift=in[14],.h_nr_queued=in[1],.curr=in[11]?&curr:0};
    features_mock=in[3];sysctl_sched_base_slice=in[9];zero_intent=0;zero_delta=0;
    int flags=(in[2]&1?ENQUEUE_INITIAL:0)|(in[2]&2?ENQUEUE_QUEUED:0);bool restore=(features_mock&PLACE_REL_DEADLINE)&&se.rel_deadline;
    place_entity(&rq,&se,flags);out[0]=se.slice;out[1]=se.vruntime;out[2]=se.deadline;out[3]=se.rel_deadline;
    out[4]=in[0]-se.vruntime;out[5]=zero_intent;out[6]=zero_delta;out[7]=(unsigned int)(rq.h_nr_queued-!!(flags&ENQUEUE_QUEUED));
    out[8]=restore?calc_delta_fair(se.slice,&se):se.deadline-se.vruntime;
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
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.fair_original);check(a.pelt_original,a.fair_original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    from test_linux_sched_rescale_entity_values_lp64_v1_native import LOCK as RESCALE_LOCK
    for e in json.loads(RESCALE_LOCK.read_text())['fixtures']:
        d1=(ROOT/e['path']).read_bytes();assert (len(d1),sha(d1),blob(d1))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();math=(a.pelt_original/'math64.h').read_bytes()
        assert re.search(rb'static void\nplace_entity\([\s\S]*?\n\}',raw).group(0)+b'\n'==d
        exact=re.search(rb'#define div64_long\(x, y\)[^\n]*',math).group(0)+b'\n\n'+re.search(rb'static inline s64 div64_s64\([\s\S]*?\n\}',math).group(0)+b'\n'
        assert d1.split(b'\n\nstatic void',1)[0]+b'\n'==exact
        hdr=(a.fair_original/'sched.h').read_bytes();assert re.search(rb'#define ENQUEUE_INITIAL\s+0x00080000',hdr) and re.search(rb'#define ENQUEUE_QUEUED\s+0x00200000',hdr)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'place-chain'));linked(cold,b,'place-chain-cold-b')
    assert (b/'place-chain.so').read_bytes()==(b/'place-chain-cold-b.so').read_bytes()
    rng=random.Random(0xe7f);rows=[]
    for k in range(8192):
        if k%2:
            lag=rng.randrange(-(1<<24),1<<24)&MAX;base=rng.randrange(1<<24);cw=rng.randrange(1<<24);ew=rng.randrange(1,1<<24)
        else:
            lag=rng.randrange(1<<64);base=rng.choice([0,SMAX,rng.randrange(1<<63)]);cw=rng.randrange(1<<64);ew=rng.randrange(1<<64)
        rows.append((rng.randrange(1<<64),rng.randrange(8),rng.randrange(4),rng.randrange(8),lag,rng.randrange(1<<64),rng.randrange(2),rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<32),base,rng.randrange(3),cw,ew,rng.randrange(11)))
    base=(0,1,0,1,1,0,0,0,0,1000,1,0,0,2,0)
    rows.append(base);rows.append(base[:13]+(1,0))
    for j,v in ((7,2),(13,0),(3,8),(4,1<<63),(11,3)):
        r=list(base);r[j]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();updates=restored=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);updates+=values[5];restored+=bool(row[3]&2 and row[6])
            for c in cs:
                out=(C.c_uint64*9)();c((C.c_uint64*15)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<24Q',*row,*values))
    assert updates and restored and all(stages.get(x,0)>0 for x in ('slice','fair','place'))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('fair',sources['place'],objs[0],hashes['fair'])
    except ValueError:rejected.append('wrong_fair_identity')
    else:raise AssertionError('wrong provider')
    muts={'place':(b'update:bool = compare.gt(xw,xd)',b'update:bool = compare.ge(xw,xd)')}
    for line in sources['fair'].splitlines():
        if b'int.mul.wrap' in line:
            muts['fair']=(line,line.replace(b'int.mul.wrap',b'int.add.wrap'));break
    assert 'fair' in muts
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in ((0,0,0,0,0,0,0,0,0,0,0,1,0),(1,1,0,1,1,0,0,1,1,0,0,2,0)):
        for il in (0,1,103,104,105,112):
            for ol in (0,1,63,64,65,80):
                if (il,ol)!=(104,64):assert call(fs['place'],row,8,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied EEVDF placement arithmetic and zero-rebase intent','comparison_cases':len(accepted),
        'zero_rebase_intents':updates,'relative_restores':restored,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'place-chain.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['place']['source'],'native_object_sha256':hashes['place']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
