#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT reweight numeric sequence, real native scalar providers only."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_average_lp64_v1_native import check,FIX as PFIX
from test_linux_sched_load_values_lp64_v1_native import checked as check_scale,scale,update
from test_linux_sched_pelt_sa_values_lp64_v1_native import model as sa_model,LOCK as SA_LOCK,FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-sched-pelt-reweight-v1-source-lock.json'
PRIMITIVES={
 'coeff':('linux_sched_pelt_reweight_coeff_values_lp64_v1','linux_sched_pelt_reweight_coeff_values_lp64_v1',None),
 'load':('linux_sched_load_values_lp64_v1','linux_sched_load_update_values_lp64_v1','native-linux-sched-load-values-v1-20261224'),
 'sa':('linux_sched_pelt_sa_values_lp64_v1','linux_sched_pelt_sa_values_lp64_v1','native-linux-sched-pelt-sa-v1-20261224'),
}
M32=(1<<32)-1
def model(row):
    old,new,avg,sum_,p=row
    if p>1023:return ERR,None
    if old==new:return 0,(0,avg,0,0,0)
    old_delta=(scale(old)[1]*(-sum_))&MAX;weighted=(scale(new)[1]*sum_)&MAX
    return 0,(1,weighted//(46718+p),(-avg)&MAX,old_delta,weighted)
def chain(fs,row,counts=None):
    old,new,avg,sum_,period,on_rq,si,pw,pi,pa,ps=row
    if on_rq>1 or max(si,pi)>M32:return 'width',None
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        if role=='load':return update(*params)
        return (model if role=='coeff' else sa_model)(params)
    rc,c=invoke('coeff',row[:5],5)
    if rc:return 'coeff',None
    if not c[0]:return 'accepted',(old,si,avg,sum_,pw,pi,pa,ps)
    if on_rq:
        rc,p=invoke('load',(1,pw,pi,old),2)
        if rc:return 'sub',None
        pw,pi=p
    rc,d=invoke('sa',(0,pa,ps,c[2],c[3]),4)
    if rc:return 'dequeue',None
    rc,se=invoke('load',(2,old,si,new),2)
    if rc:return 'set',None
    rc,a=invoke('sa',(0,d[0],d[3],c[1],c[4]),4)
    if rc:return 'enqueue',None
    if on_rq:
        rc,p=invoke('load',(0,pw,pi,new),2)
        if rc:return 'add',None
        pw,pi=p
    return 'accepted',(se[0],se[1],c[1],sum_,pw,pi,a[0],a[3])
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    ff=ROOT/'tests/linux_reference/sched_fair_locked'
    load_src=(FIX/'pelt-load-propagate.c').read_bytes().split(b'\n\n',1)[0]+b'\n'
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define max_t(t,a,b) ({t a1=(a);t b1=(b);a1>b1?a1:b1;})
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
#define WARN_ON_ONCE(x) do {if(x)abort();}while(0)
'''+(PFIX/'sched-avg.h').read_bytes()+(PFIX/'sched-pelt.h').read_bytes()+(PFIX/'divider.h').read_bytes()+
    (ff/'include-sched-types.h').read_bytes()+(ff/'scale-macros.h').read_bytes()+(PFIX/'div-u64.c').read_bytes()+
    (FIX/'pelt-sa-macros.h').read_bytes()+(ff/'load-update.c').read_bytes()+b'''
struct cfs_rq {struct sched_avg avg;struct load_weight load;};
struct sched_entity {struct sched_avg avg;struct load_weight load;struct cfs_rq *parent;bool on_rq;};
static struct cfs_rq *cfs_rq_of(struct sched_entity *se){return se->parent;}
'''+load_src+(FIX/'pelt-reweight.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq parent={.load={.weight=in[7],.inv_weight=in[8]}};struct sched_entity se={.parent=&parent,.on_rq=in[5],.load={.weight=in[0],.inv_weight=in[6]}};
    parent.avg.load_avg=in[9];parent.avg.load_sum=in[10];se.avg.load_avg=in[2];se.avg.load_sum=in[3];se.avg.period_contrib=in[4];
    reweight_entity(&parent,&se,in[1]);out[0]=se.load.weight;out[1]=se.load.inv_weight;out[2]=se.avg.load_avg;out[3]=se.avg.load_sum;
    out[4]=parent.load.weight;out[5]=parent.load.inv_weight;out[6]=parent.avg.load_avg;out[7]=parent.avg.load_sum;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,abi) for role,(_,abi,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original);check_scale(a.fair_original)
    from test_linux_sched_pelt_load_propagate_chain_lp64_v1_native import LOCK as LOAD_LOCK
    for lk in (LOCK,SA_LOCK,LOAD_LOCK):
        lock=json.loads(lk.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
        if a.fair_original:
            raw=(a.fair_original/'fair.c').read_bytes();hdr=(a.fair_original/'sched.h').read_bytes()
            if lk==LOCK:
                exact=b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'static inline void\nenqueue_load_avg\([\s\S]*?\n\}',rb'static inline void\ndequeue_load_avg\([\s\S]*?\n\}',rb'static void reweight_entity\([\s\S]*?\n\}'))+b'\n'
            elif lk==LOAD_LOCK:exact=re.search(rb'static inline long se_weight\([\s\S]*?\n\}',hdr).group(0)+b'\n\n'+re.search(rb'static inline void\nupdate_tg_cfs_load\([\s\S]*?\n\}',raw).group(0)+b'\n'
            else:
                types=(a.fair_original/'compiler_types.h').read_bytes();t=lock['original_compiler_types'];assert (len(types),sha(types),blob(types))==(t['bytes'],t['sha256'],t['blob'])
                exact=re.search(rb'#define __scalar_type_to_signed_cases[\s\S]*?default: \(x\)\)\)',types).group(0)+b'\n\n'+b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'#define add_positive[\s\S]*?\} while \(0\)',rb'#define __update_sa[\s\S]*?\} while \(0\)'))+b'\n'
            assert exact==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,abi,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        if folder:
            saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text());hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        else:hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'reweight-chain'));linked(cold,b,'reweight-chain-cold-b')
    assert (b/'reweight-chain.so').read_bytes()==(b/'reweight-chain-cold-b.so').read_bytes()
    rng=random.Random(0xee93);rows=[]
    for k in range(8192):
        old=rng.randrange(1<<64);new=old if k%4==0 else rng.randrange(1<<64)
        rows.append((old,new,rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1024),rng.randrange(2),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64)))
    base=(1024,2048,1,46718,0,1,1,1024,1,1,46718)
    rows.extend([base,base[:4]+(1024,)+base[5:],base[:5]+(2,)+base[6:],base[:6]+(M32+1,)+base[7:]])
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256();changed=on=0
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert want==got,(row,want,got)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);changed+=row[0]!=row[1];on+=row[5]
            for c in cs:
                out=(C.c_uint64*8)();c((C.c_uint64*11)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<19Q',*row,*values))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    try:verify_provider('sa',sources['coeff'],objs[0],hashes['sa'])
    except ValueError:rejected.append('wrong_sa_identity')
    else:raise AssertionError('wrong provider')
    muts={'coeff':(b'neg_sum:u64 = int.sub.wrap(zero_c,cs)',b'neg_sum:u64 = int.add.wrap(zero_c,cs)'),
        'load':(b'minus:u64 = int.sub.wrap(su_w,su_v)',b'minus:u64 = int.add.wrap(su_w,su_v)'),
        'sa':(b'higher:bool = compare.gt(ps,pb)',b'higher:bool = compare.lt(ps,pb)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1;mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    shapes=0
    for row in (base[:5],(0,0,0,0,0)):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(40,40):assert call(fs['coeff'],row,5,il,ol)==(ERR,None);shapes+=1
    receipt={'status':'PASS','scope':'ordinary linked copied PELT load reweight arithmetic, no real task mutation','comparison_cases':len(accepted),
        'changed_cases':changed,'copied_on_rq_cases':on,'stage_counts':stages,'shape_refusals':shapes,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'reweight-chain.so').read_bytes()),'provider_identities':hashes,
        'source_sha256':hashes['coeff']['source'],'native_object_sha256':hashes['coeff']['object'],'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
