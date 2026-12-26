#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied bounded numeric eligibility -> subtree minimum -> EEVDF ID chain."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_vruntime_eligible_values_lp64_v1_native import checked, model as eligible_model,signed
from test_linux_sched_vruntime_values_v1_native import model as vruntime_model
from test_linux_sched_pick_eevdf_copy_v1_native import check, project, FIX, FFIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
PRIMITIVES={
    'eligible':('linux_sched_vruntime_eligible_values_lp64_v1','native-linux-sched-vruntime-eligible-v1-20261224'),
    'vruntime':('linux_sched_vruntime_values_v1','native-linux-sched-vruntime-values-v1-20261224'),
    'pick':('linux_sched_pick_eevdf_copy_v1','native-linux-sched-pick-eevdf-v1-20261224'),
}
LOCK=ROOT/'compatibility/native-linux-sched-pick-eevdf-chain-v1-source-lock.json'
ORDER={0:[],1:[1],3:[2,1,3],7:[4,2,5,1,6,3,7]}
def chain(fs,row,counts=None):
    n,avg,base,zero,flag,cv,cw,shift,protect,buddy_feat,buddy,cd,cp,*values=row
    vr,deadline=values[:7],values[7:]
    if n not in ORDER or flag>2 or protect>1 or buddy_feat>1 or buddy>n:return 'domain',None
    if any(abs(signed((v-zero)&MAX))>=1<<31 for v in [cv,*vr[:n]]):return 'coordinate',None
    def invoke(role,params,size):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,size)
        if role=='eligible':return eligible_model(*params)
        if role=='vruntime':return 0,vruntime_model(*params)
        return project(params)[:2]
    def e(v):
        return invoke('eligible',(avg,base,zero,v,flag,cv,cw,shift),4)
    rc,cur=e(cv)
    if rc:return 'current',None
    em=sm=0;mins=[0]*8
    for i in range(n,0,-1):
        rc,ev=e(vr[i-1])
        if rc:return 'entity',None
        em|=ev[3]<<(i-1)
        m=vr[i-1]
        for child in (2*i+1,2*i):
            if child<=n:
                rc,r=invoke('vruntime',(mins[child],m),9)
                if rc:return 'minimum',None
                m=r[6]
        mins[i]=m
        rc,sv=e(m)
        if rc:return 'subtree',None
        sm|=sv[3]<<(i-1)
    flags=int(flag!=0)|((flag==2)<<1)|(cur[3]<<2)|(protect<<3)|(buddy_feat<<4)
    rc,p=invoke('pick',(n,em,sm,flags,buddy,cd,cv,cp,*deadline),1)
    if rc:return 'pick',None
    return 'accepted',(em,sm,*mins[1:],p[0])
def oracle(b,opt,wide,sanitize=False):
    label=opt+('-wide' if wide else '-fallback')+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef int64_t s64;
#define __maybe_unused __attribute__((unused))
#define CONFIG_64BIT 1
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
#define check_mul_overflow(a,b,p) __builtin_mul_overflow(a,b,p)
#define PICK_BUDDY 1
static bool buddy_mock;
#define sched_feat(x) (buddy_mock)
#define WARN_ON_ONCE(x) do {if(x)abort();}while(0)
_Static_assert(sizeof(long)==8,"LP64 only");
struct rb_node {struct rb_node *rb_left,*rb_right;};
struct root {struct rb_node *rb_node;};
struct cached {struct root rb_root;struct rb_node *rb_leftmost;};
'''+(b'#define CONFIG_ARCH_SUPPORTS_INT128 1\n' if wide else b'')+(FFIX/'include-sched-types.h').read_bytes()+b'''
struct sched_entity {u64 deadline,vruntime,vprot,min_vruntime,id;bool on_rq,sched_delayed;struct load_weight h_load;struct rb_node run_node;};
struct cfs_rq {struct cached tasks_timeline;struct sched_entity *curr,*next;u64 h_nr_queued,zero_vruntime,sum_weight;s64 sum_w_vruntime;unsigned int sum_shift;};
#define __node_2_se(node) ((struct sched_entity *)((char *)(node)-offsetof(struct sched_entity,run_node)))
static struct rb_node *rb_first_cached(struct cached *tree){return tree->rb_leftmost;}
static inline bool protect_slice(struct sched_entity *se);
struct sched_entity *__pick_first_entity(struct cfs_rq *rq);
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+
    (FFIX/'avg-weight.c').read_bytes()+(FFIX/'eligible.c').read_bytes()+(FIX/'pick-eevdf.c').read_bytes()+(FIX/'min-vruntime-update.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    u64 n=in[0],flag=in[4],buddy=in[10];
    struct sched_entity copied[8]={0},curr={.id=8,.vruntime=in[5],.h_load={.weight=in[6]},.deadline=in[11],.vprot=in[12],.on_rq=flag==2};
    for(u64 i=1;i<=n;i++){
        copied[i].id=i;copied[i].vruntime=in[12+i];copied[i].deadline=in[19+i];copied[i].on_rq=1;
        if(2*i<=n)copied[i].run_node.rb_left=&copied[2*i].run_node;
        if(2*i+1<=n)copied[i].run_node.rb_right=&copied[2*i+1].run_node;
    }
    u64 first=n==7?4:n==3?2:n;
    struct cfs_rq rq={.tasks_timeline={.rb_root={.rb_node=n?&copied[1].run_node:NULL},
        .rb_leftmost=first?&copied[first].run_node:NULL},.curr=flag?&curr:NULL,
        .next=buddy?&copied[buddy]:NULL,.h_nr_queued=n+(flag==2),.zero_vruntime=in[3],.sum_weight=in[2],.sum_shift=in[7]};
    memcpy(&rq.sum_w_vruntime,&in[1],8);
    for(u64 i=n;i;i--){
        struct sched_entity *se=&copied[i];se->min_vruntime=se->vruntime;
        __min_vruntime_update(se,se->run_node.rb_right);
        __min_vruntime_update(se,se->run_node.rb_left);
        out[0]|=(u64)entity_eligible(&rq,se)<<(i-1);
        out[1]|=(u64)vruntime_eligible(&rq,se->min_vruntime)<<(i-1);
        out[1+i]=se->min_vruntime;
    }
    buddy_mock=in[9];
    struct sched_entity *chosen=pick_eevdf(&rq,in[8]!=0);out[9]=chosen?chosen->id:0;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original);checked(a.original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];data=(ROOT/e['path']).read_bytes()
    assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if a.original:assert re.search(rb'static inline void __min_vruntime_update[\s\S]*?\n\}',(a.original/'fair.c').read_bytes()).group(0)+b'\n'==data
    cs=[oracle(b,opt,wide,ubsan) for wide in (True,False) for opt,ubsan in [('O0',False),('O2',False),('O1',True)]]
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'pick-chain'));linked(cold,b,'pick-chain-cold-b')
    assert (b/'pick-chain.so').read_bytes()==(b/'pick-chain-cold-b.so').read_bytes()
    rng=random.Random(0xeffd);rows=[]
    for k in range(8192):
        n=rng.choice(tuple(ORDER));zero=rng.choice([0,MAX,rng.randrange(1<<64)]);vr=[(zero+rng.randrange(-100,101))&MAX for _ in range(7)]
        dl=[0]*7
        for i,d in zip(ORDER[n],sorted(rng.randrange(-100,101) for _ in range(n))):dl[i-1]=(zero+d)&MAX
        flag=rng.randrange(3);cv=(zero+rng.randrange(-100,101))&MAX;base=rng.choice([0,1,100,1<<55,(1<<63)-1])
        cw=rng.choice([0,1,1024,1<<55]);avg=rng.choice([0,rng.randrange(1<<64),(base*rng.randrange(-100,101))&MAX])
        rows.append((n,avg,base,zero,flag,cv,cw,rng.choice([0,1,10]),rng.randrange(2),rng.randrange(2),rng.randrange(n+1),(zero+rng.randrange(-100,101))&MAX,(zero+rng.randrange(-100,101))&MAX,*vr,*dl))
    base=list(rows[-1]);base[0]=7;base[10]=0
    for i,v in [(0,2),(4,3),(8,2),(9,2),(10,8),(5,(base[3]+(1<<31))&MAX),(2,1<<63),(7,11)]:
        m=base.copy();m[i]=v;rows.append(tuple(m))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256()
    for row in rows:
        want=chain(None,row);got=chain(fs,row,counts);assert got==want,(row,got,want)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);inp=(C.c_uint64*27)(*row)
            for c in cs:
                out=(C.c_uint64*10)();c(inp,out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<37Q',*row,*values))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    wrong_src=(ROOT/'src/linux_sched_nice_values_v1.hepta').read_bytes();wrong=objbuild(compiler,wrong_src,b,'wrong')
    try:verify_provider('eligible',wrong_src,wrong,hashes['eligible'])
    except ValueError:rejected.append('wrong_eligible_identity')
    else:raise AssertionError('wrong provider')
    muts={
        'eligible':(b'branch eligible_p yes() no()',b'branch eligible_p no() yes()'),
        'vruntime':(b'min:u64 = call(neg,a,b)',b'min:u64 = call(neg,b,a)'),
        'pick':(b'branch earlier publish(ado,adc) publish(ado,adb)',b'branch earlier publish(ado,adb) publish(ado,adc)'),
    }
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1
        mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    receipt={'status':'PASS','scope':'ordinary linked copied eligibility-minimum-EEVDF candidate ID chain, bounded coherent coordinates',
        'comparison_cases':len(accepted),'stage_counts':stages,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'pick-chain.so').read_bytes()),'provider_identities':hashes,
        'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
