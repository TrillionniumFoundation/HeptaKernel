#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Linked copied summary -> lag and protect value chain."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_tree_summary_values_lp64_v1_native import model as summary_model,check,FIX,FFIX,LOCK
from test_linux_sched_entity_lag_values_lp64_v1_native import model as lag_model,check as check_lag,HZ
from test_linux_sched_protect_slice_values_lp64_v1_native import model as protect_model,check as check_protect
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
from test_linux_sched_eevdf_chain_lp64_v1_native import verify_provider
ROOT=Path(__file__).resolve().parents[1]
PRIMITIVES={
 'summary':('linux_sched_tree_summary_values_lp64_v1','native-linux-sched-tree-summary-v1-20261224'),
 'lag':('linux_sched_entity_lag_values_lp64_v1','native-linux-sched-lag-values-v1-20261224'),
 'protect':('linux_sched_protect_slice_values_lp64_v1','native-linux-sched-protect-slice-v1-20261224'),
}
def chain(fs,row,counts=None):
    avg,vr,weight,hz,previous,delayed,delayzero,deadline,slice_,prior,base,inel,features=row[17:]
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        if fs:return call(fs[role],params,n)
        return {'summary':lambda *r:summary_model(r),'lag':lag_model,'protect':protect_model}[role](*params)
    rc,s=invoke('summary',row[:17],6)
    if rc:return 'summary',None
    rc,l=invoke('lag',(avg,vr,s[5],weight,hz,previous,delayed,delayzero),5)
    if rc:return 'lag',None
    rc,p=invoke('protect',(vr,deadline,slice_,prior,base,s[4],avg,inel,weight,features),5)
    if rc:return 'protect',None
    return 'accepted',s+l+p
def oracle(b,opt,hz,sanitize=False):
    label=f'{opt}-{hz}'+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define clamp(a,b,c) __clamp(a,b,c)
#define RUN_TO_PARITY 1
#define PREEMPT_SHORT 2
#define DELAY_ZERO 4
#define sched_feat(x) ((features_mock&(x))!=0)
static unsigned int normalized_sysctl_sched_base_slice;
static u64 features_mock;
_Static_assert(sizeof(long)==8,"LP64 only");
'''+f'#define HZ {hz}\n'.encode()+(FFIX/'include-sched-types.h').read_bytes()+
    (FFIX/'sched-macros.h').read_bytes()+(FIX/'macros.h').read_bytes()+b'''
struct rb_node {struct rb_node *rb_left,*rb_right;};
struct sched_entity {struct load_weight h_load;u64 vruntime,slice,min_vruntime,min_slice,max_slice,deadline,vprot;s64 vlag;bool on_rq,sched_delayed;struct rb_node run_node;};
struct cfs_rq {struct sched_entity *root,*curr;u64 average,ineligible,zero_vruntime;};
#define __node_2_se(node) ((struct sched_entity *)((char *)(node)-offsetof(struct sched_entity,run_node)))
static struct sched_entity *__pick_root_entity(struct cfs_rq *rq){return rq->root;}
static u64 avg_vruntime(struct cfs_rq *rq){return rq->average;}
static u64 ineligible_vruntime(struct cfs_rq *rq){return rq->ineligible;}
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+
    (FIX/'tree-summaries.c').read_bytes()+(FFIX/'fair-functions.c').read_bytes()+
    (FIX/'functions.c').read_bytes()+(FIX/'protect-slice.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_entity root={.vruntime=in[0],.slice=in[1],.min_vruntime=in[2],.min_slice=in[3],.max_slice=in[4]};
    struct sched_entity left={.min_vruntime=in[6],.min_slice=in[7],.max_slice=in[8]};
    struct sched_entity right={.min_vruntime=in[10],.min_slice=in[11],.max_slice=in[12]};
    struct sched_entity curr={.on_rq=in[15]==2,.slice=in[16]};
    struct cfs_rq rq={.root=in[14]?&root:NULL,.curr=in[15]?&curr:NULL,.average=in[17],.ineligible=in[28]};
    root.run_node.rb_left=in[5]?&left.run_node:NULL;root.run_node.rb_right=in[9]?&right.run_node:NULL;
    out[3]=min_vruntime_update(&root,in[13]);
    out[0]=root.min_vruntime;out[1]=root.min_slice;out[2]=root.max_slice;out[4]=cfs_rq_min_slice(&rq);out[5]=cfs_rq_max_slice(&rq);
    struct sched_entity se={.vruntime=in[18],.h_load={.weight=in[19]},.sched_delayed=in[22],.deadline=in[24],.slice=in[25],.vprot=in[26]};
    memcpy(&se.vlag,&in[21],8);features_mock=in[29]|(in[23]<<2);normalized_sysctl_sched_base_slice=in[27];
    out[6]=(u64)(rq.average-se.vruntime);out[7]=calc_delta_fair(cfs_rq_max_slice(&rq)+TICK_NSEC,&se);
    out[8]=(u64)entity_lag(&rq,&se,rq.average);out[10]=update_entity_lag(&rq,&se);out[9]=(u64)se.vlag;
    out[11]=min(sched_feat(RUN_TO_PARITY)?cfs_rq_min_slice(&rq):(u64)normalized_sysctl_sched_base_slice,se.slice);
    set_protect_slice(&rq,&se);out[12]=se.vprot;
    se.vprot=in[26];update_protect_slice(&rq,&se);out[13]=se.vprot;
    se.vprot=in[26];out[14]=protect_slice(&se);cancel_protect_slice(&se);out[15]=se.vprot;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original);check_lag(a.fair_original,a.lag_original);check_protect(a.fair_original)
    # Require the newly qualified summary lock too, rather than only its prerequisite.
    from test_linux_sched_nice_values_v1_native import blob
    lock=json.loads(LOCK.read_text());e=lock['fixture'];data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();names=['cfs_rq_min_slice','cfs_rq_max_slice','__min_vruntime_update','__min_slice_update','__max_slice_update','min_vruntime_update']
        assert b'\n\n'.join(re.search(rb'static inline (?:u64|void|bool) '+n.encode()+rb'\([^;\n]*\)\n\{[\s\S]*?\n\}',raw).group(0) for n in names)+b'\n'==data
    cs={hz:[oracle(b,'O0',hz),oracle(b,'O2',hz),oracle(b,'O1',hz,True)] for hz in HZ}
    objs=[];cold=[];sources={};hashes={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b');assert x.read_bytes()==y.read_bytes()
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]=verify_provider(role,src,x,{'source':saved['source_sha256'],'object':saved['native_object_sha256']})
        objs.append(x);cold.append(y)
    fs=funcs(linked(objs,b,'slice-chain'));linked(cold,b,'slice-chain-cold-b')
    assert (b/'slice-chain.so').read_bytes()==(b/'slice-chain-cold-b.so').read_bytes()
    rng=random.Random(0xee551c);rows=[]
    for k in range(8192):
        r=[rng.randrange(1<<64) for _ in range(30)]
        for j in (5,9,13,14,22,23):r[j]=rng.randrange(2)
        r[15]=rng.randrange(3);r[20]=rng.choice(HZ);r[19]=rng.choice([0,1,1048576,MAX,rng.randrange(1<<64)])
        r[27]=rng.randrange(1<<32);r[29]=rng.randrange(4)
        if k%2:
            for j in (1,7,8,11,12,16,25):r[j]=rng.randrange(1<<24)
            r[19]=1048576
        rows.append(tuple(r))
    baseline=[0]*30;baseline[19]=1048576;baseline[20]=1000
    rows.append(tuple(baseline))
    for j,v in ((5,2),(20,0),(29,4),(27,1<<32)):
        r=baseline.copy();r[j]=v;rows.append(tuple(r))
    counts={role:0 for role in PRIMITIVES};stages={};accepted=[];digest=hashlib.sha256()
    for row in rows:
        expected=chain(None,row);actual=chain(fs,row,counts);assert actual==expected,(row,actual,expected)
        stage,values=actual;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row)
            for c in cs[row[20]]:
                out=(C.c_uint64*16)();c((C.c_uint64*30)(*row),out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<46Q',*row,*values))
    assert all(stages.get(s,0)>0 for s in ('accepted','summary','lag','protect'))
    rejected=[]
    for idx,role in enumerate(PRIMITIVES):
        try:funcs(linked([o for i,o in enumerate(objs) if i!=idx],b,'missing-'+role))
        except AttributeError:rejected.append('missing_'+role)
        else:raise AssertionError(role)
    wrong_src=(ROOT/'src/linux_sched_nice_values_v1.hepta').read_bytes();wrong=objbuild(compiler,wrong_src,b,'wrong')
    try:verify_provider('summary',wrong_src,wrong,hashes['summary'])
    except ValueError:rejected.append('wrong_summary_identity')
    else:raise AssertionError('wrong provider')
    muts={'summary':(b'better:bool = compare.gt(child,base)',b'better:bool = compare.lt(child,base)'),
        'lag':(b'both:bool = bool.and(feature,positive)',b'both:bool = bool.or(feature,positive)'),
        'protect':(b'source_slice:u64 = call(run,emin,eb)',b'source_slice:u64 = call(run,eb,emin)')}
    detected=[]
    for role,(old,new) in muts.items():
        s=sources[role];assert s.count(old)==1
        mo=objbuild(compiler,s.replace(old,new),b,'mut-'+role);mixed=[mo if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+role))
        for row in accepted:
            if chain(ms,row)!=chain(None,row):detected.append(role);break
        else:raise AssertionError(role)
    receipt={'status':'PASS','scope':'ordinary linked copied summary-to-lag-and-protect value chain','comparison_cases':len(accepted),
        'stage_counts':stages,'native_calls':counts,'provider_refusals':rejected,'compiled_linked_mutants_detected':detected,
        'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'slice-chain.so').read_bytes()),'provider_identities':hashes,
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
