#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Linked fair arithmetic chain on copied fields; never runs original update_curr itself."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR,model as nice_model,checked_source
from test_linux_sched_load_values_lp64_v1_native import scale as scale_model
from test_linux_sched_fair_delta_lp64_v1_native import model as delta_model
from test_linux_sched_vruntime_values_v1_native import model as vr_model
from test_linux_sched_vruntime_eligible_values_lp64_v1_native import model as elig_model,SMAX
from test_linux_sched_vruntime_average_values_lp64_v1_native import model as avg_model,verify
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import call,objbuild,linked,export
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
NFIX=ROOT/'tests/linux_reference/sched_nice_locked'
LOCK=ROOT/'compatibility/native-linux-sched-fair-chain-v1-source-lock.json'
PRIMITIVES={
 'nice':('linux_sched_nice_values_v1','native-linux-sched-nice-v1-20261224'),
 'scale':('linux_sched_load_values_lp64_v1','native-linux-sched-load-values-v1-20261224'),
 'delta':('linux_sched_fair_delta_lp64_v1','native-linux-sched-fair-delta-v1-20261224'),
 'eligible':('linux_sched_vruntime_eligible_values_lp64_v1','native-linux-sched-vruntime-eligible-v1-20261224'),
 'average':('linux_sched_vruntime_average_values_lp64_v1','native-linux-sched-vruntime-average-v1-20261224'),
 'vruntime':('linux_sched_vruntime_values_v1','native-linux-sched-vruntime-values-v1-20261224'),
}

def calculate(row):
    raw,delta,curr,probe,avg,base,zero,shift=row
    rc,nice=nice_model(0,raw)
    if rc:return 'nice',None
    scale=scale_model(nice[3]);weight=scale[0]
    rc,d=delta_model(1,delta,0,weight);assert rc==0
    u=(curr+d)&MAX
    rc,pre=elig_model(avg,base,zero,probe,2,u,weight,shift)
    if rc:return 'eligible',None
    rc,average=avg_model(0,avg,base,zero,2,u,weight,shift)
    if rc:return 'average',None
    rc,post=elig_model(average[2],base,average[3],probe,2,u,weight,shift)
    assert rc==0
    return 'accepted',nice+scale+(d,u)+pre+average+post+vr_model(probe,average[0])

def check(norig,forig,porig):
    checked_source(norig);verify(forig,porig)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    e=lock['fixture'];s=(ROOT/e['path']).read_bytes();assert (len(s),sha(s),blob(s))==(e['bytes'],e['sha256'],e['blob'])
    if forig:
        f=(forig/'fair.c').read_bytes()
        assert re.search(rb'\tcurr->vruntime \+= calc_delta_fair\(delta_exec, curr\);',f).group(0)+b'\n'==s

def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    types=(FIX/'include-sched-types.h').read_bytes()
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#define CONFIG_64BIT 1
#define CONFIG_ARCH_SUPPORTS_INT128 1
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
#define WARN_ON_ONCE(x) do {if(x)abort();} while(0)
_Static_assert(sizeof(long)==8,"LP64 only");
'''+types+(FIX/'scale-macros.h').read_bytes()+
       # NICE_0_LOAD_SHIFT supplied by scale-macros.h; extract only NICE_0_LOAD here.
       (FIX/'sched-macros.h').read_bytes().splitlines()[1]+b'\n'+(NFIX/'prio.h').read_bytes()+(NFIX/'core-tables.c').read_bytes()+b'''
struct sched_entity {u64 deadline,vruntime; unsigned char on_rq; struct load_weight h_load;};
struct cfs_rq {s64 sum_w_vruntime;u64 sum_weight,zero_vruntime;unsigned int sum_shift;struct sched_entity *curr;};
'''+(FIX/'fair-functions.c').read_bytes()+(FIX/'vruntime-macros.h').read_bytes()+(FIX/'vruntime-functions.c').read_bytes()+
       (FIX/'avg-weight.c').read_bytes()+(FIX/'eligible.c').read_bytes()+(FIX/'div-s64.c').read_bytes()+
       (FIX/'vruntime-average.c').read_bytes()+b'''
static void copied_eligible(struct cfs_rq *rq,struct sched_entity *probe,u64 *out) {
    out[3]=entity_eligible(rq,probe);
    out[0]=(u64)rq->sum_w_vruntime;out[1]=rq->sum_weight;
    out[2]=(u64)entity_key(rq,probe);
    if (rq->curr && rq->curr->on_rq) {
       unsigned long w=avg_vruntime_weight(rq,rq->curr->h_load.weight);
       out[0]+=entity_key(rq,rq->curr)*w;out[1]+=w;
    }
}
void oracle(u64 raw,u64 delta_exec,u64 current_v,u64 probe_v,u64 avg,u64 base,u64 zero,u64 shift,u64 *out) {
    (void)ineligible_vruntime;
    long nice;memcpy(&nice,&raw,8);
    out[0]=(u64)nice;out[1]=NICE_TO_PRIO(nice);out[2]=nice_to_rlimit(nice);
    out[3]=sched_prio_to_weight[nice-MIN_NICE];out[4]=sched_prio_to_wmult[nice-MIN_NICE];
    out[5]=scale_load(out[3]);out[6]=scale_load_down(out[3]);
    struct sched_entity local={.vruntime=current_v,.on_rq=1,.h_load={.weight=out[5]}};
    struct sched_entity probe={.vruntime=probe_v,.deadline=probe_v};
    struct sched_entity *curr=&local;
    struct cfs_rq rq={.sum_weight=base,.zero_vruntime=zero,.sum_shift=shift,.curr=curr};
    memcpy(&rq.sum_w_vruntime,&avg,8);
    out[7]=calc_delta_fair(delta_exec,curr);
'''+(FIX/'update-vruntime-statement.c').read_bytes()+b'''
    out[8]=curr->vruntime;
    copied_eligible(&rq,&probe,out+9);
    out[13]=avg_vruntime(&rq);out[14]=out[13]-zero;out[15]=(u64)rq.sum_w_vruntime;out[16]=rq.zero_vruntime;
    copied_eligible(&rq,&probe,out+17);
    u64 a=probe_v,b=out[13];
    struct sched_entity t={.deadline=b};
    struct cfs_rq copy={.zero_vruntime=b};
    out[21]=(u64)vruntime_op(a,"-",b);out[22]=vruntime_cmp(a,"<",b);out[23]=vruntime_cmp(a,"<=",b);
    out[24]=vruntime_cmp(a,">",b);out[25]=vruntime_cmp(a,">=",b);out[26]=max_vruntime(b,a);out[27]=min_vruntime(b,a);
    out[28]=entity_before(&probe,&t);out[29]=(u64)entity_key(&copy,&probe);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64]*8+[C.POINTER(C.c_uint64)];f.restype=None
    return f

def functions(lib):
    fs={role:export(lib,name) for role,(name,_) in PRIMITIVES.items() if role!='scale'}
    fs['scale']=export(lib,'linux_sched_load_scale_lp64_v1')
    return fs

def chain(fs,row,counts=None):
    raw,delta,curr,probe,avg,base,zero,shift=row
    def invoke(name,params,n):
        if counts is not None:counts[name]+=1
        return call(fs[name],params,n)
    rc,nice=invoke('nice',(0,raw),5)
    if rc:return 'nice',None
    rc,scale=invoke('scale',(nice[3],),2);assert rc==0
    weight=scale[0]
    rc,d=invoke('delta',(1,delta,0,weight),1)
    if rc: return 'delta',None
    d=d[0];u=(curr+d)&MAX
    rc,pre=invoke('eligible',(avg,base,zero,probe,2,u,weight,shift),4)
    if rc:return 'eligible',None
    rc,average=invoke('average',(0,avg,base,zero,2,u,weight,shift),4)
    if rc:return 'average',None
    rc,post=invoke('eligible',(average[2],base,average[3],probe,2,u,weight,shift),4)
    if rc:return 'post',None
    rc,compare=invoke('vruntime',(probe,average[0]),9);assert rc==0
    return 'accepted',nice+scale+(d,u)+pre+average+post+compare

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--nice-original',type=Path);p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path)
    a=p.parse_args();assert bool(a.nice_original)==bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.nice_original,a.fair_original,a.pelt_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];objs2=[];hashes={};sources={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b')
        assert x.read_bytes()==y.read_bytes();objs.append(x);objs2.append(y)
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        prior=saved.get('source_sha256',saved.get('native_source_sha256'))
        assert hashes[role]=={'source':prior,'object':saved['native_object_sha256']}
    lib=linked(objs,b,'fair-chain');linked(objs2,b,'fair-chain-cold-b')
    assert (b/'fair-chain.so').read_bytes()==(b/'fair-chain-cold-b.so').read_bytes()
    fs=functions(lib)
    rows=[]
    for nice in range(-20,20):
        for delta in (1,2,1023,1024,1048576,SMAX,MAX):
            for curr,probe,avg,base,zero,shift in [(0,0,0,0,0,0),(1,2,4,2,3,1),
                (MAX,0,MAX,1,0,0),(1<<63,0,SMAX,SMAX,MAX,10),(MAX,1<<63,SMAX+1,2,1,1),
                (0,MAX,MAX-4,3,MAX,2)]:
                rows.append((nice&MAX,delta,curr,probe,avg,base,zero,shift))
    rng=random.Random(0xfa17)
    for i in range(8192):
        nice=rng.randrange(-20,20)&MAX;delta=rng.randrange(1,1<<63)
        curr=rng.randrange(1<<64);probe=rng.randrange(1<<64);zero=rng.randrange(1<<64)
        avg=rng.randrange(1<<64);base=rng.randrange(1<<63) if i%3 else rng.randrange(10)
        rows.append((nice,delta,curr,probe,avg,base,zero,rng.randrange(11)))
    rows.extend((raw,1,0,0,0,0,0,0) for raw in [20,21,MAX-20,SMAX+1])
    rows.extend((0,1,0,0,0,base,0,shift) for base in [SMAX,SMAX+1,MAX] for shift in [0,10,11,MAX])
    counts={role:0 for role in PRIMITIVES};stages={};digest=hashlib.sha256();accepted=[]
    for i,row in enumerate(rows):
        want=calculate(row);got=chain(fs,row,counts)
        assert got==want,(row,got,want)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row)
            for c in cs:
                out=(C.c_uint64*30)();c(*row,out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<38Q',*row,*values))
    mutations={
        'nice_weight':('nice',b'v20:u64 = const() {"value":18014398509483008}',b'v20:u64 = const() {"value":18014398509483009}'),
        'fair_bypass':('delta',b'normal:u64 = const() {"value":1048576}',b'normal:u64 = const() {"value":1048575}'),
        'eligibility_rounding':('eligible',b'eligible_p:bool = compare.le(pmk,floor)',b'eligible_p:bool = compare.lt(pmk,floor)'),
        'average_rebase':('average',b'newsum:u64 = int.sub.wrap(raa,weighted)',b'newsum:u64 = int.add.wrap(raa,weighted)'),
    }
    detected=[]
    for label,(role,old,new) in mutations.items():
        src=sources[role];assert src.count(old)==1
        mutobj=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mixed=[mutobj if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=functions(linked(mixed,b,'mut-'+label))
        for row in accepted:
            if chain(ms,row)!=calculate(row):
                detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'linked ordinary copied fair arithmetic chain; no actual update_curr call',
       'comparison_cases':len(accepted),'stage_counts':stages,'native_calls':counts,
       'compiled_linked_mutants_detected':detected,'linked_shared_cold_identical':True,
       'linked_shared_sha256':sha((b/'fair-chain.so').read_bytes()),'linked_primitive_hashes':hashes,
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.nice_original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
