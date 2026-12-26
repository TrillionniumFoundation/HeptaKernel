#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original RT pure clamp fitness, priority and movement predicate projections."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_fair_delta_lp64_v1_native import check_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_rt_locked'
SRC=ROOT/'src/linux_sched_rt_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-rt-values-v1-source-lock.json'
M32=(1<<32)-1
def model(profile,asym,lo,hi,cap,gprofile,gpresent,taskprio,groupprio,flags):
    if max(profile,asym,gprofile,gpresent)>1 or max(taskprio,groupprio,flags)>M32:return ERR,None
    fits=int(not(profile and asym) or (cap&M32)>=min(lo&M32,hi&M32))
    raw=groupprio if gprofile and gpresent else taskprio
    prio=raw if raw<1<<31 else (raw-(1<<32))&MAX
    return 0,(fits,prio,int(flags&6!=2))
def check(forig,rorig):
    check_source(forig);lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if rorig:
        rt=(rorig/'rt.c').read_bytes();e=lock['rt_c'];assert (len(rt),sha(rt),blob(rt))==(e['bytes'],e['sha256'],e['blob'])
        h=(forig/'sched.h').read_bytes()
        fits=re.search(rb'static inline bool rt_task_fits_capacity[\s\S]*?\n\}\n#else /\* !CONFIG_UCLAMP_TASK: \*/\nstatic inline bool rt_task_fits_capacity[\s\S]*?\n\}\n#endif /\* !CONFIG_UCLAMP_TASK \*/',rt).group(0)
        funcs=b'#ifdef CONFIG_UCLAMP_TASK\n'+fits+b'\n\n'+re.search(rb'static inline int rt_se_prio[\s\S]*?\n\}',rt).group(0)+b'\n\n'+re.search(rb'static inline bool move_entity[\s\S]*?\n\}',rt).group(0)+b'\n'
        macros=b'\n'.join(re.search(rb'#define '+name+rb'[^\n]*',h).group(0) for name in (b'DEQUEUE_SAVE',b'DEQUEUE_MOVE'))+b'\n'
        assert funcs==(FIX/'functions.c').read_bytes() and macros==(FIX/'macros.h').read_bytes()
def oracle(b,opt,profile,group):
    label=f'{opt}-{profile}-{group}';path=b/(label+'.c')
    defines=(b'#define CONFIG_UCLAMP_TASK 1\n' if profile else b'')+(b'#define CONFIG_RT_GROUP_SCHED 1\n' if group else b'')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef uint32_t u32;
_Static_assert(sizeof(unsigned int)==4 && sizeof(unsigned long)==8,"LP64 only");
#define min(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a<__b?__a:__b; })
'''+defines+b'''
struct task_struct {int prio;unsigned long min_v,max_v;};
struct rt_rq {struct {int curr;} highest_prio;};
struct sched_rt_entity {struct task_struct *task;struct rt_rq *group;};
enum {UCLAMP_MIN,UCLAMP_MAX};
static bool asym_mock;static unsigned long cap_mock;
static inline bool sched_asym_cpucap_active(void){return asym_mock;}
static inline unsigned long uclamp_eff_value(struct task_struct *p,int id){return id==UCLAMP_MIN?p->min_v:p->max_v;}
static inline unsigned long arch_scale_cpu_capacity(int cpu){(void)cpu;return cap_mock;}
static inline struct rt_rq *group_rt_rq(struct sched_rt_entity *rt){return rt->group;}
static inline struct task_struct *rt_task_of(struct sched_rt_entity *rt){return rt->task;}
'''+(FIX/'macros.h').read_bytes()+(FIX/'functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    asym_mock=in[1];cap_mock=in[4];
    struct task_struct p={.min_v=in[2],.max_v=in[3]};
    struct rt_rq g;
    u32 tp=in[7],gp=in[8];memcpy(&p.prio,&tp,4);memcpy(&g.highest_prio.curr,&gp,4);
    struct sched_rt_entity rt={.task=&p,.group=in[6]?&g:0};
    out[0]=rt_task_fits_capacity(&p,0);out[1]=(u64)rt_se_prio(&rt);out[2]=move_entity(in[9]);
}
''')
    lib=b/(label+'.so');run(['gcc','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*10)(*row);o=(C.c_uint64*3)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--rt-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.rt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.rt_original)
    cs={(profile,group):[oracle(b,opt,profile,group) for opt in ('O0','O2')] for profile in (0,1) for group in (0,1)}
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'rt-values'),'linux_sched_rt_values_lp64_v1')
    edge=[0,1,2,99,100,1023,1024,1025,(1<<31)-1,1<<31,M32]
    caps=edge+[1<<32,MAX]
    rows=[(profile,asym,lo,hi,cap,gprofile,gpresent,tp,gp,flags) for profile in (0,1) for asym in (0,1)
          for lo,hi,cap in [(0,0,0),(1024,0,0),(1024,1024,1023),(1024,1024,1024),(MAX,1<<32,0),(1<<32,MAX,1),(MAX,MAX,MAX)]
          for gprofile in (0,1) for gpresent in (0,1) for tp,gp in [(1,2),(10,99),(M32,1<<31),(1<<31,M32),(0,M32)]
          for flags in range(16)]
    rng=random.Random(0x71)
    rows.extend((rng.randrange(2),rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),
         rng.randrange(2),rng.randrange(2),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(4096))
    rows.extend((1,1,lo,hi,cap,1,1,pt,pg,6) for lo in caps for hi in caps for cap in caps for pt,pg in [(0,M32),(M32,0)])
    digest=hashlib.sha256();profiles={}
    for i,row in enumerate(rows):
        want=model(*row);key=(row[0],row[5])
        assert all(cref(c,row)==want[1] for c in cs[key]);assert call(f,row,3,skew=i%8)==want
        profiles[str(key)]=profiles.get(str(key),0)+1;digest.update(struct.pack('<13Q',*row,*want[1]))
    invalid=0
    base=[1,1,1,1,1,1,1,1,1,1]
    for pos in (0,1,5,6,7,8,9):
        for val in ((2,MAX) if pos<7 else (M32+1,MAX)):
            row=base.copy();row[pos]=val
            assert call(f,row,3)==(ERR,None);invalid+=1
    shapes=0
    for row in (base,[0]*10):
        for il in (0,1,79,80,81,96):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(80,24):assert call(f,row,3,il,ol)==(ERR,None);shapes+=1
    muts={
      'fit_boundary':(b'fits:bool = compare.le(lower,cap32)',b'fits:bool = compare.lt(lower,cap32)',(1,1,1,1,1,0,0,0,0,0)),
      'uclamp_profile':(b'both:u64 = bit.and(profile,asym)',b'both:u64 = bit.or(profile,asym)',(0,1,1,1,0,0,0,0,0,0)),
      'group_priority':(b'group:u64 = bit.and(egp,eg)',b'group:u64 = bit.or(egp,eg)',(0,0,0,0,0,1,0,1,2,0)),
      'sign_extension':(b'sign:u64 = const() {"value":2147483648}',b'sign:u64 = const() {"value":2147483649}',(0,0,0,0,0,0,0,1<<31,0,0)),
      'move_save':(b'move:bool = compare.ne(masked,save)',b'move:bool = compare.eq(masked,save)',(0,0,0,0,0,0,0,0,0,2)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_rt_values_lp64_v1')
        assert call(mut,row,3)!=model(*row);detected.append(label)
    receipt={'status':'PASS','scope':'pure copied RT scalar values with compile profiles',
       'comparison_cases':len(rows),'profile_counts':profiles,'invalid_domain_refusals':invalid,'shape_refusals':shapes,
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.rt_original),'transcript_sha256':digest.hexdigest(),'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
