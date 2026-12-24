#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual linked ordinary normalized uclamp -> fair/RT copied scalar predicate chain."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import struct
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_uclamp_values_lp64_v1_native import model as clamp_model,check as check_clamp
from test_linux_sched_capacity_values_lp64_v1_native import model as cap_model,verify as verify_cap
from test_linux_sched_rt_values_lp64_v1_native import model as rt_model,check as check_rt
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
UFIX=ROOT/'tests/linux_reference/sched_uclamp_locked'
RFIX=ROOT/'tests/linux_reference/sched_rt_locked'
FIX=ROOT/'tests/linux_reference/sched_fair_locked'
PFIX=ROOT/'tests/linux_reference/sched_pelt_locked'
LOCK=ROOT/'compatibility/native-linux-sched-clamp-chain-v1-source-lock.json'
M32=(1<<32)-1
COUNTS=(5,8,13,20)
PRIMITIVES={
 'clamp':('linux_sched_uclamp_values_lp64_v1','native-linux-sched-uclamp-values-v1-20261224'),
 'capacity':('linux_sched_capacity_values_lp64_v1','native-linux-sched-capacity-values-v1-20261224'),
 'rt':('linux_sched_rt_values_lp64_v1','native-linux-sched-rt-values-v1-20261224'),
}
def calculate(row):
    n,lmode,lpct,lstatus,hmode,hpct,hstatus,util,cap,orig,hw,freq,on,profile,asym,gprofile,gpresent,tp,gp,flags=row
    results=[]
    for i,mode,pct,status in [(0,lmode,lpct,lstatus),(1,hmode,hpct,hstatus)]:
        rc,req=clamp_model(n,0,i,mode,pct,status)
        if rc:return 'clamp_domain_'+str(i),None
        if req[-1]:return 'request_error_'+str(i),None
        rc,req=clamp_model(n,req[4],i,mode,pct,status);assert not rc
        results.append(req)
    lo,hi=[r[4] for r in results]
    rc,fc=cap_model(util,lo,hi,cap,orig,hw,freq,on)
    if rc:return 'capacity',None
    rc,rt=rt_model(profile,asym,lo,hi,orig,gprofile,gpresent,tp,gp,flags)
    if rc:return 'rt',None
    return 'accepted',results[0]+results[1]+fc+rt

def oracle(b,opt,count,profile,group):
    label=f'{opt}-{count}-{profile}-{group}';path=b/(label+'.c')
    defines=f'#define CONFIG_UCLAMP_BUCKETS_COUNT {count}\n'.encode()+(b'#define CONFIG_UCLAMP_TASK 1\n' if profile else b'')+(b'#define CONFIG_RT_GROUP_SCHED 1\n' if group else b'')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"LP64 only");
#define min_t(t,a,b) ({t __a=(a);t __b=(b);__a<__b?__a:__b;})
#define min(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a<__b?__a:__b; })
#define max(a,b) ({ __typeof__(a) __a=(a); __typeof__(b) __b=(b); __a>__b?__a:__b; })
#define do_div(x,d) ({u32 __r=(x)%(d);(x)/=(d);__r;})
enum uclamp_id {UCLAMP_MIN=0,UCLAMP_MAX,UCLAMP_CNT};
static u64 mock_percent;static int mock_status;
static char *strim(char *p){return p;}
static int cgroup_parse_float(char *buf,int shift,s64 *value){(void)buf;(void)shift;memcpy(value,&mock_percent,8);return mock_status;}
'''+defines+(FIX/'include-sched-types.h').read_bytes()+(PFIX/'capacity-shift.h').read_bytes()+
       (FIX/'util-est-macros.h').read_bytes()+(UFIX/'round-macros.h').read_bytes()+
       (UFIX/'bucket.c').read_bytes()+(UFIX/'percent.c').read_bytes()+(FIX/'capacity-macros.h').read_bytes()+b'''
struct task_struct {int prio;unsigned long min_v,max_v;};
struct rt_rq {struct {int curr;} highest_prio;};
struct sched_rt_entity {struct task_struct *task;struct rt_rq *group;};
static unsigned long cap_mock,orig_mock,hw_mock,freq_mock;
static bool on_mock,asym_mock;
static unsigned long capacity_of(int cpu){(void)cpu;return cap_mock;}
static unsigned long arch_scale_cpu_capacity(int cpu){(void)cpu;return orig_mock;}
static int cpu_rq(int cpu){return cpu;}
static unsigned long hw_load_avg(int cpu){(void)cpu;return hw_mock;}
static unsigned long cpufreq_get_pressure(int cpu){(void)cpu;return freq_mock;}
static bool uclamp_is_used(void){return on_mock;}
static inline bool sched_asym_cpucap_active(void){return asym_mock;}
static inline unsigned long uclamp_eff_value(struct task_struct *p,int id){return id==UCLAMP_MIN?p->min_v:p->max_v;}
static inline struct rt_rq *group_rt_rq(struct sched_rt_entity *rt){return rt->group;}
static inline struct task_struct *rt_task_of(struct sched_rt_entity *rt){return rt->task;}
'''+(FIX/'capacity-functions.c').read_bytes()+(RFIX/'macros.h').read_bytes()+(RFIX/'functions.c').read_bytes()+b'''
static u64 convert(u64 mode,u64 pct,u64 status,unsigned int id,u64 *out){
    char maxbuf[]="max",numberbuf[]="0";unsigned int st=status;
    memcpy(&mock_status,&st,4);mock_percent=pct;
    struct uclamp_request req=capacity_from_percent(mode?numberbuf:maxbuf);
    out[0]=UCLAMP_BUCKET_DELTA;out[1]=uclamp_bucket_id(req.util);out[2]=uclamp_none(id);
    out[3]=(u64)req.percent;out[4]=req.util;out[5]=(u64)req.ret;
    return req.util;
}
void oracle(const u64 *in,u64 *out){
    u64 lo=convert(in[1],in[2],in[3],0,out),hi=convert(in[4],in[5],in[6],1,out+6);
    cap_mock=in[8];orig_mock=in[9];hw_mock=in[10];freq_mock=in[11];on_mock=in[12];asym_mock=in[14];
    out[12]=get_actual_cpu_capacity(0);out[13]=fits_capacity(in[7],cap_mock);out[14]=capacity_greater(cap_mock,orig_mock);
    out[15]=(u64)util_fits_cpu(in[7],lo,hi,0);
    struct task_struct p={.min_v=lo,.max_v=hi};struct rt_rq g;
    u32 tp=in[17],gp=in[18];memcpy(&p.prio,&tp,4);memcpy(&g.highest_prio.curr,&gp,4);
    struct sched_rt_entity r={.task=&p,.group=in[16]?&g:0};
    out[16]=rt_task_fits_capacity(&p,0);out[17]=(u64)rt_se_prio(&r);out[18]=move_entity(in[19]);
}
''')
    lib=b/(label+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-unused-parameter','-Wno-type-limits','-Wno-sign-compare','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def chain(fs,row,counts=None):
    n,lmode,lpct,lstatus,hmode,hpct,hstatus,util,cap,orig,hw,freq,on,profile,asym,gprofile,gpresent,tp,gp,flags=row
    def invoke(role,params,outwords):
        if counts is not None:counts[role]+=1
        return call(fs[role],params,outwords)
    results=[]
    for i,mode,pct,status in [(0,lmode,lpct,lstatus),(1,hmode,hpct,hstatus)]:
        rc,req=invoke('clamp',(n,0,i,mode,pct,status),6)
        if rc:return 'clamp_domain_'+str(i),None
        if req[-1]:return 'request_error_'+str(i),None
        rc,req=invoke('clamp',(n,req[4],i,mode,pct,status),6);assert rc==0
        results.append(req)
    lo,hi=[r[4] for r in results]
    rc,fc=invoke('capacity',(util,lo,hi,cap,orig,hw,freq,on),4)
    if rc:return 'capacity',None
    rc,rt=invoke('rt',(profile,asym,lo,hi,orig,gprofile,gpresent,tp,gp,flags),3)
    if rc:return 'rt',None
    return 'accepted',results[0]+results[1]+fc+rt
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for name in ('nice','fair','pelt','rt','uclamp'):p.add_argument('--'+name+'-original',type=Path)
    a=p.parse_args();assert bool(a.nice_original)==bool(a.fair_original)==bool(a.pelt_original)==bool(a.rt_original)==bool(a.uclamp_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    check_clamp(a.nice_original,a.fair_original,a.uclamp_original);verify_cap(a.fair_original,a.pelt_original);check_rt(a.fair_original,a.rt_original)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    cs={(n,profile,g):[oracle(b,opt,n,profile,g) for opt in ('O0','O2')] for n in COUNTS for profile in (0,1) for g in (0,1)}
    objs=[];objs2=[];hashes={};sources={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b')
        assert x.read_bytes()==y.read_bytes();objs.append(x);objs2.append(y)
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        assert hashes[role]=={'source':saved['source_sha256'],'object':saved['native_object_sha256']}
    fs=funcs(linked(objs,b,'clamp-chain'));linked(objs2,b,'clamp-chain-cold-b')
    assert (b/'clamp-chain.so').read_bytes()==(b/'clamp-chain-cold-b.so').read_bytes()
    rows=[]
    for count in COUNTS:
        for lo,hi in [(0,0),(10000,0),(0,10000),(5000,5000),(10000,10000),(10001,0),(0,10001),(MAX,0),(0,MAX)]:
            for feature,profile,asym,group in [(0,0,0,0),(1,1,1,1),(1,0,1,1),(0,1,1,0),(1,1,0,0)]:
                for util,cap,orig,hw,freq in [(0,0,0,0,0),(512,512,512,0,0),(1024,1024,1024,0,0),(512,512,1024,256,128),
                      (MAX,MAX,MAX,0,0),(1,0,MAX,MAX,0)]:
                    rows.append((count,1,lo,0,1,hi,0,util,cap,orig,hw,freq,feature,profile,asym,group,1,1,M32,2))
    rng=random.Random(0xc1a9)
    for i in range(8192):
        count=rng.choice(COUNTS);profile=rng.randrange(2);g=rng.randrange(2)
        rows.append((count,rng.randrange(2),rng.randrange(10001),0,rng.randrange(2),rng.randrange(10001),0,
             rng.randrange(1025),rng.randrange(1025),rng.randrange(1025),rng.randrange(1025),rng.randrange(1025),
             rng.randrange(2),profile,rng.randrange(2),g,rng.randrange(2),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32)))
    base=(5,1,0,0,1,10000,0,0,0,0,0,0,1,1,1,1,1,1,1,0)
    for pos,val in [(0,4),(1,2),(3,MAX),(3,M32),(4,2),(6,MAX),(6,M32),(12,2),(13,2),(17,MAX),(19,MAX)]:
        row=list(base);row[pos]=val;rows.append(tuple(row))
    accepted=[];counts={role:0 for role in PRIMITIVES};stages={};digest=hashlib.sha256()
    for row in rows:
        want=calculate(row);got=chain(fs,row,counts);assert got==want,(row,got,want)
        stage,values=got;stages[stage]=stages.get(stage,0)+1
        if stage=='accepted':
            accepted.append(row);inp=(C.c_uint64*20)(*row)
            for c in cs[(row[0],row[13],row[15])]:
                out=(C.c_uint64*19)();c(inp,out);assert tuple(out)==values,(row,tuple(out),values)
            digest.update(struct.pack('<39Q',*row,*values))
    muts={
        'normalized_round':('clamp',b'halfdiv:u64 = const() {"value":5000}',b'halfdiv:u64 = const() {"value":0}'),
        'fair_fit_strict':('capacity',b'fits:bool = compare.lt(util_scale,cap_scale)',b'fits:bool = compare.le(util_scale,cap_scale)'),
        'rt_fit_equality':('rt',b'fits:bool = compare.le(lower,cap32)',b'fits:bool = compare.lt(lower,cap32)'),
    }
    detected=[]
    for label,(role,old,new) in muts.items():
        src=sources[role];assert src.count(old)==1;mut=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mixed=[mut if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        ms=funcs(linked(mixed,b,'mut-'+label))
        for row in accepted:
            if chain(ms,row)!=calculate(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary native linked copied post-parser clamp -> fair/RT scalar predicates',
       'comparison_cases':len(accepted),'stage_counts':stages,'native_calls':counts,'compiled_linked_mutants_detected':detected,
       'C_bucket_profiles':list(COUNTS),'C_rt_profiles':4,'linked_shared_cold_identical':True,
       'linked_shared_sha256':sha((b/'clamp-chain.so').read_bytes()),'linked_primitive_hashes':hashes,
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.nice_original),
       'transcript_sha256':digest.hexdigest(),'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
