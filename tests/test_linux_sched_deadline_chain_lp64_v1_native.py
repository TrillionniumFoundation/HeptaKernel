#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual linked copied DL bandwidth/density/time/GRUB numeric chain."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_bandwidth_values_lp64_v1_native import model as bw_model,check
from test_linux_sched_deadline_values_lp64_v1_native import model as deadline_model
from test_linux_sched_grub_reclaim_values_lp64_v1_native import model as grub_model,verify
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_bandwidth_locked'
PFIX=ROOT/'tests/linux_reference/sched_pelt_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
LOCK=ROOT/'compatibility/native-linux-sched-deadline-chain-v1-source-lock.json'
PRIMITIVES={
 'bandwidth':('linux_sched_bandwidth_values_lp64_v1','native-linux-sched-bandwidth-values-v1-20261224'),
 'deadline':('linux_sched_deadline_values_lp64_v1','native-linux-sched-deadline-values-v1-20261224'),
 'grub':('linux_sched_grub_reclaim_values_lp64_v1','native-linux-sched-grub-values-v1-20261224'),
}
def model(rel,period,runtime,abs_deadline,remaining,t,cap,running_bw,this_bw,extra,maxbw,bw_ratio,delta):
    density=bw_model(rel,runtime,0,cap,running_bw)[0]
    bw,fits,util=bw_model(period,runtime,density,cap,running_bw)
    temporal=deadline_model(rel,period,abs_deadline,remaining,t,rel,runtime)
    reclaim=grub_model(delta,this_bw,running_bw,extra,maxbw,bw,bw_ratio)
    return (bw,density,fits,util)+temporal+reclaim
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef int64_t s64;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+(FFIX/'include-sched-types.h').read_bytes()+(PFIX/'capacity-shift.h').read_bytes()+
       (FFIX/'util-est-macros.h').read_bytes()+(FIX/'macros.h').read_bytes()+(FIX/'div64-u64.c').read_bytes()+
       (FIX/'deadline-helpers.h').read_bytes()+(FIX/'grub-macros.h').read_bytes()+b'''
struct sched_dl_entity {u64 dl_density,dl_bw,dl_deadline,dl_runtime,dl_period,deadline;s64 runtime;struct sched_dl_entity *pi;};
struct task_struct {struct sched_dl_entity dl;};
struct rq {struct {u64 this_bw,running_bw,extra_bw,max_bw,bw_ratio;} dl;};
static struct sched_dl_entity *pi_of(struct sched_dl_entity *x){return x->pi;}
static unsigned long cap_mock;
static unsigned long arch_scale_cpu_capacity(int cpu){(void)cpu;return cap_mock;}
'''+(FIX/'functions.c').read_bytes()+(FIX/'deadline-functions.c').read_bytes()+(FIX/'grub.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out) {
    struct task_struct p={.dl={.dl_deadline=in[0],.dl_period=in[1],.dl_runtime=in[2],.deadline=in[3]}};
    struct sched_dl_entity *dl_se=&p.dl;dl_se->pi=dl_se;memcpy(&dl_se->runtime,&in[4],8);
    struct rq rq={.dl={.running_bw=in[7],.this_bw=in[8],.extra_bw=in[9],.max_bw=in[10],.bw_ratio=in[11]}};
    cap_mock=in[6];u64 t=in[5],left,right;
    dl_se->dl_bw=to_ratio(dl_se->dl_period,dl_se->dl_runtime);
    dl_se->dl_density=to_ratio(dl_se->dl_deadline,dl_se->dl_runtime);
    out[0]=dl_se->dl_bw;out[1]=dl_se->dl_density;out[2]=dl_task_fits_capacity(&p,0);out[3]=cpu_bw_dl(&rq);
    out[4]=dl_next_period(dl_se);
    left=(pi_of(dl_se)->dl_deadline>>DL_SCALE)*(dl_se->runtime>>DL_SCALE);
    right=((dl_se->deadline-t)>>DL_SCALE)*(pi_of(dl_se)->dl_runtime>>DL_SCALE);
    out[5]=left;out[6]=right;out[7]=dl_entity_overflow(dl_se,t);
    u64 u_inact=rq.dl.this_bw-rq.dl.running_bw,u_act;
    if(u_inact+rq.dl.extra_bw>rq.dl.max_bw-dl_se->dl_bw)u_act=dl_se->dl_bw;
    else u_act=rq.dl.max_bw-u_inact-rq.dl.extra_bw;
    out[8]=u_inact;out[9]=u_act;out[10]=(u_act*rq.dl.bw_ratio)>>RATIO_SHIFT;
    out[11]=grub_reclaim(in[12],&rq,dl_se);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def funcs(lib):return {role:export(lib,name) for role,(name,_) in PRIMITIVES.items()}
def chain(fs,row,counts=None):
    rel,period,runtime,abs_deadline,remaining,t,cap,running_bw,this_bw,extra,maxbw,bw_ratio,delta=row
    def invoke(role,params,n):
        if counts is not None:counts[role]+=1
        rc,result=call(fs[role],params,n);assert rc==0;return result
    density=invoke('bandwidth',(rel,runtime,0,cap,running_bw),3)[0]
    bw,fits,util=invoke('bandwidth',(period,runtime,density,cap,running_bw),3)
    temporal=invoke('deadline',(rel,period,abs_deadline,remaining,t,rel,runtime),4)
    reclaim=invoke('grub',(delta,this_bw,running_bw,extra,maxbw,bw,bw_ratio),4)
    return (bw,density,fits,util)+temporal+reclaim
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--nice-original',type=Path);p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);p.add_argument('--deadline-original',type=Path);a=p.parse_args()
    assert bool(a.nice_original)==bool(a.fair_original)==bool(a.pelt_original)==bool(a.deadline_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    check(a.nice_original,a.fair_original,a.pelt_original);verify(a.fair_original,a.deadline_original)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    objs=[];objs2=[];hashes={};sources={}
    for role,(name,folder) in PRIMITIVES.items():
        src=(ROOT/'src'/(name+'.hepta')).read_bytes();sources[role]=src
        x=objbuild(compiler,src,b,role);y=objbuild(compiler,src,b,role+'-cold-b')
        assert x.read_bytes()==y.read_bytes();objs.append(x);objs2.append(y)
        saved=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        hashes[role]={'source':sha(src),'object':sha(x.read_bytes())}
        assert hashes[role]=={'source':saved['source_sha256'],'object':saved['native_object_sha256']}
    lib=linked(objs,b,'deadline-chain');linked(objs2,b,'deadline-chain-cold-b')
    assert (b/'deadline-chain.so').read_bytes()==(b/'deadline-chain-cold-b.so').read_bytes();fs=funcs(lib)
    edge=[0,1,2,1023,1024,1025,1<<44,1<<54,1<<63,MAX-1,MAX]
    rows=[(rel,period,runtime,absd,remaining,t,cap,running,this,extra,maxbw,ratio,delta)
        for rel in edge for period in edge for runtime in edge
        for absd,remaining,t,cap,running,this,extra,maxbw,ratio,delta in
        [(0,0,0,0,0,0,0,0,0,0),(1024,1024,0,1024,1048576,1048576,0,1048576,256,1048576),
         (MAX,MAX,MAX,MAX,MAX,MAX,1,MAX,MAX,MAX),(0,1<<63,MAX,1023,1024,2048,255,1048576,257,1)]]
    rng=random.Random(0xd1c)
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(13)) for _ in range(8192))
    counts={role:0 for role in PRIMITIVES};digest=hashlib.sha256()
    for row in rows:
        want=model(*row);got=chain(fs,row,counts);assert got==want
        inp=(C.c_uint64*13)(*row)
        for c in cs:
            out=(C.c_uint64*12)();c(inp,out);assert tuple(out)==got,(row,tuple(out),got)
        digest.update(struct.pack('<25Q',*row,*got))
    muts={
        'ratio_inf':('bandwidth',b'unit:u64 = const() {"value":1048576}',b'unit:u64 = const() {"value":1048575}'),
        'deadline_signed_shift':('deadline',b'neg:bool = compare.le(sign,value)',b'neg:bool = compare.lt(sign,value)'),
        'reclaim_branch':('grub',b'use_entity:bool = compare.gt(summed,lhs)',b'use_entity:bool = compare.lt(summed,lhs)'),
    }
    detected=[]
    for label,(role,old,new) in muts.items():
        src=sources[role];assert src.count(old)==1
        mut=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mixed=[mut if key==role else obj for key,obj in zip(PRIMITIVES,objs)]
        m=funcs(linked(mixed,b,'mut-'+label))
        for row in rows:
            if chain(m,row)!=model(*row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary native linked copied deadline fixed-point/time/GRUB arithmetic chain',
       'comparison_cases':len(rows),'native_calls':counts,'compiled_linked_mutants_detected':detected,
       'linked_shared_cold_identical':True,'linked_shared_sha256':sha((b/'deadline-chain.so').read_bytes()),'linked_primitive_hashes':hashes,
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.nice_original),
       'transcript_sha256':digest.hexdigest(),'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
