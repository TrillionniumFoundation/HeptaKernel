#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure original CPU priority conversion, RT/DL classes and RR HZ quantization."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR,checked_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_priority_locked'
SRC=ROOT/'src/linux_sched_priority_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-priority-values-v1-source-lock.json'
M32=(1<<32)-1
HZ=(100,250,300,1000)
def model(prio,policy,new,hz):
    if max(prio,policy)>M32 or (new>M32 or (new!=M32 and new>100)) or hz not in HZ:return ERR,None
    signed=prio if prio<1<<31 else prio-(1<<32)
    converted=MAX if new==M32 else 100 if new==100 else 99-new
    rt=int(0<=signed<100);dl=int(signed<0);both=int(signed<100)
    return 0,(converted,rt,dl,both,rt,dl,both,int(policy in (1,2,6)),100*hz//1000)
def check(norig,porig,dorig):
    checked_source(norig)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if porig:
        for n,e in lock['original'].items():
            data=(porig/n).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
        dl=(dorig/'deadline.h').read_bytes();e=lock['deadline_h']
        assert (len(dl),sha(dl),blob(dl))==(e['bytes'],e['sha256'],e['blob'])
        cpu=(porig/'cpupri.c').read_bytes();cpuh=(porig/'cpupri.h').read_bytes();rt=(porig/'rt.h').read_bytes();u=(porig/'uapi-sched.h').read_bytes()
        f=re.search(rb'static int convert_prio[\s\S]*?\n\}',cpu).group(0)+b'\n\n'+b'\n\n'.join(re.search(rb'static inline bool '+name+rb'\([\s\S]*?\n\}',rt).group(0)
           for name in (b'rt_prio',b'rt_or_dl_prio',b'rt_task',b'rt_or_dl_task',b'rt_or_dl_task_policy'))+b'\n\n'+b'\n\n'.join(re.search(rb'static inline bool '+name+rb'\([\s\S]*?\n\}',dl).group(0) for name in (b'dl_prio',b'dl_task'))+b'\n'
        m=b'\n'.join(re.search(rb'#define '+name+rb'[^\n]*',cpuh).group(0) for name in (b'CPUPRI_INVALID',b'CPUPRI_NORMAL',b'CPUPRI_HIGHER'))+b'\n'+b'\n'.join(re.search(rb'#define SCHED_'+name+rb'\s+[^\n]*',u).group(0) for name in (b'FIFO',b'RR',b'DEADLINE'))+b'\n'+re.search(rb'#define RR_TIMESLICE[^\n]*',rt).group(0)+b'\n'
        assert f==(FIX/'functions.c').read_bytes() and m==(FIX/'macros.h').read_bytes()
        assert (porig/'Kconfig.hz').read_bytes()==(FIX/'Kconfig.hz').read_bytes()
def oracle(b,opt,hz):
    label=f'{opt}-{hz}';path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define unlikely(x) (x)
_Static_assert(sizeof(int)==4,"signed 32-bit priority");
struct task_struct {int prio,policy;};
'''+f'#define HZ {hz}\n'.encode()+(ROOT/'tests/linux_reference/sched_nice_locked/prio.h').read_bytes()+
       (FIX/'macros.h').read_bytes()+(FIX/'functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    u32 pr=in[0],pol=in[1],np=in[2];int newprio;struct task_struct p;
    memcpy(&p.prio,&pr,4);memcpy(&p.policy,&pol,4);memcpy(&newprio,&np,4);
    out[0]=(u64)convert_prio(newprio);out[1]=rt_prio(p.prio);out[2]=dl_prio(p.prio);out[3]=rt_or_dl_prio(p.prio);
    out[4]=rt_task(&p);out[5]=dl_task(&p);out[6]=rt_or_dl_task(&p);out[7]=rt_or_dl_task_policy(&p);
    out[8]=RR_TIMESLICE;
}
''')
    lib=b/(label+'.so');run(['gcc','-Wall','-Wextra','-Werror','-Wno-maybe-uninitialized','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    x=(C.c_uint64*4)(*row);out=(C.c_uint64*9)();f(x,out);return tuple(out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--nice-original',type=Path);p.add_argument('--priority-original',type=Path);p.add_argument('--deadline-original',type=Path);a=p.parse_args()
    assert bool(a.nice_original)==bool(a.priority_original)==bool(a.deadline_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.nice_original,a.priority_original,a.deadline_original)
    cs={hz:[oracle(b,opt,hz) for opt in ('O0','O2')] for hz in HZ}
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'priority'),'linux_sched_priority_values_lp64_v1')
    edges=[0,1,98,99,100,101,139,140,(1<<31)-1,1<<31,M32-1,M32]
    new=list(range(101))+[M32]
    rows=[(p,pol,n,hz) for p in edges for pol in (0,1,2,3,5,6,7,M32) for n in new for hz in HZ]
    rows.extend((p,pol,p%101,hz) for p in range(140) for pol in range(8) for hz in HZ)
    rng=random.Random(0x991)
    rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.choice(new),rng.choice(HZ)) for _ in range(4096))
    digest=hashlib.sha256();count={}
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs[row[3]])
        assert call(f,row,9,skew=i%8)==want
        count[row[3]]=count.get(row[3],0)+1;digest.update(struct.pack('<13Q',*row,*want[1]))
    invalid=0
    for row in [(M32+1,0,0,100),(0,M32+1,0,100),(0,0,101,100),(0,0,M32-1,100),(0,0,0,0),(0,0,0,1024),(0,0,0,MAX),(0,0,MAX,100)]:
        assert call(f,row,9)==(ERR,None);invalid+=1
    shapes=0
    for row in [(0,0,0,100),(M32,M32,M32,1000)]:
        for il in (0,1,31,32,33,64):
            for ol in (0,1,71,72,73,96):
                if (il,ol)!=(32,72):assert call(f,row,9,il,ol)==(ERR,None);shapes+=1
    muts={
      'sentinel':(b'minus_one:u64 = const() {"value":18446744073709551615}',b'minus_one:u64 = const() {"value":0}',(0,0,M32,100)),
      'cpu_inverse':(b'ninety_nine:u64 = const() {"value":99}',b'ninety_nine:u64 = const() {"value":98}',(0,0,0,100)),
      'signed_boundary':(b'negative:bool = compare.le(sign,ep)',b'negative:bool = compare.lt(sign,ep)',(1<<31,0,0,100)),
      'rt_boundary':(b'low:bool = compare.lt(ep,hundred_e)',b'low:bool = compare.le(ep,hundred_e)',(100,0,100,100)),
      'rr_quantum':(b'v1000_e:u64 = const() {"value":1000}',b'v1000_e:u64 = const() {"value":500}',(0,0,0,1000)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_priority_values_lp64_v1')
        assert call(mut,row,9)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure priority class numeric values and RR default quantum',
       'comparison_cases':len(rows),'hz_profile_counts':count,'invalid_domain_refusals':invalid,'shape_refusals':shapes,
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.priority_original),'transcript_sha256':digest.hexdigest(),'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
