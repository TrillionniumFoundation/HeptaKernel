#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original serial cputime numeric segment on copied counters; no actual locks."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_decay_v1_native import verify as check_pelt
from test_linux_sched_fair_delta_lp64_v1_native import check_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_cputime_locked'
SRC=ROOT/'src/linux_sched_cputime_adjust_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-cputime-values-v1-source-lock.json'
def model(st,ut,rtime,prev_st,prev_ut):
    if prev_st+prev_ut>MAX:return ERR,None
    if prev_st+prev_ut>=rtime:return 0,(prev_ut,prev_st)
    if not st:s=0
    elif not ut:s=rtime
    elif st+ut>MAX:return ERR,None
    else:s=(st*rtime)//(st+ut)
    s=max(s,prev_st);u=rtime-s
    if u<prev_ut:u=prev_ut;s=rtime-u
    return 0,(u,s)
def check(corig,porig,forig):
    check_pelt(porig);check_source(forig)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if corig:
        for n,e in lock['original'].items():
            data=(corig/n).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
        c=(corig/'cputime.c').read_bytes();d=(corig/'div64.c').read_bytes();m=(porig/'math64.h').read_bytes()
        start=c.index(b'\trtime = curr->sum_exec_runtime;',c.index(b'#else /* !CONFIG_VIRT_CPU_ACCOUNTING_NATIVE:'))
        fragment=c[start:c.index(b'\n\traw_spin_unlock_irqrestore',start)]+b'\n'
        assert fragment==(FIX/'arithmetic.c').read_bytes()
        mul=re.search(rb'static inline u64 mul_u64_u64_add_u64[\s\S]*?\n\}',d).group(0)+b'\n'+re.search(rb'#ifndef BITS_PER_ITER[\s\S]*?#define add_u64_long\(a, b\) \(\(a\) \+ \(b\)\)',d).group(0)+b'\n#endif\n'+re.search(rb'u64 mul_u64_add_u64_div_u64\(u64 a[\s\S]*?\n\}',d).group(0)+b'\n'
        helpers=re.search(rb'static inline u64 add_u64_u32[\s\S]*?\n\}',m).group(0)+b'\n'+re.search(rb'static inline u64 div64_u64\(u64 dividend[\s\S]*?\n\}',m).group(0)+b'\n'+re.search(rb'#define mul_u64_u64_div_u64\(a, b, d\)[^\n]*',m).group(0)+b'\n'
        assert mul==(FIX/'muldiv.c').read_bytes() and helpers==(FIX/'helpers.h').read_bytes()
        assert (corig/'types.h').read_bytes()==(FIX/'types.h').read_bytes()
        h=(forig/'include-sched.h').read_bytes()
        assert re.search(rb'struct prev_cputime \{[\s\S]*?u64\s+utime;\s*u64\s+stime;',h)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef unsigned __int128 u128;
#define unlikely(x) (x)
#define OPTIMIZER_HIDE_VAR(x) ((void)(x))
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+(FIX/'types.h').read_bytes().replace(b'#include <linux/types.h>',b'')+
       (FIX/'helpers.h').read_bytes()+(FIX/'muldiv.c').read_bytes()+b'''
/* Local scalar copies, intentionally not a real prev_cputime lock object. */
struct copied_prev {u64 utime,stime;};
void oracle(const u64 *in,u64 *out) {
    struct task_cputime local={.stime=in[0],.utime=in[1],.sum_exec_runtime=in[2]};
    struct copied_prev prior={.stime=in[3],.utime=in[4]};
    struct task_cputime *curr=&local;struct copied_prev *prev=&prior;
    u64 rtime,stime,utime;u64 *ut=out,*st=out+1;
'''+(FIX/'arithmetic.c').read_bytes()+b'}\n')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*5)(*row);o=(C.c_uint64*2)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--cputime-original',type=Path);p.add_argument('--pelt-original',type=Path);p.add_argument('--fair-original',type=Path);a=p.parse_args()
    assert bool(a.cputime_original)==bool(a.pelt_original)==bool(a.fair_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.cputime_original,a.pelt_original,a.fair_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'cputime'),'linux_sched_cputime_adjust_values_lp64_v1')
    edges=[0,1,2,1023,1024,1<<32,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(st,ut,rtime,ps,pu) for st in edges for ut in edges for rtime in edges for ps,pu in
        [(0,0),(1,0),(0,1),(rtime,0),(0,rtime),(MAX,1),(1,MAX),(rtime//2,rtime//2)]]
    rng=random.Random(0xc9)
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(5)) for _ in range(4096))
    for _ in range(4096):
        st=rng.randrange(1<<64);ut=rng.randrange(MAX-st+1)
        rt=rng.randrange(1<<64);ps=rng.randrange(rt+1);pu=rng.randrange(rt-ps+1)
        rows.append((st,ut,rt,ps,pu))
    digest=hashlib.sha256();valid=invalid=wide=0;updates=0
    for i,row in enumerate(rows):
        want=model(*row);st,ut,rtime,ps,pu=row
        if want[0]==0:
            valid+=1;assert all(cref(c,row)==want[1] for c in cs),(row,want,[cref(c,row) for c in cs])
            got=call(f,row,2,skew=i%8);assert got==want,(row,got,want)
            if ps+pu<rtime:
                updates+=1;assert sum(want[1])==rtime and want[1][0]>=pu and want[1][1]>=ps
                if st and ut and st*rtime>MAX:wide+=1
            digest.update(struct.pack('<7Q',*row,*want[1]))
        else:
            invalid+=1;assert call(f,row,2,skew=i%8)==(ERR,None)
    shapes=0
    for row in [(0,0,0,0,0),(MAX-1,1,MAX,1,1)]:
        for il in (0,1,39,40,41,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(40,16):assert call(f,row,2,il,ol)==(ERR,None);shapes+=1
    muts={
       'previous_guard':(b'unchanged:bool = compare.le(cr,cpssum)',b'unchanged:bool = compare.lt(cr,cpssum)',(MAX,MAX,1,0,1)),
       'monotonic_system':(b'old_st_higher:bool = compare.lt(up_s,up_ps)',b'old_st_higher:bool = compare.gt(up_s,up_ps)',(0,1,10,5,0)),
       'monotonic_user':(b'old_ut_higher:bool = compare.lt(candidate_ut,up_pu)',b'old_ut_higher:bool = compare.gt(candidate_ut,up_pu)',(1,0,10,0,5)),
       'wide_div_bit':(b'top:u64 = const() {"value":63}',b'top:u64 = const() {"value":62}',(MAX-1,1,MAX,0,0)),
       'wide_add_carry':(b'result_q:u64 = int.add.wrap(acq,one_ac)',b'result_q:u64 = int.sub.wrap(acq,one_ac)',(2,1,3,0,0)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_cputime_adjust_values_lp64_v1')
        assert call(mut,row,2)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure copied serial cputime adjustment numeric segment without locks',
       'comparison_cases':valid,'wide_product_update_cases':wide,'monotonic_update_cases':updates,'invalid_domain_refusals':invalid,
       'shape_refusals':shapes,'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.cputime_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
