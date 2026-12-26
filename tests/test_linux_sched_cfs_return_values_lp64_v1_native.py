#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied CFS slack return arithmetic and local intent projection."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_entity_lag_values_lp64_v1_native import check,FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_cfs_return_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-cfs-return-v1-source-lock.json'
M32=(1<<32)-1
def model(row):
    q,pool,rem,sl,bw,en,n,nonempty=row
    if max(bw,en,nonempty)>1 or max(sl,n)>M32:return ERR,None
    if not bw or not en or n:return 0,(rem,pool,0,0)
    slack=(rem-1000000)&MAX
    if not 0<slack<1<<63:return 0,(rem,pool,0,0)
    if rem>=1<<63:return ERR,None
    intent=0
    if q!=MAX:
        pool=(pool+slack)&MAX;intent=int(pool>sl*1000 and nonempty)
    return 0,((rem-slack)&MAX,pool,slack,intent)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
#define RUNTIME_INF ((u64)~0ULL)
#define NSEC_PER_MSEC 1000000L
#define NSEC_PER_USEC 1000L
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
struct cfs_bandwidth {u64 quota,runtime;int lock;bool throttled_cfs_rq;};
struct task_group {struct cfs_bandwidth copied;};
struct cfs_rq {struct task_group *tg;s64 runtime_remaining;int runtime_enabled;unsigned int nr_queued;};
static struct cfs_bandwidth *tg_cfs_bandwidth(struct task_group *tg){return &tg->copied;}
static bool bw_mock;
static unsigned int sysctl_sched_cfs_bandwidth_slice;
static int intent;
static bool cfs_bandwidth_used(void){return bw_mock;}
static bool list_empty(bool *nonempty){return !*nonempty;}
static void guard_mock(int *unused){(void)unused;}
#define guard(x) guard_mock
static void start_cfs_slack_bandwidth(struct cfs_bandwidth *unused){(void)unused;intent++;}
static inline u64 sched_cfs_bandwidth_slice(void){return (u64)sysctl_sched_cfs_bandwidth_slice*NSEC_PER_USEC;}
'''+(FIX/'cfs-return.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct task_group tg={.copied={.quota=in[0],.runtime=in[1],.throttled_cfs_rq=in[7]}};
    struct cfs_rq rq={.tg=&tg,.runtime_enabled=in[5],.nr_queued=in[6]};memcpy(&rq.runtime_remaining,&in[2],8);
    bw_mock=in[4];sysctl_sched_cfs_bandwidth_slice=in[3];intent=0;
    return_cfs_rq_runtime(&rq);out[0]=(u64)rq.runtime_remaining;out[1]=tg.copied.runtime;out[2]=in[2]-out[0];out[3]=intent;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.lag_original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();assert b'\n\n'.join(re.search(e,raw).group(0) for e in (rb'static const u64 min_cfs_rq_runtime[^\n]*',rb'static void __return_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}',rb'static __always_inline void return_cfs_rq_runtime\([^;\n]*\)\n\{[\s\S]*?\n\}'))+b'\n'==d
        assert re.search(rb'#define NSEC_PER_MSEC\s+1000000L',(a.lag_original/'vdso-time64.h').read_bytes())
        assert re.search(rb'unsigned int\s+nr_queued;', (a.fair_original/'sched.h').read_bytes())
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'return'),'linux_sched_cfs_return_values_lp64_v1')
    edges=[0,1,999999,1000000,1000001,(1<<63)-1,1<<63,MAX]
    rows=[(q,p,r,s,bw,en,n,x) for q in (0,MAX) for p in edges for r in edges for s in (0,1,1000,M32) for bw in range(2) for en in range(2) for n in (0,1) for x in range(2)]
    rng=random.Random(0xc55);rows.extend((rng.choice([0,MAX]),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(2),rng.randrange(2),rng.choice([0,rng.randrange(1<<32)]),rng.randrange(2)) for _ in range(4096))
    rows.append((0,999,1000001,1,1,1,0,1))
    digest=hashlib.sha256();positive=intents=valid=invalid=0
    for k,row in enumerate(rows):
        expected=model(row);got=call(f,row,4,skew=k%8);assert got==expected,(row,got,expected)
        if got[0]:invalid+=1;continue
        valid+=1;positive+=bool(got[1][2]);intents+=got[1][3]
        for c in cs:
            o=(C.c_uint64*4)();c((C.c_uint64*8)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<12Q',*row,*got[1]))
    for i in (3,4,5,6,7):
        row=list(rows[0]);row[i]=MAX;assert call(f,row,4)==(ERR,None);invalid+=1
    shapes=0
    for row in (rows[0],rows[-1]):
        for il in (0,1,63,64,65,80):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(64,32):assert call(f,row,4,il,ol)==(ERR,None);shapes+=1
    muts={'min_runtime':(b'min_runtime:u64 = const() {"value":1000000}',b'min_runtime:u64 = const() {"value":999999}'),
          'infinite':(b'unlimited:bool = compare.eq(rq,inf)',b'unlimited:bool = compare.ne(rq,inf)'),
          'active':(b'active:bool = bool.and(active1,queue_empty)',b'active:bool = bool.or(active1,queue_empty)'),
          'intent':(b'both_f:bool = bool.and(greater,nonempty_f)',b'both_f:bool = bool.or(greater,nonempty_f)'),
          'signed_domain':(b'representable:bool = compare.lt(gr,sign_g)',b'representable:bool = compare.le(sign_g,gr)'),
          'threshold':(b'greater:bool = compare.gt(new_pool,slice_ns)',b'greater:bool = compare.ge(new_pool,slice_ns)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_cfs_return_values_lp64_v1')
        for row in rows:
            if call(mf,row,4)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'copied CFS slack-return arithmetic and test-only timer intent','comparison_cases':valid,
      'positive_slack_cases':positive,'timer_intent_cases':intents,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
