#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied CFS budget amount, idle and start-intent arithmetic."""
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
SRC=ROOT/'src/linux_sched_cfs_assign_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-cfs-assign-v1-source-lock.json'
def model(row):
    quota,pool,rem,target,idle=row
    if 0<rem<1<<63 or idle>255:return ERR,None
    need=(target-rem)&MAX;start=int(quota!=MAX)
    if not start:amount=need
    elif pool:
        amount=min(pool,need);pool-=amount;idle=0
    else:amount=0
    rem=(rem+amount)&MAX
    return 0,(need,amount,pool,rem,idle,start,int(0<rem<1<<63))
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint8_t u8;
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define RUNTIME_INF ((u64)~0ULL)
#define lockdep_assert_held(x) ((void)(x))
struct cfs_bandwidth {u64 quota,runtime;u8 idle;int lock;};
struct cfs_rq {s64 runtime_remaining;};
static int intent;
static void start_cfs_bandwidth(struct cfs_bandwidth *unused){(void)unused;intent++;}
'''+(FIX/'cfs-assign.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_bandwidth bw={.quota=in[0],.runtime=in[1],.idle=in[4]};
    struct cfs_rq rq={0};memcpy(&rq.runtime_remaining,&in[2],8);intent=0;
    out[0]=in[3]-rq.runtime_remaining;
    out[6]=__assign_cfs_rq_runtime(&bw,&rq,in[3]);
    out[1]=(u64)rq.runtime_remaining-in[2];out[2]=bw.runtime;out[3]=(u64)rq.runtime_remaining;out[4]=bw.idle;out[5]=intent;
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
        raw=(a.fair_original/'fair.c').read_bytes();assert re.search(rb'static int __assign_cfs_rq_runtime\([\s\S]*?\n\}',raw).group(0)+b'\n'==d
        hdr=(a.fair_original/'sched.h').read_bytes();assert re.search(rb'#define RUNTIME_INF\s+\(\(u64\)~0ULL\)',hdr)
        c=re.search(rb'struct cfs_bandwidth \{[\s\S]*?\n\};',hdr).group(0)
        assert re.search(rb'u8\s+idle;',c) and re.search(rb's64\s+runtime_remaining;',hdr)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'assign'),'linux_sched_cfs_assign_values_lp64_v1')
    edges=[0,1,2,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(q,p,r,t,i) for q in edges for p in edges for r in edges for t in edges for i in (0,1,255,256)]
    rng=random.Random(0xcf51);rows.extend((rng.choice([MAX,rng.randrange(1<<64)]),rng.choice([0,rng.randrange(1<<64)]),rng.choice([0,rng.randrange(1<<63,1<<64)]),rng.randrange(1<<64),rng.randrange(256)) for _ in range(8192))
    digest=hashlib.sha256();valid=invalid=starts=success=0
    for k,row in enumerate(rows):
        expected=model(row);got=call(f,row,7,skew=k%8);assert got==expected,(row,got,expected)
        if got[0]:invalid+=1;continue
        valid+=1;starts+=got[1][5];success+=got[1][6]
        for c in cs:
            o=(C.c_uint64*7)();c((C.c_uint64*5)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<12Q',*row,*got[1]))
    shapes=0
    for row in (rows[0],rows[-1]):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,55,56,57,64):
                if (il,ol)!=(40,56):assert call(f,row,7,il,ol)==(ERR,None);shapes+=1
    muts={'infinite':(b'unlimited:bool = compare.eq(eq,inf)',b'unlimited:bool = compare.ne(eq,inf)'),
          'need':(b'need:u64 = int.sub.wrap(et,er)',b'need:u64 = int.add.wrap(et,er)'),
          'pool':(b'limited_by_pool:bool = compare.lt(sp,sn)',b'limited_by_pool:bool = compare.gt(sp,sn)'),
          'idle':(b'jump finish(so1,sn,amount,newpool,sr,zero_s,one_s)',b'jump finish(so1,sn,amount,newpool,sr,one_s,one_s)'),
          'positive':(b'positive_f:bool = bool.and(nonzero_f,below_f)',b'positive_f:bool = bool.or(nonzero_f,below_f)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_cfs_assign_values_lp64_v1')
        for row in rows:
            if call(mf,row,7)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'copied CFS amount/idle and start intent, no timer operation','comparison_cases':valid,'start_intent_cases':starts,
      'positive_remainder_cases':success,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
