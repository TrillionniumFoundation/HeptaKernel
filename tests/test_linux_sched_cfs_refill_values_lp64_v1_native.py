#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original CFS quota refill arithmetic on copied numeric snapshots."""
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
SRC=ROOT/'src/linux_sched_cfs_refill_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-cfs-refill-v1-source-lock.json'
M32=(1<<32)-1;IMAX=(1<<31)-1
def model(row):
    quota,runtime,burst,snap,time,count,slice_=row
    if max(count,slice_)>M32:return ERR,None
    if quota==MAX:return 0,(runtime,snap,time,count,1000*slice_)
    runtime=(runtime+quota)&MAX;delta=(snap-runtime)&MAX
    if 0<delta<1<<63:
        if count==IMAX:return ERR,None
        time=(time+delta)&MAX;count=(count+1)&M32
    runtime=min(runtime,(quota+burst)&MAX)
    return 0,(runtime,runtime,time,count,1000*slice_)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define unlikely(x) (x)
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define RUNTIME_INF ((u64)~0ULL)
#define NSEC_PER_USEC 1000L
static unsigned int sysctl_sched_cfs_bandwidth_slice;
struct cfs_bandwidth {u64 quota,runtime,burst,runtime_snap,burst_time;int nr_burst;};
_Static_assert(sizeof(int)==4,"32-bit signed counter required");
'''+(FIX/'cfs-refill.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_bandwidth bw={.quota=in[0],.runtime=in[1],.burst=in[2],.runtime_snap=in[3],.burst_time=in[4]};
    u32 count=in[5];memcpy(&bw.nr_burst,&count,4);sysctl_sched_cfs_bandwidth_slice=in[6];
    __refill_cfs_bandwidth_runtime(&bw);
    out[0]=bw.runtime;out[1]=bw.runtime_snap;out[2]=bw.burst_time;out[3]=(u32)bw.nr_burst;out[4]=sched_cfs_bandwidth_slice();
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
        raw=(a.fair_original/'fair.c').read_bytes()
        assert b'\n\n'.join(re.search(e,raw).group(0) for e in (rb'static inline u64 sched_cfs_bandwidth_slice\([\s\S]*?\n\}',rb'void __refill_cfs_bandwidth_runtime\([\s\S]*?\n\}'))+b'\n'==d
        hdr=(a.fair_original/'sched.h').read_bytes();assert re.search(rb'#define RUNTIME_INF\s+\(\(u64\)~0ULL\)',hdr)
        c=re.search(rb'struct cfs_bandwidth \{[\s\S]*?\n\};',hdr).group(0)
        assert all(re.search(rb'u64\s+'+n+rb';',c) for n in (b'quota',b'runtime',b'burst',b'runtime_snap',b'burst_time')) and re.search(rb'int\s+nr_burst;',c)
        assert re.search(rb'#define NSEC_PER_USEC\s+1000L',(a.lag_original/'vdso-time64.h').read_bytes())
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'refill'),'linux_sched_cfs_refill_values_lp64_v1')
    edges=[0,1,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(q,r,b,s,t,c,sl) for q in edges for r in edges for b in edges for s in edges for t,c,sl in [(0,0,0),(MAX,IMAX,1),(MAX,IMAX+1,M32),(1,M32,5000)]]
    rng=random.Random(0xcf5);rows.extend((*(rng.randrange(1<<64) for _ in range(5)),rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(8192))
    rows.extend([(0,0,0,0,0,M32+1,0),(MAX,0,0,0,0,0,M32+1)])
    digest=hashlib.sha256();valid=invalid=unlimited=positive=0
    for k,row in enumerate(rows):
        expected=model(row);got=call(f,row,5,skew=k%8);assert got==expected,(row,got,expected)
        if got[0]:invalid+=1;continue
        valid+=1;unlimited+=row[0]==MAX;positive+=got[1][3]!=row[5]
        for c in cs:
            o=(C.c_uint64*5)();c((C.c_uint64*7)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<12Q',*row,*got[1]))
    shapes=0
    for row in (rows[0],rows[-3]):
        for il in (0,1,55,56,57,64):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(56,40):assert call(f,row,5,il,ol)==(ERR,None);shapes+=1
    muts={'infinite':(b'unlimited:bool = compare.eq(eq,inf)',b'unlimited:bool = compare.ne(eq,inf)'),
          'cap':(b'smaller:bool = compare.lt(new_runtime,bound)',b'smaller:bool = compare.gt(new_runtime,bound)'),
          'positive':(b'positive:bool = bool.and(nonzero,pos)',b'positive:bool = bool.or(nonzero,pos)'),
          'count':(b'fits:bool = compare.ne(ic,intmax)',b'fits:bool = compare.eq(ic,intmax)'),
          'slice':(b'factor:u64 = const() {"value":1000}',b'factor:u64 = const() {"value":1001}')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mf=export(linked([mo],b,'mut-'+label),'linux_sched_cfs_refill_values_lp64_v1')
        for row in rows:
            if call(mf,row,5)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'copied CFS refill arithmetic, unsigned quota and signed counter only','comparison_cases':valid,'unlimited_cases':unlimited,
      'positive_burst_cases':positive,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
