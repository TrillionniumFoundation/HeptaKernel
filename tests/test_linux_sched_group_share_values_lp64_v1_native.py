#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied group share arithmetic, nonnegative and representable signed C domain."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_entity_lag_values_lp64_v1_native import check,FIX,FFIX
from test_linux_sched_load_values_lp64_v1_native import checked as check_scale
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_sched_group_share_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-group-share-v1-source-lock.json'
SMAX=(1<<63)-1
def model(row):
    raw,avg,total,contrib,shares,cap=row
    if max(avg,total,shares,cap)>SMAX or contrib>total:return ERR,None
    load=max(0 if not raw else max(2,raw>>10),avg)
    weight=total-contrib+load
    prod=shares*load
    if max(weight,prod)>SMAX:return ERR,None
    q=prod//weight if weight else prod
    return 0,(load,weight,cap if q>=cap else max(q,2))
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
#define clamp_t(t,a,l,h) __clamp((t)(a),(t)(l),(t)(h))
#define atomic_long_read(p) (*(p))
#define MIN_SHARES (1UL << 1)
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'scale-macros.h').read_bytes()+(FIX/'macros.h').read_bytes()+b'''
struct task_group {long load_avg;};
struct cfs_rq {struct task_group *tg;struct load_weight load;struct {unsigned long load_avg;} avg;long tg_load_avg_contrib;};
'''+(FIX/'group-shares.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct task_group tg={.load_avg=in[2]};
    struct cfs_rq rq={.tg=&tg,.load={.weight=in[0]},.avg={.load_avg=in[1]},.tg_load_avg_contrib=in[3]};
    out[0]=max(scale_load_down(rq.load.weight),rq.avg.load_avg);
    out[1]=tg.load_avg-rq.tg_load_avg_contrib+out[0];
    out[2]=__calc_smp_shares(&rq,in[4],in[5]);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--lag-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.lag_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.lag_original);check_scale(a.fair_original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();assert re.search(rb'static long __calc_smp_shares\([\s\S]*?\n\}',raw).group(0)+b'\n'==d
        assert re.search(rb'#define MIN_SHARES\s+\(1UL <<\s+1\)',(a.fair_original/'sched.h').read_bytes())
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    native=export(linked([x],b,'group-share'),'linux_sched_group_share_values_lp64_v1')
    edges=[0,1,2,1023,1024,2048,SMAX,SMAX+1,MAX]
    rows=[(raw,avg,total,contrib,shares,cap) for raw in edges for avg in edges for shares in edges for cap in [0,1,2,3,SMAX]
      for total,contrib in [(0,0),(2,2),(SMAX,1),(MAX,0),(1,2)]]
    rng=random.Random(0x559);rows.extend((rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<40),rng.randrange(1<<32),rng.randrange(1<<30),rng.randrange(1<<32)) for _ in range(8192))
    digest=hashlib.sha256();valid=invalid=zero=under=0
    for k,row in enumerate(rows):
        expected=model(row);got=call(native,row,3,skew=k%8);assert got==expected,(row,got,expected)
        if got[0]:invalid+=1;continue
        valid+=1;zero+=got[1][1]==0;under+=row[5]<2
        for c in cs:
            out=(C.c_uint64*3)();c((C.c_uint64*6)(*row),out);assert tuple(out)==got[1],(row,tuple(out),got)
        digest.update(struct.pack('<9Q',*row,*got[1]))
    shapes=0
    for row in ((0,0,0,0,0,0),(1024,1,5,1,1,2)):
        for il in (0,1,47,48,49,64):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(48,24):assert call(native,row,3,il,ol)==(ERR,None);shapes+=1
    muts={'scale':(b'shift:u64 = const() {"value":10}',b'shift:u64 = const() {"value":9}'),
       'clamp_order':(b'above:bool = compare.le(fp,fq)',b'above:bool = compare.le(fp,floored)'),
       'contribution':(b'remain:u64 = int.sub.wrap(et,ec)',b'remain:u64 = int.add.wrap(et,ec)'),
       'largest_load':(b'bigger:bool = compare.gt(down,ea)',b'bigger:bool = compare.lt(down,ea)'),
       'product':(b'product:u64 = int.mul.wrap(dvl,dvs)',b'product:u64 = int.add.wrap(dvl,dvs)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);f=export(linked([mo],b,'mut-'+label),'linux_sched_group_share_values_lp64_v1')
        for row in rows:
            if call(f,row,3)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary supplied nonnegative representable LP64 group shares arithmetic','comparison_cases':valid,
        'zero_weight_cases':zero,'below_minimum_cap_cases':under,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
        'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
        'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
