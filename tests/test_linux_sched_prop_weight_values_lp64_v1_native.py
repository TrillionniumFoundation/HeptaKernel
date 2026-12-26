#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded ordered copied proportional weight arithmetic, not actual hierarchy traversal."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_load_values_lp64_v1_native import checked as check_scale,FIX as FFIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
SRC=ROOT/'src/linux_sched_prop_weight_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-prop-weight-v1-source-lock.json'
def model(row):
    w,n,*r=row
    if n>8:return ERR,None
    for i in range(n):
        entity,queue,flag=r[3*i:3*i+3]
        if flag>1 or flag and not queue:return ERR,None
    out=[]
    for i in range(n):
        entity,queue,flag=r[3*i:3*i+3]
        w=max(2,((w*entity)&MAX)//(queue if flag else 1048576));out.append(w)
    return 0,(w,*out,*([0]*(8-n)))
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define max(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a>__b?__a:__b;})
#define MIN_SHARES (1UL << 1)
'''+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+b'''
struct sched_entity {struct load_weight load;struct sched_entity *parent;};
struct cfs_rq {struct load_weight load;};
static struct sched_entity *parent_entity(struct sched_entity *se){return se->parent;}
'''+(FIX/'prop-weight.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    u64 w=in[0];
    for(u64 i=0;i<in[1];i++){
        struct sched_entity local={.load={.weight=in[2+3*i]}},sentinel={0};
        local.parent=in[4+3*i]?&sentinel:0;
        struct cfs_rq rq={.load={.weight=in[3+3*i]}};
        w=__calc_prop_weight(&rq,&local,w);out[1+i]=w;
    }
    out[0]=w;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check_scale(a.original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.original:
        raw=(a.original/'fair.c').read_bytes();assert re.search(rb'static __always_inline\nunsigned long __calc_prop_weight\([\s\S]*?\n\}',raw).group(0)+b'\n'==d
        assert re.search(rb'#define MIN_SHARES\s+\(1UL <<\s+1\)',(a.original/'sched.h').read_bytes())
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'prop-weight'),'linux_sched_prop_weight_values_lp64_v1')
    rng=random.Random(0x77ac);rows=[]
    for k in range(8192):
        n=rng.randrange(9);w=rng.choice([0,1,2,1048576,MAX,rng.randrange(1<<64)]);values=[]
        for i in range(8):
            flag=rng.randrange(2);q=rng.choice([1,2,1048576,MAX,rng.randrange(1,1<<64)]) if flag else rng.randrange(1<<64)
            values.extend((rng.choice([0,1,2,1048576,MAX,rng.randrange(1<<64)]),q,flag))
        rows.append((w,n,*values))
    # Later invalid nodes must not leave partial output.
    for i in range(8):
        for bad in (0,2):
            row=[1048576,8]+[1048576,1048576,1]*8
            if bad==0:row[3+3*i]=0
            else:row[4+3*i]=2
            rows.append(tuple(row))
    rows.append((0,9,*([0]*24)))
    digest=hashlib.sha256();valid=invalid=levels=0
    for k,row in enumerate(rows):
        want=model(row);got=call(f,row,9,skew=k%8);assert got==want,(row,got,want)
        if got[0]:invalid+=1;continue
        valid+=1;levels+=row[1]
        for c in cs:
            o=(C.c_uint64*9)();c((C.c_uint64*26)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<35Q',*row,*got[1]))
    shapes=0
    for row in (rows[0],rows[1]):
        for il in (0,1,207,208,209,224):
            for ol in (0,1,71,72,73,80):
                if (il,ol)!=(208,72):assert call(f,row,9,il,ol)==(ERR,None);shapes+=1
    muts={'root_denominator':(b'nice_zero:u64 = const() {"value":1048576}',b'nice_zero:u64 = const() {"value":1048577}'),
        'floor':(b'two_x:u64 = const() {"value":2}',b'two_x:u64 = const() {"value":1}'),
        'product':(b'product:u64 = int.mul.wrap(xw,entity)',b'product:u64 = int.add.wrap(xw,entity)'),
        'parent':(b'parent:bool = compare.ne(flag_x,zero_x)',b'parent:bool = compare.eq(flag_x,zero_x)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_prop_weight_values_lp64_v1')
        for row in rows:
            if call(mf,row,9)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary bounded ordered copied proportional weight arithmetic','comparison_cases':valid,
      'accepted_level_values':levels,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
