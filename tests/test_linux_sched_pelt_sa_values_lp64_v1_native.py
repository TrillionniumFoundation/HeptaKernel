#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied PELT add-positive and lower-bound arithmetic, no lockless memory operation."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_average_lp64_v1_native import check,FIX as PFIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
SRC=ROOT/'src/linux_sched_pelt_sa_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-pelt-sa-v1-source-lock.json'
M32=(1<<32)-1
def model(row):
    mode,avg,sum_,da,ds=row
    if mode>1 or mode==1 and sum_>M32:return ERR,None
    def positive(x,d,mask):
        d&=mask;r=(x+d)&mask
        return 0 if d>mask//2 and r>x else r
    mask=M32 if mode else MAX
    a=positive(avg,da,MAX);s=positive(sum_,ds,mask);bound=(a*46718)&mask
    return 0,(a,s,bound,max(s,bound))
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,y) ((x)=(y))
#define max_t(t,a,b) ({t a1=(a);t b1=(b);a1>b1?a1:b1;})
'''+(PFIX/'sched-avg.h').read_bytes()+(PFIX/'sched-pelt.h').read_bytes()+(PFIX/'divider.h').read_bytes()+(FIX/'pelt-sa-macros.h').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_avg sa={0};long da,ds;memcpy(&da,&in[3],8);memcpy(&ds,&in[4],8);
    if(in[0]){
        sa.util_avg=in[1];sa.util_sum=in[2];
        unsigned long a=sa.util_avg;u32 s=sa.util_sum;
        add_positive(&a,da);add_positive(&s,ds);out[1]=s;out[2]=(u32)(a*PELT_MIN_DIVIDER);
        __update_sa(&sa,util,da,ds);out[0]=sa.util_avg;out[3]=sa.util_sum;
    }else{
        sa.load_avg=in[1];sa.load_sum=in[2];
        unsigned long a=sa.load_avg;u64 s=sa.load_sum;
        add_positive(&a,da);add_positive(&s,ds);out[1]=s;out[2]=a*PELT_MIN_DIVIDER;
        __update_sa(&sa,load,da,ds);out[0]=sa.load_avg;out[3]=sa.load_sum;
        sa.runnable_avg=in[1];sa.runnable_sum=in[2];
        __update_sa(&sa,runnable,da,ds);
        if(sa.runnable_avg!=out[0]||sa.runnable_sum!=out[3])__builtin_trap();
    }
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args();assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.pelt_original,a.fair_original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.fair_original:
        raw=(a.fair_original/'fair.c').read_bytes();types=(a.fair_original/'compiler_types.h').read_bytes();e=lock['original_compiler_types'];assert (len(types),sha(types),blob(types))==(e['bytes'],e['sha256'],e['blob'])
        assert re.search(rb'#define __scalar_type_to_signed_cases[\s\S]*?default: \(x\)\)\)',types).group(0)+b'\n\n'+b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'#define add_positive[\s\S]*?\} while \(0\)',rb'#define __update_sa[\s\S]*?\} while \(0\)'))+b'\n'==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'sa'),'linux_sched_pelt_sa_values_lp64_v1')
    edges=[0,1,2,1<<31,M32,M32+1,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(m,a,s,da,ds) for m in range(2) for a in edges for s in edges for da in edges for ds in edges]
    rng=random.Random(0x5a);rows.extend((rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64)) for _ in range(4096))
    rows.append((2,0,0,0,0));digest=hashlib.sha256();valid=invalid=floors=0
    for k,row in enumerate(rows):
        want=model(row);got=call(f,row,4,skew=k%8);assert got==want,(row,got,want)
        if got[0]:invalid+=1;continue
        valid+=1;floors+=got[1][2]>got[1][1]
        for c in cs:
            o=(C.c_uint64*4)();c((C.c_uint64*5)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<9Q',*row,*got[1]))
    shapes=0
    for row in (rows[0],rows[-2]):
        for il in (0,1,39,40,41,64):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(40,32):assert call(f,row,4,il,ol)==(ERR,None);shapes+=1
    muts={'negative':(b'negative:bool = compare.le(sign,delta)',b'negative:bool = compare.lt(delta,sign)'),
       'underflow':(b'wrapped:bool = compare.gt(sum,old)',b'wrapped:bool = compare.ge(old,sum)'),
       'floor':(b'higher:bool = compare.gt(ps,pb)',b'higher:bool = compare.lt(ps,pb)'),
       'width':(b'sign32:u64 = const() {"value":2147483648}',b'sign32:u64 = const() {"value":2147483649}'),
       'divider':(b'divider_w:u64 = const() {"value":46718}',b'divider_w:u64 = const() {"value":46719}')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_pelt_sa_values_lp64_v1')
        for row in rows:
            if call(mf,row,4)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'copied PELT scalar add-positive and sum lower bound, no memory operation','comparison_cases':valid,
      'floor_cases':floors,'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
