#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied non-paranoid weighted vruntime sum arithmetic."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_vruntime_eligible_values_lp64_v1_native import checked,signed,SMAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked';FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_vruntime_sum_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-vruntime-sum-v1-source-lock.json'
def model(row):
    mode,s,w,z,v,r,shift=row
    if mode>1 or shift>10:return ERR,None
    actual=max(2,r>>shift) if shift else r
    key=(v-z)&MAX;product=(key*actual)&MAX
    if mode:return 0,(actual,key,product,(s-product)&MAX,(w-actual)&MAX,0)
    total=signed(s)+signed(product)
    if not -(1<<63)<=total<=SMAX:return ERR,None
    warn=int((product>>63)!=((product>>62)&1))
    return 0,(actual,key,product,total&MAX,(w+actual)&MAX,warn)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define CONFIG_64BIT 1
#define __maybe_unused __attribute__((unused))
#define max(a,b) ({__typeof__(a) a1=(a);__typeof__(b) b1=(b);a1>b1?a1:b1;})
static int warning;
#define WARN_ON_ONCE(x) do {warning=!!(x);}while(0)
'''+(FFIX/'include-sched-types.h').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;u64 vruntime,deadline;};
struct cfs_rq {s64 sum_w_vruntime;u64 sum_weight,zero_vruntime;unsigned int sum_shift;};
'''+(FFIX/'vruntime-macros.h').read_bytes()+(FFIX/'vruntime-functions.c').read_bytes()+(FFIX/'avg-weight.c').read_bytes()+
    (FIX/'vruntime-sum.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct cfs_rq rq={.sum_weight=in[2],.zero_vruntime=in[3],.sum_shift=in[6]};memcpy(&rq.sum_w_vruntime,&in[1],8);
    struct sched_entity se={.vruntime=in[4],.h_load={.weight=in[5]}};
    out[0]=avg_vruntime_weight(&rq,in[5]);out[1]=(u64)entity_key(&rq,&se);out[2]=out[0]*out[1];warning=0;
    if(in[0])sum_w_vruntime_sub(&rq,&se);else __sum_w_vruntime_add(&rq,&se);
    out[3]=(u64)rq.sum_w_vruntime;out[4]=rq.sum_weight;out[5]=warning;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;checked(a.original)
    lock=json.loads(LOCK.read_text());e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if a.original:
        raw=(a.original/'fair.c').read_bytes();assert b'\n\n'.join(re.search(expr,raw).group(0) for expr in (rb'static inline void\n__sum_w_vruntime_add\([\s\S]*?\n\}',rb'static void\nsum_w_vruntime_sub\([\s\S]*?\n\}'))+b'\n'==d
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'sum'),'linux_sched_vruntime_sum_values_lp64_v1')
    edges=[0,1,2,(1<<62)-1,1<<62,SMAX,SMAX+1,MAX]
    rows=[(m,s,w,z,v,r,shift) for m in range(2) for s in edges for z in edges for v in edges for w,r,shift in [(0,1,0),(MAX,MAX,0),(MAX,MAX,10),(1,0,1)]]
    rng=random.Random(0xbef);rows.extend((rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(11)) for _ in range(8192))
    rows.extend([(2,0,0,0,0,0,0),(0,0,0,0,0,0,11)])
    digest=hashlib.sha256();valid=invalid=warning=0
    for k,row in enumerate(rows):
        want=model(row);got=call(f,row,6,skew=k%8);assert got==want,(row,want,got)
        if got[0]:invalid+=1;continue
        valid+=1;warning+=got[1][5]
        for c in cs:
            o=(C.c_uint64*6)();c((C.c_uint64*7)(*row),o);assert tuple(o)==got[1],(row,tuple(o),got)
        digest.update(struct.pack('<13Q',*row,*got[1]))
    shapes=0
    for row in (rows[0],rows[-3]):
        for il in (0,1,55,56,57,64):
            for ol in (0,1,47,48,49,64):
                if (il,ol)!=(56,48):assert call(f,row,6,il,ol)==(ERR,None);shapes+=1
    muts={'key':(b'key:u64 = int.sub.wrap(ev,ez)',b'key:u64 = int.add.wrap(ev,ez)'),
        'warning':(b'warn:bool = compare.ne(prod_neg,second)',b'warn:bool = compare.eq(prod_neg,second)'),
        'add_guard':(b'overflow:bool = bool.and(same,diff)',b'overflow:bool = bool.or(same,diff)'),
        'sub':(b'ssum:u64 = int.sub.wrap(ss,sp)',b'ssum:u64 = int.add.wrap(ss,sp)')}
    detected=[]
    for label,(old,new) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label);mf=export(linked([mo],b,'mut-'+label),'linux_sched_vruntime_sum_values_lp64_v1')
        for row in rows:
            if call(mf,row,6)!=model(row):detected.append(label);break
        else:raise AssertionError(label)
    receipt={'status':'PASS','scope':'ordinary copied non-paranoid weighted vruntime sum arithmetic','comparison_cases':valid,'warning_cases':warning,
      'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
      'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
