#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure cfs_se_util_change copied unchanged-bit value."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_util_est_values_lp64_v1_native import checked
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import call,objbuild,linked,export
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_pelt_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_util_change_values_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-util-change-v1-source-lock.json'
M32=(1<<32)-1
def model(feature,est):
    if feature>1 or est>M32:return ERR,None
    return 0,((est&0x7fffffff if feature else est),)
def verify(forig,porig):
    checked(forig,porig);lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    e=lock['fixture'];data=(ROOT/e['path']).read_bytes()
    assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if porig:
        p=(porig/'pelt.h').read_bytes();obj=lock['pelt_h']
        assert (len(p),sha(p),blob(p))==(obj['bytes'],obj['sha256'],obj['blob'])
        assert re.search(rb'static inline void cfs_se_util_change[\s\S]*?\n\}',p).group(0)+b'\n'==data
def oracle(b,opt):
    path=b/(opt+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define sched_feat(x) (enabled)
#define WRITE_ONCE(x,v) ((x)=(v))
static bool enabled;
'''+(FIX/'sched-avg.h').read_bytes()+(FFIX/'util-est-macros.h').read_bytes()+(FIX/'util-change.c').read_bytes()+b'''
u32 oracle(u64 feature,u32 est){
    enabled=feature;struct sched_avg avg={.util_est=est};cfs_se_util_change(&avg);return avg.util_est;
}
''')
    lib=b/(opt+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64,C.c_uint32];f.restype=C.c_uint32;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;verify(a.fair_original,a.pelt_original)
    cs=[oracle(b,'O0'),oracle(b,'O2')]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'change'),'linux_sched_util_change_values_v1')
    values=list(range(2048))+[x+(1<<31) for x in range(2048)]+[M32,1<<31,(1<<31)-1,M32-1]
    rng=random.Random(0xefa);values.extend(rng.randrange(1<<32) for _ in range(4096))
    rows=[(feature,est) for feature in (0,1) for est in values]
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(c(*row)==want[1][0] for c in cs)
        assert call(f,row,1,skew=i%8)==want;digest.update(struct.pack('<3Q',*row,want[1][0]))
    invalid=0
    for feature in (0,1,2,MAX):
        for est in (0,M32,M32+1,MAX):
            row=(feature,est)
            if model(*row)[0]:assert call(f,row,1)==(ERR,None);invalid+=1
    shapes=0
    for row in ((0,M32),(1,M32)):
        for il in (0,1,15,16,17,64):
            for ol in (0,1,7,8,9,64):
                if (il,ol)!=(16,8):assert call(f,row,1,il,ol)==(ERR,None);shapes+=1
    muts={'mask':(b'mask:u64 = const() {"value":2147483647}',b'mask:u64 = const() {"value":2147483646}',(1,1)),
          'feature':(b'enabled:bool = compare.ne(cf,zero_c)',b'enabled:bool = compare.eq(cf,zero_c)',(0,M32))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_util_change_values_v1')
        assert call(mut,row,1)!=model(*row);detected.append(label)
    receipt={'status':'PASS','scope':'pure copied util_est unchanged flag value','comparison_cases':len(rows),
       'invalid_domain_refusals':invalid,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
