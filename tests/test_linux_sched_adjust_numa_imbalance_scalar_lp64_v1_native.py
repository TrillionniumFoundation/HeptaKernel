#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed copied signed int NUMA adjustment, no actual move or scheduler."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_adjust_numa_imbalance_scalar_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-numa-adjust-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_numa_adjust_locked/functions.c'
M32=(1<<32)-1
def i32(v):return v if v<1<<31 else v-(1<<32)
def model(a,b,c):
    im,dst,th=map(i32,(a,b,c));return (im if dst>th or im>2 else 0)&MAX
def check(orig):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    ident(FIX,l['fixture'])
    if orig:
        p=orig/'fair.c';ident(p,l['originals']['kernel/sched/fair.c']);d=p.read_bytes()
        assert re.search(rb'#define NUMA_IMBALANCE_MIN[^\n]*',d).group(0)+b'\n\n'+re.search(rb'static inline long\nadjust_numa_imbalance[\s\S]*?\n\}',d).group(0)+b'\n'==FIX.read_bytes()
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <string.h>
_Static_assert(sizeof(long)==8 && sizeof(int)==4,"LP64 only");
'''+FIX.read_bytes()+b'''
uint64_t oracle(uint32_t a,uint32_t b,uint32_t c){
 int x,y,z;memcpy(&x,&a,4);memcpy(&y,&b,4);memcpy(&z,&c,4);
 return (uint64_t)adjust_numa_imbalance(x,y,z);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint32]*3;f.restype=C.c_uint64;return f
def typed(lib):
    f=getattr(lib,'native_'+NAME);f.argtypes=[C.c_uint32]*3;f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b')
    assert x.read_bytes()==y.read_bytes() and 'There are no relocations' in run(['readelf','-Wr',x]).decode()
    f=typed(linked([x],b,'adjust'));g=typed(linked([y],b,'adjust-cold'));assert (b/'adjust.so').read_bytes()==(b/'adjust-cold.so').read_bytes()
    edge=[0,1,2,3,100,(1<<31)-1,1<<31,(1<<31)+1,M32-1,M32]
    rows=[(a,b,c) for a in edge for b in edge for c in edge]
    rng=random.Random(0xac5);rows.extend(tuple(rng.randrange(1<<32) for _ in range(3)) for _ in range(8192))
    digest=hashlib.sha256();negative=0
    for row in rows:
        want=model(*row);assert all(c(*row)==want for c in cs)
        assert f(*row)==g(*row)==want
        negative+=int(want>=1<<63);digest.update(struct.pack('<IIIQ',*row,want))
    muts={
       'busy_strict':(b'busy:bool = compare.gt(dr,th)',b'busy:bool = compare.le(th,dr)',(1,0,0)),
       'minimum_strict':(b'above:bool = compare.gt(im,minimum)',b'above:bool = compare.le(minimum,im)',(2,0,0)),
       'signed_compare':(b'dr:u32 = bit.xor(dst_running,sign)',b'dr:u32 = bit.or(dst_running,sign)',(1,M32,0)),
       'sign_extension':(b'result:u64 = bit.or(ew,mask)',b'result:u64 = bit.and(ew,mask)',(M32,1,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=typed(linked([mo],b,'mut-'+label));assert mut(*row)!=model(*row),label;detected.append(label)
    report={'status':'PASS','scope':'pure typed copied signed int NUMA adjustment only, no scheduling or move',
      'comparison_cases':len(rows),'negative_result_cases':negative,'compiled_mutants_detected':detected,
      'typed_scalar_export':'native_'+NAME,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
      'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
