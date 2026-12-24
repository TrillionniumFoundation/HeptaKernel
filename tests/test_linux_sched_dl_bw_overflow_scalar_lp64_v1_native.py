#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed supplied deadline bandwidth arithmetic only; no real admission."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_dl_bw_overflow_scalar_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-dl-bw-overflow-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_dl_bw_overflow_locked'
def model(bw,capacity,total,old,new):
    return int(bw!=MAX and ((bw*capacity&MAX)>>10)<((total-old+new)&MAX))
def check(a):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    if a.fair_original:
        d=a.deadline_original/'deadline.c';s=a.fair_original/'sched.h';h=a.fair_original/'include-sched.h'
        for n,p in [('kernel/sched/deadline.c',d),('kernel/sched/sched.h',s),('include/linux/sched.h',h)]:ident(p,l['originals'][n])
        assert re.search(rb'static inline bool\n__dl_overflow[\s\S]*?\n\}',d.read_bytes()).group(0)+b'\n'==(FIX/'functions.c').read_bytes()
        macros=b'\n'.join([re.search(rb'# define SCHED_FIXEDPOINT_SHIFT[^\n]*',h.read_bytes()).group(0),
            re.search(rb'# define SCHED_CAPACITY_SHIFT[^\n]*',h.read_bytes()).group(0),re.search(rb'#define cap_scale[^\n]*',s.read_bytes()).group(0)])+b'\n'
        assert macros==(FIX/'macros.h').read_bytes()
        fields=re.search(rb'struct dl_bw \{[\s\S]*?\n\};',s.read_bytes()).group(0)
        assert re.search(rb'u64\s+bw;',fields) and re.search(rb'u64\s+total_bw;',fields)
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
_Static_assert(sizeof(long)==8,"LP64 only");
struct dl_bw {u64 bw,total_bw;};
'''+(FIX/'macros.h').read_bytes()+(FIX/'functions.c').read_bytes()+b'''
uint64_t oracle(u64 bw,u64 cap,u64 total,u64 old,u64 new){
 struct dl_bw snapshot={.bw=bw,.total_bw=total};return __dl_overflow(&snapshot,cap,old,new);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64]*5;f.restype=C.c_uint64;return f
def typed(lib):
    f=getattr(lib,'native_'+NAME);f.argtypes=[C.c_uint64]*5;f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--deadline-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.deadline_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b')
    assert x.read_bytes()==y.read_bytes() and 'There are no relocations' in run(['readelf','-Wr',x]).decode()
    f=typed(linked([x],b,'bw'));g=typed(linked([y],b,'bw-cold'));assert (b/'bw.so').read_bytes()==(b/'bw-cold.so').read_bytes()
    edge=[0,1,1023,1024,1025,1<<32,1<<63,MAX-1,MAX]
    rows=[(bw,cap,total,old,new) for bw in edge for cap in edge for total,old,new in [(0,0,0),(0,0,1),(MAX,1,2),(0,1,0),(MAX,MAX,MAX)]]
    rows.extend((bw,cap,v,0,0) for bw in edge for cap in edge for v in (((bw*cap&MAX)>>10)-1&MAX,(bw*cap&MAX)>>10,((bw*cap&MAX)>>10)+1&MAX))
    rng=random.Random(0xb0a);rows.extend(tuple(rng.randrange(1<<64) for _ in range(5)) for _ in range(8192))
    digest=hashlib.sha256();unlimited=wrapping=underflow=0;counts=[0,0]
    for row in rows:
        want=model(*row);assert all(c(*row)==want for c in cs) and f(*row)==g(*row)==want
        unlimited+=int(row[0]==MAX);wrapping+=int(row[0]*row[1]>MAX);underflow+=int(row[2]<row[3]);counts[want]+=1
        digest.update(struct.pack('<6Q',*row,want))
    muts={
      'sentinel':(b'unlimited:bool = compare.eq(bw,inf)',b'unlimited:bool = compare.ne(bw,inf)',(MAX,0,0,0,1)),
      'strict':(b'overflow:bool = compare.lt(scaled,updated)',b'overflow:bool = compare.le(scaled,updated)',(1024,1024,1024,0,0)),
      'shift':(b'shift:u64 = const() {"value":10}',b'shift:u64 = const() {"value":11}',(1024,1024,1024,0,0)),
      'old_sub':(b'removed:u64 = int.sub.wrap(ct,co)',b'removed:u64 = int.add.wrap(ct,co)',(0,0,1,1,0)),
      'new_add':(b'updated:u64 = int.add.wrap(removed,cn)',b'updated:u64 = int.sub.wrap(removed,cn)',(0,0,1,0,1))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=typed(linked([mo],b,'mut-'+label));assert mut(*row)!=model(*row),label;detected.append(label)
    report={'status':'PASS','scope':'pure typed copied deadline bandwidth overflow comparison only, no actual admission/state',
      'comparison_cases':len(rows),'unlimited_cases':unlimited,'product_wrap_cases':wrapping,'sub_underflow_cases':underflow,'result_counts':counts,
      'compiled_mutants_detected':detected,'typed_scalar_export':'native_'+NAME,'native_cold_objects_identical':True,
      'linked_shared_cold_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.fair_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
