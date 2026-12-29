#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure deadline fixed-point bandwidth ratio/density scalar projections."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR,checked_source
from test_linux_sched_pelt_decay_v1_native import verify as check_pelt
from test_linux_sched_fair_delta_lp64_v1_native import check_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_bandwidth_locked'
PFIX=ROOT/'tests/linux_reference/sched_pelt_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_bandwidth_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-bandwidth-values-v1-source-lock.json'

def model(period,runtime,density,cap,running):
    ratio=1048576 if runtime==MAX else 0 if not period else ((runtime<<20)&MAX)//period
    return ratio,int(cap>=density>>10),((running<<10)&MAX)>>20

def check(norig,forig,porig):
    checked_source(norig);check_source(forig);check_pelt(porig)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if norig:
        c=(norig/'core.c').read_bytes();h=(forig/'sched.h').read_bytes();m=(porig/'math64.h').read_bytes()
        funcs=re.search(rb'u64 to_ratio\(u64 period[\s\S]*?\n\}',c).group(0)+b'\n\n'+re.search(rb'static inline bool dl_task_fits_capacity[\s\S]*?\n\}',h).group(0)+b'\n\n'+re.search(rb'static inline unsigned long cpu_bw_dl[\s\S]*?\n\}',h).group(0)+b'\n'
        macros=b'\n'.join(re.search(rb'#define '+k+rb'[^\n]*',h).group(0) for k in (b'RUNTIME_INF',b'BW_SHIFT',b'BW_UNIT'))+b'\n'
        assert funcs==(FIX/'functions.c').read_bytes() and macros==(FIX/'macros.h').read_bytes()
        assert re.search(rb'static inline u64 div64_u64\(u64 dividend[\s\S]*?\n\}',m).group(0)+b'\n'==(FIX/'div64-u64.c').read_bytes()
        assert re.search(rb'u64\s+running_bw;',h) and re.search(rb'u64\s+dl_density;', (forig/'include-sched.h').read_bytes())

def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef uint32_t u32;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+(FFIX/'include-sched-types.h').read_bytes()+(PFIX/'capacity-shift.h').read_bytes()+
       (FFIX/'util-est-macros.h').read_bytes()+(FIX/'macros.h').read_bytes()+(FIX/'div64-u64.c').read_bytes()+b'''
struct task_struct {struct {u64 dl_density;} dl;};
struct rq {struct {u64 running_bw;} dl;};
static unsigned long cap_mock;
static unsigned long arch_scale_cpu_capacity(int cpu){(void)cpu;return cap_mock;}
'''+(FIX/'functions.c').read_bytes()+b'''
void oracle(u64 period,u64 runtime,u64 density,u64 cap,u64 running,u64 *out){
    struct task_struct p={.dl.dl_density=density};struct rq rq={.dl.running_bw=running};cap_mock=cap;
    out[0]=to_ratio(period,runtime);out[1]=dl_task_fits_capacity(&p,0);out[2]=cpu_bw_dl(&rq);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.c_uint64]*5+[C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    out=(C.c_uint64*3)();f(*row,out);return tuple(out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--nice-original',type=Path);p.add_argument('--fair-original',type=Path);p.add_argument('--pelt-original',type=Path);a=p.parse_args()
    assert bool(a.nice_original)==bool(a.fair_original)==bool(a.pelt_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.nice_original,a.fair_original,a.pelt_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'bandwidth'),'linux_sched_bandwidth_values_lp64_v1')
    previous=(ROOT/'src/linux_sched_fair_delta_lp64_v1.hepta').read_bytes()
    assert src[src.index(b'fn delta_quotient'):]==previous[previous.index(b'fn delta_quotient'):]
    edge=[0,1,2,1023,1024,1025,1048575,1048576,1048577,(1<<44)-1,1<<44,(1<<54)-1,1<<54,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(p,r,d,c,bw) for p in edge for r in edge for d,c,bw in [(0,0,0),(1024,1,MAX),(1048576,1024,1048576),(1048577,1023,1<<54),(MAX,MAX,MAX)]]
    for cap in range(1025):
        for dens in [max(0,(cap<<10)-1),cap<<10,(cap<<10)+1023,(cap+1)<<10]:
            rows.append((1024,cap,dens,cap,dens))
    rng=random.Random(0xbad)
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(5)) for i in range(8192))
    digest=hashlib.sha256();infinite=0;zero_period=0
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want for c in cs)
        assert call(f,row,3,skew=i%8)==(0,want)
        if row[1]==MAX:infinite+=1
        if not row[0] and row[1]!=MAX:zero_period+=1
        digest.update(struct.pack('<8Q',*row,*want))
    assert call(f,(0,MAX,0,0,0),3)==(0,(1048576,1,0))
    shapes=0
    for row in [(0,MAX,0,0,0),(MAX,MAX-1,MAX,MAX,MAX)]:
        for il in (0,1,39,40,41,64):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(40,24):
                    assert call(f,row,3,il,ol)==(ERR,None);shapes+=1
    muts={
      'infinite_unit':(b'unit:u64 = const() {"value":1048576}',b'unit:u64 = const() {"value":1048575}',(0,MAX,0,0,0)),
      'zero_period':(b'z:u64 = const() {"value":0}',b'z:u64 = const() {"value":1}',(0,1,0,0,0)),
      'density_boundary':(b'fits:bool = compare.le(density_scaled,cap)',b'fits:bool = compare.lt(density_scaled,cap)',(1,1,1024,1,0)),
      'ratio_shift':(b'wrapped:u64 = int.shl.checked(cr,twenty)',b'wrapped:u64 = int.shr.checked(cr,twenty)',(1,1,0,0,0)),
      'bandwidth_scale':(b'util_bw:u64 = int.shr.checked(scaled_bw,twenty)',b'util_bw:u64 = int.shr.checked(scaled_bw,ten)',(1,1,0,0,1048576))
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_bandwidth_values_lp64_v1')
        assert call(mut,row,3)!=(0,model(*row));detected.append(label)
    receipt={'status':'PASS','scope':'pure supplied LP64 deadline bandwidth and density scalar projections',
       'comparison_cases':len(rows),'infinite_runtime_cases':infinite,'zero_period_noninfinite_cases':zero_period,
       'shape_refusals':shapes,'compiled_mutants_detected':detected,'native_cold_objects_identical':True,
       'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),
       'compiler_sha256':PIN,'full_upstream_verified':bool(a.nice_original),'transcript_sha256':digest.hexdigest(),
       'live_cpu_reads':0,'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
