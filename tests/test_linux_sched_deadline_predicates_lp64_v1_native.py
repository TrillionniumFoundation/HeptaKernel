#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original Linux deadline predicates over ordinary copied values only."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_fair_delta_lp64_v1_native import check_source
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_deadline_predicates_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-deadline-predicates-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_deadline_predicates_locked/functions.c'
M32=(1<<32)-1

def model(rel,period,runtime,deadline,earliest,nr):
    if nr>M32:return ERR,None
    before=((deadline-earliest)&MAX)>=1<<63
    return 0,(int(rel==period),int(runtime==0 or runtime>=1<<63),int(before),int(nr==0 or before))

def check(forig,dorig):
    check_source(forig)
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def identity(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    identity(FIX,lock['fixtures'][0])
    if dorig:
        for n,e in lock['original_deadline'].items():identity(dorig/n,e)
        h=(dorig/'deadline.h').read_bytes();c=(dorig/'deadline.c').read_bytes()
        exact=b'\n\n'.join(re.search(p,s).group(0) for s,p in [
           (h,rb'static inline bool dl_time_before[\s\S]*?\n\}'),
           (h,rb'static inline bool dl_is_implicit[\s\S]*?\n\}'),
           (c,rb'static\nint dl_runtime_exceeded[\s\S]*?\n\}'),
           (c,rb'static inline bool dl_task_is_earliest_deadline[\s\S]*?\n\}')])+b'\n'
        assert exact==FIX.read_bytes()
        types=(forig/'include-sched.h').read_bytes()
        assert re.search(rb's64\s+runtime;',types)
        for n in (b'dl_deadline',b'dl_period',b'deadline'):assert re.search(rb'u64\s+'+n+rb';',types)
        sched=(forig/'sched.h').read_bytes()
        assert re.search(rb'unsigned int\s+dl_nr_running;',sched) and re.search(rb'u64\s*curr;',sched)

def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '')
    path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
typedef int64_t s64;
_Static_assert(sizeof(long)==8,"LP64 only");
struct sched_dl_entity {u64 dl_deadline,dl_period,deadline;s64 runtime;};
struct task_struct {struct sched_dl_entity dl;};
struct rq {struct {unsigned int dl_nr_running;struct {u64 curr;} earliest_dl;} dl;};
'''+FIX.read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
 struct task_struct p={.dl={.dl_deadline=in[0],.dl_period=in[1],.deadline=in[3]}};
 memcpy(&p.dl.runtime,&in[2],8);
 struct rq rq={.dl={.dl_nr_running=(unsigned int)in[5],.earliest_dl={.curr=in[4]}}};
 out[0]=dl_is_implicit(&p.dl);out[1]=dl_runtime_exceeded(&p.dl);
 out[2]=dl_time_before(p.dl.deadline,rq.dl.earliest_dl.curr);
 out[3]=dl_task_is_earliest_deadline(&p,&rq);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None
    return f

def cref(f,row):
    inp=(C.c_uint64*6)(*row);out=(C.c_uint64*4)();f(inp,out);return tuple(out)

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--deadline-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.deadline_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.deadline_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'predicates'),NAME)
    edge=[0,1,2,(1<<63)-1,1<<63,(1<<63)+1,MAX-1,MAX]
    rows=[(rel,period,runtime,d,e,nr) for rel,period in [(0,0),(0,1),(1,0),(MAX,MAX)]
          for runtime in edge for d in edge for e in edge for nr in (0,1,M32)]
    rng=random.Random(0xedf5);rows.extend(tuple(rng.randrange(1<<64) for _ in range(5))+(rng.choice([0,1,M32]),) for _ in range(4096))
    bad=[(0,0,0,0,0,n) for n in (M32+1,MAX,1<<63)]
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want[1] for c in cs)
        assert call(f,row,4,skew=i%8)==want,(row,want,call(f,row,4))
        digest.update(struct.pack('<10Q',*row,*want[1]))
    for row in bad:assert call(f,row,4)==(ERR,None)
    shapes=0
    for il in (0,1,47,48,49,80):
        for ol in (0,1,31,32,33,64):
            if (il,ol)!=(48,32):assert call(f,rows[0],4,il,ol)==(ERR,None);shapes+=1
    muts={
       'implicit_direction':(b'implicit:bool = compare.eq(rel,period)',b'implicit:bool = compare.le(rel,period)',(0,1,0,0,0,0)),
       'runtime_zero':(b'exceeded:bool = bool.or(negative,zero)',b'exceeded:bool = bool.and(negative,zero)',(0,0,0,0,0,0)),
       'wrap_direction':(b'difference:u64 = int.sub.wrap(deadline,earliest)',b'difference:u64 = int.sub.wrap(earliest,deadline)',(0,0,0,MAX,0,1)),
       'empty_override':(b'first:bool = bool.or(empty,before)',b'first:bool = bool.and(empty,before)',(0,0,0,0,0,0)),
       'count_guard':(b'count_valid:bool = compare.le(count,max32)',b'count_valid:bool = compare.lt(count,max32)',(0,0,0,0,0,M32))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME)
        assert call(mut,row,4)!=model(*row);detected.append(label)
    receipt={'status':'PASS','scope':'pure supplied deadline implicit/runtime-exceeded and earliest-time comparisons, no real task or runqueue',
      'comparison_cases':len(rows),'invalid_count_refusals':len(bad),'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
      'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
      'full_upstream_verified':bool(a.deadline_original),'transcript_sha256':digest.hexdigest(),
      'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
