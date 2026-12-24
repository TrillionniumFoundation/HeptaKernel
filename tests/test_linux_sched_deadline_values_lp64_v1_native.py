#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure copied DL time and overflow predicate (no real timers or PI access)."""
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
FIX=ROOT/'tests/linux_reference/sched_bandwidth_locked'
SRC=ROOT/'src/linux_sched_deadline_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-deadline-values-v1-source-lock.json'
def signed(v):return v if v<1<<63 else v-(1<<64)
def model(rel,period,deadline,runtime,t,pid,pir):
    nxt=(deadline-rel+period)&MAX
    left=((pid>>10)*(signed(runtime)>>10))&MAX
    right=((((deadline-t)&MAX)>>10)*(pir>>10))&MAX
    return nxt,left,right,int(signed((right-left)&MAX)<0)
def check(forig,dorig):
    check_source(forig)
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for e in lock['fixtures']:
        data=(ROOT/e['path']).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    if dorig:
        for name,e in lock['original_deadline'].items():
            data=(dorig/name).read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
        d=(dorig/'deadline.c').read_bytes();h=(dorig/'deadline.h').read_bytes();sh=(forig/'sched.h').read_bytes()
        f=re.search(rb'static bool dl_entity_overflow\(struct sched_dl_entity \*dl_se, u64 t\)\n\{[\s\S]*?\n\}',d).group(0)+b'\n\n'+re.search(rb'static inline u64 dl_next_period[\s\S]*?\n\}',d).group(0)+b'\n'
        m=re.search(rb'static inline bool dl_time_before[\s\S]*?\n\}',h).group(0)+b'\n'+re.search(rb'#define DL_SCALE[^\n]*',sh).group(0)+b'\n'
        assert f==(FIX/'deadline-functions.c').read_bytes() and m==(FIX/'deadline-helpers.h').read_bytes()
        ih=(forig/'include-sched.h').read_bytes()
        assert re.search(rb's64\s+runtime;',ih)
        for name in (b'dl_deadline',b'dl_runtime',b'dl_period',b'deadline'):
            assert re.search(rb'u64\s+'+name+rb';',ih)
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
struct sched_dl_entity {u64 dl_deadline,dl_runtime,dl_period,deadline;s64 runtime;struct sched_dl_entity *pi;};
static struct sched_dl_entity *pi_of(struct sched_dl_entity *x){return x->pi;}
'''+(FIX/'deadline-helpers.h').read_bytes()+(FIX/'deadline-functions.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_dl_entity pi={.dl_deadline=in[5],.dl_runtime=in[6]};
    struct sched_dl_entity copied={.dl_deadline=in[0],.dl_period=in[1],.deadline=in[2],.pi=&pi};
    struct sched_dl_entity *dl_se=&copied;memcpy(&copied.runtime,&in[3],8);u64 t=in[4],left,right;
    out[0]=dl_next_period(dl_se);
    left = (pi_of(dl_se)->dl_deadline >> DL_SCALE) * (dl_se->runtime >> DL_SCALE);
    right = ((dl_se->deadline - t) >> DL_SCALE) * (pi_of(dl_se)->dl_runtime >> DL_SCALE);
    out[1]=left;out[2]=right;out[3]=dl_entity_overflow(dl_se,t);
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    inp=(C.c_uint64*7)(*row);out=(C.c_uint64*4)();f(inp,out);return tuple(out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--fair-original',type=Path);p.add_argument('--deadline-original',type=Path);a=p.parse_args()
    assert bool(a.fair_original)==bool(a.deadline_original)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.fair_original,a.deadline_original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'deadline'),'linux_sched_deadline_values_lp64_v1')
    edge=[0,1,2,1023,1024,1025,1<<32,1<<54,(1<<63)-1,1<<63,(1<<63)+1,MAX-1023,MAX-1,MAX]
    rows=[(rel,period,deadline,runtime,t,pid,pir) for rel,period in [(0,0),(1,2),(MAX,1),(1,MAX)]
       for deadline in edge for runtime in edge for t,pid,pir in [(0,1024,1024),(MAX,MAX,MAX),(deadline,1024,0),(deadline,0,1024),(deadline,MAX,0)]]
    rng=random.Random(0xd1)
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(7)) for _ in range(8192))
    digest=hashlib.sha256();negative=0
    for i,row in enumerate(rows):
        want=model(*row);assert all(cref(c,row)==want for c in cs),(row,want,[cref(c,row) for c in cs])
        assert call(f,row,4,skew=i%8)==(0,want)
        if signed(row[3])<0:negative+=1
        digest.update(struct.pack('<11Q',*row,*want))
    shapes=0
    for row in [(0,0,0,0,0,0,0),(MAX,MAX,MAX,MAX,MAX,MAX,MAX)]:
        for il in (0,1,55,56,57,80):
            for ol in (0,1,31,32,33,64):
                if (il,ol)!=(56,32):assert call(f,row,4,il,ol)==(ERR,None);shapes+=1
    muts={
      'period':(b'nextperiod:u64 = int.add.wrap(starttime,period)',b'nextperiod:u64 = int.sub.wrap(starttime,period)',(0,1,0,0,0,0,0)),
      'signed_shift':(b'neg:bool = compare.le(sign,value)',b'neg:bool = compare.lt(sign,value)',(0,0,0,1<<63,0,1024,0)),
      'left_pi_scale':(b'left_deadline:u64 = int.shr.checked(pi_deadline,ten)',b'left_deadline:u64 = int.shl.checked(pi_deadline,ten)',(0,0,0,1024,0,1024,0)),
      'right_subtract':(b'remaining:u64 = int.sub.wrap(deadline,t)',b'remaining:u64 = int.add.wrap(deadline,t)',(0,0,1024,0,1024,0,1024)),
      'predicate_direction':(b'diff:u64 = int.sub.wrap(right,left)',b'diff:u64 = int.sub.wrap(left,right)',(0,0,0,1024,0,1024,0))
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_deadline_values_lp64_v1')
        assert call(mut,row,4)!=(0,model(*row));detected.append(label)
    receipt={'status':'PASS','scope':'pure copied deadline scalar time and overflow arithmetic',
       'comparison_cases':len(rows),'negative_runtime_cases':negative,'shape_refusals':shapes,'compiled_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),
       'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.deadline_original),
       'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
