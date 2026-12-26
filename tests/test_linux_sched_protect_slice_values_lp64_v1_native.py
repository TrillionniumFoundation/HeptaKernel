#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure copied EEVDF protection slice values; no actual preemption or runqueue."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_fair_delta_lp64_v1_native import model as fair_model
from test_linux_sched_eevdf_deadline_values_lp64_v1_native import check as check_deadline
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/'tests/linux_reference/sched_lag_locked'
FFIX=ROOT/'tests/linux_reference/sched_fair_locked'
SRC=ROOT/'src/linux_sched_protect_slice_values_lp64_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-sched-protect-slice-v1-source-lock.json'
M32=(1<<32)-1
def minvr(a,b):return b if ((b-a)&MAX)>>63 else a
def model(vr,deadline,slice_,prior,base,minimum,avg,inel,weight,features):
    if base>M32 or features>3 or not weight:return ERR,None
    chosen=min(minimum if features&1 else base,slice_)
    setv=deadline
    if chosen!=slice_:
        other=inel if features&2 else (vr+fair_model(1,chosen,0,weight)[1])&MAX
        setv=minvr(setv,other)
    update=minvr(prior,(minvr(vr,avg)+fair_model(1,minimum,0,weight)[1])&MAX)
    protect=int(((vr-prior)&MAX)>>63)
    return 0,(chosen,setv,update,protect,vr if protect else prior)
def check(original):
    check_deadline(original);lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    e=lock['fixture'];d=(ROOT/e['path']).read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    if original:
        f=(original/'fair.c').read_bytes()
        funcs=b'\n\n'.join(re.search(rb'static inline '+t+rb' '+n+rb'\([\s\S]*?\n\}',f).group(0)
           for t,n in [(b'void',b'set_protect_slice'),(b'void',b'update_protect_slice'),(b'bool',b'protect_slice'),(b'void',b'cancel_protect_slice')])+b'\n'
        assert funcs==d
        assert re.search(rb'static unsigned int\s+normalized_sysctl_sched_base_slice\s*=',f)
def oracle(b,opt,sanitize=False):
    label=opt+('-ubsan' if sanitize else '');path=b/(label+'.c')
    path.write_bytes(b'''
#include <stdint.h>
#include <stdbool.h>
typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#define min(a,b) ({__typeof__(a) __a=(a);__typeof__(b) __b=(b);__a<__b?__a:__b;})
#define RUN_TO_PARITY 1
#define PREEMPT_SHORT 2
#define sched_feat(x) ((features_mock & (x))!=0)
static u64 features_mock;
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+(FFIX/'include-sched-types.h').read_bytes()+(FFIX/'sched-macros.h').read_bytes()+b'''
struct sched_entity {struct load_weight h_load;u64 deadline,vruntime,slice,vprot;};
struct cfs_rq {u64 zero_vruntime,average,ineligible,min_slice;};
static unsigned int normalized_sysctl_sched_base_slice;
static u64 avg_vruntime(struct cfs_rq *rq){return rq->average;}
static u64 ineligible_vruntime(struct cfs_rq *rq){return rq->ineligible;}
static u64 cfs_rq_min_slice(struct cfs_rq *rq){return rq->min_slice;}
'''+(FFIX/'fair-functions.c').read_bytes()+(FFIX/'vruntime-macros.h').read_bytes()+
       (FFIX/'vruntime-functions.c').read_bytes()+(FIX/'protect-slice.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
    struct sched_entity se={.vruntime=in[0],.deadline=in[1],.slice=in[2],.vprot=in[3],.h_load={.weight=in[8]}};
    struct cfs_rq rq={.min_slice=in[5],.average=in[6],.ineligible=in[7]};
    features_mock=in[9];normalized_sysctl_sched_base_slice=in[4];
    out[0]=min(sched_feat(RUN_TO_PARITY)?cfs_rq_min_slice(&rq):(u64)normalized_sysctl_sched_base_slice,se.slice);
    set_protect_slice(&rq,&se);out[1]=se.vprot;
    se.vprot=in[3];update_protect_slice(&rq,&se);out[2]=se.vprot;
    se.vprot=in[3];out[3]=protect_slice(&se);cancel_protect_slice(&se);out[4]=se.vprot;
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if sanitize else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,path,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*10)(*row);o=(C.c_uint64*5)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True)
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    f=export(linked([x],b,'protect-slice'),'linux_sched_protect_slice_values_lp64_v1')
    edge=[0,1,2,1024,1048576,(1<<63)-1,1<<63,MAX-1,MAX]
    rows=[(v,d,s,p,base,minimum,avg,inel,w,feature) for v in edge for d in edge for feature in range(4)
          for s,p,base,minimum,avg,inel,w in [(0,0,0,0,0,0,1),(1,MAX,1,0,1,MAX,1),(MAX,0,700000,1024,MAX,0,1048576),
          (MAX,MAX,M32,MAX,1<<63,1<<63,MAX),(0,MAX,0,1024,0,0,0)]]
    rng=random.Random(0x7c7)
    rows.extend((rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),
           rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1,1<<64),rng.randrange(4)) for _ in range(8192))
    digest=hashlib.sha256();valid=invalid=0;protected=0
    for i,row in enumerate(rows):
        want=model(*row)
        if want[0]:invalid+=1;assert call(f,row,5,skew=i%8)==(ERR,None)
        else:
            valid+=1;assert all(cref(c,row)==want[1] for c in cs)
            assert call(f,row,5,skew=i%8)==want
            protected+=want[1][3];digest.update(struct.pack('<15Q',*row,*want[1]))
    for row in [(0,0,0,0,M32+1,0,0,0,1,0),(0,0,0,0,0,0,0,0,1,4),(0,0,0,0,0,0,0,0,1,MAX)]:
        assert call(f,row,5)==(ERR,None);invalid+=1
    shapes=0
    for row in [(0,0,0,0,0,0,0,0,1,0),(MAX,MAX,MAX,MAX,M32,MAX,MAX,MAX,1,3)]:
        for il in (0,1,79,80,81,96):
            for ol in (0,1,39,40,41,64):
                if (il,ol)!=(80,40):assert call(f,row,5,il,ol)==(ERR,None);shapes+=1
    muts={
      'run_to_parity':(b'source_slice:u64 = call(run,emin,eb)',b'source_slice:u64 = call(run,eb,emin)',(0,10,8,0,4,2,0,1,1048576,1)),
      'preempt_short':(b'branch cp inel(cd,ci) fair(cv,cd,cs,cw)',b'branch cp fair(cv,cd,cs,cw) inel(cd,ci)',(0,10,8,0,4,2,0,1,1048576,2)),
      'min_signed':(b'earlier:bool = compare.le(sign,diff)',b'earlier:bool = compare.lt(sign,diff)',(0,0,8,0,4,2,0,1<<63,1048576,2)),
      'protect_boundary':(b'protected:bool = compare.le(sign,diff)',b'protected:bool = compare.lt(sign,diff)',(0,0,0,1<<63,0,0,0,0,1,0)),
      'cancel':(b'canceled:u64 = call(protected,ev,ep)',b'canceled:u64 = call(protected,ep,ev)',(0,0,0,1,0,0,0,0,1,0)),
    }
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),'linux_sched_protect_slice_values_lp64_v1')
        assert call(mut,row,5)!=model(*row),label;detected.append(label)
    receipt={'status':'PASS','scope':'pure supplied EEVDF set/update/protect/cancel copied slice values',
       'comparison_cases':valid,'protected_cases':protected,'invalid_domain_refusals':invalid,'shape_refusals':shapes,
       'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'source_sha256':sha(src),
       'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
       'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
